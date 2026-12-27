//! Wire protocol `rustsync-snapshot/2` over TLS-PSK (`ShareKey` mutual auth + AES-GCM).
//!
//! Framing:
//!   `[u32 BE magic = 0x5253_4E50 ("RSNP")][u32 BE payload_len][u8 kind][body...]`
//!
//! Frame kinds:
//!   - `1`: UTF-8 JSON `SnapshotControlMsg` (Hello, HelloAck, ListSnapshots,
//!          SnapshotList, SnapshotListUpdate, GetManifest, ManifestStreamStart,
//!          ManifestStreamEnd, GetPieces, Ping, Pong, Error)
//!   - `2`: Legacy single-frame `ManifestPayload` (kept for compatibility)
//!   - `3`: Binary `PiecesPayload` (`[u32 BE count]` x `[u32 BE path_len][path][u32 BE piece_idx][u32 BE data_len][raw_bytes]`)
//!   - `4`: Streaming binary `ManifestChunk` (`[u32 BE snap_id_len][snap_id][u32 BE seq][u32 BE data_len][zstd_bytes]`)
//!          Each chunk decompresses to compact binary `BinaryManifestRecord` entries
//!          (raw 32-byte SHA-256 + raw 20-byte×N piece SHA-1 digests), capped at ~4 MiB
//!          raw per chunk so multi-million-file manifests stream with bounded RAM.

use crate::snapshot_policy::SnapshotSummary;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};

pub const SNAPSHOT_PROTOCOL_VERSION: &str = "rustsync-snapshot/2";
pub const SNAPSHOT_FRAME_MAGIC: u32 = 0x5253_4E50; // "RSNP"
pub const MAX_SNAPSHOT_FRAME_BYTES: usize = 64 * 1024 * 1024;
/// Target raw uncompressed size per streaming manifest/delta chunk (~4 MiB).
pub const TARGET_MANIFEST_CHUNK_RAW_BYTES: usize = 4 * 1024 * 1024;
/// Safe upper bound when decompressing a single manifest/delta chunk.
pub const MAX_MANIFEST_CHUNK_DECOMP_BYTES: usize = 32 * 1024 * 1024;
/// Maximum pieces embedded in a single binary file record (100,000 × 20 B = 2 MiB);
/// larger files emit `FilePiecesCont` continuation records so no chunk exceeds ~4 MiB.
pub const MAX_PIECES_PER_BINARY_RECORD: usize = 100_000;

const FRAME_KIND_CONTROL: u8 = 1;
const FRAME_KIND_MANIFEST: u8 = 2;
const FRAME_KIND_PIECES: u8 = 3;
const FRAME_KIND_MANIFEST_CHUNK: u8 = 4;

const REC_TAG_ADD_MOD_DIR: u8 = 1;
const REC_TAG_REMOVE_DIR: u8 = 2;
const REC_TAG_ADD_MOD_FILE: u8 = 3;
const REC_TAG_REMOVE_FILE: u8 = 4;
const REC_TAG_FILE_PIECES_CONT: u8 = 5;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotErrorCode {
    SnapshotExpired,
    NotFound,
    ProtocolMismatch,
    ShareMismatch,
    InternalError,
}

#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct PieceRequest {
    pub path: String,
    pub piece_index: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PieceData {
    pub path: String,
    pub piece_index: u32,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SnapshotControlMsg {
    Hello {
        protocol: String,
        share_id_hex: String,
        device_name: String,
        peer_id_hex: String,
    },
    HelloAck {
        protocol: String,
        share_id_hex: String,
        device_name: String,
        peer_id_hex: String,
        server_now_ms: i64,
        snapshots: Vec<SnapshotSummary>,
    },
    ListSnapshots,
    SnapshotList {
        server_now_ms: i64,
        snapshots: Vec<SnapshotSummary>,
    },
    /// Unsolicited push from publisher whenever a snapshot is published or GC'd.
    SnapshotListUpdate {
        server_now_ms: i64,
        snapshots: Vec<SnapshotSummary>,
    },
    GetManifest {
        snapshot_id: String,
        base_snapshot_id: Option<String>,
    },
    /// Begins a chunked binary manifest or delta stream (`rustsync-snapshot/2`).
    ManifestStreamStart {
        snapshot_id: String,
        base_snapshot_id: Option<String>,
        is_delta: bool,
        created_at_ms: i64,
        expires_at_ms: i64,
        ttl_secs: f64,
        piece_size: u32,
        ignore_perms: bool,
        root_hash: String,
        file_count: u64,
        dir_count: u64,
        total_bytes: u64,
    },
    /// Terminates a chunked binary manifest or delta stream.
    ManifestStreamEnd {
        snapshot_id: String,
        chunk_count: u32,
    },
    GetPieces {
        snapshot_id: String,
        reqs: Vec<PieceRequest>,
    },
    Ping {
        seq: u64,
        /// Optional snapshot ID whose transfer/seeding lease the subscriber wants renewed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lease_snapshot_id: Option<String>,
    },
    Pong {
        seq: u64,
        server_now_ms: i64,
    },
    Error {
        code: SnapshotErrorCode,
        message: String,
    },
}

#[derive(Clone, Debug)]
pub enum SnapshotFrame {
    Control(SnapshotControlMsg),
    Manifest {
        snapshot_id: String,
        is_delta: bool,
        zstd_data: Vec<u8>,
    },
    ManifestChunk {
        snapshot_id: String,
        seq: u32,
        zstd_data: Vec<u8>,
    },
    Pieces {
        pieces: Vec<PieceData>,
    },
}

/// Compact binary manifest/delta entry (used both on the wire inside
/// `ManifestChunk` frames and inside SQLite `snapshot_deltas`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BinaryManifestRecord {
    AddOrModDir {
        path: String,
        mode: u32,
        mtime_ns: i64,
    },
    RemoveDir {
        path: String,
    },
    AddOrModFile {
        path: String,
        size: u64,
        mode: u32,
        mtime_ns: i64,
        sha256: [u8; 32],
        total_pieces: u32,
        /// Raw `20 * chunk_pieces` SHA-1 bytes for pieces `[0..chunk_pieces)`.
        piece_hashes: Vec<u8>,
    },
    RemoveFile {
        path: String,
    },
    /// Continuation of piece hashes for a file exceeding `MAX_PIECES_PER_BINARY_RECORD`.
    FilePiecesCont {
        path: String,
        offset_piece: u32,
        /// Raw `20 * chunk_pieces` SHA-1 bytes for pieces `[offset_piece..offset_piece+chunk_pieces)`.
        piece_hashes: Vec<u8>,
    },
}

pub fn encode_binary_record(out: &mut Vec<u8>, rec: &BinaryManifestRecord) {
    match rec {
        BinaryManifestRecord::AddOrModDir {
            path,
            mode,
            mtime_ns,
        } => {
            let pb = path.as_bytes();
            out.push(REC_TAG_ADD_MOD_DIR);
            out.extend_from_slice(&(pb.len() as u32).to_be_bytes());
            out.extend_from_slice(pb);
            out.extend_from_slice(&mode.to_be_bytes());
            out.extend_from_slice(&mtime_ns.to_be_bytes());
        }
        BinaryManifestRecord::RemoveDir { path } => {
            let pb = path.as_bytes();
            out.push(REC_TAG_REMOVE_DIR);
            out.extend_from_slice(&(pb.len() as u32).to_be_bytes());
            out.extend_from_slice(pb);
        }
        BinaryManifestRecord::AddOrModFile {
            path,
            size,
            mode,
            mtime_ns,
            sha256,
            total_pieces,
            piece_hashes,
        } => {
            let pb = path.as_bytes();
            let chunk_pieces = (piece_hashes.len() / 20) as u32;
            out.push(REC_TAG_ADD_MOD_FILE);
            out.extend_from_slice(&(pb.len() as u32).to_be_bytes());
            out.extend_from_slice(pb);
            out.extend_from_slice(&size.to_be_bytes());
            out.extend_from_slice(&mode.to_be_bytes());
            out.extend_from_slice(&mtime_ns.to_be_bytes());
            out.extend_from_slice(sha256);
            out.extend_from_slice(&total_pieces.to_be_bytes());
            out.extend_from_slice(&chunk_pieces.to_be_bytes());
            out.extend_from_slice(&piece_hashes[..(chunk_pieces as usize) * 20]);
        }
        BinaryManifestRecord::RemoveFile { path } => {
            let pb = path.as_bytes();
            out.push(REC_TAG_REMOVE_FILE);
            out.extend_from_slice(&(pb.len() as u32).to_be_bytes());
            out.extend_from_slice(pb);
        }
        BinaryManifestRecord::FilePiecesCont {
            path,
            offset_piece,
            piece_hashes,
        } => {
            let pb = path.as_bytes();
            let chunk_pieces = (piece_hashes.len() / 20) as u32;
            out.push(REC_TAG_FILE_PIECES_CONT);
            out.extend_from_slice(&(pb.len() as u32).to_be_bytes());
            out.extend_from_slice(pb);
            out.extend_from_slice(&offset_piece.to_be_bytes());
            out.extend_from_slice(&chunk_pieces.to_be_bytes());
            out.extend_from_slice(&piece_hashes[..(chunk_pieces as usize) * 20]);
        }
    }
}

/// Encode a file entry into one or more `BinaryManifestRecord`s (splitting piece
/// hashes automatically if `piece_hashes` exceeds `MAX_PIECES_PER_BINARY_RECORD`),
/// flushing chunks via `emit_chunk` whenever `buf.len() >= chunk_target_bytes`.
#[allow(clippy::too_many_arguments)]
pub fn push_file_into_chunks<F>(
    buf: &mut Vec<u8>,
    chunk_target_bytes: usize,
    path: &str,
    size: u64,
    mode: u32,
    mtime_ns: i64,
    sha256: [u8; 32],
    piece_hashes_raw: &[u8],
    emit_chunk: &mut F,
) -> Result<()>
where
    F: FnMut(&[u8]) -> Result<()>,
{
    if piece_hashes_raw.len() % 20 != 0 {
        bail!(
            "corrupt piece_hashes_raw length {} for '{}'",
            piece_hashes_raw.len(),
            path
        );
    }
    let total_pieces = piece_hashes_raw.len() / 20;
    let first_pieces = total_pieces.min(MAX_PIECES_PER_BINARY_RECORD);
    let first_bytes = first_pieces * 20;

    if !buf.is_empty() && buf.len() + 64 + path.len() + first_bytes > chunk_target_bytes {
        emit_chunk(buf)?;
        buf.clear();
    }

    encode_binary_record(
        buf,
        &BinaryManifestRecord::AddOrModFile {
            path: path.to_owned(),
            size,
            mode,
            mtime_ns,
            sha256,
            total_pieces: total_pieces as u32,
            piece_hashes: piece_hashes_raw[..first_bytes].to_vec(),
        },
    );
    if buf.len() >= chunk_target_bytes {
        emit_chunk(buf)?;
        buf.clear();
    }

    let mut piece_offset = first_pieces;
    while piece_offset < total_pieces {
        let take = (total_pieces - piece_offset).min(MAX_PIECES_PER_BINARY_RECORD);
        let byte_start = piece_offset * 20;
        let byte_end = byte_start + take * 20;
        if !buf.is_empty() && buf.len() + 24 + path.len() + (byte_end - byte_start) > chunk_target_bytes {
            emit_chunk(buf)?;
            buf.clear();
        }
        encode_binary_record(
            buf,
            &BinaryManifestRecord::FilePiecesCont {
                path: path.to_owned(),
                offset_piece: piece_offset as u32,
                piece_hashes: piece_hashes_raw[byte_start..byte_end].to_vec(),
            },
        );
        if buf.len() >= chunk_target_bytes {
            emit_chunk(buf)?;
            buf.clear();
        }
        piece_offset += take;
    }
    Ok(())
}

pub fn decode_binary_records(mut data: &[u8]) -> Result<Vec<BinaryManifestRecord>> {
    let mut out = Vec::new();
    while !data.is_empty() {
        let tag = data[0];
        data = &data[1..];
        match tag {
            REC_TAG_ADD_MOD_DIR => {
                let path_len = take_u32(&mut data)? as usize;
                let path = String::from_utf8(take_bytes(&mut data, path_len)?.to_vec())
                    .context("invalid UTF-8 dir path")?;
                let mode = take_u32(&mut data)?;
                let mtime_ns = take_i64(&mut data)?;
                out.push(BinaryManifestRecord::AddOrModDir {
                    path,
                    mode,
                    mtime_ns,
                });
            }
            REC_TAG_REMOVE_DIR => {
                let path_len = take_u32(&mut data)? as usize;
                let path = String::from_utf8(take_bytes(&mut data, path_len)?.to_vec())
                    .context("invalid UTF-8 removed dir path")?;
                out.push(BinaryManifestRecord::RemoveDir { path });
            }
            REC_TAG_ADD_MOD_FILE => {
                let path_len = take_u32(&mut data)? as usize;
                let path = String::from_utf8(take_bytes(&mut data, path_len)?.to_vec())
                    .context("invalid UTF-8 file path")?;
                let size = take_u64(&mut data)?;
                let mode = take_u32(&mut data)?;
                let mtime_ns = take_i64(&mut data)?;
                let sha_bytes = take_bytes(&mut data, 32)?;
                let mut sha256 = [0_u8; 32];
                sha256.copy_from_slice(sha_bytes);
                let total_pieces = take_u32(&mut data)?;
                let chunk_pieces = take_u32(&mut data)? as usize;
                let ph_len = chunk_pieces
                    .checked_mul(20)
                    .context("piece count overflow")?;
                let piece_hashes = take_bytes(&mut data, ph_len)?.to_vec();
                out.push(BinaryManifestRecord::AddOrModFile {
                    path,
                    size,
                    mode,
                    mtime_ns,
                    sha256,
                    total_pieces,
                    piece_hashes,
                });
            }
            REC_TAG_REMOVE_FILE => {
                let path_len = take_u32(&mut data)? as usize;
                let path = String::from_utf8(take_bytes(&mut data, path_len)?.to_vec())
                    .context("invalid UTF-8 removed file path")?;
                out.push(BinaryManifestRecord::RemoveFile { path });
            }
            REC_TAG_FILE_PIECES_CONT => {
                let path_len = take_u32(&mut data)? as usize;
                let path = String::from_utf8(take_bytes(&mut data, path_len)?.to_vec())
                    .context("invalid UTF-8 piece continuation path")?;
                let offset_piece = take_u32(&mut data)?;
                let chunk_pieces = take_u32(&mut data)? as usize;
                let ph_len = chunk_pieces
                    .checked_mul(20)
                    .context("piece continuation overflow")?;
                let piece_hashes = take_bytes(&mut data, ph_len)?.to_vec();
                out.push(BinaryManifestRecord::FilePiecesCont {
                    path,
                    offset_piece,
                    piece_hashes,
                });
            }
            other => bail!("unknown binary manifest record tag {other}"),
        }
    }
    Ok(out)
}

/// Write a framed snapshot protocol message to `stream` and flush.
pub fn write_frame<W: Write>(stream: &mut W, frame: &SnapshotFrame) -> Result<()> {
    let payload = encode_frame_payload(frame)?;
    if payload.len() > MAX_SNAPSHOT_FRAME_BYTES {
        bail!(
            "snapshot frame payload {} exceeds limit {}",
            payload.len(),
            MAX_SNAPSHOT_FRAME_BYTES
        );
    }
    let mut header = [0_u8; 8];
    header[0..4].copy_from_slice(&SNAPSHOT_FRAME_MAGIC.to_be_bytes());
    header[4..8].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    stream.write_all(&header).context("write snapshot frame header")?;
    stream.write_all(&payload).context("write snapshot frame payload")?;
    stream.flush().context("flush snapshot frame")?;
    Ok(())
}

/// Read the next framed snapshot protocol message.
///
/// Returns `Ok(None)` if the socket timed out / returned `WouldBlock` **before**
/// any byte of the frame header was consumed (safe idle boundary for checking
/// server push notifications or keep-alive timers). Returns `Err` on EOF or
/// protocol corruption.
pub fn try_read_frame<R: Read>(stream: &mut R) -> Result<Option<SnapshotFrame>> {
    let mut header = [0_u8; 8];
    let first = match stream.read(&mut header[..1]) {
        Ok(0) => bail!("peer closed snapshot stream (EOF)"),
        Ok(n) => n,
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) =>
        {
            return Ok(None);
        }
        Err(err) => return Err(err).context("read snapshot frame header byte"),
    };
    read_exact_retry_timeout(stream, &mut header[first..])
        .context("read rest of snapshot frame header")?;
    let magic = u32::from_be_bytes(header[0..4].try_into().unwrap());
    if magic != SNAPSHOT_FRAME_MAGIC {
        bail!("invalid snapshot frame magic 0x{magic:08x}");
    }
    let len = u32::from_be_bytes(header[4..8].try_into().unwrap()) as usize;
    if len == 0 || len > MAX_SNAPSHOT_FRAME_BYTES {
        bail!("invalid snapshot frame length {len}");
    }
    let mut payload = vec![0_u8; len];
    read_exact_retry_timeout(stream, &mut payload).context("read snapshot frame payload")?;
    decode_frame_payload(&payload).map(Some)
}

/// Blocking read of the next frame (retries transient timeouts).
pub fn read_frame_blocking<R: Read>(stream: &mut R) -> Result<SnapshotFrame> {
    loop {
        if let Some(frame) = try_read_frame(stream)? {
            return Ok(frame);
        }
    }
}

fn read_exact_retry_timeout<R: Read>(stream: &mut R, mut buf: &mut [u8]) -> io::Result<()> {
    let mut retries = 0_u32;
    while !buf.is_empty() {
        match stream.read(buf) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF mid-frame",
                ));
            }
            Ok(n) => {
                buf = &mut buf[n..];
                retries = 0;
            }
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::Interrupted
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                ) =>
            {
                retries += 1;
                if retries > 240 {
                    return Err(err);
                }
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn encode_frame_payload(frame: &SnapshotFrame) -> Result<Vec<u8>> {
    match frame {
        SnapshotFrame::Control(msg) => {
            let json = serde_json::to_vec(msg).context("encode snapshot control msg")?;
            let mut out = Vec::with_capacity(1 + json.len());
            out.push(FRAME_KIND_CONTROL);
            out.extend_from_slice(&json);
            Ok(out)
        }
        SnapshotFrame::Manifest {
            snapshot_id,
            is_delta,
            zstd_data,
        } => {
            let id_bytes = snapshot_id.as_bytes();
            let mut out = Vec::with_capacity(1 + 1 + 4 + id_bytes.len() + 4 + zstd_data.len());
            out.push(FRAME_KIND_MANIFEST);
            out.push(u8::from(*is_delta));
            out.extend_from_slice(&(id_bytes.len() as u32).to_be_bytes());
            out.extend_from_slice(id_bytes);
            out.extend_from_slice(&(zstd_data.len() as u32).to_be_bytes());
            out.extend_from_slice(zstd_data);
            Ok(out)
        }
        SnapshotFrame::ManifestChunk {
            snapshot_id,
            seq,
            zstd_data,
        } => {
            let id_bytes = snapshot_id.as_bytes();
            let mut out = Vec::with_capacity(1 + 4 + id_bytes.len() + 4 + 4 + zstd_data.len());
            out.push(FRAME_KIND_MANIFEST_CHUNK);
            out.extend_from_slice(&(id_bytes.len() as u32).to_be_bytes());
            out.extend_from_slice(id_bytes);
            out.extend_from_slice(&seq.to_be_bytes());
            out.extend_from_slice(&(zstd_data.len() as u32).to_be_bytes());
            out.extend_from_slice(zstd_data);
            Ok(out)
        }
        SnapshotFrame::Pieces { pieces } => {
            let est: usize = 5
                + pieces
                    .iter()
                    .map(|p| 12 + p.path.len() + p.data.len())
                    .sum::<usize>();
            let mut out = Vec::with_capacity(est);
            out.push(FRAME_KIND_PIECES);
            out.extend_from_slice(&(pieces.len() as u32).to_be_bytes());
            for p in pieces {
                let pb = p.path.as_bytes();
                out.extend_from_slice(&(pb.len() as u32).to_be_bytes());
                out.extend_from_slice(pb);
                out.extend_from_slice(&p.piece_index.to_be_bytes());
                out.extend_from_slice(&(p.data.len() as u32).to_be_bytes());
                out.extend_from_slice(&p.data);
            }
            Ok(out)
        }
    }
}

fn decode_frame_payload(payload: &[u8]) -> Result<SnapshotFrame> {
    let (&kind, mut rest) = payload
        .split_first()
        .context("empty snapshot frame payload")?;
    match kind {
        FRAME_KIND_CONTROL => {
            let msg: SnapshotControlMsg =
                serde_json::from_slice(rest).context("decode snapshot control JSON")?;
            Ok(SnapshotFrame::Control(msg))
        }
        FRAME_KIND_MANIFEST => {
            if rest.is_empty() {
                bail!("truncated manifest frame");
            }
            let is_delta = rest[0] != 0;
            rest = &rest[1..];
            let id_len = take_u32(&mut rest)? as usize;
            let id_bytes = take_bytes(&mut rest, id_len)?;
            let snapshot_id =
                String::from_utf8(id_bytes.to_vec()).context("invalid UTF-8 snapshot_id")?;
            let data_len = take_u32(&mut rest)? as usize;
            let zstd_data = take_bytes(&mut rest, data_len)?.to_vec();
            Ok(SnapshotFrame::Manifest {
                snapshot_id,
                is_delta,
                zstd_data,
            })
        }
        FRAME_KIND_MANIFEST_CHUNK => {
            let id_len = take_u32(&mut rest)? as usize;
            let id_bytes = take_bytes(&mut rest, id_len)?;
            let snapshot_id =
                String::from_utf8(id_bytes.to_vec()).context("invalid UTF-8 snapshot_id")?;
            let seq = take_u32(&mut rest)?;
            let data_len = take_u32(&mut rest)? as usize;
            let zstd_data = take_bytes(&mut rest, data_len)?.to_vec();
            Ok(SnapshotFrame::ManifestChunk {
                snapshot_id,
                seq,
                zstd_data,
            })
        }
        FRAME_KIND_PIECES => {
            let count = take_u32(&mut rest)? as usize;
            let mut pieces = Vec::with_capacity(count.min(4096));
            for _ in 0..count {
                let path_len = take_u32(&mut rest)? as usize;
                let path_bytes = take_bytes(&mut rest, path_len)?;
                let path =
                    String::from_utf8(path_bytes.to_vec()).context("invalid UTF-8 piece path")?;
                let piece_index = take_u32(&mut rest)?;
                let data_len = take_u32(&mut rest)? as usize;
                let data = take_bytes(&mut rest, data_len)?.to_vec();
                pieces.push(PieceData {
                    path,
                    piece_index,
                    data,
                });
            }
            Ok(SnapshotFrame::Pieces { pieces })
        }
        other => bail!("unknown snapshot frame kind {other}"),
    }
}

fn take_u32(slice: &mut &[u8]) -> Result<u32> {
    if slice.len() < 4 {
        bail!("truncated u32 in snapshot frame");
    }
    let v = u32::from_be_bytes(slice[0..4].try_into().unwrap());
    *slice = &slice[4..];
    Ok(v)
}

fn take_u64(slice: &mut &[u8]) -> Result<u64> {
    if slice.len() < 8 {
        bail!("truncated u64 in snapshot frame");
    }
    let v = u64::from_be_bytes(slice[0..8].try_into().unwrap());
    *slice = &slice[8..];
    Ok(v)
}

fn take_i64(slice: &mut &[u8]) -> Result<i64> {
    if slice.len() < 8 {
        bail!("truncated i64 in snapshot frame");
    }
    let v = i64::from_be_bytes(slice[0..8].try_into().unwrap());
    *slice = &slice[8..];
    Ok(v)
}

fn take_bytes<'a>(slice: &mut &'a [u8], len: usize) -> Result<&'a [u8]> {
    if slice.len() < len {
        bail!(
            "truncated byte slice in snapshot frame (want {len}, have {})",
            slice.len()
        );
    }
    let (head, tail) = slice.split_at(len);
    *slice = tail;
    Ok(head)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn frame_roundtrip_control_manifest_chunk_and_pieces() {
        let mut buf = Vec::new();
        let f1 = SnapshotFrame::Control(SnapshotControlMsg::Ping {
            seq: 42,
            lease_snapshot_id: Some("snap-001".into()),
        });
        let f2 = SnapshotFrame::ManifestChunk {
            snapshot_id: "snap-001".into(),
            seq: 7,
            zstd_data: vec![1, 2, 3, 4, 5],
        };
        let f3 = SnapshotFrame::Pieces {
            pieces: vec![
                PieceData {
                    path: "dir/file.bin".into(),
                    piece_index: 3,
                    data: vec![0xab; 1024],
                },
                PieceData {
                    path: "empty.bin".into(),
                    piece_index: 0,
                    data: Vec::new(),
                },
            ],
        };
        write_frame(&mut buf, &f1).unwrap();
        write_frame(&mut buf, &f2).unwrap();
        write_frame(&mut buf, &f3).unwrap();

        let mut cur = Cursor::new(buf);
        match read_frame_blocking(&mut cur).unwrap() {
            SnapshotFrame::Control(SnapshotControlMsg::Ping {
                seq,
                lease_snapshot_id,
            }) => {
                assert_eq!(seq, 42);
                assert_eq!(lease_snapshot_id.as_deref(), Some("snap-001"));
            }
            other => panic!("unexpected {other:?}"),
        }
        match read_frame_blocking(&mut cur).unwrap() {
            SnapshotFrame::ManifestChunk {
                snapshot_id,
                seq,
                zstd_data,
            } => {
                assert_eq!(snapshot_id, "snap-001");
                assert_eq!(seq, 7);
                assert_eq!(zstd_data, vec![1, 2, 3, 4, 5]);
            }
            other => panic!("unexpected {other:?}"),
        }
        match read_frame_blocking(&mut cur).unwrap() {
            SnapshotFrame::Pieces { pieces } => {
                assert_eq!(pieces.len(), 2);
                assert_eq!(pieces[0].path, "dir/file.bin");
                assert_eq!(pieces[0].piece_index, 3);
                assert_eq!(pieces[0].data.len(), 1024);
                assert_eq!(pieces[1].path, "empty.bin");
                assert!(pieces[1].data.is_empty());
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn binary_record_codec_and_giant_file_chunking_roundtrip() {
        let mut chunks: Vec<Vec<u8>> = Vec::new();
        let mut raw = Vec::new();
        encode_binary_record(
            &mut raw,
            &BinaryManifestRecord::AddOrModDir {
                path: "a/b".into(),
                mode: 0o755,
                mtime_ns: 123_456,
            },
        );
        encode_binary_record(
            &mut raw,
            &BinaryManifestRecord::RemoveDir {
                path: "old".into(),
            },
        );
        encode_binary_record(
            &mut raw,
            &BinaryManifestRecord::RemoveFile {
                path: "gone.txt".into(),
            },
        );
        // Simulate a file with 105,000 pieces (> MAX_PIECES_PER_BINARY_RECORD = 100,000).
        let huge_pieces = vec![0x77_u8; 105_000 * 20];
        push_file_into_chunks(
            &mut raw,
            TARGET_MANIFEST_CHUNK_RAW_BYTES,
            "giant.bin",
            105_000 * 262_144,
            0o644,
            999,
            [0xaa; 32],
            &huge_pieces,
            &mut |c| {
                chunks.push(c.to_vec());
                Ok(())
            },
        )
        .unwrap();
        if !raw.is_empty() {
            chunks.push(raw);
        }

        let mut all_recs = Vec::new();
        for c in &chunks {
            assert!(c.len() <= TARGET_MANIFEST_CHUNK_RAW_BYTES + 1024);
            all_recs.extend(decode_binary_records(c).unwrap());
        }
        assert!(all_recs.iter().any(|r| matches!(
            r,
            BinaryManifestRecord::AddOrModFile {
                path,
                total_pieces: 105_000,
                piece_hashes,
                ..
            } if path == "giant.bin" && piece_hashes.len() == 100_000 * 20
        )));
        assert!(all_recs.iter().any(|r| matches!(
            r,
            BinaryManifestRecord::FilePiecesCont {
                path,
                offset_piece: 100_000,
                piece_hashes,
            } if path == "giant.bin" && piece_hashes.len() == 5_000 * 20
        )));
    }
}
