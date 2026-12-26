//! Wire protocol `rustsync-snapshot/1` over TLS-PSK (`ShareKey` mutual auth + AES-GCM).
//!
//! Framing:
//!   `[u32 BE magic = 0x5253_4E50 ("RSNP")][u32 BE payload_len][u8 kind][body...]`
//!
//! Frame kinds:
//!   - `1`: UTF-8 JSON `SnapshotControlMsg` (Hello, HelloAck, ListSnapshots,
//!          SnapshotList, SnapshotListUpdate, GetManifest, GetPieces, Ping, Pong, Error)
//!   - `2`: Binary `ManifestPayload` (`[u8 is_delta][u32 BE snap_id_len][snap_id][u32 BE data_len][zstd_bytes]`)
//!   - `3`: Binary `PiecesPayload` (`[u32 BE count]` x `[u32 BE path_len][path][u32 BE piece_idx][u32 BE data_len][raw_bytes]`)

use crate::snapshot_policy::SnapshotSummary;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};

pub const SNAPSHOT_PROTOCOL_VERSION: &str = "rustsync-snapshot/1";
pub const SNAPSHOT_FRAME_MAGIC: u32 = 0x5253_4E50; // "RSNP"
pub const MAX_SNAPSHOT_FRAME_BYTES: usize = 64 * 1024 * 1024;

const FRAME_KIND_CONTROL: u8 = 1;
const FRAME_KIND_MANIFEST: u8 = 2;
const FRAME_KIND_PIECES: u8 = 3;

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
    GetPieces {
        snapshot_id: String,
        reqs: Vec<PieceRequest>,
    },
    Ping {
        seq: u64,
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
    Pieces {
        pieces: Vec<PieceData>,
    },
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

fn take_bytes<'a>(slice: &mut &'a [u8], len: usize) -> Result<&'a [u8]> {
    if slice.len() < len {
        bail!("truncated byte slice in snapshot frame (want {len}, have {})", slice.len());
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
    fn frame_roundtrip_control_manifest_and_pieces() {
        let mut buf = Vec::new();
        let f1 = SnapshotFrame::Control(SnapshotControlMsg::Ping { seq: 42 });
        let f2 = SnapshotFrame::Manifest {
            snapshot_id: "snap-001".into(),
            is_delta: true,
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
            SnapshotFrame::Control(SnapshotControlMsg::Ping { seq }) => assert_eq!(seq, 42),
            other => panic!("unexpected {other:?}"),
        }
        match read_frame_blocking(&mut cur).unwrap() {
            SnapshotFrame::Manifest {
                snapshot_id,
                is_delta,
                zstd_data,
            } => {
                assert_eq!(snapshot_id, "snap-001");
                assert!(is_delta);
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
}
