//! Wire protocol `rustsync-snapshot/3` over TLS-PSK (`ShareKey` mutual auth + AES-GCM).
//!
//! Framing:
//!   `[u32 BE magic = 0x5253_4E50 ("RSNP")][u32 BE payload_len][u8 kind][body...]`
//!
//! Frame kinds:
//!   - `1`: UTF-8 JSON `SnapshotControlMsg`
//!          (`Hello`, `HelloAck`, `ListSnapshots`, `SnapshotList`, `SnapshotListUpdate`,
//!           `SyncSnapshot`, `SyncIdentical`, `SyncStart`, `NeedFiles`, `SyncEnd`,
//!           `Ping`, `Pong`, `Error`)
//!   - `5`: Binary `FullBatchMeta` (zstd-compressed dir + file metadata batch for
//!          full-streaming cold sync)
//!   - `6`: Binary `SmallFilesBatch` (zstd-compressed packed small files up to ~4 MiB)
//!   - `7`: Binary `LargeFileChunk` (raw streaming 1–4 MiB chunk with trailing 32B
//!          BLAKE3 on `LAST` chunk)
//!   - `8`: Binary `IncrDeletesAndDirs` (zstd-compressed incremental deletions & dirs)
//!   - `9`: Binary `PatchFileExtents` (raw dirty extent ranges `DATA` / `HOLE` for
//!          in-place CoW patching on RW staging subvolume)
//!
//! Also provides `NonBlockingFrameConn`, a single-owner `poll(2)`-driven full-duplex
//! multiplexer over `SslStream<TcpStream>` supporting sliding-window pipelining
//! without TCP deadlocks or OpenSSL cross-thread hazards.

use crate::snapshot_policy::SnapshotSummary;
use anyhow::{bail, Context, Result};
use openssl::ssl::SslStream;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::os::fd::AsRawFd;

pub const SNAPSHOT_PROTOCOL_VERSION: &str = "rustsync-snapshot/3";
pub const SNAPSHOT_FRAME_MAGIC: u32 = 0x5253_4E50; // "RSNP"
pub const MAX_SNAPSHOT_FRAME_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_DECOMPRESSED_BATCH_BYTES: usize = 32 * 1024 * 1024;

/// Files <= 256 KiB are packed into `SmallFilesBatch` frames (up to 4 MiB raw)
/// to eliminate per-file RTT overhead.
pub const SMALL_FILE_THRESHOLD: u64 = 256 * 1024;
pub const SMALL_FILES_BATCH_TARGET_BYTES: usize = 4 * 1024 * 1024;
/// Streaming chunk size for large files and huge dirty extent ranges (2 MiB).
pub const LARGE_FILE_CHUNK_BYTES: usize = 2 * 1024 * 1024;

pub const CHUNK_FLAG_FIRST: u8 = 1 << 0;
pub const CHUNK_FLAG_LAST: u8 = 1 << 1;

pub const EXTENT_PATCH_DATA: u8 = 0;
pub const EXTENT_PATCH_HOLE: u8 = 1;

const FRAME_KIND_CONTROL: u8 = 1;
const FRAME_KIND_FULL_BATCH_META: u8 = 5;
const FRAME_KIND_SMALL_FILES_BATCH: u8 = 6;
const FRAME_KIND_LARGE_FILE_CHUNK: u8 = 7;
const FRAME_KIND_INCR_DELETES_DIRS: u8 = 8;
const FRAME_KIND_PATCH_FILE_EXTENTS: u8 = 9;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotErrorCode {
    SnapshotExpired,
    NotFound,
    ProtocolMismatch,
    ShareMismatch,
    InternalError,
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
    /// Subscriber requests synchronization of `target_snapshot_id`, advertising
    /// ALL locally owned snapshot IDs so publisher can select the nearest
    /// common ancestor (`published_on_disk ∩ owned_snapshot_ids`).
    SyncSnapshot {
        target_snapshot_id: String,
        owned_snapshot_ids: Vec<String>,
        seed_verify: String,
        ignore_perms: bool,
        max_batch_entries: u32,
        max_batch_bytes: u64,
    },
    /// Zero-change fast path: target snapshot is identical to `base_snapshot_id`
    /// under active filter rules -> subscriber performs O(1) RO CoW snapshot.
    SyncIdentical {
        target_snapshot_id: String,
        base_snapshot_id: String,
        created_at_ms: i64,
        expires_at_ms: i64,
        ttl_secs: f64,
    },
    /// Begins either a `full-streaming` or `incremental-subvol-diff` /
    /// `incremental-tree-diff` stream.
    SyncStart {
        target_snapshot_id: String,
        base_snapshot_id: Option<String>,
        mode: String,
        created_at_ms: i64,
        expires_at_ms: i64,
        ttl_secs: f64,
        ignore_perms: bool,
    },
    /// Subscriber response to a `FullBatchMeta` batch: empty `indices` means all
    /// files in `batch_id` were satisfied locally (xattr resume or `--seed-from`).
    NeedFiles {
        batch_id: u32,
        indices: Vec<u32>,
    },
    /// Final stream commitment carrying the deterministic BLAKE3 stream digest
    /// and summary counters.
    SyncEnd {
        target_snapshot_id: String,
        stream_blake3: String,
        files_changed: u64,
        dirs_changed: u64,
        files_removed: u64,
        dirs_removed: u64,
        bytes_sent: u64,
        total_files: u64,
        total_dirs: u64,
        total_bytes: u64,
    },
    Ping {
        seq: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lease_snapshot_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        base_lease_snapshot_id: Option<String>,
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

// ============================================================================
// Compact Binary Payloads
// ============================================================================

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BatchDirMeta {
    pub path: String,
    pub mode: u32,
    pub mtime_ns: i64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BatchFileMeta {
    pub path: String,
    pub size: u64,
    pub mode: u32,
    pub mtime_ns: i64,
    pub blake3: Option<[u8; 32]>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FullBatchMetaPayload {
    pub batch_id: u32,
    pub dirs: Vec<BatchDirMeta>,
    pub files: Vec<BatchFileMeta>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SmallFileItem {
    pub file_index: u32,
    pub path: String,
    pub mode: u32,
    pub mtime_ns: i64,
    pub blake3: [u8; 32],
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SmallFilesBatchPayload {
    pub batch_id: u32,
    pub items: Vec<SmallFileItem>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LargeFileChunkPayload {
    pub batch_id: u32,
    pub file_index: u32,
    pub flags: u8,
    pub path: String,
    pub total_size: u64,
    pub mode: u32,
    pub mtime_ns: i64,
    pub offset: u64,
    pub data: Vec<u8>,
    pub file_blake3: Option<[u8; 32]>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IncrDeletesAndDirsPayload {
    pub removed_files: Vec<String>,
    pub removed_dirs: Vec<String>,
    pub dirs: Vec<BatchDirMeta>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExtentPatchRange {
    pub kind: u8,
    pub offset: u64,
    pub len: u64,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PatchFileExtentsPayload {
    pub flags: u8,
    pub path: String,
    pub final_size: u64,
    pub mode: u32,
    pub mtime_ns: i64,
    pub ranges: Vec<ExtentPatchRange>,
}

#[derive(Clone, Debug)]
pub enum SnapshotFrame {
    Control(SnapshotControlMsg),
    FullBatchMeta(FullBatchMetaPayload),
    SmallFilesBatch(SmallFilesBatchPayload),
    LargeFileChunk(LargeFileChunkPayload),
    IncrDeletesAndDirs(IncrDeletesAndDirsPayload),
    PatchFileExtents(PatchFileExtentsPayload),
}

// ============================================================================
// Canonical Binary Encoding / Decoding
// ============================================================================

/// Encode `FullBatchMetaPayload` to canonical uncompressed bytes (used both
/// before zstd compression and for deterministic `meta_hasher` stream digesting).
pub fn encode_full_batch_raw(p: &FullBatchMetaPayload) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + p.dirs.len() * 48 + p.files.len() * 96);
    out.extend_from_slice(&p.batch_id.to_be_bytes());
    out.extend_from_slice(&(p.dirs.len() as u32).to_be_bytes());
    out.extend_from_slice(&(p.files.len() as u32).to_be_bytes());
    for d in &p.dirs {
        let pb = d.path.as_bytes();
        out.extend_from_slice(&(pb.len() as u32).to_be_bytes());
        out.extend_from_slice(pb);
        out.extend_from_slice(&d.mode.to_be_bytes());
        out.extend_from_slice(&d.mtime_ns.to_be_bytes());
    }
    for f in &p.files {
        let pb = f.path.as_bytes();
        out.extend_from_slice(&(pb.len() as u32).to_be_bytes());
        out.extend_from_slice(pb);
        out.extend_from_slice(&f.size.to_be_bytes());
        out.extend_from_slice(&f.mode.to_be_bytes());
        out.extend_from_slice(&f.mtime_ns.to_be_bytes());
        if let Some(h) = &f.blake3 {
            out.push(1);
            out.extend_from_slice(h);
        } else {
            out.push(0);
        }
    }
    out
}

pub fn decode_full_batch_raw(mut data: &[u8]) -> Result<FullBatchMetaPayload> {
    let batch_id = take_u32(&mut data)?;
    let dir_cnt = take_u32(&mut data)? as usize;
    let file_cnt = take_u32(&mut data)? as usize;
    let mut dirs = Vec::with_capacity(dir_cnt.min(65536));
    for _ in 0..dir_cnt {
        let plen = take_u32(&mut data)? as usize;
        let path = String::from_utf8(take_bytes(&mut data, plen)?.to_vec())
            .context("invalid UTF-8 dir path")?;
        let mode = take_u32(&mut data)?;
        let mtime_ns = take_i64(&mut data)?;
        dirs.push(BatchDirMeta {
            path,
            mode,
            mtime_ns,
        });
    }
    let mut files = Vec::with_capacity(file_cnt.min(65536));
    for _ in 0..file_cnt {
        let plen = take_u32(&mut data)? as usize;
        let path = String::from_utf8(take_bytes(&mut data, plen)?.to_vec())
            .context("invalid UTF-8 file path")?;
        let size = take_u64(&mut data)?;
        let mode = take_u32(&mut data)?;
        let mtime_ns = take_i64(&mut data)?;
        let has_hash = take_u8(&mut data)?;
        let blake3 = if has_hash != 0 {
            let mut h = [0_u8; 32];
            h.copy_from_slice(take_bytes(&mut data, 32)?);
            Some(h)
        } else {
            None
        };
        files.push(BatchFileMeta {
            path,
            size,
            mode,
            mtime_ns,
            blake3,
        });
    }
    if !data.is_empty() {
        bail!("trailing {} bytes in FullBatchMeta", data.len());
    }
    Ok(FullBatchMetaPayload {
        batch_id,
        dirs,
        files,
    })
}

fn encode_small_files_raw(p: &SmallFilesBatchPayload) -> Vec<u8> {
    let total_data: usize = p.items.iter().map(|i| i.data.len() + i.path.len() + 64).sum();
    let mut out = Vec::with_capacity(8 + total_data);
    out.extend_from_slice(&p.batch_id.to_be_bytes());
    out.extend_from_slice(&(p.items.len() as u32).to_be_bytes());
    for item in &p.items {
        let pb = item.path.as_bytes();
        out.extend_from_slice(&item.file_index.to_be_bytes());
        out.extend_from_slice(&(pb.len() as u32).to_be_bytes());
        out.extend_from_slice(pb);
        out.extend_from_slice(&(item.data.len() as u64).to_be_bytes());
        out.extend_from_slice(&item.mode.to_be_bytes());
        out.extend_from_slice(&item.mtime_ns.to_be_bytes());
        out.extend_from_slice(&item.blake3);
        out.extend_from_slice(&item.data);
    }
    out
}

fn decode_small_files_raw(mut data: &[u8]) -> Result<SmallFilesBatchPayload> {
    let batch_id = take_u32(&mut data)?;
    let count = take_u32(&mut data)? as usize;
    let mut items = Vec::with_capacity(count.min(65536));
    for _ in 0..count {
        let file_index = take_u32(&mut data)?;
        let plen = take_u32(&mut data)? as usize;
        let path = String::from_utf8(take_bytes(&mut data, plen)?.to_vec())
            .context("invalid UTF-8 small file path")?;
        let dlen = take_u64(&mut data)? as usize;
        let mode = take_u32(&mut data)?;
        let mtime_ns = take_i64(&mut data)?;
        let mut blake3 = [0_u8; 32];
        blake3.copy_from_slice(take_bytes(&mut data, 32)?);
        let bytes = take_bytes(&mut data, dlen)?.to_vec();
        items.push(SmallFileItem {
            file_index,
            path,
            mode,
            mtime_ns,
            blake3,
            data: bytes,
        });
    }
    if !data.is_empty() {
        bail!("trailing {} bytes in SmallFilesBatch", data.len());
    }
    Ok(SmallFilesBatchPayload { batch_id, items })
}

fn encode_large_chunk(p: &LargeFileChunkPayload) -> Result<Vec<u8>> {
    let pb = p.path.as_bytes();
    let mut out = Vec::with_capacity(64 + pb.len() + p.data.len() + 32);
    out.extend_from_slice(&p.batch_id.to_be_bytes());
    out.extend_from_slice(&p.file_index.to_be_bytes());
    out.push(p.flags);
    out.extend_from_slice(&(pb.len() as u32).to_be_bytes());
    out.extend_from_slice(pb);
    out.extend_from_slice(&p.total_size.to_be_bytes());
    out.extend_from_slice(&p.mode.to_be_bytes());
    out.extend_from_slice(&p.mtime_ns.to_be_bytes());
    out.extend_from_slice(&p.offset.to_be_bytes());
    out.extend_from_slice(&(p.data.len() as u32).to_be_bytes());
    out.extend_from_slice(&p.data);
    if (p.flags & CHUNK_FLAG_LAST) != 0 {
        let h = p
            .file_blake3
            .context("LargeFileChunk with LAST flag missing file_blake3")?;
        out.extend_from_slice(&h);
    }
    Ok(out)
}

fn decode_large_chunk(mut data: &[u8]) -> Result<LargeFileChunkPayload> {
    let batch_id = take_u32(&mut data)?;
    let file_index = take_u32(&mut data)?;
    let flags = take_u8(&mut data)?;
    let plen = take_u32(&mut data)? as usize;
    let path = String::from_utf8(take_bytes(&mut data, plen)?.to_vec())
        .context("invalid UTF-8 large chunk path")?;
    let total_size = take_u64(&mut data)?;
    let mode = take_u32(&mut data)?;
    let mtime_ns = take_i64(&mut data)?;
    let offset = take_u64(&mut data)?;
    let dlen = take_u32(&mut data)? as usize;
    let bytes = take_bytes(&mut data, dlen)?.to_vec();
    let file_blake3 = if (flags & CHUNK_FLAG_LAST) != 0 {
        let mut h = [0_u8; 32];
        h.copy_from_slice(take_bytes(&mut data, 32)?);
        Some(h)
    } else {
        None
    };
    if !data.is_empty() {
        bail!("trailing {} bytes in LargeFileChunk", data.len());
    }
    Ok(LargeFileChunkPayload {
        batch_id,
        file_index,
        flags,
        path,
        total_size,
        mode,
        mtime_ns,
        offset,
        data: bytes,
        file_blake3,
    })
}

fn encode_incr_deletes_dirs_raw(p: &IncrDeletesAndDirsPayload) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        16 + p.removed_files.len() * 48 + p.removed_dirs.len() * 48 + p.dirs.len() * 64,
    );
    out.extend_from_slice(&(p.removed_files.len() as u32).to_be_bytes());
    for rf in &p.removed_files {
        let b = rf.as_bytes();
        out.extend_from_slice(&(b.len() as u32).to_be_bytes());
        out.extend_from_slice(b);
    }
    out.extend_from_slice(&(p.removed_dirs.len() as u32).to_be_bytes());
    for rd in &p.removed_dirs {
        let b = rd.as_bytes();
        out.extend_from_slice(&(b.len() as u32).to_be_bytes());
        out.extend_from_slice(b);
    }
    out.extend_from_slice(&(p.dirs.len() as u32).to_be_bytes());
    for d in &p.dirs {
        let b = d.path.as_bytes();
        out.extend_from_slice(&(b.len() as u32).to_be_bytes());
        out.extend_from_slice(b);
        out.extend_from_slice(&d.mode.to_be_bytes());
        out.extend_from_slice(&d.mtime_ns.to_be_bytes());
    }
    out
}

fn decode_incr_deletes_dirs_raw(mut data: &[u8]) -> Result<IncrDeletesAndDirsPayload> {
    let rf_cnt = take_u32(&mut data)? as usize;
    let mut removed_files = Vec::with_capacity(rf_cnt.min(65536));
    for _ in 0..rf_cnt {
        let plen = take_u32(&mut data)? as usize;
        removed_files.push(
            String::from_utf8(take_bytes(&mut data, plen)?.to_vec())
                .context("invalid UTF-8 removed file path")?,
        );
    }
    let rd_cnt = take_u32(&mut data)? as usize;
    let mut removed_dirs = Vec::with_capacity(rd_cnt.min(65536));
    for _ in 0..rd_cnt {
        let plen = take_u32(&mut data)? as usize;
        removed_dirs.push(
            String::from_utf8(take_bytes(&mut data, plen)?.to_vec())
                .context("invalid UTF-8 removed dir path")?,
        );
    }
    let d_cnt = take_u32(&mut data)? as usize;
    let mut dirs = Vec::with_capacity(d_cnt.min(65536));
    for _ in 0..d_cnt {
        let plen = take_u32(&mut data)? as usize;
        let path = String::from_utf8(take_bytes(&mut data, plen)?.to_vec())
            .context("invalid UTF-8 incr dir path")?;
        let mode = take_u32(&mut data)?;
        let mtime_ns = take_i64(&mut data)?;
        dirs.push(BatchDirMeta {
            path,
            mode,
            mtime_ns,
        });
    }
    if !data.is_empty() {
        bail!("trailing {} bytes in IncrDeletesAndDirs", data.len());
    }
    Ok(IncrDeletesAndDirsPayload {
        removed_files,
        removed_dirs,
        dirs,
    })
}

fn encode_patch_extents(p: &PatchFileExtentsPayload) -> Result<Vec<u8>> {
    let pb = p.path.as_bytes();
    let data_total: usize = p.ranges.iter().map(|r| 17 + r.data.len()).sum();
    let mut out = Vec::with_capacity(32 + pb.len() + data_total);
    out.push(p.flags);
    out.extend_from_slice(&(pb.len() as u32).to_be_bytes());
    out.extend_from_slice(pb);
    out.extend_from_slice(&p.final_size.to_be_bytes());
    out.extend_from_slice(&p.mode.to_be_bytes());
    out.extend_from_slice(&p.mtime_ns.to_be_bytes());
    out.extend_from_slice(&(p.ranges.len() as u32).to_be_bytes());
    for r in &p.ranges {
        out.push(r.kind);
        out.extend_from_slice(&r.offset.to_be_bytes());
        out.extend_from_slice(&r.len.to_be_bytes());
        if r.kind == EXTENT_PATCH_DATA {
            if r.data.len() as u64 != r.len {
                bail!(
                    "extent DATA length mismatch: len={} data.len()={}",
                    r.len,
                    r.data.len()
                );
            }
            out.extend_from_slice(&r.data);
        }
    }
    Ok(out)
}

fn decode_patch_extents(mut data: &[u8]) -> Result<PatchFileExtentsPayload> {
    let flags = take_u8(&mut data)?;
    let plen = take_u32(&mut data)? as usize;
    let path = String::from_utf8(take_bytes(&mut data, plen)?.to_vec())
        .context("invalid UTF-8 patch extents path")?;
    let final_size = take_u64(&mut data)?;
    let mode = take_u32(&mut data)?;
    let mtime_ns = take_i64(&mut data)?;
    let r_cnt = take_u32(&mut data)? as usize;
    let mut ranges = Vec::with_capacity(r_cnt.min(4096));
    for _ in 0..r_cnt {
        let kind = take_u8(&mut data)?;
        let offset = take_u64(&mut data)?;
        let len = take_u64(&mut data)?;
        let bytes = if kind == EXTENT_PATCH_DATA {
            take_bytes(&mut data, len as usize)?.to_vec()
        } else {
            Vec::new()
        };
        ranges.push(ExtentPatchRange {
            kind,
            offset,
            len,
            data: bytes,
        });
    }
    if !data.is_empty() {
        bail!("trailing {} bytes in PatchFileExtents", data.len());
    }
    Ok(PatchFileExtentsPayload {
        flags,
        path,
        final_size,
        mode,
        mtime_ns,
        ranges,
    })
}

fn zstd_decompress_bounded(compressed: &[u8], limit: usize) -> Result<Vec<u8>> {
    let mut decoder = zstd::stream::Decoder::new(compressed).context("init zstd decoder")?;
    let mut out = Vec::new();
    let mut limited = (&mut decoder).take((limit + 1) as u64);
    limited.read_to_end(&mut out)?;
    if out.len() > limit {
        bail!("decompressed frame payload exceeds limit ({limit} bytes)");
    }
    Ok(out)
}

// ============================================================================
// Wire Frame Encode / Decode
// ============================================================================

pub fn encode_frame_bytes(frame: &SnapshotFrame) -> Result<Vec<u8>> {
    let (kind, body): (u8, Vec<u8>) = match frame {
        SnapshotFrame::Control(msg) => (FRAME_KIND_CONTROL, serde_json::to_vec(msg)?),
        SnapshotFrame::FullBatchMeta(p) => {
            let raw = encode_full_batch_raw(p);
            let comp = zstd::bulk::compress(&raw, 1).context("zstd compress FullBatchMeta")?;
            (FRAME_KIND_FULL_BATCH_META, comp)
        }
        SnapshotFrame::SmallFilesBatch(p) => {
            let raw = encode_small_files_raw(p);
            let comp = zstd::bulk::compress(&raw, 1).context("zstd compress SmallFilesBatch")?;
            (FRAME_KIND_SMALL_FILES_BATCH, comp)
        }
        SnapshotFrame::LargeFileChunk(p) => (FRAME_KIND_LARGE_FILE_CHUNK, encode_large_chunk(p)?),
        SnapshotFrame::IncrDeletesAndDirs(p) => {
            let raw = encode_incr_deletes_dirs_raw(p);
            let comp =
                zstd::bulk::compress(&raw, 1).context("zstd compress IncrDeletesAndDirs")?;
            (FRAME_KIND_INCR_DELETES_DIRS, comp)
        }
        SnapshotFrame::PatchFileExtents(p) => {
            (FRAME_KIND_PATCH_FILE_EXTENTS, encode_patch_extents(p)?)
        }
    };

    let payload_len = 1 + body.len();
    if payload_len > MAX_SNAPSHOT_FRAME_BYTES {
        bail!(
            "outbound snapshot frame exceeds limit: {} > {}",
            payload_len,
            MAX_SNAPSHOT_FRAME_BYTES
        );
    }
    let mut wire = Vec::with_capacity(8 + payload_len);
    wire.extend_from_slice(&SNAPSHOT_FRAME_MAGIC.to_be_bytes());
    wire.extend_from_slice(&(payload_len as u32).to_be_bytes());
    wire.push(kind);
    wire.extend_from_slice(&body);
    Ok(wire)
}

pub fn decode_frame_payload(payload: &[u8]) -> Result<SnapshotFrame> {
    if payload.is_empty() {
        bail!("empty snapshot frame payload");
    }
    let kind = payload[0];
    let body = &payload[1..];
    match kind {
        FRAME_KIND_CONTROL => {
            let msg: SnapshotControlMsg =
                serde_json::from_slice(body).context("decode SnapshotControlMsg")?;
            Ok(SnapshotFrame::Control(msg))
        }
        FRAME_KIND_FULL_BATCH_META => {
            let raw = zstd_decompress_bounded(body, MAX_DECOMPRESSED_BATCH_BYTES)?;
            Ok(SnapshotFrame::FullBatchMeta(decode_full_batch_raw(&raw)?))
        }
        FRAME_KIND_SMALL_FILES_BATCH => {
            let raw = zstd_decompress_bounded(body, MAX_DECOMPRESSED_BATCH_BYTES)?;
            Ok(SnapshotFrame::SmallFilesBatch(decode_small_files_raw(
                &raw,
            )?))
        }
        FRAME_KIND_LARGE_FILE_CHUNK => {
            Ok(SnapshotFrame::LargeFileChunk(decode_large_chunk(body)?))
        }
        FRAME_KIND_INCR_DELETES_DIRS => {
            let raw = zstd_decompress_bounded(body, MAX_DECOMPRESSED_BATCH_BYTES)?;
            Ok(SnapshotFrame::IncrDeletesAndDirs(
                decode_incr_deletes_dirs_raw(&raw)?,
            ))
        }
        FRAME_KIND_PATCH_FILE_EXTENTS => {
            Ok(SnapshotFrame::PatchFileExtents(decode_patch_extents(body)?))
        }
        other => bail!("unknown snapshot v3 frame kind: {other}"),
    }
}

pub fn write_frame<W: Write>(writer: &mut W, frame: &SnapshotFrame) -> Result<()> {
    let wire = encode_frame_bytes(frame)?;
    writer.write_all(&wire)?;
    writer.flush()?;
    Ok(())
}

pub fn read_frame_blocking<R: Read>(reader: &mut R) -> Result<SnapshotFrame> {
    let mut header = [0_u8; 8];
    reader.read_exact(&mut header)?;
    parse_frame_after_header(reader, &header)
}

/// Non-blocking / timeout-aware read: returns `Ok(None)` on `WouldBlock`/`TimedOut`
/// BEFORE any header byte has been consumed.
pub fn try_read_frame<R: Read>(reader: &mut R) -> Result<Option<SnapshotFrame>> {
    let mut header = [0_u8; 8];
    let mut read = 0;
    while read < 8 {
        match reader.read(&mut header[read..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "snapshot peer disconnected",
                )
                .into());
            }
            Ok(n) => read += n,
            Err(err)
                if read == 0
                    && matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
            {
                return Ok(None);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err.into()),
        }
    }
    Ok(Some(parse_frame_after_header(reader, &header)?))
}

fn parse_frame_after_header<R: Read>(reader: &mut R, header: &[u8; 8]) -> Result<SnapshotFrame> {
    let magic = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
    if magic != SNAPSHOT_FRAME_MAGIC {
        bail!("invalid snapshot frame magic 0x{magic:08x}");
    }
    let payload_len = u32::from_be_bytes([header[4], header[5], header[6], header[7]]) as usize;
    if payload_len == 0 || payload_len > MAX_SNAPSHOT_FRAME_BYTES {
        bail!("invalid snapshot frame length {payload_len}");
    }
    let mut payload = vec![0_u8; payload_len];
    reader.read_exact(&mut payload)?;
    decode_frame_payload(&payload)
}

// ============================================================================
// Non-Blocking Full-Duplex Multiplexed TLS Frame Connection (`poll(2)`)
// ============================================================================

/// Single-owner full-duplex framed connection over `SslStream<TcpStream>`.
///
/// Switches the underlying `TcpStream` to non-blocking mode for the duration of
/// a pipelined streaming session and restores blocking mode on `Drop`.
pub struct NonBlockingFrameConn<'a> {
    tls: &'a mut SslStream<TcpStream>,
    read_header: [u8; 8],
    read_header_pos: usize,
    read_body: Vec<u8>,
    read_body_pos: usize,
    write_queue: VecDeque<Vec<u8>>,
    write_pos: usize,
    eof: bool,
}

impl<'a> NonBlockingFrameConn<'a> {
    pub fn new(tls: &'a mut SslStream<TcpStream>) -> Result<Self> {
        tls.get_ref()
            .set_nonblocking(true)
            .context("enable nonblocking mode on snapshot TLS socket")?;
        Ok(Self {
            tls,
            read_header: [0_u8; 8],
            read_header_pos: 0,
            read_body: Vec::new(),
            read_body_pos: 0,
            write_queue: VecDeque::new(),
            write_pos: 0,
            eof: false,
        })
    }

    pub fn enqueue(&mut self, frame: &SnapshotFrame) -> Result<usize> {
        let wire = encode_frame_bytes(frame)?;
        let len = wire.len();
        self.write_queue.push_back(wire);
        Ok(len)
    }

    pub fn enqueue_raw(&mut self, wire: Vec<u8>) {
        self.write_queue.push_back(wire);
    }

    pub fn has_pending_writes(&self) -> bool {
        !self.write_queue.is_empty()
    }

    pub fn pending_write_frames(&self) -> usize {
        self.write_queue.len()
    }

    /// Drive outbound writes as far as the socket allows without blocking.
    /// Returns total wire bytes written during this call.
    pub fn drive_writes(&mut self) -> Result<usize> {
        let mut written = 0_usize;
        while let Some(front) = self.write_queue.front() {
            match self.tls.write(&front[self.write_pos..]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "TLS write returned 0 bytes",
                    )
                    .into());
                }
                Ok(n) => {
                    written += n;
                    self.write_pos += n;
                    if self.write_pos >= front.len() {
                        self.write_queue.pop_front();
                        self.write_pos = 0;
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err.into()),
            }
        }
        Ok(written)
    }

    /// Try reading at most one complete frame without blocking.
    /// Returns `Ok(None)` if no complete frame is available yet.
    pub fn try_read_one(&mut self) -> Result<Option<SnapshotFrame>> {
        if self.eof {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "snapshot peer closed connection",
            )
            .into());
        }
        loop {
            if self.read_header_pos < 8 {
                match self.tls.read(&mut self.read_header[self.read_header_pos..]) {
                    Ok(0) => {
                        self.eof = true;
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "snapshot peer disconnected",
                        )
                        .into());
                    }
                    Ok(n) => {
                        self.read_header_pos += n;
                        if self.read_header_pos == 8 {
                            let magic = u32::from_be_bytes([
                                self.read_header[0],
                                self.read_header[1],
                                self.read_header[2],
                                self.read_header[3],
                            ]);
                            if magic != SNAPSHOT_FRAME_MAGIC {
                                bail!("invalid snapshot frame magic 0x{magic:08x}");
                            }
                            let payload_len = u32::from_be_bytes([
                                self.read_header[4],
                                self.read_header[5],
                                self.read_header[6],
                                self.read_header[7],
                            ]) as usize;
                            if payload_len == 0 || payload_len > MAX_SNAPSHOT_FRAME_BYTES {
                                bail!("invalid snapshot frame length {payload_len}");
                            }
                            self.read_body = vec![0_u8; payload_len];
                            self.read_body_pos = 0;
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Ok(None),
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) => return Err(err.into()),
                }
            } else {
                match self.tls.read(&mut self.read_body[self.read_body_pos..]) {
                    Ok(0) => {
                        self.eof = true;
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "snapshot peer disconnected mid-frame",
                        )
                        .into());
                    }
                    Ok(n) => {
                        self.read_body_pos += n;
                        if self.read_body_pos >= self.read_body.len() {
                            let body = std::mem::take(&mut self.read_body);
                            self.read_header_pos = 0;
                            self.read_body_pos = 0;
                            let frame = decode_frame_payload(&body)?;
                            return Ok(Some(frame));
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Ok(None),
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) => return Err(err.into()),
                }
            }
        }
    }

    /// Wait up to `timeout_ms` for socket readability (or writability when
    /// writes are queued). Returns immediately if OpenSSL already buffered
    /// decrypted bytes internally (`ssl.pending() > 0`).
    pub fn poll_wait(&self, timeout_ms: i32) {
        if self.tls.ssl().pending() > 0 {
            return;
        }
        let mut events = libc::POLLIN;
        if self.has_pending_writes() {
            events |= libc::POLLOUT;
        }
        let mut pfd = libc::pollfd {
            fd: self.tls.get_ref().as_raw_fd(),
            events,
            revents: 0,
        };
        let _ = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
    }

    /// Flush all queued outbound frames before leaving nonblocking mode.
    pub fn flush_all(&mut self) -> Result<()> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while self.has_pending_writes() {
            let n = self.drive_writes()?;
            if self.has_pending_writes() {
                if n == 0 && std::time::Instant::now() >= deadline {
                    bail!("timeout flushing outbound snapshot frames");
                }
                self.poll_wait(20);
            }
        }
        Ok(())
    }
}

impl<'a> Drop for NonBlockingFrameConn<'a> {
    fn drop(&mut self) {
        let _ = self.tls.get_ref().set_nonblocking(false);
    }
}

fn take_u8(data: &mut &[u8]) -> Result<u8> {
    if data.is_empty() {
        bail!("truncated binary record (u8)");
    }
    let v = data[0];
    *data = &data[1..];
    Ok(v)
}

fn take_u32(data: &mut &[u8]) -> Result<u32> {
    if data.len() < 4 {
        bail!("truncated binary record (u32)");
    }
    let v = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    *data = &data[4..];
    Ok(v)
}

fn take_u64(data: &mut &[u8]) -> Result<u64> {
    if data.len() < 8 {
        bail!("truncated binary record (u64)");
    }
    let v = u64::from_be_bytes([
        data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
    ]);
    *data = &data[8..];
    Ok(v)
}

fn take_i64(data: &mut &[u8]) -> Result<i64> {
    Ok(take_u64(data)? as i64)
}

fn take_bytes<'a>(data: &mut &'a [u8], len: usize) -> Result<&'a [u8]> {
    if data.len() < len {
        bail!(
            "truncated binary record: need {len} bytes, have {}",
            data.len()
        );
    }
    let slice = &data[..len];
    *data = &data[len..];
    Ok(slice)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn v3_frames_roundtrip_control_batch_small_large_incr_and_patch() {
        let mut wire = Vec::new();
        let h1 = *blake3::hash(b"hello world").as_bytes();
        let h2 = *blake3::hash(b"large chunk content").as_bytes();

        write_frame(
            &mut wire,
            &SnapshotFrame::Control(SnapshotControlMsg::SyncSnapshot {
                target_snapshot_id: "snap-10".to_owned(),
                owned_snapshot_ids: vec!["snap-01".to_owned(), "snap-05".to_owned()],
                seed_verify: "mtime-size".to_owned(),
                ignore_perms: true,
                max_batch_entries: 1024,
                max_batch_bytes: 64 * 1024 * 1024,
            }),
        )
        .unwrap();

        write_frame(
            &mut wire,
            &SnapshotFrame::FullBatchMeta(FullBatchMetaPayload {
                batch_id: 7,
                dirs: vec![BatchDirMeta {
                    path: "a/b".to_owned(),
                    mode: 0o755,
                    mtime_ns: 1_700_000_000_123_456_789,
                }],
                files: vec![
                    BatchFileMeta {
                        path: "a/b/c.txt".to_owned(),
                        size: 11,
                        mode: 0o644,
                        mtime_ns: 1_700_000_001_000_000_000,
                        blake3: None,
                    },
                    BatchFileMeta {
                        path: "a/b/d.bin".to_owned(),
                        size: 19,
                        mode: 0o644,
                        mtime_ns: 1_700_000_002_000_000_000,
                        blake3: Some(h2),
                    },
                ],
            }),
        )
        .unwrap();

        write_frame(
            &mut wire,
            &SnapshotFrame::SmallFilesBatch(SmallFilesBatchPayload {
                batch_id: 7,
                items: vec![SmallFileItem {
                    file_index: 0,
                    path: "a/b/c.txt".to_owned(),
                    mode: 0o644,
                    mtime_ns: 1_700_000_001_000_000_000,
                    blake3: h1,
                    data: b"hello world".to_vec(),
                }],
            }),
        )
        .unwrap();

        write_frame(
            &mut wire,
            &SnapshotFrame::LargeFileChunk(LargeFileChunkPayload {
                batch_id: 7,
                file_index: 1,
                flags: CHUNK_FLAG_FIRST | CHUNK_FLAG_LAST,
                path: "a/b/d.bin".to_owned(),
                total_size: 19,
                mode: 0o644,
                mtime_ns: 1_700_000_002_000_000_000,
                offset: 0,
                data: b"large chunk content".to_vec(),
                file_blake3: Some(h2),
            }),
        )
        .unwrap();

        write_frame(
            &mut wire,
            &SnapshotFrame::IncrDeletesAndDirs(IncrDeletesAndDirsPayload {
                removed_files: vec!["old.txt".to_owned()],
                removed_dirs: vec!["old_dir".to_owned()],
                dirs: vec![BatchDirMeta {
                    path: "new_dir".to_owned(),
                    mode: 0o755,
                    mtime_ns: 12345,
                }],
            }),
        )
        .unwrap();

        write_frame(
            &mut wire,
            &SnapshotFrame::PatchFileExtents(PatchFileExtentsPayload {
                flags: CHUNK_FLAG_FIRST | CHUNK_FLAG_LAST,
                path: "big.img".to_owned(),
                final_size: 16384,
                mode: 0o644,
                mtime_ns: 99999,
                ranges: vec![
                    ExtentPatchRange {
                        kind: EXTENT_PATCH_DATA,
                        offset: 4096,
                        len: 4,
                        data: b"ABCD".to_vec(),
                    },
                    ExtentPatchRange {
                        kind: EXTENT_PATCH_HOLE,
                        offset: 8192,
                        len: 4096,
                        data: Vec::new(),
                    },
                ],
            }),
        )
        .unwrap();

        let mut cursor = Cursor::new(wire);
        match read_frame_blocking(&mut cursor).unwrap() {
            SnapshotFrame::Control(SnapshotControlMsg::SyncSnapshot {
                target_snapshot_id,
                owned_snapshot_ids,
                ..
            }) => {
                assert_eq!(target_snapshot_id, "snap-10");
                assert_eq!(owned_snapshot_ids, vec!["snap-01", "snap-05"]);
            }
            other => panic!("unexpected: {other:?}"),
        }
        match read_frame_blocking(&mut cursor).unwrap() {
            SnapshotFrame::FullBatchMeta(b) => {
                assert_eq!(b.batch_id, 7);
                assert_eq!(b.dirs.len(), 1);
                assert_eq!(b.files.len(), 2);
                assert_eq!(b.files[0].blake3, None);
                assert_eq!(b.files[1].blake3, Some(h2));
            }
            other => panic!("unexpected: {other:?}"),
        }
        match read_frame_blocking(&mut cursor).unwrap() {
            SnapshotFrame::SmallFilesBatch(s) => {
                assert_eq!(s.items.len(), 1);
                assert_eq!(s.items[0].data, b"hello world");
            }
            other => panic!("unexpected: {other:?}"),
        }
        match read_frame_blocking(&mut cursor).unwrap() {
            SnapshotFrame::LargeFileChunk(c) => {
                assert_eq!(c.file_blake3, Some(h2));
                assert_eq!(c.data, b"large chunk content");
            }
            other => panic!("unexpected: {other:?}"),
        }
        match read_frame_blocking(&mut cursor).unwrap() {
            SnapshotFrame::IncrDeletesAndDirs(d) => {
                assert_eq!(d.removed_files, vec!["old.txt"]);
                assert_eq!(d.removed_dirs, vec!["old_dir"]);
                assert_eq!(d.dirs.len(), 1);
            }
            other => panic!("unexpected: {other:?}"),
        }
        match read_frame_blocking(&mut cursor).unwrap() {
            SnapshotFrame::PatchFileExtents(p) => {
                assert_eq!(p.final_size, 16384);
                assert_eq!(p.ranges.len(), 2);
                assert_eq!(p.ranges[0].data, b"ABCD");
                assert_eq!(p.ranges[1].kind, EXTENT_PATCH_HOLE);
            }
            other => panic!("unexpected: {other:?}"),
        }
    }
}
