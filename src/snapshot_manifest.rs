//! Deterministic 4096-Bucket Merkle Snapshot Manifest, Normalized Incremental
//! SQLite WAL Catalog, Resumable Cold Scan, `BCHFS_IOC_SUBVOL_DIFF` /
//! `BCHFS_IOC_EXTENT_DIFF` Incremental Builder, and Chunked Binary Streaming.

use crate::bcachefs::{
    self, EXTENT_DIFF_FLAG_COALESCE, EXTENT_DIFF_FLAG_SYNC, SUBVOL_DIFF_CHANGE_DELETED,
    SUBVOL_DIFF_FLAG_INCLUDE_DELETED,
};
use crate::selective::SyncSelection;
use crate::snapshot_fs::SnapshotFsBackend;
use crate::snapshot_policy::{anchor_cold_start_expiry, SnapshotSummary};
use crate::snapshot_protocol::{
    decode_binary_records, encode_binary_record, push_file_into_chunks, BinaryManifestRecord,
    MAX_MANIFEST_CHUNK_DECOMP_BYTES, TARGET_MANIFEST_CHUNK_RAW_BYTES,
};
use anyhow::{bail, Context, Result};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};
use sha1::{Digest as Sha1Digest, Sha1};
use sha2::Sha256;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{self, File};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::time::Instant;
use walkdir::WalkDir;

/// Default 256 KiB piece size (4 KiB aligned for `FICLONERANGE` zero-copy delta).
pub const DEFAULT_SNAPSHOT_PIECE_SIZE: u32 = 256 * 1024;
pub const MIN_SNAPSHOT_PIECE_SIZE: u32 = 4 * 1024;
pub const MAX_SNAPSHOT_PIECE_SIZE: u32 = 16 * 1024 * 1024;

/// Number of deterministic Merkle hash buckets (4096 buckets => ~720 entries/bucket at 3M files).
pub const MERKLE_BUCKETS: usize = 4096;

/// Cold-scan checkpoint thresholds: flush WAL every 5,000 newly hashed files OR 4 GiB hashed.
pub const COLD_SCAN_CHECKPOINT_FILES: usize = 5_000;
pub const COLD_SCAN_CHECKPOINT_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Internal compact binary record tags for SQLite `snapshot_deltas` (stores 32B sha256,
/// referencing `content_blobs` instead of duplicating `piece_hashes` per delta).
const DELTA_TAG_DIR: u8 = 1;
const DELTA_TAG_REMOVE_DIR: u8 = 2;
const DELTA_TAG_FILE: u8 = 3;
const DELTA_TAG_REMOVE_FILE: u8 = 4;

pub fn validate_piece_size(piece_size: u32) -> Result<u32> {
    if piece_size < MIN_SNAPSHOT_PIECE_SIZE
        || piece_size > MAX_SNAPSHOT_PIECE_SIZE
        || piece_size % 4096 != 0
    {
        bail!(
            "--snapshot-piece-size must be a 4 KiB multiple in [{}..={}] (got {})",
            MIN_SNAPSHOT_PIECE_SIZE,
            MAX_SNAPSHOT_PIECE_SIZE,
            piece_size
        );
    }
    Ok(piece_size)
}

/// Normalize and validate an optional relative `--subpath` (e.g. `"Sync/all"`).
pub fn normalize_subpath(raw: Option<&Path>) -> Result<Option<PathBuf>> {
    let Some(p) = raw else {
        return Ok(None);
    };
    let s = p.to_string_lossy().replace('\\', "/");
    let trimmed = s.trim().trim_matches('/');
    if trimmed.is_empty() || trimmed == "." {
        return Ok(None);
    }
    if p.is_absolute() || s.starts_with('/') {
        bail!("--subpath must be a relative path inside root (got '{}')", p.display());
    }
    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            bail!("--subpath must not contain '..' (got '{}')", p.display());
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Ok(None);
    }
    Ok(Some(PathBuf::from(parts.join("/"))))
}

pub fn resolve_index_root(snap_root: &Path, subpath: Option<&Path>) -> PathBuf {
    match subpath {
        Some(sp) => snap_root.join(sp),
        None => snap_root.to_path_buf(),
    }
}

// ============================================================================
// Deterministic 4096-Bucket Merkle Hash Functions
// ============================================================================

#[inline]
pub fn path_bucket(path: &str) -> u16 {
    let digest = Sha256::digest(path.as_bytes());
    u16::from_be_bytes([digest[0], digest[1]]) & 0x0FFF
}

pub fn compute_dir_entry_hash(path: &str, mode: u32, ignore_perms: bool) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"D\0");
    h.update((path.len() as u32).to_be_bytes());
    h.update(path.as_bytes());
    let eff_mode = if ignore_perms { 0 } else { mode & 0o7777 };
    h.update(eff_mode.to_be_bytes());
    h.finalize().into()
}

pub fn compute_file_entry_hash(
    path: &str,
    size: u64,
    mode: u32,
    sha256: &[u8; 32],
    piece_hashes_raw: &[u8],
    ignore_perms: bool,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"F\0");
    h.update((path.len() as u32).to_be_bytes());
    h.update(path.as_bytes());
    h.update(size.to_be_bytes());
    let eff_mode = if ignore_perms { 0 } else { mode & 0o7777 };
    h.update(eff_mode.to_be_bytes());
    h.update(sha256);
    let npieces = (piece_hashes_raw.len() / 20) as u64;
    h.update(npieces.to_be_bytes());
    h.update(piece_hashes_raw);
    h.finalize().into()
}

pub fn compute_bucket_hash(
    bucket: u16,
    dir_entry_hashes: &[[u8; 32]],
    file_entry_hashes: &[[u8; 32]],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"B\0");
    h.update(bucket.to_be_bytes());
    h.update(b"D\0");
    for dh in dir_entry_hashes {
        h.update(dh);
    }
    h.update(b"F\0");
    for fh in file_entry_hashes {
        h.update(fh);
    }
    h.finalize().into()
}

pub fn compute_root_hash_from_buckets(
    piece_size: u32,
    ignore_perms: bool,
    buckets: &[[u8; 32]; MERKLE_BUCKETS],
) -> String {
    let mut h = Sha256::new();
    h.update(b"rustsync-snapshot-merkle-v2\0");
    h.update(piece_size.to_be_bytes());
    h.update([u8::from(ignore_perms)]);
    for bhash in buckets {
        h.update(bhash);
    }
    hex::encode(h.finalize())
}

// ============================================================================
// Core Entry Types & In-Memory Helpers
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct SnapshotDirEntry {
    pub path: String,
    pub mode: u32,
    pub mtime_ns: i64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SnapshotFileRow {
    pub path: String,
    pub size: u64,
    pub mode: u32,
    pub mtime_ns: i64,
    pub sha256: [u8; 32],
    pub inode: u64,
    pub change_cookie: u64,
    pub bversion_hi: u32,
    pub bversion_lo: u64,
    pub entry_hash: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingFileRow {
    pub path: String,
    pub size: u64,
    pub mode: u32,
    pub mtime_ns: i64,
    pub sha256: [u8; 32],
}

#[derive(Clone, Debug)]
pub struct PendingManifestMeta {
    pub snapshot_id: String,
    pub base_snapshot_id: Option<String>,
    pub is_delta: bool,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
    pub ttl_secs: f64,
    pub piece_size: u32,
    pub ignore_perms: bool,
    pub root_hash: String,
    pub file_count: u64,
    pub dir_count: u64,
    pub total_bytes: u64,
}

impl PendingManifestMeta {
    pub fn summary(&self, subvol_id: u32) -> SnapshotSummary {
        SnapshotSummary {
            snapshot_id: self.snapshot_id.clone(),
            created_at_ms: self.created_at_ms,
            expires_at_ms: self.expires_at_ms,
            ttl_secs: self.ttl_secs,
            root_hash: self.root_hash.clone(),
            piece_size: self.piece_size,
            file_count: self.file_count,
            dir_count: self.dir_count,
            total_bytes: self.total_bytes,
            subvol_id,
        }
    }
}

/// Accumulates piece hashes for a single giant file (>25 GiB) split across
/// consecutive `AddOrModFile` + `FilePiecesCont` records.
#[derive(Clone, Debug)]
pub struct PartialGiantFile {
    pub path: String,
    pub size: u64,
    pub mode: u32,
    pub mtime_ns: i64,
    pub sha256: [u8; 32],
    pub total_pieces: u32,
    pub piece_hashes: Vec<u8>,
}

/// Statistics produced by indexing a snapshot.
#[derive(Clone, Debug, Default, Serialize)]
pub struct ManifestBuildStats {
    pub used_bcachefs_subvol_diff: bool,
    pub subvol_diff_entries: usize,
    pub cross_boundary_mv_dirs: usize,
    pub extent_diff_files: usize,
    pub extent_diff_rehashed_pieces: usize,
    pub extent_diff_reused_pieces: usize,
    pub cached_files: usize,
    pub hashed_files: usize,
    pub resumed_files: usize,
    pub hashed_bytes: u64,
    pub checkpoints: usize,
    pub dirty_buckets: usize,
    pub skipped_symlinks: usize,
    pub skipped_special: usize,
}

#[derive(Clone, Debug, Default)]
pub struct ColdScanProgress {
    pub processed_entries: usize,
    pub resumed_files: usize,
    pub hashed_files: usize,
    pub dir_count: usize,
    pub hashed_bytes: u64,
    pub checkpoints: usize,
    pub elapsed_secs: f64,
    pub current_file: String,
}

/// Compute 4096-bucket Merkle root_hash in memory (for unit tests & verification).
pub fn compute_root_hash_in_memory(
    dirs: &[SnapshotDirEntry],
    files: &[(String, u64, u32, [u8; 32], Vec<u8>)],
    piece_size: u32,
    ignore_perms: bool,
) -> String {
    let mut bucket_dirs: Vec<BTreeMap<&str, [u8; 32]>> = vec![BTreeMap::new(); MERKLE_BUCKETS];
    let mut bucket_files: Vec<BTreeMap<&str, [u8; 32]>> = vec![BTreeMap::new(); MERKLE_BUCKETS];
    for d in dirs {
        let b = path_bucket(&d.path) as usize;
        bucket_dirs[b].insert(
            d.path.as_str(),
            compute_dir_entry_hash(&d.path, d.mode, ignore_perms),
        );
    }
    for (path, size, mode, sha256, ph_raw) in files {
        let b = path_bucket(path) as usize;
        bucket_files[b].insert(
            path.as_str(),
            compute_file_entry_hash(path, *size, *mode, sha256, ph_raw, ignore_perms),
        );
    }
    let mut buckets = [[0_u8; 32]; MERKLE_BUCKETS];
    for b in 0..MERKLE_BUCKETS {
        let dh: Vec<[u8; 32]> = bucket_dirs[b].values().copied().collect();
        let fh: Vec<[u8; 32]> = bucket_files[b].values().copied().collect();
        buckets[b] = compute_bucket_hash(b as u16, &dh, &fh);
    }
    compute_root_hash_from_buckets(piece_size, ignore_perms, &buckets)
}

// ============================================================================
// Single-Pass Streaming Hashing with Segmented POSIX_FADV_DONTNEED
// ============================================================================

/// Incrementally rehash only the `piece_size` pieces overlapping `dirty_ranges`
/// using compact 20-byte raw SHA-1 digests.
pub fn rehash_dirty_snapshot_pieces_raw(
    file: &File,
    file_size: u64,
    old_size: u64,
    piece_size: u32,
    old_pieces_raw: &[u8],
    dirty_ranges: &[(u64, u64)],
) -> Result<(Vec<u8>, usize)> {
    let ps = u64::from(piece_size);
    let total = if file_size == 0 {
        0
    } else {
        file_size.div_ceil(ps) as usize
    };
    if total == 0 {
        return Ok((Vec::new(), 0));
    }

    let old_count = old_pieces_raw.len() / 20;
    let reusable = old_count.min(total);
    let mut out = vec![0_u8; total * 20];
    if reusable > 0 {
        out[..reusable * 20].copy_from_slice(&old_pieces_raw[..reusable * 20]);
    }

    let mut dirty = vec![false; total];
    if file_size > old_size {
        let first_new = (old_size / ps) as usize;
        for f in dirty.iter_mut().skip(first_new.min(total)) {
            *f = true;
        }
    } else if file_size < old_size {
        if let Some(last) = dirty.last_mut() {
            *last = true;
        }
    }
    for f in dirty.iter_mut().skip(reusable) {
        *f = true;
    }
    for &(off, len) in dirty_ranges {
        if len == 0 || off >= file_size {
            continue;
        }
        let end = off.saturating_add(len).min(file_size);
        let first = (off / ps) as usize;
        let last = ((end - 1) / ps) as usize;
        for flag in dirty.iter_mut().take(last.min(total - 1) + 1).skip(first) {
            *flag = true;
        }
    }

    let mut buf = vec![0_u8; piece_size as usize];
    let mut rehashed = 0_usize;
    for (idx, is_dirty) in dirty.into_iter().enumerate() {
        if !is_dirty {
            continue;
        }
        let offset = (idx as u64) * ps;
        let want = (file_size - offset).min(ps) as usize;
        let mut filled = 0;
        while filled < want {
            let n = file.read_at(&mut buf[filled..want], offset + filled as u64)?;
            if n == 0 {
                bail!("unexpected EOF reading snapshot piece {idx} at offset {offset}");
            }
            filled += n;
        }
        let digest: [u8; 20] = Sha1::digest(&buf[..want]).into();
        out[idx * 20..(idx + 1) * 20].copy_from_slice(&digest);
        rehashed += 1;
    }
    Ok((out, rehashed))
}

/// Stream-hash both whole-file SHA-256 (32 B) and per-piece SHA-1 (20 B × N)
/// in a single pass with bounded RAM and 64 MiB segmented `POSIX_FADV_DONTNEED`.
pub fn stream_hash_snapshot_file_raw(
    file: &File,
    file_size: u64,
    piece_size: u32,
    on_bytes: &mut dyn FnMut(u64),
) -> Result<([u8; 32], Vec<u8>)> {
    const EVICT_INTERVAL: u64 = 64 * 1024 * 1024;
    const SEQUENTIAL_MIN: u64 = 1024 * 1024;

    let ps = u64::from(piece_size);
    let total_pieces = if file_size == 0 {
        0
    } else {
        file_size.div_ceil(ps) as usize
    };
    let mut whole_sha256 = Sha256::new();
    let mut piece_hashes = Vec::with_capacity(total_pieces.saturating_mul(20));
    if file_size == 0 {
        return Ok((whole_sha256.finalize().into(), piece_hashes));
    }
    if file_size >= SEQUENTIAL_MIN {
        bcachefs::advise_sequential(file);
    }

    let mut buf = vec![0_u8; (piece_size as usize).min(file_size as usize).max(1)];
    let mut offset = 0_u64;
    let mut last_evicted = 0_u64;
    while offset < file_size {
        let want = (file_size - offset).min(ps) as usize;
        let mut filled = 0;
        while filled < want {
            let n = file.read_at(&mut buf[filled..want], offset + filled as u64)?;
            if n == 0 {
                bail!(
                    "unexpected EOF hashing snapshot file at offset {}",
                    offset + filled as u64
                );
            }
            filled += n;
        }
        whole_sha256.update(&buf[..want]);
        let ph: [u8; 20] = Sha1::digest(&buf[..want]).into();
        piece_hashes.extend_from_slice(&ph);
        offset += want as u64;
        on_bytes(want as u64);
        if offset - last_evicted >= EVICT_INTERVAL {
            bcachefs::advise_dontneed_range(file, last_evicted, offset - last_evicted);
            last_evicted = offset;
        }
    }
    if file_size >= SEQUENTIAL_MIN && last_evicted < file_size {
        bcachefs::advise_dontneed_range(file, last_evicted, file_size - last_evicted);
    }
    Ok((whole_sha256.finalize().into(), piece_hashes))
}

/// Compute whole-file SHA-256 (32 raw bytes) streamingly with 64 MiB segmented
/// `POSIX_FADV_DONTNEED` and an optional periodic progress/keepalive callback.
pub fn stream_sha256_file_raw(
    file: &File,
    file_size: u64,
    mut on_chunk: Option<&mut dyn FnMut(u64) -> Result<()>>,
) -> Result<[u8; 32]> {
    const BUF_LEN: usize = 1024 * 1024;
    const EVICT_INTERVAL: u64 = 64 * 1024 * 1024;
    let mut hasher = Sha256::new();
    if file_size == 0 {
        return Ok(hasher.finalize().into());
    }
    if file_size >= BUF_LEN as u64 {
        bcachefs::advise_sequential(file);
    }
    let mut buf = vec![0_u8; BUF_LEN.min(file_size as usize)];
    let mut offset = 0_u64;
    let mut last_evicted = 0_u64;
    while offset < file_size {
        let want = (file_size - offset).min(buf.len() as u64) as usize;
        let mut filled = 0;
        while filled < want {
            let n = file.read_at(&mut buf[filled..want], offset + filled as u64)?;
            if n == 0 {
                bail!(
                    "unexpected EOF computing SHA-256 at offset {}",
                    offset + filled as u64
                );
            }
            filled += n;
        }
        hasher.update(&buf[..want]);
        offset += want as u64;
        if offset - last_evicted >= EVICT_INTERVAL {
            let delta = offset - last_evicted;
            bcachefs::advise_dontneed_range(file, last_evicted, delta);
            last_evicted = offset;
            if let Some(cb) = on_chunk.as_deref_mut() {
                cb(delta)?;
            }
        }
    }
    if last_evicted < file_size {
        let delta = file_size - last_evicted;
        if file_size >= BUF_LEN as u64 {
            bcachefs::advise_dontneed_range(file, last_evicted, delta);
        }
        if let Some(cb) = on_chunk.as_deref_mut() {
            cb(delta)?;
        }
    }
    Ok(hasher.finalize().into())
}

pub fn zstd_decompress_bounded(data: &[u8], max_bytes: usize) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut decoder = zstd::stream::Decoder::new(data).context("init zstd decoder")?;
    let mut out = Vec::new();
    let mut limited = decoder.by_ref().take((max_bytes as u64) + 1);
    limited
        .read_to_end(&mut out)
        .context("zstd decompress payload")?;
    if out.len() > max_bytes {
        bail!("zstd decompressed payload exceeds limit of {max_bytes} bytes");
    }
    Ok(out)
}

fn normalize_rel_path(raw: &str) -> String {
    raw.trim_start_matches('/').replace('\\', "/")
}

// ============================================================================
// Compact Internal Delta Encoding (for SQLite `snapshot_deltas`)
// ============================================================================

#[derive(Clone, Debug, Default)]
struct InternalDeltaOps {
    /// `Some(dir)` = add/modify dir, `None` = remove dir.
    dirs: BTreeMap<String, Option<SnapshotDirEntry>>,
    /// `Some(file)` = add/modify file, `None` = remove file.
    files: BTreeMap<String, Option<InternalDeltaFile>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct InternalDeltaFile {
    path: String,
    size: u64,
    mode: u32,
    mtime_ns: i64,
    sha256: [u8; 32],
}

impl InternalDeltaOps {
    fn encode_zstd(&self) -> Result<Vec<u8>> {
        let mut raw = Vec::new();
        for (path, opt) in &self.dirs {
            let pb = path.as_bytes();
            match opt {
                Some(d) => {
                    raw.push(DELTA_TAG_DIR);
                    raw.extend_from_slice(&(pb.len() as u32).to_be_bytes());
                    raw.extend_from_slice(pb);
                    raw.extend_from_slice(&d.mode.to_be_bytes());
                    raw.extend_from_slice(&d.mtime_ns.to_be_bytes());
                }
                None => {
                    raw.push(DELTA_TAG_REMOVE_DIR);
                    raw.extend_from_slice(&(pb.len() as u32).to_be_bytes());
                    raw.extend_from_slice(pb);
                }
            }
        }
        for (path, opt) in &self.files {
            let pb = path.as_bytes();
            match opt {
                Some(f) => {
                    raw.push(DELTA_TAG_FILE);
                    raw.extend_from_slice(&(pb.len() as u32).to_be_bytes());
                    raw.extend_from_slice(pb);
                    raw.extend_from_slice(&f.size.to_be_bytes());
                    raw.extend_from_slice(&f.mode.to_be_bytes());
                    raw.extend_from_slice(&f.mtime_ns.to_be_bytes());
                    raw.extend_from_slice(&f.sha256);
                }
                None => {
                    raw.push(DELTA_TAG_REMOVE_FILE);
                    raw.extend_from_slice(&(pb.len() as u32).to_be_bytes());
                    raw.extend_from_slice(pb);
                }
            }
        }
        zstd::bulk::compress(&raw, 3).context("zstd compress internal delta")
    }

    fn decode_zstd_into(&mut self, compressed: &[u8]) -> Result<()> {
        let raw = zstd_decompress_bounded(compressed, 512 * 1024 * 1024)?;
        let mut s = raw.as_slice();
        while !s.is_empty() {
            let tag = s[0];
            s = &s[1..];
            match tag {
                DELTA_TAG_DIR => {
                    let plen = take_u32_be(&mut s)? as usize;
                    let path = String::from_utf8(take_slice(&mut s, plen)?.to_vec())?;
                    let mode = take_u32_be(&mut s)?;
                    let mtime_ns = take_i64_be(&mut s)?;
                    self.dirs.insert(
                        path.clone(),
                        Some(SnapshotDirEntry {
                            path,
                            mode,
                            mtime_ns,
                        }),
                    );
                }
                DELTA_TAG_REMOVE_DIR => {
                    let plen = take_u32_be(&mut s)? as usize;
                    let path = String::from_utf8(take_slice(&mut s, plen)?.to_vec())?;
                    self.dirs.insert(path, None);
                }
                DELTA_TAG_FILE => {
                    let plen = take_u32_be(&mut s)? as usize;
                    let path = String::from_utf8(take_slice(&mut s, plen)?.to_vec())?;
                    let size = take_u64_be(&mut s)?;
                    let mode = take_u32_be(&mut s)?;
                    let mtime_ns = take_i64_be(&mut s)?;
                    let sha_slice = take_slice(&mut s, 32)?;
                    let mut sha256 = [0_u8; 32];
                    sha256.copy_from_slice(sha_slice);
                    self.files.insert(
                        path.clone(),
                        Some(InternalDeltaFile {
                            path,
                            size,
                            mode,
                            mtime_ns,
                            sha256,
                        }),
                    );
                }
                DELTA_TAG_REMOVE_FILE => {
                    let plen = take_u32_be(&mut s)? as usize;
                    let path = String::from_utf8(take_slice(&mut s, plen)?.to_vec())?;
                    self.files.insert(path, None);
                }
                other => bail!("unknown internal delta tag {other}"),
            }
        }
        Ok(())
    }

    fn referenced_sha256s(&self) -> HashSet<[u8; 32]> {
        self.files
            .values()
            .filter_map(|v| v.as_ref().map(|f| f.sha256))
            .collect()
    }
}

fn take_u32_be(s: &mut &[u8]) -> Result<u32> {
    if s.len() < 4 {
        bail!("truncated u32 in delta");
    }
    let v = u32::from_be_bytes(s[0..4].try_into().unwrap());
    *s = &s[4..];
    Ok(v)
}

fn take_u64_be(s: &mut &[u8]) -> Result<u64> {
    if s.len() < 8 {
        bail!("truncated u64 in delta");
    }
    let v = u64::from_be_bytes(s[0..8].try_into().unwrap());
    *s = &s[8..];
    Ok(v)
}

fn take_i64_be(s: &mut &[u8]) -> Result<i64> {
    if s.len() < 8 {
        bail!("truncated i64 in delta");
    }
    let v = i64::from_be_bytes(s[0..8].try_into().unwrap());
    *s = &s[8..];
    Ok(v)
}

fn take_slice<'a>(s: &mut &'a [u8], len: usize) -> Result<&'a [u8]> {
    if s.len() < len {
        bail!("truncated bytes in delta");
    }
    let (h, t) = s.split_at(len);
    *s = t;
    Ok(h)
}

// ============================================================================
// Normalized Incremental SQLite WAL Snapshot Store
// ============================================================================

#[derive(Clone, Debug)]
pub struct StoredSnapshotRecord {
    pub summary: SnapshotSummary,
    pub seq: i64,
    pub status: String,
    pub local_path: String,
    pub ignore_perms: bool,
}

#[derive(Clone, Debug)]
pub struct ManifestStreamHeader {
    pub snapshot_id: String,
    pub base_snapshot_id: Option<String>,
    pub is_delta: bool,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
    pub ttl_secs: f64,
    pub piece_size: u32,
    pub ignore_perms: bool,
    pub root_hash: String,
    pub file_count: u64,
    pub dir_count: u64,
    pub total_bytes: u64,
}

#[derive(Clone, Debug)]
pub enum ManifestStreamEvent {
    Header(ManifestStreamHeader),
    Chunk(u32, Vec<u8>),
}

pub struct SnapshotStore {
    conn: Connection,
}

impl SnapshotStore {
    pub fn open(db_path: &Path) -> Result<Self> {
        if let Some(parent) = db_path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("create {}", parent.display()))?;
        }
        let conn = Connection::open(db_path)
            .with_context(|| format!("open snapshot sqlite {}", db_path.display()))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 10000;
             PRAGMA cache_size = -65536;
             PRAGMA temp_store = FILE;

             CREATE TABLE IF NOT EXISTS snapshots (
                 snapshot_id   TEXT PRIMARY KEY,
                 seq           INTEGER NOT NULL DEFAULT 0,
                 status        TEXT NOT NULL,
                 created_at_ms INTEGER NOT NULL,
                 expires_at_ms INTEGER NOT NULL,
                 ttl_secs      REAL NOT NULL,
                 root_hash     TEXT NOT NULL,
                 piece_size    INTEGER NOT NULL,
                 file_count    INTEGER NOT NULL,
                 dir_count     INTEGER NOT NULL,
                 total_bytes   INTEGER NOT NULL,
                 subvol_id     INTEGER NOT NULL DEFAULT 0,
                 local_path    TEXT NOT NULL,
                 ignore_perms  INTEGER NOT NULL DEFAULT 0
             );
             CREATE INDEX IF NOT EXISTS idx_snapshots_status_seq
                 ON snapshots(status, seq DESC, created_at_ms DESC);

             CREATE TABLE IF NOT EXISTS content_blobs (
                 sha256       BLOB NOT NULL,
                 piece_size   INTEGER NOT NULL,
                 piece_hashes BLOB NOT NULL,
                 PRIMARY KEY (sha256, piece_size)
             ) WITHOUT ROWID;

             CREATE TABLE IF NOT EXISTS current_dirs (
                 path       TEXT PRIMARY KEY,
                 bucket     INTEGER NOT NULL,
                 mode       INTEGER NOT NULL,
                 mtime_ns   INTEGER NOT NULL,
                 entry_hash BLOB NOT NULL
             ) WITHOUT ROWID;
             CREATE INDEX IF NOT EXISTS idx_current_dirs_bucket
                 ON current_dirs(bucket, path);

             CREATE TABLE IF NOT EXISTS current_files (
                 path          TEXT PRIMARY KEY,
                 bucket        INTEGER NOT NULL,
                 size          INTEGER NOT NULL,
                 mode          INTEGER NOT NULL,
                 mtime_ns      INTEGER NOT NULL,
                 sha256        BLOB NOT NULL,
                 inode         INTEGER NOT NULL DEFAULT 0,
                 change_cookie INTEGER NOT NULL DEFAULT 0,
                 bversion_hi   INTEGER NOT NULL DEFAULT 0,
                 bversion_lo   INTEGER NOT NULL DEFAULT 0,
                 entry_hash    BLOB NOT NULL
             ) WITHOUT ROWID;
             CREATE INDEX IF NOT EXISTS idx_current_files_bucket
                 ON current_files(bucket, path);
             CREATE INDEX IF NOT EXISTS idx_current_files_sha256
                 ON current_files(sha256);

             CREATE TABLE IF NOT EXISTS bucket_hashes (
                 bucket INTEGER PRIMARY KEY,
                 hash   BLOB NOT NULL
             ) WITHOUT ROWID;

             CREATE TABLE IF NOT EXISTS snapshot_deltas (
                 snapshot_id      TEXT PRIMARY KEY,
                 seq              INTEGER NOT NULL,
                 prev_snapshot_id TEXT NOT NULL,
                 fwd_delta_zstd   BLOB NOT NULL,
                 rev_delta_zstd   BLOB NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_snapshot_deltas_seq
                 ON snapshot_deltas(seq);

             CREATE TABLE IF NOT EXISTS delta_blob_refs (
                 snapshot_id TEXT NOT NULL,
                 sha256      BLOB NOT NULL,
                 piece_size  INTEGER NOT NULL,
                 PRIMARY KEY (snapshot_id, sha256, piece_size)
             ) WITHOUT ROWID;
             CREATE INDEX IF NOT EXISTS idx_delta_blob_refs_sha
                 ON delta_blob_refs(sha256, piece_size);

             CREATE TABLE IF NOT EXISTS building_dirs (
                 path       TEXT PRIMARY KEY,
                 bucket     INTEGER NOT NULL,
                 mode       INTEGER NOT NULL,
                 mtime_ns   INTEGER NOT NULL,
                 entry_hash BLOB NOT NULL
             ) WITHOUT ROWID;

             CREATE TABLE IF NOT EXISTS building_files (
                 path          TEXT PRIMARY KEY,
                 bucket        INTEGER NOT NULL,
                 size          INTEGER NOT NULL,
                 mode          INTEGER NOT NULL,
                 mtime_ns      INTEGER NOT NULL,
                 sha256        BLOB NOT NULL,
                 inode         INTEGER NOT NULL DEFAULT 0,
                 change_cookie INTEGER NOT NULL DEFAULT 0,
                 bversion_hi   INTEGER NOT NULL DEFAULT 0,
                 bversion_lo   INTEGER NOT NULL DEFAULT 0,
                 entry_hash    BLOB NOT NULL
             ) WITHOUT ROWID;

             CREATE TABLE IF NOT EXISTS pending_dirs (
                 path     TEXT PRIMARY KEY,
                 op       INTEGER NOT NULL,
                 mode     INTEGER NOT NULL,
                 mtime_ns INTEGER NOT NULL
             ) WITHOUT ROWID;

             CREATE TABLE IF NOT EXISTS pending_files (
                 path     TEXT PRIMARY KEY,
                 op       INTEGER NOT NULL,
                 size     INTEGER NOT NULL,
                 mode     INTEGER NOT NULL,
                 mtime_ns INTEGER NOT NULL,
                 sha256   BLOB,
                 done     INTEGER NOT NULL DEFAULT 0
             ) WITHOUT ROWID;
             CREATE INDEX IF NOT EXISTS idx_pending_files_todo
                 ON pending_files(op, done, path);

             CREATE TABLE IF NOT EXISTS kv_meta (
                 key   TEXT PRIMARY KEY,
                 value TEXT NOT NULL
             );",
        )
        .context("initialize normalized snapshot sqlite schema")?;
        Ok(Self { conn })
    }

    pub fn open_readonly(db_path: &Path) -> Result<Self> {
        let conn = Connection::open_with_flags(
            db_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .with_context(|| format!("open readonly snapshot sqlite {}", db_path.display()))?;
        conn.execute_batch(
            "PRAGMA query_only = ON;
             PRAGMA busy_timeout = 10000;
             PRAGMA cache_size = -16384;",
        )?;
        Ok(Self { conn })
    }

    pub fn next_seq(&self) -> Result<i64> {
        let max_seq: i64 = self
            .conn
            .query_row("SELECT COALESCE(MAX(seq), 0) FROM snapshots", [], |r| r.get(0))?;
        Ok(max_seq + 1)
    }

    pub fn record_building(
        &self,
        snapshot_id: &str,
        seq: i64,
        created_at_ms: i64,
        expires_at_ms: i64,
        ttl_secs: f64,
        piece_size: u32,
        subvol_id: u32,
        local_path: &Path,
        ignore_perms: bool,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO snapshots
             (snapshot_id, seq, status, created_at_ms, expires_at_ms, ttl_secs, root_hash,
              piece_size, file_count, dir_count, total_bytes, subvol_id, local_path, ignore_perms)
             VALUES (?1, ?2, 'building', ?3, ?4, ?5, '', ?6, 0, 0, 0, ?7, ?8, ?9)",
            params![
                snapshot_id,
                seq,
                created_at_ms,
                expires_at_ms,
                ttl_secs,
                piece_size,
                subvol_id,
                local_path.to_string_lossy().as_ref(),
                i64::from(ignore_perms),
            ],
        )?;
        Ok(())
    }

    pub fn list_by_status(&self, status: &str) -> Result<Vec<StoredSnapshotRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT snapshot_id, seq, status, created_at_ms, expires_at_ms, ttl_secs, root_hash,
                    piece_size, file_count, dir_count, total_bytes, subvol_id, local_path, ignore_perms
             FROM snapshots
             WHERE status = ?1
             ORDER BY seq DESC, created_at_ms DESC, snapshot_id DESC",
        )?;
        let rows = stmt.query_map(params![status], row_to_stored_record)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn get_record(&self, snapshot_id: &str) -> Result<Option<StoredSnapshotRecord>> {
        self.conn
            .query_row(
                "SELECT snapshot_id, seq, status, created_at_ms, expires_at_ms, ttl_secs, root_hash,
                        piece_size, file_count, dir_count, total_bytes, subvol_id, local_path, ignore_perms
                 FROM snapshots WHERE snapshot_id = ?1",
                params![snapshot_id],
                row_to_stored_record,
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn get_latest_by_status(&self, status: &str) -> Result<Option<StoredSnapshotRecord>> {
        self.conn
            .query_row(
                "SELECT snapshot_id, seq, status, created_at_ms, expires_at_ms, ttl_secs, root_hash,
                        piece_size, file_count, dir_count, total_bytes, subvol_id, local_path, ignore_perms
                 FROM snapshots
                 WHERE status = ?1
                 ORDER BY seq DESC, created_at_ms DESC, snapshot_id DESC
                 LIMIT 1",
                params![status],
                row_to_stored_record,
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn clear_building_tables(&self) -> Result<()> {
        self.conn.execute_batch(
            "DELETE FROM building_dirs;
             DELETE FROM building_files;
             DELETE FROM snapshots WHERE status = 'building';",
        )?;
        Ok(())
    }

    pub fn delete_snapshot_record(&self, snapshot_id: &str) -> Result<()> {
        self.conn.execute(
            "DELETE FROM snapshots WHERE snapshot_id = ?1",
            params![snapshot_id],
        )?;
        Ok(())
    }

    /// Prune deltas & orphan `content_blobs` no longer needed by any retained snapshot.
    pub fn gc_deltas_and_blobs(&mut self, retained_status: &str) -> Result<(usize, usize)> {
        let min_seq: Option<i64> = self
            .conn
            .query_row(
                "SELECT MIN(seq) FROM snapshots WHERE status = ?1",
                params![retained_status],
                |r| r.get(0),
            )
            .optional()?
            .flatten();

        let tx = self.conn.transaction()?;
        let pruned_deltas = if let Some(min_s) = min_seq {
            tx.execute(
                "DELETE FROM delta_blob_refs WHERE snapshot_id IN (SELECT snapshot_id FROM snapshot_deltas WHERE seq <= ?1)",
                params![min_s],
            )?;
            tx.execute(
                "DELETE FROM snapshot_deltas WHERE seq <= ?1",
                params![min_s],
            )?
        } else {
            tx.execute("DELETE FROM delta_blob_refs", [])?;
            tx.execute("DELETE FROM snapshot_deltas", [])?
        };

        let pruned_blobs = if pruned_deltas > 0 {
            tx.execute(
                "DELETE FROM content_blobs
                 WHERE NOT EXISTS (
                     SELECT 1 FROM current_files cf WHERE cf.sha256 = content_blobs.sha256
                 )
                 AND NOT EXISTS (
                     SELECT 1 FROM delta_blob_refs d
                     WHERE d.sha256 = content_blobs.sha256 AND d.piece_size = content_blobs.piece_size
                 )
                 AND NOT EXISTS (
                     SELECT 1 FROM building_files bf WHERE bf.sha256 = content_blobs.sha256
                 )
                 AND NOT EXISTS (
                     SELECT 1 FROM pending_files pf WHERE pf.sha256 = content_blobs.sha256
                 )",
                [],
            )?
        } else {
            0
        };
        tx.commit()?;
        Ok((pruned_deltas, pruned_blobs))
    }

    pub fn get_meta(&self, key: &str) -> Result<Option<String>> {
        self.conn
            .query_row(
                "SELECT value FROM kv_meta WHERE key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn set_meta(&self, key: &str, value: &str) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO kv_meta (key, value) VALUES (?1, ?2)",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn delete_meta(&self, key: &str) -> Result<()> {
        self.conn
            .execute("DELETE FROM kv_meta WHERE key = ?1", params![key])?;
        Ok(())
    }

    pub fn get_current_file(
        &self,
        path: &str,
    ) -> Result<Option<SnapshotFileRow>> {
        query_current_file(&self.conn, path)
    }

    pub fn get_content_pieces(
        &self,
        sha256: &[u8; 32],
        piece_size: u32,
    ) -> Result<Option<Vec<u8>>> {
        self.conn
            .query_row(
                "SELECT piece_hashes FROM content_blobs WHERE sha256 = ?1 AND piece_size = ?2",
                params![sha256.as_slice(), piece_size],
                |r| r.get(0),
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn current_counts(&self) -> Result<(u64, u64, u64)> {
        let dir_count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM current_dirs", [], |r| r.get(0))?;
        let (file_count, total_bytes): (i64, i64) = self.conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM current_files",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok((
            file_count.max(0) as u64,
            dir_count.max(0) as u64,
            total_bytes.max(0) as u64,
        ))
    }

    // ------------------------------------------------------------------------
    // Publisher Indexing: Cold/Resumable Walk + Incremental SUBVOL_DIFF
    // ------------------------------------------------------------------------

    /// Build or resume a cold-start snapshot into `building_dirs`/`building_files`
    /// with periodic WAL checkpoints (every 5,000 hashed files or 4 GiB) and
    /// commit atomically to `current_dirs`/`current_files`/`bucket_hashes`/`snapshots`.
    #[allow(clippy::too_many_arguments)]
    pub fn build_cold_snapshot(
        &mut self,
        snap_root: &Path,
        subpath: Option<&Path>,
        snapshot_id: &str,
        seq: i64,
        created_at_ms: i64,
        ttl_secs: f64,
        piece_size: u32,
        subvol_id: u32,
        selection: &SyncSelection,
        ignore_perms: bool,
        backend: &dyn SnapshotFsBackend,
        resuming: bool,
        on_progress: Option<&mut dyn FnMut(&ColdScanProgress)>,
    ) -> Result<(SnapshotSummary, ManifestBuildStats)> {
        self.build_cold_snapshot_with_stop(
            snap_root,
            subpath,
            snapshot_id,
            seq,
            created_at_ms,
            ttl_secs,
            piece_size,
            subvol_id,
            selection,
            ignore_perms,
            backend,
            resuming,
            on_progress,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_cold_snapshot_with_stop(
        &mut self,
        snap_root: &Path,
        subpath: Option<&Path>,
        snapshot_id: &str,
        seq: i64,
        created_at_ms: i64,
        ttl_secs: f64,
        piece_size: u32,
        subvol_id: u32,
        selection: &SyncSelection,
        ignore_perms: bool,
        backend: &dyn SnapshotFsBackend,
        resuming: bool,
        mut on_progress: Option<&mut dyn FnMut(&ColdScanProgress)>,
        stop: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<(SnapshotSummary, ManifestBuildStats)> {
        let piece_size = validate_piece_size(piece_size)?;
        let index_root = resolve_index_root(snap_root, subpath);
        let is_bcachefs = backend.is_bcachefs();
        let started = Instant::now();
        let mut stats = ManifestBuildStats::default();

        if !resuming {
            self.conn
                .execute_batch("DELETE FROM building_dirs; DELETE FROM building_files;")?;
            let init_expires = crate::snapshot_policy::compute_expires_at_ms(created_at_ms, ttl_secs);
            self.record_building(
                snapshot_id,
                seq,
                created_at_ms,
                init_expires,
                ttl_secs,
                piece_size,
                subvol_id,
                snap_root,
                ignore_perms,
            )?;
        }

        let mut pending_dirs: Vec<(SnapshotDirEntry, [u8; 32])> = Vec::with_capacity(2048);
        let mut pending_files: Vec<(SnapshotFileRow, Vec<u8>)> = Vec::with_capacity(2048);
        let mut since_ckpt_files = 0_usize;
        let mut since_ckpt_bytes = 0_u64;
        let mut last_log = Instant::now();
        let mut processed_entries = 0_usize;
        let mut dir_count_seen = 0_usize;

        let walker = WalkDir::new(&index_root)
            .follow_links(false)
            .same_file_system(true)
            .into_iter();

        for entry in walker.filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            let Ok(rel_os) = e.path().strip_prefix(&index_root) else {
                return false;
            };
            let rel = rel_os.to_string_lossy().replace('\\', "/");
            if rel.is_empty() {
                return true;
            }
            if e.file_type().is_dir() {
                selection.allows_traversal(&rel, true)
            } else {
                selection.allows_path(&rel)
            }
        }) {
            if stop.is_some_and(|s| s.load(std::sync::atomic::Ordering::Relaxed)) {
                if !pending_dirs.is_empty() || !pending_files.is_empty() {
                    let _ = self.flush_building_batch(piece_size, &mut pending_dirs, &mut pending_files);
                }
                let _ = self.conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
                bail!("cold-scan interrupted by stop signal (progress checkpointed)");
            }
            let entry = entry.with_context(|| format!("walk snapshot {}", index_root.display()))?;
            if entry.depth() == 0 {
                continue;
            }
            let rel = entry
                .path()
                .strip_prefix(&index_root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            if rel.is_empty() || !selection.allows_path(&rel) {
                continue;
            }
            let ftype = entry.file_type();
            if ftype.is_symlink() {
                stats.skipped_symlinks += 1;
                continue;
            }
            processed_entries += 1;

            if ftype.is_dir() {
                dir_count_seen += 1;
                if resuming && self.building_dir_exists(&rel)? {
                    continue;
                }
                let stx = bcachefs::statx_path_with_cookie(entry.path(), is_bcachefs)
                    .with_context(|| format!("statx {}", entry.path().display()))?;
                let mode = stx.permissions();
                let mtime_ns = stx.mtime_ns_combined();
                let ehash = compute_dir_entry_hash(&rel, mode, ignore_perms);
                pending_dirs.push((
                    SnapshotDirEntry {
                        path: rel.clone(),
                        mode,
                        mtime_ns,
                    },
                    ehash,
                ));
            } else if ftype.is_file() {
                if resuming && self.building_file_exists(&rel)? {
                    stats.resumed_files += 1;
                    stats.cached_files += 1;
                    continue;
                }
                let stx = bcachefs::statx_path_with_cookie(entry.path(), is_bcachefs)
                    .with_context(|| format!("statx {}", entry.path().display()))?;
                let mut hashed_this_file = 0_u64;
                let (row, pieces_raw) = index_file_cold(
                    entry.path(),
                    &rel,
                    &stx,
                    piece_size,
                    ignore_perms,
                    backend,
                    &mut |delta| {
                        hashed_this_file = hashed_this_file.saturating_add(delta);
                    },
                )?;
                stats.hashed_files += 1;
                stats.hashed_bytes = stats.hashed_bytes.saturating_add(hashed_this_file);
                since_ckpt_bytes = since_ckpt_bytes.saturating_add(hashed_this_file);
                pending_files.push((row, pieces_raw));
                since_ckpt_files += 1;
            } else {
                stats.skipped_special += 1;
                continue;
            }

            let need_ckpt = since_ckpt_files >= COLD_SCAN_CHECKPOINT_FILES
                || since_ckpt_bytes >= COLD_SCAN_CHECKPOINT_BYTES
                || pending_dirs.len() >= 10_000;
            if need_ckpt {
                self.flush_building_batch(piece_size, &mut pending_dirs, &mut pending_files)?;
                stats.checkpoints += 1;
                since_ckpt_files = 0;
                since_ckpt_bytes = 0;
            }

            if last_log.elapsed().as_secs() >= 60 || (processed_entries % 50_000 == 0) {
                let elapsed = started.elapsed().as_secs_f64();
                let rate_mibs = if elapsed > 0.1 {
                    (stats.hashed_bytes as f64 / (1024.0 * 1024.0)) / elapsed
                } else {
                    0.0
                };
                eprintln!(
                    "[rustsync-snap] cold-scan {}: {} entries, {:.2} GiB hashed ({:.1} MiB/s), hashed={}, resumed={}, ckpts={}",
                    snapshot_id,
                    processed_entries,
                    stats.hashed_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
                    rate_mibs,
                    stats.hashed_files,
                    stats.resumed_files,
                    stats.checkpoints
                );
                if let Some(cb) = on_progress.as_deref_mut() {
                    cb(&ColdScanProgress {
                        processed_entries,
                        resumed_files: stats.resumed_files,
                        hashed_files: stats.hashed_files,
                        dir_count: dir_count_seen,
                        hashed_bytes: stats.hashed_bytes,
                        checkpoints: stats.checkpoints,
                        elapsed_secs: elapsed,
                        current_file: rel,
                    });
                }
                last_log = Instant::now();
            }
        }

        if !pending_dirs.is_empty() || !pending_files.is_empty() {
            self.flush_building_batch(piece_size, &mut pending_dirs, &mut pending_files)?;
            stats.checkpoints += 1;
        }

        // Atomically promote building_* -> current_* and compute all 4096 bucket hashes.
        let publish_ready_ms = crate::snapshot_node::now_unix_ms();
        let final_expires_at_ms =
            anchor_cold_start_expiry(true, created_at_ms, publish_ready_ms, ttl_secs);

        let tx = self.conn.transaction()?;
        tx.execute_batch(
            "DELETE FROM current_dirs;
             DELETE FROM current_files;
             INSERT INTO current_dirs SELECT * FROM building_dirs;
             INSERT INTO current_files SELECT * FROM building_files;
             DELETE FROM building_dirs;
             DELETE FROM building_files;",
        )?;

        let buckets = recompute_all_buckets_tx(&tx)?;
        stats.dirty_buckets = MERKLE_BUCKETS;
        let root_hash = compute_root_hash_from_buckets(piece_size, ignore_perms, &buckets);

        let dir_count: i64 =
            tx.query_row("SELECT COUNT(*) FROM current_dirs", [], |r| r.get(0))?;
        let (file_count, total_bytes): (i64, i64) = tx.query_row(
            "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM current_files",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;

        tx.execute(
            "INSERT OR REPLACE INTO snapshots
             (snapshot_id, seq, status, created_at_ms, expires_at_ms, ttl_secs, root_hash,
              piece_size, file_count, dir_count, total_bytes, subvol_id, local_path, ignore_perms)
             VALUES (?1, ?2, 'published', ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                snapshot_id,
                seq,
                created_at_ms,
                final_expires_at_ms,
                ttl_secs,
                root_hash,
                piece_size,
                file_count,
                dir_count,
                total_bytes,
                subvol_id,
                snap_root.to_string_lossy().as_ref(),
                i64::from(ignore_perms),
            ],
        )?;
        tx.commit()?;

        let summary = SnapshotSummary {
            snapshot_id: snapshot_id.to_owned(),
            created_at_ms,
            expires_at_ms: final_expires_at_ms,
            ttl_secs,
            root_hash,
            piece_size,
            file_count: file_count.max(0) as u64,
            dir_count: dir_count.max(0) as u64,
            total_bytes: total_bytes.max(0) as u64,
            subvol_id,
        };
        Ok((summary, stats))
    }

    /// Build an incremental snapshot on top of `prev` (`current_dirs`/`current_files`),
    /// using `BCHFS_IOC_SUBVOL_DIFF` + cross-boundary `mv` fallback + `EXTENT_DIFF`
    /// when on bcachefs, or bounded-RAM walk fallback on other backends.
    #[allow(clippy::too_many_arguments)]
    pub fn build_incremental_snapshot(
        &mut self,
        snap_root: &Path,
        subpath: Option<&Path>,
        snapshot_id: &str,
        seq: i64,
        created_at_ms: i64,
        expires_at_ms: i64,
        ttl_secs: f64,
        piece_size: u32,
        subvol_id: u32,
        prev: &StoredSnapshotRecord,
        selection: &SyncSelection,
        ignore_perms: bool,
        backend: &dyn SnapshotFsBackend,
    ) -> Result<(SnapshotSummary, ManifestBuildStats)> {
        let piece_size = validate_piece_size(piece_size)?;
        let index_root = resolve_index_root(snap_root, subpath);
        let is_bcachefs = backend.is_bcachefs();
        let mut stats = ManifestBuildStats::default();

        self.record_building(
            snapshot_id,
            seq,
            created_at_ms,
            expires_at_ms,
            ttl_secs,
            piece_size,
            subvol_id,
            snap_root,
            ignore_perms,
        )?;

        let mut fwd = InternalDeltaOps::default();
        let mut rev = InternalDeltaOps::default();
        let mut upserted_dirs: BTreeMap<String, (SnapshotDirEntry, [u8; 32])> = BTreeMap::new();
        let mut removed_dirs: BTreeSet<String> = BTreeSet::new();
        let mut upserted_files: BTreeMap<String, (SnapshotFileRow, Option<Vec<u8>>)> = BTreeMap::new();
        let mut removed_files: BTreeSet<String> = BTreeSet::new();

        let mut used_subvol_diff = false;
        if prev.summary.piece_size == piece_size
            && prev.summary.subvol_id > 0
            && backend.supports_bcachefs_subvol_diff(&index_root)
        {
            if let Ok(index_dir_file) = File::open(&index_root) {
                match bcachefs::subvol_diff(
                    &index_dir_file,
                    0,
                    prev.summary.subvol_id,
                    SUBVOL_DIFF_FLAG_INCLUDE_DELETED,
                ) {
                    Ok(diff) => {
                        stats.used_bcachefs_subvol_diff = true;
                        stats.subvol_diff_entries = diff.entries.len();
                        let mut mv_new_dirs: Vec<String> = Vec::new();

                        // Pass 1: process all DELETED entries first so same-path
                        // delete+recreate (e.g. file replaced by dir) is order-independent.
                        for entry in &diff.entries {
                            if (entry.change_mask & SUBVOL_DIFF_CHANGE_DELETED) == 0 {
                                continue;
                            }
                            let rel = normalize_rel_path(&entry.path);
                            if rel.is_empty() {
                                continue;
                            }
                            self.mark_removed_subtree(
                                &rel,
                                &mut fwd,
                                &mut rev,
                                &mut removed_dirs,
                                &mut removed_files,
                            )?;
                        }

                        // Pass 2: process all live created/modified/renamed entries.
                        for entry in &diff.entries {
                            if (entry.change_mask & SUBVOL_DIFF_CHANGE_DELETED) != 0 {
                                continue;
                            }
                            let rel = normalize_rel_path(&entry.path);
                            if rel.is_empty() {
                                continue;
                            }
                            if !selection.allows_path(&rel) {
                                self.mark_removed_subtree(
                                    &rel,
                                    &mut fwd,
                                    &mut rev,
                                    &mut removed_dirs,
                                    &mut removed_files,
                                )?;
                                continue;
                            }
                            let full = index_root.join(&rel);
                            let stx = match bcachefs::statx_path_with_cookie(&full, true) {
                                Ok(s) => s,
                                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                                    self.mark_removed_subtree(
                                        &rel,
                                        &mut fwd,
                                        &mut rev,
                                        &mut removed_dirs,
                                        &mut removed_files,
                                    )?;
                                    continue;
                                }
                                Err(err) => {
                                    return Err(err).with_context(|| {
                                        format!("statx changed entry {}", full.display())
                                    });
                                }
                            };
                            if stx.is_symlink() {
                                stats.skipped_symlinks += 1;
                                self.mark_removed_subtree(
                                    &rel,
                                    &mut fwd,
                                    &mut rev,
                                    &mut removed_dirs,
                                    &mut removed_files,
                                )?;
                                continue;
                            }
                            if stx.is_dir() {
                                // Remove any previous file at this path.
                                if let Some(old_f) = query_current_file(&self.conn, &rel)? {
                                    removed_files.insert(rel.clone());
                                    fwd.files.insert(rel.clone(), None);
                                    rev.files.insert(rel.clone(), Some(row_to_delta_file(&old_f)));
                                }
                                let old_d = query_current_dir(&self.conn, &rel)?;
                                let new_d = SnapshotDirEntry {
                                    path: rel.clone(),
                                    mode: stx.permissions(),
                                    mtime_ns: stx.mtime_ns_combined(),
                                };
                                if old_d.is_none() {
                                    // Newly appeared directory (could be moved in across `--subpath` boundary!).
                                    mv_new_dirs.push(rel.clone());
                                }
                                if old_d.as_ref() != Some(&new_d) {
                                    let ehash = compute_dir_entry_hash(&rel, new_d.mode, ignore_perms);
                                    removed_dirs.remove(&rel);
                                    fwd.dirs.insert(rel.clone(), Some(new_d.clone()));
                                    rev.dirs.insert(rel.clone(), old_d);
                                    upserted_dirs.insert(rel, (new_d, ehash));
                                }
                            } else if stx.is_file() {
                                if let Some(old_d) = query_current_dir(&self.conn, &rel)? {
                                    self.mark_removed_subtree(
                                        &rel,
                                        &mut fwd,
                                        &mut rev,
                                        &mut removed_dirs,
                                        &mut removed_files,
                                    )?;
                                    rev.dirs.insert(rel.clone(), Some(old_d));
                                }
                                self.process_changed_file_entry(
                                    &full,
                                    &rel,
                                    &stx,
                                    piece_size,
                                    prev.summary.subvol_id,
                                    ignore_perms,
                                    backend,
                                    &mut stats,
                                    &mut fwd,
                                    &mut rev,
                                    &mut upserted_files,
                                    &mut removed_files,
                                )?;
                            } else {
                                stats.skipped_special += 1;
                                self.mark_removed_subtree(
                                    &rel,
                                    &mut fwd,
                                    &mut rev,
                                    &mut removed_dirs,
                                    &mut removed_files,
                                )?;
                            }
                        }

                        // Cross-boundary `mv` fallback: walk newly appeared directories so
                        // files moved in from outside `--subpath` are never missed!
                        for new_dir_rel in mv_new_dirs {
                            if !selection.allows_traversal(&new_dir_rel, true) {
                                continue;
                            }
                            let dir_full = index_root.join(&new_dir_rel);
                            if !dir_full.is_dir() {
                                continue;
                            }
                            stats.cross_boundary_mv_dirs += 1;
                            let sub_walker = WalkDir::new(&dir_full)
                                .follow_links(false)
                                .same_file_system(true)
                                .into_iter();
                            for sub_entry in sub_walker.filter_entry(|e| {
                                if e.depth() == 0 {
                                    return true;
                                }
                                let Ok(r) = e.path().strip_prefix(&index_root) else {
                                    return false;
                                };
                                let rel_s = r.to_string_lossy().replace('\\', "/");
                                if e.file_type().is_dir() {
                                    selection.allows_traversal(&rel_s, true)
                                } else {
                                    selection.allows_path(&rel_s)
                                }
                            }) {
                                let sub_entry = match sub_entry {
                                    Ok(e) => e,
                                    Err(_) => continue,
                                };
                                if sub_entry.depth() == 0 {
                                    continue;
                                }
                                let sub_rel = sub_entry
                                    .path()
                                    .strip_prefix(&index_root)
                                    .unwrap()
                                    .to_string_lossy()
                                    .replace('\\', "/");
                                if sub_rel.is_empty() || !selection.allows_path(&sub_rel) {
                                    continue;
                                }
                                if sub_entry.file_type().is_symlink() {
                                    stats.skipped_symlinks += 1;
                                    continue;
                                }
                                if upserted_dirs.contains_key(&sub_rel)
                                    || upserted_files.contains_key(&sub_rel)
                                {
                                    continue;
                                }
                                let stx = match bcachefs::statx_path_with_cookie(sub_entry.path(), true) {
                                    Ok(s) => s,
                                    Err(_) => continue,
                                };
                                if stx.is_dir() {
                                    let old_d = query_current_dir(&self.conn, &sub_rel)?;
                                    let new_d = SnapshotDirEntry {
                                        path: sub_rel.clone(),
                                        mode: stx.permissions(),
                                        mtime_ns: stx.mtime_ns_combined(),
                                    };
                                    if old_d.as_ref() != Some(&new_d) {
                                        let ehash = compute_dir_entry_hash(&sub_rel, new_d.mode, ignore_perms);
                                        removed_dirs.remove(&sub_rel);
                                        fwd.dirs.insert(sub_rel.clone(), Some(new_d.clone()));
                                        rev.dirs.insert(sub_rel.clone(), old_d);
                                        upserted_dirs.insert(sub_rel, (new_d, ehash));
                                    }
                                } else if stx.is_file() {
                                    self.process_changed_file_entry(
                                        sub_entry.path(),
                                        &sub_rel,
                                        &stx,
                                        piece_size,
                                        prev.summary.subvol_id,
                                        ignore_perms,
                                        backend,
                                        &mut stats,
                                        &mut fwd,
                                        &mut rev,
                                        &mut upserted_files,
                                        &mut removed_files,
                                    )?;
                                } else {
                                    stats.skipped_special += 1;
                                }
                            }
                        }

                        used_subvol_diff = true;
                    }
                    Err(err) => {
                        eprintln!(
                            "[rustsync-snap] SUBVOL_DIFF fallback to RO snapshot walk: {err}"
                        );
                    }
                }
            }
        }

        if !used_subvol_diff {
            // Bounded-RAM fallback walk using SQLite temp tables to detect deletions.
            self.conn.execute_batch(
                "DROP TABLE IF EXISTS temp.seen_dirs;
                 DROP TABLE IF EXISTS temp.seen_files;
                 CREATE TEMP TABLE seen_dirs (path TEXT PRIMARY KEY) WITHOUT ROWID;
                 CREATE TEMP TABLE seen_files (path TEXT PRIMARY KEY) WITHOUT ROWID;",
            )?;

            let walker = WalkDir::new(&index_root)
                .follow_links(false)
                .same_file_system(true)
                .into_iter();
            let mut seen_dir_batch: Vec<String> = Vec::with_capacity(2048);
            let mut seen_file_batch: Vec<String> = Vec::with_capacity(2048);

            for entry in walker.filter_entry(|e| {
                if e.depth() == 0 {
                    return true;
                }
                let Ok(rel_os) = e.path().strip_prefix(&index_root) else {
                    return false;
                };
                let rel = rel_os.to_string_lossy().replace('\\', "/");
                if rel.is_empty() {
                    return true;
                }
                if e.file_type().is_dir() {
                    selection.allows_traversal(&rel, true)
                } else {
                    selection.allows_path(&rel)
                }
            }) {
                let entry = entry.with_context(|| format!("walk snapshot {}", index_root.display()))?;
                if entry.depth() == 0 {
                    continue;
                }
                let rel = entry
                    .path()
                    .strip_prefix(&index_root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                if rel.is_empty() || !selection.allows_path(&rel) {
                    continue;
                }
                if entry.file_type().is_symlink() {
                    stats.skipped_symlinks += 1;
                    continue;
                }
                let stx = bcachefs::statx_path_with_cookie(entry.path(), is_bcachefs)
                    .with_context(|| format!("statx {}", entry.path().display()))?;
                if stx.is_dir() {
                    seen_dir_batch.push(rel.clone());
                    let old_d = query_current_dir(&self.conn, &rel)?;
                    let new_d = SnapshotDirEntry {
                        path: rel.clone(),
                        mode: stx.permissions(),
                        mtime_ns: stx.mtime_ns_combined(),
                    };
                    if old_d.as_ref() != Some(&new_d) {
                        let ehash = compute_dir_entry_hash(&rel, new_d.mode, ignore_perms);
                        fwd.dirs.insert(rel.clone(), Some(new_d.clone()));
                        rev.dirs.insert(rel.clone(), old_d);
                        upserted_dirs.insert(rel, (new_d, ehash));
                    }
                } else if stx.is_file() {
                    seen_file_batch.push(rel.clone());
                    self.process_changed_file_entry(
                        entry.path(),
                        &rel,
                        &stx,
                        piece_size,
                        prev.summary.subvol_id,
                        ignore_perms,
                        backend,
                        &mut stats,
                        &mut fwd,
                        &mut rev,
                        &mut upserted_files,
                        &mut removed_files,
                    )?;
                } else {
                    stats.skipped_special += 1;
                }

                if seen_dir_batch.len() >= 4096 || seen_file_batch.len() >= 4096 {
                    self.flush_seen_batches(&mut seen_dir_batch, &mut seen_file_batch)?;
                }
            }
            if !seen_dir_batch.is_empty() || !seen_file_batch.is_empty() {
                self.flush_seen_batches(&mut seen_dir_batch, &mut seen_file_batch)?;
            }

            // Detect deleted dirs & files via SQLite anti-join against temp.seen_*.
            {
                let mut stmt = self.conn.prepare(
                    "SELECT cd.path, cd.mode, cd.mtime_ns
                     FROM current_dirs cd
                     LEFT JOIN temp.seen_dirs sd ON sd.path = cd.path
                     WHERE sd.path IS NULL",
                )?;
                let rows = stmt.query_map([], |r| {
                    Ok(SnapshotDirEntry {
                        path: r.get(0)?,
                        mode: r.get::<_, i64>(1)? as u32,
                        mtime_ns: r.get(2)?,
                    })
                })?;
                for r in rows {
                    let old_d = r?;
                    removed_dirs.insert(old_d.path.clone());
                    fwd.dirs.insert(old_d.path.clone(), None);
                    rev.dirs.insert(old_d.path.clone(), Some(old_d));
                }
            }
            {
                let mut stmt = self.conn.prepare(
                    "SELECT cf.path, cf.size, cf.mode, cf.mtime_ns, cf.sha256
                     FROM current_files cf
                     LEFT JOIN temp.seen_files sf ON sf.path = cf.path
                     WHERE sf.path IS NULL",
                )?;
                let rows = stmt.query_map([], |r| {
                    let sha_blob: Vec<u8> = r.get(4)?;
                    let mut sha256 = [0_u8; 32];
                    if sha_blob.len() == 32 {
                        sha256.copy_from_slice(&sha_blob);
                    }
                    Ok(InternalDeltaFile {
                        path: r.get(0)?,
                        size: r.get::<_, i64>(1)?.max(0) as u64,
                        mode: r.get::<_, i64>(2)? as u32,
                        mtime_ns: r.get(3)?,
                        sha256,
                    })
                })?;
                for r in rows {
                    let old_f = r?;
                    removed_files.insert(old_f.path.clone());
                    fwd.files.insert(old_f.path.clone(), None);
                    rev.files.insert(old_f.path.clone(), Some(old_f));
                }
            }
            let _ = self.conn.execute_batch(
                "DROP TABLE IF EXISTS temp.seen_dirs; DROP TABLE IF EXISTS temp.seen_files;",
            );
        }

        // Apply incremental changes to current_* & dirty buckets in ONE atomic SQLite transaction!
        let fwd_zstd = fwd.encode_zstd()?;
        let rev_zstd = rev.encode_zstd()?;
        let mut blob_refs = fwd.referenced_sha256s();
        blob_refs.extend(rev.referenced_sha256s());

        let mut dirty_buckets: BTreeSet<u16> = BTreeSet::new();
        for p in &removed_dirs {
            dirty_buckets.insert(path_bucket(p));
        }
        for p in upserted_dirs.keys() {
            dirty_buckets.insert(path_bucket(p));
        }
        for p in &removed_files {
            dirty_buckets.insert(path_bucket(p));
        }
        for p in upserted_files.keys() {
            dirty_buckets.insert(path_bucket(p));
        }
        stats.dirty_buckets = dirty_buckets.len();

        let mut delta_dir_count: i64 = 0;
        let mut delta_file_count: i64 = 0;
        let mut delta_total_bytes: i128 = 0;

        let tx = self.conn.transaction()?;
        for p in &removed_dirs {
            let deleted = tx.execute("DELETE FROM current_dirs WHERE path = ?1", params![p])?;
            delta_dir_count -= deleted as i64;
        }
        for (p, (d, ehash)) in &upserted_dirs {
            let existed: bool = tx
                .query_row("SELECT 1 FROM current_dirs WHERE path = ?1", params![p], |_| Ok(()))
                .optional()?
                .is_some();
            if !existed {
                delta_dir_count += 1;
            }
            tx.execute(
                "INSERT OR REPLACE INTO current_dirs (path, bucket, mode, mtime_ns, entry_hash)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![p, i64::from(path_bucket(p)), i64::from(d.mode), d.mtime_ns, ehash.as_slice()],
            )?;
        }
        for p in &removed_files {
            if let Some(old_size) = tx
                .query_row("SELECT size FROM current_files WHERE path = ?1", params![p], |r| {
                    r.get::<_, i64>(0)
                })
                .optional()?
            {
                tx.execute("DELETE FROM current_files WHERE path = ?1", params![p])?;
                delta_file_count -= 1;
                delta_total_bytes -= i128::from(old_size.max(0));
            }
        }
        for (p, (row, pieces_opt)) in &upserted_files {
            if let Some(pieces_raw) = pieces_opt {
                tx.execute(
                    "INSERT OR IGNORE INTO content_blobs (sha256, piece_size, piece_hashes)
                     VALUES (?1, ?2, ?3)",
                    params![row.sha256.as_slice(), piece_size, pieces_raw.as_slice()],
                )?;
            }
            if let Some(old_size) = tx
                .query_row("SELECT size FROM current_files WHERE path = ?1", params![p], |r| {
                    r.get::<_, i64>(0)
                })
                .optional()?
            {
                delta_total_bytes += i128::from(row.size) - i128::from(old_size.max(0));
            } else {
                delta_file_count += 1;
                delta_total_bytes += i128::from(row.size);
            }
            tx.execute(
                "INSERT OR REPLACE INTO current_files
                 (path, bucket, size, mode, mtime_ns, sha256, inode, change_cookie,
                  bversion_hi, bversion_lo, entry_hash)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    row.path,
                    i64::from(path_bucket(&row.path)),
                    row.size as i64,
                    i64::from(row.mode),
                    row.mtime_ns,
                    row.sha256.as_slice(),
                    row.inode as i64,
                    row.change_cookie as i64,
                    i64::from(row.bversion_hi),
                    row.bversion_lo as i64,
                    row.entry_hash.as_slice(),
                ],
            )?;
        }

        // Recompute ONLY dirty buckets (< 5 ms for typical 60s incremental snapshot!).
        for &b in &dirty_buckets {
            recompute_single_bucket_tx(&tx, b)?;
        }
        let buckets = load_all_buckets_tx(&tx)?;
        let root_hash = compute_root_hash_from_buckets(piece_size, ignore_perms, &buckets);

        let file_count = (prev.summary.file_count as i64 + delta_file_count).max(0) as u64;
        let dir_count = (prev.summary.dir_count as i64 + delta_dir_count).max(0) as u64;
        let total_bytes = (i128::from(prev.summary.total_bytes) + delta_total_bytes).max(0) as u64;

        tx.execute(
            "INSERT OR REPLACE INTO snapshot_deltas
             (snapshot_id, seq, prev_snapshot_id, fwd_delta_zstd, rev_delta_zstd)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                snapshot_id,
                seq,
                prev.summary.snapshot_id,
                fwd_zstd,
                rev_zstd,
            ],
        )?;
        for sha in &blob_refs {
            tx.execute(
                "INSERT OR IGNORE INTO delta_blob_refs (snapshot_id, sha256, piece_size)
                 VALUES (?1, ?2, ?3)",
                params![snapshot_id, sha.as_slice(), piece_size],
            )?;
        }
        tx.execute(
            "INSERT OR REPLACE INTO snapshots
             (snapshot_id, seq, status, created_at_ms, expires_at_ms, ttl_secs, root_hash,
              piece_size, file_count, dir_count, total_bytes, subvol_id, local_path, ignore_perms)
             VALUES (?1, ?2, 'published', ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                snapshot_id,
                seq,
                created_at_ms,
                expires_at_ms,
                ttl_secs,
                root_hash,
                piece_size,
                file_count as i64,
                dir_count as i64,
                total_bytes as i64,
                subvol_id,
                snap_root.to_string_lossy().as_ref(),
                i64::from(ignore_perms),
            ],
        )?;
        tx.commit()?;

        Ok((
            SnapshotSummary {
                snapshot_id: snapshot_id.to_owned(),
                created_at_ms,
                expires_at_ms,
                ttl_secs,
                root_hash,
                piece_size,
                file_count,
                dir_count,
                total_bytes,
                subvol_id,
            },
            stats,
        ))
    }

    // ------------------------------------------------------------------------
    // Publisher Streaming Manifest / Delta Outbound (Chunked Binary ~4 MiB)
    // ------------------------------------------------------------------------

    /// Stream either a compact binary delta (`base_id -> target_id`) or a full
    /// manifest for `target_id` in ~4 MiB zstd-compressed chunks via `emit_chunk`,
    /// without ever loading all 2.96M entries into RAM.
    pub fn stream_manifest_or_delta<F>(
        &self,
        target_id: &str,
        base_id: Option<&str>,
        mut emit: F,
    ) -> Result<u32>
    where
        F: FnMut(ManifestStreamEvent) -> Result<()>,
    {
        let _read_tx = self
            .conn
            .unchecked_transaction()
            .context("begin MVCC read transaction for manifest stream")?;
        let target = self
            .get_record(target_id)?
            .filter(|r| r.status == "published")
            .with_context(|| format!("published snapshot '{target_id}' not found"))?;
        let piece_size = target.summary.piece_size;

        // Check if we can compose a contiguous forward delta chain from `base_id` to `target_id`.
        if let Some(bid) = base_id {
            if let Some(base_rec) = self.get_record(bid)? {
                if base_rec.seq < target.seq && base_rec.summary.piece_size == piece_size {
                    if let Some(composed) = self.try_compose_forward_delta(bid, target_id, base_rec.seq, target.seq)? {
                        let header = ManifestStreamHeader {
                            snapshot_id: target.summary.snapshot_id.clone(),
                            base_snapshot_id: Some(bid.to_owned()),
                            is_delta: true,
                            created_at_ms: target.summary.created_at_ms,
                            expires_at_ms: target.summary.expires_at_ms,
                            ttl_secs: target.summary.ttl_secs,
                            piece_size,
                            ignore_perms: target.ignore_perms,
                            root_hash: target.summary.root_hash.clone(),
                            file_count: target.summary.file_count,
                            dir_count: target.summary.dir_count,
                            total_bytes: target.summary.total_bytes,
                        };
                        emit(ManifestStreamEvent::Header(header))?;
                        return self.emit_composed_delta_chunks(piece_size, &composed, &mut |seq, z| {
                            emit(ManifestStreamEvent::Chunk(seq, z))
                        });
                    }
                }
            }
        }

        // Full manifest stream: stream `current_dirs`/`current_files` with optional
        // reverse-delta overlay if `target` is older than the latest published snapshot.
        let latest = self
            .get_latest_by_status("published")?
            .context("no latest published snapshot in store")?;

        let overlay = if target.seq < latest.seq {
            Some(self.compose_reverse_overlay(target.seq, latest.seq)?)
        } else {
            None
        };

        let header = ManifestStreamHeader {
            snapshot_id: target.summary.snapshot_id.clone(),
            base_snapshot_id: None,
            is_delta: false,
            created_at_ms: target.summary.created_at_ms,
            expires_at_ms: target.summary.expires_at_ms,
            ttl_secs: target.summary.ttl_secs,
            piece_size,
            ignore_perms: target.ignore_perms,
            root_hash: target.summary.root_hash.clone(),
            file_count: target.summary.file_count,
            dir_count: target.summary.dir_count,
            total_bytes: target.summary.total_bytes,
        };
        emit(ManifestStreamEvent::Header(header))?;

        let mut chunk_seq = 0_u32;
        let mut raw_buf = Vec::with_capacity(TARGET_MANIFEST_CHUNK_RAW_BYTES + 65_536);
        let mut flush_raw = |buf: &[u8]| -> Result<()> {
            if buf.is_empty() {
                return Ok(());
            }
            let zstd_data = zstd::bulk::compress(buf, 3).context("zstd compress manifest chunk")?;
            emit(ManifestStreamEvent::Chunk(chunk_seq, zstd_data))?;
            chunk_seq += 1;
            Ok(())
        };

        // 1. Stream directories paginated by PRIMARY KEY cursor (bounded RAM).
        let mut emitted_overlay_dirs: HashSet<String> = HashSet::new();
        let mut cursor = String::new();
        loop {
            let batch = self.fetch_current_dirs_page(&cursor, 4000)?;
            if batch.is_empty() {
                break;
            }
            cursor = batch.last().unwrap().path.clone();
            for d in batch {
                if let Some(ov) = overlay.as_ref() {
                    if let Some(replacement) = ov.dirs.get(&d.path) {
                        emitted_overlay_dirs.insert(d.path.clone());
                        if let Some(rd) = replacement {
                            encode_binary_record(
                                &mut raw_buf,
                                &BinaryManifestRecord::AddOrModDir {
                                    path: rd.path.clone(),
                                    mode: rd.mode,
                                    mtime_ns: rd.mtime_ns,
                                },
                            );
                        }
                        if raw_buf.len() >= TARGET_MANIFEST_CHUNK_RAW_BYTES {
                            flush_raw(&raw_buf)?;
                            raw_buf.clear();
                        }
                        continue;
                    }
                }
                encode_binary_record(
                    &mut raw_buf,
                    &BinaryManifestRecord::AddOrModDir {
                        path: d.path,
                        mode: d.mode,
                        mtime_ns: d.mtime_ns,
                    },
                );
                if raw_buf.len() >= TARGET_MANIFEST_CHUNK_RAW_BYTES {
                    flush_raw(&raw_buf)?;
                    raw_buf.clear();
                }
            }
        }
        if let Some(ov) = overlay.as_ref() {
            for (path, opt) in &ov.dirs {
                if !emitted_overlay_dirs.contains(path) {
                    if let Some(rd) = opt {
                        encode_binary_record(
                            &mut raw_buf,
                            &BinaryManifestRecord::AddOrModDir {
                                path: rd.path.clone(),
                                mode: rd.mode,
                                mtime_ns: rd.mtime_ns,
                            },
                        );
                        if raw_buf.len() >= TARGET_MANIFEST_CHUNK_RAW_BYTES {
                            flush_raw(&raw_buf)?;
                            raw_buf.clear();
                        }
                    }
                }
            }
        }

        // 2. Stream files paginated by PRIMARY KEY cursor (bounded RAM).
        let mut emitted_overlay_files: HashSet<String> = HashSet::new();
        let mut fcursor = String::new();
        loop {
            let batch = self.fetch_current_files_page(&fcursor, piece_size, 1000)?;
            if batch.is_empty() {
                break;
            }
            fcursor = batch.last().unwrap().0.clone();
            for (path, size, mode, mtime_ns, sha256, pieces_raw) in batch {
                if let Some(ov) = overlay.as_ref() {
                    if let Some(replacement) = ov.files.get(&path) {
                        emitted_overlay_files.insert(path.clone());
                        if let Some(rf) = replacement {
                            let ph = self
                                .get_content_pieces(&rf.sha256, piece_size)?
                                .with_context(|| {
                                    format!("missing content_blob for overlay file '{}'", rf.path)
                                })?;
                            push_file_into_chunks(
                                &mut raw_buf,
                                TARGET_MANIFEST_CHUNK_RAW_BYTES,
                                &rf.path,
                                rf.size,
                                rf.mode,
                                rf.mtime_ns,
                                rf.sha256,
                                &ph,
                                &mut flush_raw,
                            )?;
                        }
                        continue;
                    }
                }
                push_file_into_chunks(
                    &mut raw_buf,
                    TARGET_MANIFEST_CHUNK_RAW_BYTES,
                    &path,
                    size,
                    mode,
                    mtime_ns,
                    sha256,
                    &pieces_raw,
                    &mut flush_raw,
                )?;
            }
        }
        if let Some(ov) = overlay.as_ref() {
            for (path, opt) in &ov.files {
                if !emitted_overlay_files.contains(path) {
                    if let Some(rf) = opt {
                        let ph = self
                            .get_content_pieces(&rf.sha256, piece_size)?
                            .with_context(|| {
                                format!("missing content_blob for restored file '{}'", rf.path)
                            })?;
                        push_file_into_chunks(
                            &mut raw_buf,
                            TARGET_MANIFEST_CHUNK_RAW_BYTES,
                            &rf.path,
                            rf.size,
                            rf.mode,
                            rf.mtime_ns,
                            rf.sha256,
                            &ph,
                            &mut flush_raw,
                        )?;
                    }
                }
            }
        }

        if !raw_buf.is_empty() {
            flush_raw(&raw_buf)?;
            raw_buf.clear();
        }
        Ok(chunk_seq)
    }

    // ------------------------------------------------------------------------
    // Subscriber Streaming Receive, Resumable Staging, and O(Δ) Commit
    // ------------------------------------------------------------------------

    pub fn begin_pending_receive(&mut self, meta: &PendingManifestMeta) -> Result<()> {
        let tx = self.conn.transaction()?;
        tx.execute_batch("DELETE FROM pending_dirs; DELETE FROM pending_files;")?;
        set_meta_tx(&tx, "staging_snapshot_id", &meta.snapshot_id)?;
        set_meta_tx(
            &tx,
            "staging_base_id",
            meta.base_snapshot_id.as_deref().unwrap_or(""),
        )?;
        set_meta_tx(&tx, "staging_is_delta", if meta.is_delta { "1" } else { "0" })?;
        set_meta_tx(&tx, "staging_created_at_ms", &meta.created_at_ms.to_string())?;
        set_meta_tx(&tx, "staging_expires_at_ms", &meta.expires_at_ms.to_string())?;
        set_meta_tx(&tx, "staging_ttl_secs", &meta.ttl_secs.to_string())?;
        set_meta_tx(&tx, "staging_piece_size", &meta.piece_size.to_string())?;
        set_meta_tx(
            &tx,
            "staging_ignore_perms",
            if meta.ignore_perms { "1" } else { "0" },
        )?;
        set_meta_tx(&tx, "staging_root_hash", &meta.root_hash)?;
        set_meta_tx(&tx, "staging_file_count", &meta.file_count.to_string())?;
        set_meta_tx(&tx, "staging_dir_count", &meta.dir_count.to_string())?;
        set_meta_tx(&tx, "staging_total_bytes", &meta.total_bytes.to_string())?;
        set_meta_tx(&tx, "staging_manifest_complete", "0")?;
        tx.commit()?;
        Ok(())
    }

    pub fn ingest_pending_chunk(
        &mut self,
        zstd_chunk: &[u8],
        piece_size: u32,
        partial: &mut Option<PartialGiantFile>,
    ) -> Result<usize> {
        let raw = zstd_decompress_bounded(zstd_chunk, MAX_MANIFEST_CHUNK_DECOMP_BYTES)?;
        let records = decode_binary_records(&raw)?;
        let count = records.len();
        let tx = self.conn.transaction()?;
        for rec in records {
            match rec {
                BinaryManifestRecord::AddOrModDir {
                    path,
                    mode,
                    mtime_ns,
                } => {
                    tx.execute(
                        "INSERT OR REPLACE INTO pending_dirs (path, op, mode, mtime_ns)
                         VALUES (?1, 1, ?2, ?3)",
                        params![path, i64::from(mode), mtime_ns],
                    )?;
                }
                BinaryManifestRecord::RemoveDir { path } => {
                    tx.execute(
                        "INSERT OR REPLACE INTO pending_dirs (path, op, mode, mtime_ns)
                         VALUES (?1, 2, 0, 0)",
                        params![path],
                    )?;
                }
                BinaryManifestRecord::RemoveFile { path } => {
                    tx.execute(
                        "INSERT OR REPLACE INTO pending_files (path, op, size, mode, mtime_ns, sha256, done)
                         VALUES (?1, 2, 0, 0, 0, NULL, 1)",
                        params![path],
                    )?;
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
                    if partial.is_some() {
                        bail!("received new file '{path}' while previous giant file pieces incomplete");
                    }
                    let got_pieces = (piece_hashes.len() / 20) as u32;
                    if got_pieces == total_pieces {
                        tx.execute(
                            "INSERT OR IGNORE INTO content_blobs (sha256, piece_size, piece_hashes)
                             VALUES (?1, ?2, ?3)",
                            params![sha256.as_slice(), piece_size, piece_hashes.as_slice()],
                        )?;
                        tx.execute(
                            "INSERT OR REPLACE INTO pending_files
                             (path, op, size, mode, mtime_ns, sha256, done)
                             VALUES (?1, 1, ?2, ?3, ?4, ?5, 0)",
                            params![path, size as i64, i64::from(mode), mtime_ns, sha256.as_slice()],
                        )?;
                    } else if got_pieces < total_pieces {
                        let mut full_ph = Vec::with_capacity((total_pieces as usize) * 20);
                        full_ph.extend_from_slice(&piece_hashes);
                        *partial = Some(PartialGiantFile {
                            path,
                            size,
                            mode,
                            mtime_ns,
                            sha256,
                            total_pieces,
                            piece_hashes: full_ph,
                        });
                    } else {
                        bail!("received more pieces ({got_pieces}) than total ({total_pieces}) for '{path}'");
                    }
                }
                BinaryManifestRecord::FilePiecesCont {
                    path,
                    offset_piece,
                    piece_hashes,
                } => {
                    let Some(pf) = partial.as_mut() else {
                        bail!("unexpected FilePiecesCont for '{path}' with no active partial file");
                    };
                    if pf.path != path {
                        bail!("FilePiecesCont path mismatch: expected '{}', got '{path}'", pf.path);
                    }
                    let expected_off = (pf.piece_hashes.len() / 20) as u32;
                    if offset_piece != expected_off {
                        bail!(
                            "FilePiecesCont offset mismatch for '{path}': expected {expected_off}, got {offset_piece}"
                        );
                    }
                    pf.piece_hashes.extend_from_slice(&piece_hashes);
                    let got = (pf.piece_hashes.len() / 20) as u32;
                    if got == pf.total_pieces {
                        let done_pf = partial.take().unwrap();
                        tx.execute(
                            "INSERT OR IGNORE INTO content_blobs (sha256, piece_size, piece_hashes)
                             VALUES (?1, ?2, ?3)",
                            params![
                                done_pf.sha256.as_slice(),
                                piece_size,
                                done_pf.piece_hashes.as_slice()
                            ],
                        )?;
                        tx.execute(
                            "INSERT OR REPLACE INTO pending_files
                             (path, op, size, mode, mtime_ns, sha256, done)
                             VALUES (?1, 1, ?2, ?3, ?4, ?5, 0)",
                            params![
                                done_pf.path,
                                done_pf.size as i64,
                                i64::from(done_pf.mode),
                                done_pf.mtime_ns,
                                done_pf.sha256.as_slice(),
                            ],
                        )?;
                    } else if got > pf.total_pieces {
                        bail!("FilePiecesCont overflow for '{path}'");
                    }
                }
            }
        }
        tx.commit()?;
        Ok(count)
    }

    pub fn finish_pending_receive(&self) -> Result<()> {
        self.set_meta("staging_manifest_complete", "1")
    }

    pub fn load_resumable_staging(&self) -> Result<Option<PendingManifestMeta>> {
        if self.get_meta("staging_manifest_complete")?.as_deref() != Some("1") {
            return Ok(None);
        }
        let Some(snapshot_id) = self.get_meta("staging_snapshot_id")? else {
            return Ok(None);
        };
        if snapshot_id.is_empty() {
            return Ok(None);
        }
        let base_snapshot_id = self
            .get_meta("staging_base_id")?
            .filter(|s| !s.is_empty());
        let is_delta = self.get_meta("staging_is_delta")?.as_deref() == Some("1");
        let created_at_ms = self
            .get_meta("staging_created_at_ms")?
            .unwrap_or_default()
            .parse::<i64>()
            .unwrap_or(0);
        let expires_at_ms = self
            .get_meta("staging_expires_at_ms")?
            .unwrap_or_default()
            .parse::<i64>()
            .unwrap_or(0);
        let ttl_secs = self
            .get_meta("staging_ttl_secs")?
            .unwrap_or_default()
            .parse::<f64>()
            .unwrap_or(0.0);
        let piece_size = self
            .get_meta("staging_piece_size")?
            .unwrap_or_default()
            .parse::<u32>()
            .unwrap_or(DEFAULT_SNAPSHOT_PIECE_SIZE);
        let ignore_perms = self.get_meta("staging_ignore_perms")?.as_deref() == Some("1");
        let root_hash = self.get_meta("staging_root_hash")?.unwrap_or_default();
        let file_count = self
            .get_meta("staging_file_count")?
            .unwrap_or_default()
            .parse::<u64>()
            .unwrap_or(0);
        let dir_count = self
            .get_meta("staging_dir_count")?
            .unwrap_or_default()
            .parse::<u64>()
            .unwrap_or(0);
        let total_bytes = self
            .get_meta("staging_total_bytes")?
            .unwrap_or_default()
            .parse::<u64>()
            .unwrap_or(0);
        Ok(Some(PendingManifestMeta {
            snapshot_id,
            base_snapshot_id,
            is_delta,
            created_at_ms,
            expires_at_ms,
            ttl_secs,
            piece_size,
            ignore_perms,
            root_hash,
            file_count,
            dir_count,
            total_bytes,
        }))
    }

    pub fn clear_pending_staging(&mut self) -> Result<()> {
        let tx = self.conn.transaction()?;
        tx.execute_batch(
            "DELETE FROM pending_dirs;
             DELETE FROM pending_files;
             DELETE FROM kv_meta WHERE key LIKE 'staging_%';",
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn pending_todo_stats(&self) -> Result<(u64, u64, u64)> {
        let (todo_files, todo_bytes): (i64, i64) = self.conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM pending_files WHERE op = 1 AND done = 0",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let done_files: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM pending_files WHERE op = 1 AND done = 1",
            [],
            |r| r.get(0),
        )?;
        Ok((
            todo_files.max(0) as u64,
            todo_bytes.max(0) as u64,
            done_files.max(0) as u64,
        ))
    }

    pub fn fetch_pending_removed_files_page(
        &self,
        after_path: &str,
        limit: usize,
    ) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare(
            "SELECT path FROM pending_files WHERE op = 2 AND path > ?1 ORDER BY path LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![after_path, limit as i64], |r| r.get(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn fetch_pending_removed_dirs(&self) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare(
            "SELECT path FROM pending_dirs WHERE op = 2 ORDER BY LENGTH(path) DESC, path DESC",
        )?;
        let rows = stmt.query_map([], |r| r.get(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn fetch_pending_added_dirs_page(
        &self,
        after_path: &str,
        limit: usize,
    ) -> Result<Vec<SnapshotDirEntry>> {
        let mut stmt = self.conn.prepare(
            "SELECT path, mode, mtime_ns FROM pending_dirs
             WHERE op = 1 AND path > ?1 ORDER BY path LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![after_path, limit as i64], |r| {
            Ok(SnapshotDirEntry {
                path: r.get(0)?,
                mode: r.get::<_, i64>(1)? as u32,
                mtime_ns: r.get(2)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn fetch_pending_added_dirs_bottom_up_page(
        &self,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<SnapshotDirEntry>> {
        let mut stmt = self.conn.prepare(
            "SELECT path, mode, mtime_ns FROM pending_dirs
             WHERE op = 1 ORDER BY LENGTH(path) DESC, path DESC LIMIT ?1 OFFSET ?2",
        )?;
        let rows = stmt.query_map(params![limit as i64, offset as i64], |r| {
            Ok(SnapshotDirEntry {
                path: r.get(0)?,
                mode: r.get::<_, i64>(1)? as u32,
                mtime_ns: r.get(2)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn fetch_pending_todo_files_page(
        &self,
        after_path: &str,
        limit: usize,
    ) -> Result<Vec<PendingFileRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT path, size, mode, mtime_ns, sha256 FROM pending_files
             WHERE op = 1 AND done = 0 AND path > ?1 ORDER BY path LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![after_path, limit as i64], |r| {
            let sha_blob: Vec<u8> = r.get(4)?;
            let mut sha256 = [0_u8; 32];
            if sha_blob.len() == 32 {
                sha256.copy_from_slice(&sha_blob);
            }
            Ok(PendingFileRow {
                path: r.get(0)?,
                size: r.get::<_, i64>(1)?.max(0) as u64,
                mode: r.get::<_, i64>(2)? as u32,
                mtime_ns: r.get(3)?,
                sha256,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn mark_pending_files_done(&mut self, paths: &[String]) -> Result<()> {
        if paths.is_empty() {
            return Ok(());
        }
        let tx = self.conn.transaction()?;
        {
            let mut stmt =
                tx.prepare_cached("UPDATE pending_files SET done = 1 WHERE path = ?1")?;
            for p in paths {
                stmt.execute(params![p])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Apply all `pending_dirs`/`pending_files` into subscriber's `current_dirs`/`current_files`,
    /// recompute affected 4096 Merkle buckets, strictly verify `root_hash == meta.root_hash`,
    /// record `snapshots (status='sealed')`, and clear pending staging state atomically.
    pub fn commit_subscriber_pending(
        &mut self,
        meta: &PendingManifestMeta,
        subvol_id: u32,
        final_snap_path: &Path,
    ) -> Result<SnapshotSummary> {
        let seq = self.next_seq()?;
        let tx = self.conn.transaction()?;

        let mut dirty_buckets: BTreeSet<u16> = BTreeSet::new();
        if !meta.is_delta {
            tx.execute_batch("DELETE FROM current_dirs; DELETE FROM current_files;")?;
        }

        // Apply pending_dirs in bounded pages.
        if meta.is_delta {
            let mut cursor = String::new();
            loop {
                let batch: Vec<String> = {
                    let mut stmt = tx.prepare_cached(
                        "SELECT path FROM pending_dirs WHERE op = 2 AND path > ?1 ORDER BY path LIMIT 4000",
                    )?;
                    let rows = stmt.query_map(params![cursor], |r| r.get(0))?;
                    let mut v = Vec::new();
                    for r in rows {
                        v.push(r?);
                    }
                    v
                };
                if batch.is_empty() {
                    break;
                }
                cursor = batch.last().unwrap().clone();
                let mut del = tx.prepare_cached("DELETE FROM current_dirs WHERE path = ?1")?;
                for p in batch {
                    dirty_buckets.insert(path_bucket(&p));
                    del.execute(params![p])?;
                }
            }
        }
        {
            let mut cursor = String::new();
            loop {
                let batch: Vec<(String, u32, i64)> = {
                    let mut stmt = tx.prepare_cached(
                        "SELECT path, mode, mtime_ns FROM pending_dirs
                         WHERE op = 1 AND path > ?1 ORDER BY path LIMIT 4000",
                    )?;
                    let rows = stmt.query_map(params![cursor], |r| {
                        Ok((r.get(0)?, r.get::<_, i64>(1)? as u32, r.get(2)?))
                    })?;
                    let mut v = Vec::new();
                    for r in rows {
                        v.push(r?);
                    }
                    v
                };
                if batch.is_empty() {
                    break;
                }
                cursor = batch.last().unwrap().0.clone();
                let mut ins = tx.prepare_cached(
                    "INSERT OR REPLACE INTO current_dirs (path, bucket, mode, mtime_ns, entry_hash)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                )?;
                for (p, mode, mtime_ns) in batch {
                    let b = path_bucket(&p);
                    if meta.is_delta {
                        dirty_buckets.insert(b);
                    }
                    let eh = compute_dir_entry_hash(&p, mode, meta.ignore_perms);
                    ins.execute(params![p, i64::from(b), i64::from(mode), mtime_ns, eh.as_slice()])?;
                }
            }
        }

        // Apply pending_files in bounded pages.
        if meta.is_delta {
            let mut cursor = String::new();
            loop {
                let batch: Vec<String> = {
                    let mut stmt = tx.prepare_cached(
                        "SELECT path FROM pending_files WHERE op = 2 AND path > ?1 ORDER BY path LIMIT 4000",
                    )?;
                    let rows = stmt.query_map(params![cursor], |r| r.get(0))?;
                    let mut v = Vec::new();
                    for r in rows {
                        v.push(r?);
                    }
                    v
                };
                if batch.is_empty() {
                    break;
                }
                cursor = batch.last().unwrap().clone();
                let mut del = tx.prepare_cached("DELETE FROM current_files WHERE path = ?1")?;
                for p in batch {
                    dirty_buckets.insert(path_bucket(&p));
                    del.execute(params![p])?;
                }
            }
        }
        {
            let mut cursor = String::new();
            loop {
                let batch: Vec<(String, u64, u32, i64, [u8; 32], Vec<u8>)> = {
                    let mut stmt = tx.prepare_cached(
                        "SELECT pf.path, pf.size, pf.mode, pf.mtime_ns, pf.sha256, cb.piece_hashes
                         FROM pending_files pf
                         JOIN content_blobs cb
                           ON cb.sha256 = pf.sha256 AND cb.piece_size = ?2
                         WHERE pf.op = 1 AND pf.path > ?1
                         ORDER BY pf.path LIMIT 1000",
                    )?;
                    let rows = stmt.query_map(params![cursor, meta.piece_size], |r| {
                        let sha_b: Vec<u8> = r.get(4)?;
                        let mut sha = [0_u8; 32];
                        if sha_b.len() == 32 {
                            sha.copy_from_slice(&sha_b);
                        }
                        Ok((
                            r.get(0)?,
                            r.get::<_, i64>(1)?.max(0) as u64,
                            r.get::<_, i64>(2)? as u32,
                            r.get(3)?,
                            sha,
                            r.get::<_, Vec<u8>>(5)?,
                        ))
                    })?;
                    let mut v = Vec::new();
                    for r in rows {
                        v.push(r?);
                    }
                    v
                };
                if batch.is_empty() {
                    break;
                }
                cursor = batch.last().unwrap().0.clone();
                let mut ins = tx.prepare_cached(
                    "INSERT OR REPLACE INTO current_files
                     (path, bucket, size, mode, mtime_ns, sha256, inode, change_cookie,
                      bversion_hi, bversion_lo, entry_hash)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 0, 0, 0, ?7)",
                )?;
                for (p, size, mode, mtime_ns, sha, ph_raw) in batch {
                    let b = path_bucket(&p);
                    if meta.is_delta {
                        dirty_buckets.insert(b);
                    }
                    let eh = compute_file_entry_hash(&p, size, mode, &sha, &ph_raw, meta.ignore_perms);
                    ins.execute(params![
                        p,
                        i64::from(b),
                        size as i64,
                        i64::from(mode),
                        mtime_ns,
                        sha.as_slice(),
                        eh.as_slice(),
                    ])?;
                }
            }
        }

        let buckets = if meta.is_delta {
            for &b in &dirty_buckets {
                recompute_single_bucket_tx(&tx, b)?;
            }
            load_all_buckets_tx(&tx)?
        } else {
            recompute_all_buckets_tx(&tx)?
        };
        let computed_root = compute_root_hash_from_buckets(meta.piece_size, meta.ignore_perms, &buckets);
        if computed_root != meta.root_hash {
            bail!(
                "subscriber Merkle root_hash mismatch for {}: expected {}, computed {}",
                meta.snapshot_id,
                meta.root_hash,
                computed_root
            );
        }

        tx.execute(
            "INSERT OR REPLACE INTO snapshots
             (snapshot_id, seq, status, created_at_ms, expires_at_ms, ttl_secs, root_hash,
              piece_size, file_count, dir_count, total_bytes, subvol_id, local_path, ignore_perms)
             VALUES (?1, ?2, 'sealed', ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                meta.snapshot_id,
                seq,
                meta.created_at_ms,
                meta.expires_at_ms,
                meta.ttl_secs,
                meta.root_hash,
                meta.piece_size,
                meta.file_count as i64,
                meta.dir_count as i64,
                meta.total_bytes as i64,
                subvol_id,
                final_snap_path.to_string_lossy().as_ref(),
                i64::from(meta.ignore_perms),
            ],
        )?;
        set_meta_tx(&tx, "local_latest_id", &meta.snapshot_id)?;
        tx.execute_batch(
            "DELETE FROM pending_dirs;
             DELETE FROM pending_files;
             DELETE FROM kv_meta WHERE key LIKE 'staging_%';",
        )?;
        tx.commit()?;
        Ok(meta.summary(subvol_id))
    }

    pub fn commit_subscriber_zero_transfer(
        &mut self,
        meta: &PendingManifestMeta,
        subvol_id: u32,
        final_snap_path: &Path,
    ) -> Result<SnapshotSummary> {
        let seq = self.next_seq()?;
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT OR REPLACE INTO snapshots
             (snapshot_id, seq, status, created_at_ms, expires_at_ms, ttl_secs, root_hash,
              piece_size, file_count, dir_count, total_bytes, subvol_id, local_path, ignore_perms)
             VALUES (?1, ?2, 'sealed', ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                meta.snapshot_id,
                seq,
                meta.created_at_ms,
                meta.expires_at_ms,
                meta.ttl_secs,
                meta.root_hash,
                meta.piece_size,
                meta.file_count as i64,
                meta.dir_count as i64,
                meta.total_bytes as i64,
                subvol_id,
                final_snap_path.to_string_lossy().as_ref(),
                i64::from(meta.ignore_perms),
            ],
        )?;
        set_meta_tx(&tx, "local_latest_id", &meta.snapshot_id)?;
        tx.execute_batch(
            "DELETE FROM pending_dirs;
             DELETE FROM pending_files;
             DELETE FROM kv_meta WHERE key LIKE 'staging_%';",
        )?;
        tx.commit()?;
        Ok(meta.summary(subvol_id))
    }

    // ------------------------------------------------------------------------
    // Internal Helper Methods
    // ------------------------------------------------------------------------

    fn building_dir_exists(&self, path: &str) -> Result<bool> {
        Ok(self
            .conn
            .query_row("SELECT 1 FROM building_dirs WHERE path = ?1", params![path], |_| Ok(()))
            .optional()?
            .is_some())
    }

    fn building_file_exists(&self, path: &str) -> Result<bool> {
        Ok(self
            .conn
            .query_row("SELECT 1 FROM building_files WHERE path = ?1", params![path], |_| Ok(()))
            .optional()?
            .is_some())
    }

    fn flush_building_batch(
        &mut self,
        piece_size: u32,
        dirs: &mut Vec<(SnapshotDirEntry, [u8; 32])>,
        files: &mut Vec<(SnapshotFileRow, Vec<u8>)>,
    ) -> Result<()> {
        let tx = self.conn.transaction()?;
        {
            let mut dir_stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO building_dirs (path, bucket, mode, mtime_ns, entry_hash)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            for (d, eh) in dirs.drain(..) {
                dir_stmt.execute(params![
                    d.path,
                    i64::from(path_bucket(&d.path)),
                    i64::from(d.mode),
                    d.mtime_ns,
                    eh.as_slice(),
                ])?;
            }
            let mut blob_stmt = tx.prepare_cached(
                "INSERT OR IGNORE INTO content_blobs (sha256, piece_size, piece_hashes)
                 VALUES (?1, ?2, ?3)",
            )?;
            let mut file_stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO building_files
                 (path, bucket, size, mode, mtime_ns, sha256, inode, change_cookie,
                  bversion_hi, bversion_lo, entry_hash)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            )?;
            for (f, ph) in files.drain(..) {
                blob_stmt.execute(params![f.sha256.as_slice(), piece_size, ph.as_slice()])?;
                file_stmt.execute(params![
                    f.path,
                    i64::from(path_bucket(&f.path)),
                    f.size as i64,
                    i64::from(f.mode),
                    f.mtime_ns,
                    f.sha256.as_slice(),
                    f.inode as i64,
                    f.change_cookie as i64,
                    i64::from(f.bversion_hi),
                    f.bversion_lo as i64,
                    f.entry_hash.as_slice(),
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    fn flush_seen_batches(
        &mut self,
        seen_dirs: &mut Vec<String>,
        seen_files: &mut Vec<String>,
    ) -> Result<()> {
        let tx = self.conn.transaction()?;
        {
            let mut ds = tx.prepare_cached("INSERT OR IGNORE INTO temp.seen_dirs (path) VALUES (?1)")?;
            for p in seen_dirs.drain(..) {
                ds.execute(params![p])?;
            }
            let mut fs = tx.prepare_cached("INSERT OR IGNORE INTO temp.seen_files (path) VALUES (?1)")?;
            for p in seen_files.drain(..) {
                fs.execute(params![p])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    fn mark_removed_subtree(
        &self,
        rel: &str,
        fwd: &mut InternalDeltaOps,
        rev: &mut InternalDeltaOps,
        removed_dirs: &mut BTreeSet<String>,
        removed_files: &mut BTreeSet<String>,
    ) -> Result<()> {
        let lo = format!("{rel}/");
        // ASCII '/' (0x2f) + 1 = '0' (0x30): exact prefix B-tree range scan!
        let hi = format!("{rel}0");
        {
            let mut stmt = self.conn.prepare_cached(
                "SELECT path, mode, mtime_ns FROM current_dirs
                 WHERE path = ?1 OR (path >= ?2 AND path < ?3)",
            )?;
            let rows = stmt.query_map(params![rel, lo, hi], |r| {
                Ok(SnapshotDirEntry {
                    path: r.get(0)?,
                    mode: r.get::<_, i64>(1)? as u32,
                    mtime_ns: r.get(2)?,
                })
            })?;
            for r in rows {
                let d = r?;
                removed_dirs.insert(d.path.clone());
                fwd.dirs.insert(d.path.clone(), None);
                rev.dirs.insert(d.path.clone(), Some(d));
            }
        }
        {
            let mut stmt = self.conn.prepare_cached(
                "SELECT path, size, mode, mtime_ns, sha256 FROM current_files
                 WHERE path = ?1 OR (path >= ?2 AND path < ?3)",
            )?;
            let rows = stmt.query_map(params![rel, lo, hi], |r| {
                let sha_b: Vec<u8> = r.get(4)?;
                let mut sha = [0_u8; 32];
                if sha_b.len() == 32 {
                    sha.copy_from_slice(&sha_b);
                }
                Ok(InternalDeltaFile {
                    path: r.get(0)?,
                    size: r.get::<_, i64>(1)?.max(0) as u64,
                    mode: r.get::<_, i64>(2)? as u32,
                    mtime_ns: r.get(3)?,
                    sha256: sha,
                })
            })?;
            for r in rows {
                let f = r?;
                removed_files.insert(f.path.clone());
                fwd.files.insert(f.path.clone(), None);
                rev.files.insert(f.path.clone(), Some(f));
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn process_changed_file_entry(
        &self,
        full_path: &Path,
        rel: &str,
        stx: &bcachefs::StatxMeta,
        piece_size: u32,
        prev_subvol_id: u32,
        ignore_perms: bool,
        backend: &dyn SnapshotFsBackend,
        stats: &mut ManifestBuildStats,
        fwd: &mut InternalDeltaOps,
        rev: &mut InternalDeltaOps,
        upserted_files: &mut BTreeMap<String, (SnapshotFileRow, Option<Vec<u8>>)>,
        removed_files: &mut BTreeSet<String>,
    ) -> Result<()> {
        let old_row = query_current_file(&self.conn, rel)?;
        let mtime_ns = stx.mtime_ns_combined();
        let mode = stx.permissions();

        // Fast O(1) cache hit when (inode, size, mtime_ns, change_cookie) all match!
        if let Some(prev) = old_row.as_ref() {
            let cookie_ok = !stx.has_change_cookie
                || (prev.change_cookie > 0 && prev.change_cookie == stx.change_cookie);
            if prev.inode == stx.inode
                && prev.size == stx.size
                && prev.mtime_ns == mtime_ns
                && cookie_ok
            {
                stats.cached_files += 1;
                let mode_changed = prev.mode != mode;
                if mode_changed {
                    let ph_raw = self
                        .get_content_pieces(&prev.sha256, piece_size)?
                        .unwrap_or_default();
                    let new_eh = compute_file_entry_hash(
                        rel,
                        stx.size,
                        mode,
                        &prev.sha256,
                        &ph_raw,
                        ignore_perms,
                    );
                    let mut updated = prev.clone();
                    updated.mode = mode;
                    updated.entry_hash = new_eh;
                    removed_files.remove(rel);
                    fwd.files
                        .insert(rel.to_owned(), Some(row_to_delta_file(&updated)));
                    rev.files
                        .insert(rel.to_owned(), Some(row_to_delta_file(prev)));
                    upserted_files.insert(rel.to_owned(), (updated, None));
                }
                return Ok(());
            }
        }

        let file = File::open(full_path)
            .with_context(|| format!("open snapshot file {}", full_path.display()))?;

        // Try bcachefs BCHFS_IOC_EXTENT_DIFF for partially modified files!
        if backend.supports_bcachefs_extent_diff(full_path) {
            if let Some(prev) = old_row.as_ref() {
                let since_bv = (prev.bversion_hi, prev.bversion_lo);
                if prev_subvol_id > 0 || since_bv != (0, 0) {
                    if let Some(old_pieces_raw) = self.get_content_pieces(&prev.sha256, piece_size)? {
                        if !old_pieces_raw.is_empty() {
                            if let Ok(ediff) = bcachefs::extent_diff(
                                &file,
                                since_bv,
                                prev_subvol_id,
                                EXTENT_DIFF_FLAG_SYNC | EXTENT_DIFF_FLAG_COALESCE,
                            ) {
                                if ediff.ranges.is_empty() && stx.size == prev.size {
                                    stats.extent_diff_files += 1;
                                    stats.extent_diff_reused_pieces += old_pieces_raw.len() / 20;
                                    stats.cached_files += 1;
                                    let new_eh = compute_file_entry_hash(
                                        rel,
                                        stx.size,
                                        mode,
                                        &prev.sha256,
                                        &old_pieces_raw,
                                        ignore_perms,
                                    );
                                    let updated = SnapshotFileRow {
                                        path: rel.to_owned(),
                                        size: stx.size,
                                        mode,
                                        mtime_ns,
                                        sha256: prev.sha256,
                                        inode: stx.inode,
                                        change_cookie: stx.change_cookie,
                                        bversion_hi: ediff.cur_bversion_hi,
                                        bversion_lo: ediff.cur_bversion_lo,
                                        entry_hash: new_eh,
                                    };
                                    if updated.mode != prev.mode || updated.mtime_ns != prev.mtime_ns {
                                        removed_files.remove(rel);
                                        fwd.files.insert(rel.to_owned(), Some(row_to_delta_file(&updated)));
                                        rev.files.insert(rel.to_owned(), Some(row_to_delta_file(prev)));
                                        upserted_files.insert(rel.to_owned(), (updated, None));
                                    }
                                    return Ok(());
                                }

                                let dirty_ranges: Vec<(u64, u64)> =
                                    ediff.ranges.iter().map(|r| (r.offset, r.len)).collect();
                                let (piece_hashes_raw, rehashed_count) =
                                    rehash_dirty_snapshot_pieces_raw(
                                        &file,
                                        stx.size,
                                        prev.size,
                                        piece_size,
                                        &old_pieces_raw,
                                        &dirty_ranges,
                                    )?;
                                let sha256 = stream_sha256_file_raw(&file, stx.size, None)?;
                                let total_pieces = piece_hashes_raw.len() / 20;
                                stats.extent_diff_files += 1;
                                stats.extent_diff_rehashed_pieces += rehashed_count;
                                stats.extent_diff_reused_pieces +=
                                    total_pieces.saturating_sub(rehashed_count);
                                stats.hashed_files += 1;

                                let ehash = compute_file_entry_hash(
                                    rel,
                                    stx.size,
                                    mode,
                                    &sha256,
                                    &piece_hashes_raw,
                                    ignore_perms,
                                );
                                let updated = SnapshotFileRow {
                                    path: rel.to_owned(),
                                    size: stx.size,
                                    mode,
                                    mtime_ns,
                                    sha256,
                                    inode: stx.inode,
                                    change_cookie: stx.change_cookie,
                                    bversion_hi: ediff.cur_bversion_hi,
                                    bversion_lo: ediff.cur_bversion_lo,
                                    entry_hash: ehash,
                                };
                                removed_files.remove(rel);
                                fwd.files
                                    .insert(rel.to_owned(), Some(row_to_delta_file(&updated)));
                                rev.files
                                    .insert(rel.to_owned(), Some(row_to_delta_file(prev)));
                                upserted_files
                                    .insert(rel.to_owned(), (updated, Some(piece_hashes_raw)));
                                return Ok(());
                            }
                        }
                    }
                }
            }
        }

        // Full single-pass hash.
        let mut hashed_this_file = 0_u64;
        let (row, pieces_raw) = index_file_cold(
            full_path,
            rel,
            stx,
            piece_size,
            ignore_perms,
            backend,
            &mut |delta| {
                hashed_this_file = hashed_this_file.saturating_add(delta);
            },
        )?;
        stats.hashed_files += 1;
        stats.hashed_bytes = stats.hashed_bytes.saturating_add(hashed_this_file);
        let content_or_meta_changed = old_row.as_ref().is_none_or(|prev| {
            prev.size != row.size
                || prev.mode != row.mode
                || prev.mtime_ns != row.mtime_ns
                || prev.sha256 != row.sha256
        });
        if content_or_meta_changed {
            removed_files.remove(rel);
            fwd.files
                .insert(rel.to_owned(), Some(row_to_delta_file(&row)));
            rev.files
                .insert(rel.to_owned(), old_row.as_ref().map(row_to_delta_file));
            upserted_files.insert(rel.to_owned(), (row, Some(pieces_raw)));
        }
        Ok(())
    }

    fn try_compose_forward_delta(
        &self,
        base_id: &str,
        target_id: &str,
        base_seq: i64,
        target_seq: i64,
    ) -> Result<Option<InternalDeltaOps>> {
        let mut stmt = self.conn.prepare(
            "SELECT snapshot_id, prev_snapshot_id, fwd_delta_zstd
             FROM snapshot_deltas
             WHERE seq > ?1 AND seq <= ?2
             ORDER BY seq ASC",
        )?;
        let rows: Vec<(String, String, Vec<u8>)> = stmt
            .query_map(params![base_seq, target_seq], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })?
            .collect::<std::result::Result<_, _>>()?;
        if rows.is_empty() {
            return Ok(None);
        }
        let mut expected_prev = base_id.to_owned();
        let mut composed = InternalDeltaOps::default();
        for (sid, prev_sid, fwd_zstd) in rows {
            if prev_sid != expected_prev {
                return Ok(None);
            }
            composed.decode_zstd_into(&fwd_zstd)?;
            expected_prev = sid;
        }
        if expected_prev != target_id {
            return Ok(None);
        }
        Ok(Some(composed))
    }

    fn compose_reverse_overlay(
        &self,
        target_seq: i64,
        latest_seq: i64,
    ) -> Result<InternalDeltaOps> {
        let mut stmt = self.conn.prepare(
            "SELECT rev_delta_zstd
             FROM snapshot_deltas
             WHERE seq > ?1 AND seq <= ?2
             ORDER BY seq DESC",
        )?;
        let rows: Vec<Vec<u8>> = stmt
            .query_map(params![target_seq, latest_seq], |r| r.get(0))?
            .collect::<std::result::Result<_, _>>()?;
        let mut overlay = InternalDeltaOps::default();
        for rev_zstd in rows {
            overlay.decode_zstd_into(&rev_zstd)?;
        }
        Ok(overlay)
    }

    fn emit_composed_delta_chunks<F>(
        &self,
        piece_size: u32,
        composed: &InternalDeltaOps,
        emit_chunk: &mut F,
    ) -> Result<u32>
    where
        F: FnMut(u32, Vec<u8>) -> Result<()>,
    {
        let mut chunk_seq = 0_u32;
        let mut raw_buf = Vec::with_capacity(TARGET_MANIFEST_CHUNK_RAW_BYTES + 65_536);
        let mut flush_raw = |buf: &[u8]| -> Result<()> {
            if buf.is_empty() {
                return Ok(());
            }
            let zstd_data = zstd::bulk::compress(buf, 3).context("zstd compress delta chunk")?;
            emit_chunk(chunk_seq, zstd_data)?;
            chunk_seq += 1;
            Ok(())
        };

        for (path, opt) in &composed.dirs {
            match opt {
                Some(d) => encode_binary_record(
                    &mut raw_buf,
                    &BinaryManifestRecord::AddOrModDir {
                        path: d.path.clone(),
                        mode: d.mode,
                        mtime_ns: d.mtime_ns,
                    },
                ),
                None => encode_binary_record(
                    &mut raw_buf,
                    &BinaryManifestRecord::RemoveDir { path: path.clone() },
                ),
            }
            if raw_buf.len() >= TARGET_MANIFEST_CHUNK_RAW_BYTES {
                flush_raw(&raw_buf)?;
                raw_buf.clear();
            }
        }
        for (path, opt) in &composed.files {
            match opt {
                Some(f) => {
                    let ph = self
                        .get_content_pieces(&f.sha256, piece_size)?
                        .with_context(|| {
                            format!("missing content_blob for delta file '{}'", f.path)
                        })?;
                    push_file_into_chunks(
                        &mut raw_buf,
                        TARGET_MANIFEST_CHUNK_RAW_BYTES,
                        &f.path,
                        f.size,
                        f.mode,
                        f.mtime_ns,
                        f.sha256,
                        &ph,
                        &mut flush_raw,
                    )?;
                }
                None => {
                    encode_binary_record(
                        &mut raw_buf,
                        &BinaryManifestRecord::RemoveFile { path: path.clone() },
                    );
                    if raw_buf.len() >= TARGET_MANIFEST_CHUNK_RAW_BYTES {
                        flush_raw(&raw_buf)?;
                        raw_buf.clear();
                    }
                }
            }
        }
        if !raw_buf.is_empty() {
            flush_raw(&raw_buf)?;
            raw_buf.clear();
        }
        Ok(chunk_seq)
    }

    fn fetch_current_dirs_page(
        &self,
        after_path: &str,
        limit: usize,
    ) -> Result<Vec<SnapshotDirEntry>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT path, mode, mtime_ns FROM current_dirs
             WHERE path > ?1 ORDER BY path LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![after_path, limit as i64], |r| {
            Ok(SnapshotDirEntry {
                path: r.get(0)?,
                mode: r.get::<_, i64>(1)? as u32,
                mtime_ns: r.get(2)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    fn fetch_current_files_page(
        &self,
        after_path: &str,
        piece_size: u32,
        limit: usize,
    ) -> Result<Vec<(String, u64, u32, i64, [u8; 32], Vec<u8>)>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT cf.path, cf.size, cf.mode, cf.mtime_ns, cf.sha256, cb.piece_hashes
             FROM current_files cf
             JOIN content_blobs cb
               ON cb.sha256 = cf.sha256 AND cb.piece_size = ?2
             WHERE cf.path > ?1
             ORDER BY cf.path LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![after_path, piece_size, limit as i64], |r| {
            let sha_b: Vec<u8> = r.get(4)?;
            let mut sha = [0_u8; 32];
            if sha_b.len() == 32 {
                sha.copy_from_slice(&sha_b);
            }
            Ok((
                r.get(0)?,
                r.get::<_, i64>(1)?.max(0) as u64,
                r.get::<_, i64>(2)? as u32,
                r.get(3)?,
                sha,
                r.get::<_, Vec<u8>>(5)?,
            ))
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }
}

#[allow(clippy::too_many_arguments)]
fn index_file_cold(
    full_path: &Path,
    rel_path: &str,
    stx: &bcachefs::StatxMeta,
    piece_size: u32,
    ignore_perms: bool,
    backend: &dyn SnapshotFsBackend,
    on_bytes: &mut dyn FnMut(u64),
) -> Result<(SnapshotFileRow, Vec<u8>)> {
    let file = File::open(full_path)
        .with_context(|| format!("open snapshot file {}", full_path.display()))?;
    let (sha256, piece_hashes_raw) =
        stream_hash_snapshot_file_raw(&file, stx.size, piece_size, on_bytes)?;
    let (bv_hi, bv_lo) = if backend.supports_bcachefs_extent_diff(full_path) {
        bcachefs::extent_diff(&file, (u32::MAX, u64::MAX), 0, EXTENT_DIFF_FLAG_SYNC)
            .map(|d| (d.cur_bversion_hi, d.cur_bversion_lo))
            .unwrap_or((0, 0))
    } else {
        (0, 0)
    };
    let mode = stx.permissions();
    let mtime_ns = stx.mtime_ns_combined();
    let entry_hash =
        compute_file_entry_hash(rel_path, stx.size, mode, &sha256, &piece_hashes_raw, ignore_perms);
    Ok((
        SnapshotFileRow {
            path: rel_path.to_owned(),
            size: stx.size,
            mode,
            mtime_ns,
            sha256,
            inode: stx.inode,
            change_cookie: stx.change_cookie,
            bversion_hi: bv_hi,
            bversion_lo: bv_lo,
            entry_hash,
        },
        piece_hashes_raw,
    ))
}

fn row_to_delta_file(r: &SnapshotFileRow) -> InternalDeltaFile {
    InternalDeltaFile {
        path: r.path.clone(),
        size: r.size,
        mode: r.mode,
        mtime_ns: r.mtime_ns,
        sha256: r.sha256,
    }
}

fn row_to_stored_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredSnapshotRecord> {
    Ok(StoredSnapshotRecord {
        summary: SnapshotSummary {
            snapshot_id: row.get(0)?,
            created_at_ms: row.get(3)?,
            expires_at_ms: row.get(4)?,
            ttl_secs: row.get(5)?,
            root_hash: row.get(6)?,
            piece_size: row.get(7)?,
            file_count: row.get::<_, i64>(8)?.max(0) as u64,
            dir_count: row.get::<_, i64>(9)?.max(0) as u64,
            total_bytes: row.get::<_, i64>(10)?.max(0) as u64,
            subvol_id: row.get(11)?,
        },
        seq: row.get(1)?,
        status: row.get(2)?,
        local_path: row.get(12)?,
        ignore_perms: row.get::<_, i64>(13)? != 0,
    })
}

fn query_current_dir(conn: &Connection, path: &str) -> Result<Option<SnapshotDirEntry>> {
    conn.query_row(
        "SELECT path, mode, mtime_ns FROM current_dirs WHERE path = ?1",
        params![path],
        |r| {
            Ok(SnapshotDirEntry {
                path: r.get(0)?,
                mode: r.get::<_, i64>(1)? as u32,
                mtime_ns: r.get(2)?,
            })
        },
    )
    .optional()
    .map_err(Into::into)
}

fn query_current_file(conn: &Connection, path: &str) -> Result<Option<SnapshotFileRow>> {
    conn.query_row(
        "SELECT path, size, mode, mtime_ns, sha256, inode, change_cookie,
                bversion_hi, bversion_lo, entry_hash
         FROM current_files WHERE path = ?1",
        params![path],
        |r| {
            let sha_b: Vec<u8> = r.get(4)?;
            let eh_b: Vec<u8> = r.get(9)?;
            let mut sha = [0_u8; 32];
            let mut eh = [0_u8; 32];
            if sha_b.len() == 32 {
                sha.copy_from_slice(&sha_b);
            }
            if eh_b.len() == 32 {
                eh.copy_from_slice(&eh_b);
            }
            Ok(SnapshotFileRow {
                path: r.get(0)?,
                size: r.get::<_, i64>(1)?.max(0) as u64,
                mode: r.get::<_, i64>(2)? as u32,
                mtime_ns: r.get(3)?,
                sha256: sha,
                inode: r.get::<_, i64>(5)? as u64,
                change_cookie: r.get::<_, i64>(6)? as u64,
                bversion_hi: r.get::<_, i64>(7)? as u32,
                bversion_lo: r.get::<_, i64>(8)? as u64,
                entry_hash: eh,
            })
        },
    )
    .optional()
    .map_err(Into::into)
}

fn set_meta_tx(tx: &Transaction<'_>, key: &str, value: &str) -> Result<()> {
    tx.execute(
        "INSERT OR REPLACE INTO kv_meta (key, value) VALUES (?1, ?2)",
        params![key, value],
    )?;
    Ok(())
}

fn recompute_single_bucket_tx(tx: &Transaction<'_>, bucket: u16) -> Result<[u8; 32]> {
    let mut dir_hashes: Vec<[u8; 32]> = Vec::new();
    {
        let mut stmt = tx.prepare_cached(
            "SELECT entry_hash FROM current_dirs WHERE bucket = ?1 ORDER BY path ASC",
        )?;
        let rows = stmt.query_map(params![i64::from(bucket)], |r| r.get::<_, Vec<u8>>(0))?;
        for r in rows {
            let b = r?;
            if b.len() == 32 {
                let mut arr = [0_u8; 32];
                arr.copy_from_slice(&b);
                dir_hashes.push(arr);
            }
        }
    }
    let mut file_hashes: Vec<[u8; 32]> = Vec::new();
    {
        let mut stmt = tx.prepare_cached(
            "SELECT entry_hash FROM current_files WHERE bucket = ?1 ORDER BY path ASC",
        )?;
        let rows = stmt.query_map(params![i64::from(bucket)], |r| r.get::<_, Vec<u8>>(0))?;
        for r in rows {
            let b = r?;
            if b.len() == 32 {
                let mut arr = [0_u8; 32];
                arr.copy_from_slice(&b);
                file_hashes.push(arr);
            }
        }
    }
    let bhash = compute_bucket_hash(bucket, &dir_hashes, &file_hashes);
    tx.execute(
        "INSERT OR REPLACE INTO bucket_hashes (bucket, hash) VALUES (?1, ?2)",
        params![i64::from(bucket), bhash.as_slice()],
    )?;
    Ok(bhash)
}

fn recompute_all_buckets_tx(tx: &Transaction<'_>) -> Result<[[u8; 32]; MERKLE_BUCKETS]> {
    let mut buckets = [[0_u8; 32]; MERKLE_BUCKETS];
    for b in 0..MERKLE_BUCKETS {
        buckets[b] = recompute_single_bucket_tx(tx, b as u16)?;
    }
    Ok(buckets)
}

fn load_all_buckets_tx(tx: &Transaction<'_>) -> Result<[[u8; 32]; MERKLE_BUCKETS]> {
    let mut buckets = [[0_u8; 32]; MERKLE_BUCKETS];
    let mut present = [false; MERKLE_BUCKETS];
    {
        let mut stmt = tx.prepare_cached("SELECT bucket, hash FROM bucket_hashes")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
        for r in rows {
            let (b, h) = r?;
            if (0..MERKLE_BUCKETS as i64).contains(&b) && h.len() == 32 {
                buckets[b as usize].copy_from_slice(&h);
                present[b as usize] = true;
            }
        }
    }
    for b in 0..MERKLE_BUCKETS {
        if !present[b] {
            buckets[b] = recompute_single_bucket_tx(tx, b as u16)?;
        }
    }
    Ok(buckets)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshot_fs::MockSnapshotFsBackend;
    use tempfile::tempdir;

    #[test]
    fn normalized_store_4096_bucket_merkle_and_streaming_delta_roundtrip() {
        let dir = tempdir().unwrap();
        let snap1 = dir.path().join("s1");
        let snap2 = dir.path().join("s2");
        let snap3 = dir.path().join("s3");
        fs::create_dir_all(snap1.join("sub")).unwrap();
        fs::write(snap1.join("a.bin"), vec![0x11_u8; 600_000]).unwrap();
        fs::write(snap1.join("sub/b.txt"), b"hello world").unwrap();
        fs::write(snap1.join("removed.txt"), b"gone soon").unwrap();

        let backend = MockSnapshotFsBackend::new();
        let sel = SyncSelection::default();
        let mut pub_store = SnapshotStore::open(&dir.path().join("pub.db")).unwrap();
        let mut sub_store = SnapshotStore::open(&dir.path().join("sub.db")).unwrap();

        // 1. Cold build S1.
        let (s1, st1) = pub_store
            .build_cold_snapshot(
                &snap1,
                None,
                "snap-1",
                1,
                1000,
                600.0,
                DEFAULT_SNAPSHOT_PIECE_SIZE,
                0,
                &sel,
                false,
                backend.as_ref(),
                false,
                None,
            )
            .unwrap();
        assert_eq!(s1.file_count, 3);
        assert_eq!(s1.dir_count, 1);
        assert_eq!(st1.dirty_buckets, MERKLE_BUCKETS);

        // Stream S1 full manifest into subscriber store & verify root_hash matches!
        let mut header1 = None;
        let mut chunks1 = Vec::new();
        pub_store
            .stream_manifest_or_delta("snap-1", None, |ev| {
                match ev {
                    ManifestStreamEvent::Header(h) => header1 = Some(h),
                    ManifestStreamEvent::Chunk(_seq, z) => chunks1.push(z),
                }
                Ok(())
            })
            .unwrap();
        let h1 = header1.unwrap();
        assert!(!h1.is_delta);
        let pmeta1 = PendingManifestMeta {
            snapshot_id: h1.snapshot_id,
            base_snapshot_id: h1.base_snapshot_id,
            is_delta: h1.is_delta,
            created_at_ms: h1.created_at_ms,
            expires_at_ms: h1.expires_at_ms,
            ttl_secs: h1.ttl_secs,
            piece_size: h1.piece_size,
            ignore_perms: h1.ignore_perms,
            root_hash: h1.root_hash,
            file_count: h1.file_count,
            dir_count: h1.dir_count,
            total_bytes: h1.total_bytes,
        };
        sub_store.begin_pending_receive(&pmeta1).unwrap();
        let mut partial = None;
        for c in &chunks1 {
            sub_store
                .ingest_pending_chunk(c, pmeta1.piece_size, &mut partial)
                .unwrap();
        }
        assert!(partial.is_none());
        sub_store.finish_pending_receive().unwrap();
        let committed1 = sub_store
            .commit_subscriber_pending(&pmeta1, 0, &snap1)
            .unwrap();
        assert_eq!(committed1.root_hash, s1.root_hash);

        // 2. Incremental S2: modify a.bin, remove removed.txt, add c.txt.
        backend.create_rw_snapshot(&snap1, &snap2).unwrap();
        fs::remove_file(snap2.join("removed.txt")).unwrap();
        fs::write(snap2.join("c.txt"), b"new file").unwrap();
        let mut data = fs::read(snap2.join("a.bin")).unwrap();
        data[300_000..300_100].fill(0x99);
        fs::write(snap2.join("a.bin"), &data).unwrap();

        let prev1 = pub_store.get_record("snap-1").unwrap().unwrap();
        let (s2, st2) = pub_store
            .build_incremental_snapshot(
                &snap2,
                None,
                "snap-2",
                2,
                2000,
                62_000,
                60.0,
                DEFAULT_SNAPSHOT_PIECE_SIZE,
                0,
                &prev1,
                &sel,
                false,
                backend.as_ref(),
            )
            .unwrap();
        assert_ne!(s2.root_hash, s1.root_hash);
        assert_eq!(s2.file_count, 3);
        assert!(
            st2.dirty_buckets <= 3,
            "incremental update of 3 paths must touch <= 3 buckets, got {}",
            st2.dirty_buckets
        );

        // 3. Incremental S3: add d.txt.
        backend.create_rw_snapshot(&snap2, &snap3).unwrap();
        fs::write(snap3.join("d.txt"), b"delta chained").unwrap();
        let prev2 = pub_store.get_record("snap-2").unwrap().unwrap();
        let (s3, st3) = pub_store
            .build_incremental_snapshot(
                &snap3,
                None,
                "snap-3",
                3,
                3000,
                63_000,
                60.0,
                DEFAULT_SNAPSHOT_PIECE_SIZE,
                0,
                &prev2,
                &sel,
                false,
                backend.as_ref(),
            )
            .unwrap();
        assert_eq!(st3.dirty_buckets, 1);

        // Stream composed multi-step delta directly from S1 -> S3!
        let mut header13 = None;
        let mut chunks13 = Vec::new();
        pub_store
            .stream_manifest_or_delta("snap-3", Some("snap-1"), |ev| {
                match ev {
                    ManifestStreamEvent::Header(h) => header13 = Some(h),
                    ManifestStreamEvent::Chunk(_seq, z) => chunks13.push(z),
                }
                Ok(())
            })
            .unwrap();
        let h13 = header13.unwrap();
        assert!(h13.is_delta);
        assert_eq!(h13.base_snapshot_id.as_deref(), Some("snap-1"));
        let pmeta3 = PendingManifestMeta {
            snapshot_id: h13.snapshot_id,
            base_snapshot_id: h13.base_snapshot_id,
            is_delta: h13.is_delta,
            created_at_ms: h13.created_at_ms,
            expires_at_ms: h13.expires_at_ms,
            ttl_secs: h13.ttl_secs,
            piece_size: h13.piece_size,
            ignore_perms: h13.ignore_perms,
            root_hash: h13.root_hash,
            file_count: h13.file_count,
            dir_count: h13.dir_count,
            total_bytes: h13.total_bytes,
        };
        sub_store.begin_pending_receive(&pmeta3).unwrap();
        for c in &chunks13 {
            sub_store
                .ingest_pending_chunk(c, pmeta3.piece_size, &mut partial)
                .unwrap();
        }
        sub_store.finish_pending_receive().unwrap();
        let committed3 = sub_store
            .commit_subscriber_pending(&pmeta3, 0, &snap3)
            .unwrap();
        assert_eq!(committed3.root_hash, s3.root_hash);

        // Also verify historical full-manifest reconstruction for S1 via reverse-delta overlay!
        let mut sub_hist = SnapshotStore::open(&dir.path().join("sub_hist.db")).unwrap();
        let mut hist_h = None;
        let mut hist_chunks = Vec::new();
        pub_store
            .stream_manifest_or_delta("snap-1", None, |ev| {
                match ev {
                    ManifestStreamEvent::Header(h) => hist_h = Some(h),
                    ManifestStreamEvent::Chunk(_seq, z) => hist_chunks.push(z),
                }
                Ok(())
            })
            .unwrap();
        let hh = hist_h.unwrap();
        assert!(!hh.is_delta);
        let hist_meta = PendingManifestMeta {
            snapshot_id: hh.snapshot_id,
            base_snapshot_id: None,
            is_delta: false,
            created_at_ms: hh.created_at_ms,
            expires_at_ms: hh.expires_at_ms,
            ttl_secs: hh.ttl_secs,
            piece_size: hh.piece_size,
            ignore_perms: hh.ignore_perms,
            root_hash: hh.root_hash,
            file_count: hh.file_count,
            dir_count: hh.dir_count,
            total_bytes: hh.total_bytes,
        };
        sub_hist.begin_pending_receive(&hist_meta).unwrap();
        for c in &hist_chunks {
            sub_hist
                .ingest_pending_chunk(c, hist_meta.piece_size, &mut partial)
                .unwrap();
        }
        sub_hist.finish_pending_receive().unwrap();
        let hist_committed = sub_hist
            .commit_subscriber_pending(&hist_meta, 0, &snap1)
            .unwrap();
        assert_eq!(hist_committed.root_hash, s1.root_hash);

        // Verify fresh cold-build of S3 produces identical 4096-bucket root_hash!
        let mut fresh_store = SnapshotStore::open(&dir.path().join("fresh.db")).unwrap();
        let (s3_fresh, _) = fresh_store
            .build_cold_snapshot(
                &snap3,
                None,
                "snap-3-fresh",
                1,
                3000,
                60.0,
                DEFAULT_SNAPSHOT_PIECE_SIZE,
                0,
                &sel,
                false,
                backend.as_ref(),
                false,
                None,
            )
            .unwrap();
        assert_eq!(s3_fresh.root_hash, s3.root_hash);
    }
}
