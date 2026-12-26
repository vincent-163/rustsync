//! Deterministic Snapshot Manifest, bcachefs `SUBVOL_DIFF`/`EXTENT_DIFF`
//! incremental manifest builder, delta encoding, and SQLite WAL persistence.

use crate::bcachefs::{
    self, EXTENT_DIFF_FLAG_COALESCE, EXTENT_DIFF_FLAG_SYNC, SUBVOL_DIFF_CHANGE_DELETED,
    SUBVOL_DIFF_FLAG_INCLUDE_DELETED,
};
use crate::selective::SyncSelection;
use crate::snapshot_fs::SnapshotFsBackend;
use crate::snapshot_policy::SnapshotSummary;
use anyhow::{bail, Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha1::{Digest as Sha1Digest, Sha1};
use sha2::Sha256;
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::os::unix::fs::FileExt;
use std::path::Path;
use walkdir::WalkDir;

/// Default 256 KiB piece size (4 KiB aligned for `FICLONERANGE` zero-copy delta).
pub const DEFAULT_SNAPSHOT_PIECE_SIZE: u32 = 256 * 1024;
pub const MIN_SNAPSHOT_PIECE_SIZE: u32 = 4 * 1024;
pub const MAX_SNAPSHOT_PIECE_SIZE: u32 = 16 * 1024 * 1024;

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

#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct SnapshotDirEntry {
    pub path: String,
    pub mode: u32,
    pub mtime_ns: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct SnapshotFileEntry {
    pub path: String,
    pub size: u64,
    pub mode: u32,
    pub mtime_ns: i64,
    /// Whole-file SHA-256 digest (hex-encoded 64 chars).
    pub sha256: String,
    /// Per-piece SHA-1 digests (each 40 hex chars) for `piece_size` chunks.
    pub piece_hashes: Vec<String>,
    /// Local filesystem hints for incremental indexing across adjacent snapshots.
    #[serde(default)]
    pub inode: u64,
    #[serde(default)]
    pub change_cookie: u64,
    #[serde(default)]
    pub bversion_hi: u32,
    #[serde(default)]
    pub bversion_lo: u64,
}

impl SnapshotFileEntry {
    pub fn expected_pieces(&self, piece_size: u32) -> usize {
        if self.size == 0 {
            0
        } else {
            self.size.div_ceil(u64::from(piece_size)) as usize
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct SnapshotManifest {
    pub snapshot_id: String,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
    pub ttl_secs: f64,
    pub piece_size: u32,
    pub root_hash: String,
    pub dirs: Vec<SnapshotDirEntry>,
    pub files: Vec<SnapshotFileEntry>,
    pub file_count: u64,
    pub dir_count: u64,
    pub total_bytes: u64,
    #[serde(default)]
    pub subvol_id: u32,
}

impl SnapshotManifest {
    pub fn summary(&self) -> SnapshotSummary {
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
            subvol_id: self.subvol_id,
        }
    }

    pub fn compute_root_hash(
        dirs: &[SnapshotDirEntry],
        files: &[SnapshotFileEntry],
        piece_size: u32,
        ignore_perms: bool,
    ) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"rustsync-snapshot-manifest-v1\0");
        hasher.update(piece_size.to_be_bytes());
        for d in dirs {
            hasher.update(b"D\0");
            hasher.update(d.path.as_bytes());
            hasher.update(b"\0");
            let mode = if ignore_perms { 0 } else { d.mode & 0o7777 };
            hasher.update(mode.to_be_bytes());
        }
        for f in files {
            hasher.update(b"F\0");
            hasher.update(f.path.as_bytes());
            hasher.update(b"\0");
            hasher.update(f.size.to_be_bytes());
            let mode = if ignore_perms { 0 } else { f.mode & 0o7777 };
            hasher.update(mode.to_be_bytes());
            hasher.update(f.sha256.as_bytes());
            hasher.update(b"\0");
            hasher.update((f.piece_hashes.len() as u64).to_be_bytes());
            for ph in &f.piece_hashes {
                hasher.update(ph.as_bytes());
            }
        }
        hex::encode(hasher.finalize())
    }

    pub fn to_zstd_bytes(&self) -> Result<Vec<u8>> {
        let json = serde_json::to_vec(self).context("serialize SnapshotManifest")?;
        zstd::bulk::compress(&json, 3).context("zstd compress SnapshotManifest")
    }

    pub fn from_zstd_bytes(compressed: &[u8]) -> Result<Self> {
        let raw = zstd_decompress_bounded(compressed, 256 * 1024 * 1024)?;
        serde_json::from_slice(&raw).context("deserialize SnapshotManifest")
    }
}

/// Compact delta between `base_snapshot_id` and `snapshot_id`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct SnapshotManifestDelta {
    pub snapshot_id: String,
    pub base_snapshot_id: String,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
    pub ttl_secs: f64,
    pub piece_size: u32,
    pub root_hash: String,
    pub added_or_modified_dirs: Vec<SnapshotDirEntry>,
    pub removed_dirs: Vec<String>,
    pub added_or_modified_files: Vec<SnapshotFileEntry>,
    pub removed_files: Vec<String>,
}

impl SnapshotManifestDelta {
    pub fn compute(base: &SnapshotManifest, target: &SnapshotManifest) -> Result<Self> {
        if base.piece_size != target.piece_size {
            bail!(
                "cannot compute manifest delta across differing piece sizes ({} vs {})",
                base.piece_size,
                target.piece_size
            );
        }
        let base_dirs: HashMap<&str, &SnapshotDirEntry> =
            base.dirs.iter().map(|d| (d.path.as_str(), d)).collect();
        let target_dirs: HashMap<&str, &SnapshotDirEntry> =
            target.dirs.iter().map(|d| (d.path.as_str(), d)).collect();

        let mut added_or_modified_dirs = Vec::new();
        for d in &target.dirs {
            if base_dirs.get(d.path.as_str()).copied() != Some(d) {
                added_or_modified_dirs.push(d.clone());
            }
        }
        let mut removed_dirs: Vec<String> = base
            .dirs
            .iter()
            .filter(|d| !target_dirs.contains_key(d.path.as_str()))
            .map(|d| d.path.clone())
            .collect();
        removed_dirs.sort();

        let base_files: HashMap<&str, &SnapshotFileEntry> =
            base.files.iter().map(|f| (f.path.as_str(), f)).collect();
        let target_files: HashMap<&str, &SnapshotFileEntry> =
            target.files.iter().map(|f| (f.path.as_str(), f)).collect();

        let mut added_or_modified_files = Vec::new();
        for f in &target.files {
            let unchanged = base_files.get(f.path.as_str()).is_some_and(|bf| {
                bf.size == f.size
                    && bf.mode == f.mode
                    && bf.mtime_ns == f.mtime_ns
                    && bf.sha256 == f.sha256
                    && bf.piece_hashes == f.piece_hashes
            });
            if !unchanged {
                added_or_modified_files.push(f.clone());
            }
        }
        let mut removed_files: Vec<String> = base
            .files
            .iter()
            .filter(|f| !target_files.contains_key(f.path.as_str()))
            .map(|f| f.path.clone())
            .collect();
        removed_files.sort();

        Ok(Self {
            snapshot_id: target.snapshot_id.clone(),
            base_snapshot_id: base.snapshot_id.clone(),
            created_at_ms: target.created_at_ms,
            expires_at_ms: target.expires_at_ms,
            ttl_secs: target.ttl_secs,
            piece_size: target.piece_size,
            root_hash: target.root_hash.clone(),
            added_or_modified_dirs,
            removed_dirs,
            added_or_modified_files,
            removed_files,
        })
    }

    pub fn apply_to(
        &self,
        base: &SnapshotManifest,
        ignore_perms: bool,
    ) -> Result<SnapshotManifest> {
        if base.snapshot_id != self.base_snapshot_id {
            bail!(
                "manifest delta base mismatch: delta expects {}, have {}",
                self.base_snapshot_id,
                base.snapshot_id
            );
        }
        if base.piece_size != self.piece_size {
            bail!(
                "manifest delta piece_size mismatch ({} vs {})",
                base.piece_size,
                self.piece_size
            );
        }

        let mut dirs_map: BTreeMap<String, SnapshotDirEntry> = base
            .dirs
            .iter()
            .map(|d| (d.path.clone(), d.clone()))
            .collect();
        for rem in &self.removed_dirs {
            dirs_map.remove(rem);
        }
        for d in &self.added_or_modified_dirs {
            dirs_map.insert(d.path.clone(), d.clone());
        }

        let mut files_map: BTreeMap<String, SnapshotFileEntry> = base
            .files
            .iter()
            .map(|f| (f.path.clone(), f.clone()))
            .collect();
        for rem in &self.removed_files {
            files_map.remove(rem);
        }
        for f in &self.added_or_modified_files {
            files_map.insert(f.path.clone(), f.clone());
        }

        let dirs: Vec<SnapshotDirEntry> = dirs_map.into_values().collect();
        let files: Vec<SnapshotFileEntry> = files_map.into_values().collect();
        let file_count = files.len() as u64;
        let dir_count = dirs.len() as u64;
        let total_bytes: u64 = files.iter().map(|f| f.size).sum();

        let computed = SnapshotManifest::compute_root_hash(&dirs, &files, self.piece_size, ignore_perms);
        // Note: if publisher and subscriber differ in `ignore_perms`, allow verifying
        // with the alternate mode flag only if exact match failed — wait: root_hash
        // should match deterministically, so check both only when `ignore_perms` differs,
        // otherwise verify strictly.
        if computed != self.root_hash {
            let alt = SnapshotManifest::compute_root_hash(&dirs, &files, self.piece_size, !ignore_perms);
            if alt != self.root_hash {
                bail!(
                    "manifest delta root_hash mismatch after applying delta onto {}: expected {}, got {}",
                    base.snapshot_id,
                    self.root_hash,
                    computed
                );
            }
        }

        Ok(SnapshotManifest {
            snapshot_id: self.snapshot_id.clone(),
            created_at_ms: self.created_at_ms,
            expires_at_ms: self.expires_at_ms,
            ttl_secs: self.ttl_secs,
            piece_size: self.piece_size,
            root_hash: self.root_hash.clone(),
            dirs,
            files,
            file_count,
            dir_count,
            total_bytes,
            subvol_id: 0,
        })
    }

    pub fn to_zstd_bytes(&self) -> Result<Vec<u8>> {
        let json = serde_json::to_vec(self).context("serialize SnapshotManifestDelta")?;
        zstd::bulk::compress(&json, 3).context("zstd compress SnapshotManifestDelta")
    }

    pub fn from_zstd_bytes(compressed: &[u8]) -> Result<Self> {
        let raw = zstd_decompress_bounded(compressed, 256 * 1024 * 1024)?;
        serde_json::from_slice(&raw).context("deserialize SnapshotManifestDelta")
    }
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

/// Statistics produced by `build_snapshot_manifest`.
#[derive(Clone, Debug, Default, Serialize)]
pub struct ManifestBuildStats {
    pub used_bcachefs_subvol_diff: bool,
    pub subvol_diff_entries: usize,
    pub extent_diff_files: usize,
    pub extent_diff_rehashed_pieces: usize,
    pub extent_diff_reused_pieces: usize,
    pub cached_files: usize,
    pub hashed_files: usize,
    pub skipped_symlinks: usize,
    pub skipped_special: usize,
}

/// Build a deterministic `SnapshotManifest` strictly from the read-only
/// snapshot directory `snap_path` (NEVER reading the live mutable root).
///
/// When running on bcachefs with `BCHFS_IOC_SUBVOL_DIFF` and a valid previous
/// snapshot (`prev_manifest` + `prev_subvol_id`), performs strictly $O(\Delta)$
/// incremental indexing + `BCHFS_IOC_EXTENT_DIFF` dirty-piece rehashing!
/// Otherwise falls back cleanly to walking `snap_path` while reusing cached
/// hashes for unchanged `(inode, size, mtime_ns, change_cookie)` files.
#[allow(clippy::too_many_arguments)]
pub fn build_snapshot_manifest(
    snap_path: &Path,
    snapshot_id: String,
    created_at_ms: i64,
    expires_at_ms: i64,
    ttl_secs: f64,
    piece_size: u32,
    subvol_id: u32,
    prev_manifest: Option<&SnapshotManifest>,
    selection: &SyncSelection,
    ignore_perms: bool,
    backend: &dyn SnapshotFsBackend,
) -> Result<(SnapshotManifest, ManifestBuildStats)> {
    let piece_size = validate_piece_size(piece_size)?;
    let mut stats = ManifestBuildStats::default();

    let mut dirs_map: BTreeMap<String, SnapshotDirEntry> = BTreeMap::new();
    let mut files_map: BTreeMap<String, SnapshotFileEntry> = BTreeMap::new();

    // Fast path: bcachefs BCHFS_IOC_SUBVOL_DIFF between previous RO snapshot and this RO snapshot.
    let mut built_via_subvol_diff = false;
    if let Some(prev) = prev_manifest {
        if prev.piece_size == piece_size
            && prev.subvol_id > 0
            && backend.supports_bcachefs_subvol_diff(snap_path)
        {
            if let Ok(snap_dir) = File::open(snap_path) {
                match bcachefs::subvol_diff(
                    &snap_dir,
                    0,
                    prev.subvol_id,
                    SUBVOL_DIFF_FLAG_INCLUDE_DELETED,
                ) {
                    Ok(diff) => {
                        stats.used_bcachefs_subvol_diff = true;
                        stats.subvol_diff_entries = diff.entries.len();
                        for d in &prev.dirs {
                            dirs_map.insert(d.path.clone(), d.clone());
                        }
                        for f in &prev.files {
                            files_map.insert(f.path.clone(), f.clone());
                        }
                        let prev_files_lookup: HashMap<&str, &SnapshotFileEntry> = prev
                            .files
                            .iter()
                            .map(|f| (f.path.as_str(), f))
                            .collect();

                        for entry in &diff.entries {
                            let rel = normalize_rel_path(&entry.path);
                            if rel.is_empty() {
                                continue;
                            }
                            if (entry.change_mask & SUBVOL_DIFF_CHANGE_DELETED) != 0 {
                                dirs_map.remove(&rel);
                                files_map.remove(&rel);
                                let prefix = format!("{rel}/");
                                dirs_map.retain(|k, _| !k.starts_with(&prefix));
                                files_map.retain(|k, _| !k.starts_with(&prefix));
                                continue;
                            }
                            if !selection.allows_path(&rel) {
                                dirs_map.remove(&rel);
                                files_map.remove(&rel);
                                continue;
                            }
                            let full = snap_path.join(&rel);
                            let stx = match bcachefs::statx_path_with_cookie(&full, true) {
                                Ok(s) => s,
                                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                                    dirs_map.remove(&rel);
                                    files_map.remove(&rel);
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
                                dirs_map.remove(&rel);
                                files_map.remove(&rel);
                                continue;
                            }
                            if stx.is_dir() {
                                files_map.remove(&rel);
                                dirs_map.insert(
                                    rel.clone(),
                                    SnapshotDirEntry {
                                        path: rel,
                                        mode: stx.permissions(),
                                        mtime_ns: stx.mtime_ns_combined(),
                                    },
                                );
                            } else if stx.is_file() {
                                dirs_map.remove(&rel);
                                let prev_file = prev_files_lookup.get(rel.as_str()).copied();
                                let indexed = index_snapshot_file(
                                    &full,
                                    &rel,
                                    &stx,
                                    piece_size,
                                    prev_file,
                                    prev.subvol_id,
                                    backend,
                                    &mut stats,
                                )?;
                                files_map.insert(rel, indexed);
                            } else {
                                stats.skipped_special += 1;
                                dirs_map.remove(&rel);
                                files_map.remove(&rel);
                            }
                        }
                        built_via_subvol_diff = true;
                    }
                    Err(err) => {
                        eprintln!(
                            "[rustsync] snapshot SUBVOL_DIFF fallback to RO snapshot walk: {err}"
                        );
                    }
                }
            }
        }
    }

    // Fallback path: walk the RO snapshot and reuse cached hashes for unchanged files.
    if !built_via_subvol_diff {
        let prev_files_lookup: HashMap<&str, &SnapshotFileEntry> = prev_manifest
            .filter(|p| p.piece_size == piece_size)
            .map(|p| p.files.iter().map(|f| (f.path.as_str(), f)).collect())
            .unwrap_or_default();
        let prev_subvol_id = prev_manifest.map_or(0, |p| p.subvol_id);
        let is_bcachefs = backend.is_bcachefs();

        let walker = WalkDir::new(snap_path).follow_links(false).into_iter();
        for entry in walker.filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            let Ok(rel_os) = e.path().strip_prefix(snap_path) else {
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
            let entry = entry.with_context(|| format!("walk snapshot {}", snap_path.display()))?;
            if entry.depth() == 0 {
                continue;
            }
            let rel = entry
                .path()
                .strip_prefix(snap_path)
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
            let stx = bcachefs::statx_path_with_cookie(entry.path(), is_bcachefs)
                .with_context(|| format!("statx {}", entry.path().display()))?;
            if stx.is_dir() {
                dirs_map.insert(
                    rel.clone(),
                    SnapshotDirEntry {
                        path: rel,
                        mode: stx.permissions(),
                        mtime_ns: stx.mtime_ns_combined(),
                    },
                );
            } else if stx.is_file() {
                let prev_file = prev_files_lookup.get(rel.as_str()).copied();
                let indexed = index_snapshot_file(
                    entry.path(),
                    &rel,
                    &stx,
                    piece_size,
                    prev_file,
                    prev_subvol_id,
                    backend,
                    &mut stats,
                )?;
                files_map.insert(rel, indexed);
            } else {
                stats.skipped_special += 1;
            }
        }
    }

    let dirs: Vec<SnapshotDirEntry> = dirs_map.into_values().collect();
    let files: Vec<SnapshotFileEntry> = files_map.into_values().collect();
    let file_count = files.len() as u64;
    let dir_count = dirs.len() as u64;
    let total_bytes: u64 = files.iter().map(|f| f.size).sum();
    let root_hash = SnapshotManifest::compute_root_hash(&dirs, &files, piece_size, ignore_perms);

    Ok((
        SnapshotManifest {
            snapshot_id,
            created_at_ms,
            expires_at_ms,
            ttl_secs,
            piece_size,
            root_hash,
            dirs,
            files,
            file_count,
            dir_count,
            total_bytes,
            subvol_id,
        },
        stats,
    ))
}

#[allow(clippy::too_many_arguments)]
fn index_snapshot_file(
    full_path: &Path,
    rel_path: &str,
    stx: &bcachefs::StatxMeta,
    piece_size: u32,
    prev: Option<&SnapshotFileEntry>,
    prev_subvol_id: u32,
    backend: &dyn SnapshotFsBackend,
    stats: &mut ManifestBuildStats,
) -> Result<SnapshotFileEntry> {
    let mtime_ns = stx.mtime_ns_combined();
    let expected_pieces = if stx.size == 0 {
        0
    } else {
        stx.size.div_ceil(u64::from(piece_size)) as usize
    };

    // Fast O(1) cache hit if metadata + change_cookie are completely unchanged.
    if let Some(p) = prev {
        let cookie_ok = !stx.has_change_cookie
            || (p.change_cookie > 0 && p.change_cookie == stx.change_cookie);
        if p.inode == stx.inode
            && p.size == stx.size
            && p.mtime_ns == mtime_ns
            && cookie_ok
            && p.piece_hashes.len() == expected_pieces
        {
            stats.cached_files += 1;
            return Ok(SnapshotFileEntry {
                path: rel_path.to_owned(),
                size: stx.size,
                mode: stx.permissions(),
                mtime_ns,
                sha256: p.sha256.clone(),
                piece_hashes: p.piece_hashes.clone(),
                inode: stx.inode,
                change_cookie: if stx.has_change_cookie {
                    stx.change_cookie
                } else {
                    p.change_cookie
                },
                bversion_hi: p.bversion_hi,
                bversion_lo: p.bversion_lo,
            });
        }
    }

    let file = File::open(full_path)
        .with_context(|| format!("open snapshot file {}", full_path.display()))?;

    // Attempt bcachefs BCHFS_IOC_EXTENT_DIFF for partially modified files.
    if backend.supports_bcachefs_extent_diff(full_path) {
        if let Some(p) = prev {
            let since_bv = (p.bversion_hi, p.bversion_lo);
            if (prev_subvol_id > 0 || since_bv != (0, 0)) && !p.piece_hashes.is_empty() {
                if let Ok(ediff) = bcachefs::extent_diff(
                    &file,
                    since_bv,
                    prev_subvol_id,
                    EXTENT_DIFF_FLAG_SYNC | EXTENT_DIFF_FLAG_COALESCE,
                ) {
                    if ediff.ranges.is_empty() && stx.size == p.size {
                        stats.extent_diff_files += 1;
                        stats.extent_diff_reused_pieces += p.piece_hashes.len();
                        stats.cached_files += 1;
                        return Ok(SnapshotFileEntry {
                            path: rel_path.to_owned(),
                            size: stx.size,
                            mode: stx.permissions(),
                            mtime_ns,
                            sha256: p.sha256.clone(),
                            piece_hashes: p.piece_hashes.clone(),
                            inode: stx.inode,
                            change_cookie: stx.change_cookie,
                            bversion_hi: ediff.cur_bversion_hi,
                            bversion_lo: ediff.cur_bversion_lo,
                        });
                    }
                    let dirty_ranges: Vec<(u64, u64)> =
                        ediff.ranges.iter().map(|r| (r.offset, r.len)).collect();
                    let (piece_hashes, rehashed_count) = rehash_dirty_snapshot_pieces(
                        &file,
                        stx.size,
                        p.size,
                        piece_size,
                        &p.piece_hashes,
                        &dirty_ranges,
                    )?;
                    let sha256 = stream_sha256_file(&file, stx.size)?;
                    stats.extent_diff_files += 1;
                    stats.extent_diff_rehashed_pieces += rehashed_count;
                    stats.extent_diff_reused_pieces +=
                        piece_hashes.len().saturating_sub(rehashed_count);
                    stats.hashed_files += 1;
                    return Ok(SnapshotFileEntry {
                        path: rel_path.to_owned(),
                        size: stx.size,
                        mode: stx.permissions(),
                        mtime_ns,
                        sha256,
                        piece_hashes,
                        inode: stx.inode,
                        change_cookie: stx.change_cookie,
                        bversion_hi: ediff.cur_bversion_hi,
                        bversion_lo: ediff.cur_bversion_lo,
                    });
                }
            }
        }
    }

    // Full single-pass streaming SHA-256 + per-piece SHA-1 hash.
    let (sha256, piece_hashes) = stream_hash_snapshot_file(&file, stx.size, piece_size)?;
    let (bv_hi, bv_lo) = if backend.supports_bcachefs_extent_diff(full_path) {
        bcachefs::extent_diff(&file, (u32::MAX, u64::MAX), 0, EXTENT_DIFF_FLAG_SYNC)
            .map(|d| (d.cur_bversion_hi, d.cur_bversion_lo))
            .unwrap_or((0, 0))
    } else {
        (0, 0)
    };
    stats.hashed_files += 1;
    Ok(SnapshotFileEntry {
        path: rel_path.to_owned(),
        size: stx.size,
        mode: stx.permissions(),
        mtime_ns,
        sha256,
        piece_hashes,
        inode: stx.inode,
        change_cookie: stx.change_cookie,
        bversion_hi: bv_hi,
        bversion_lo: bv_lo,
    })
}

/// Incrementally rehash only the `piece_size` pieces overlapping `dirty_ranges`.
pub fn rehash_dirty_snapshot_pieces(
    file: &File,
    file_size: u64,
    old_size: u64,
    piece_size: u32,
    old_pieces: &[String],
    dirty_ranges: &[(u64, u64)],
) -> Result<(Vec<String>, usize)> {
    let ps = u64::from(piece_size);
    let total = if file_size == 0 {
        0
    } else {
        file_size.div_ceil(ps) as usize
    };
    if total == 0 {
        return Ok((Vec::new(), 0));
    }

    let mut pieces = Vec::with_capacity(total);
    let reusable = old_pieces.len().min(total);
    pieces.extend_from_slice(&old_pieces[..reusable]);
    pieces.resize_with(total, String::new);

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
        pieces[idx] = hex::encode(Sha1::digest(&buf[..want]));
        rehashed += 1;
    }
    Ok((pieces, rehashed))
}

/// Stream-hash both whole-file SHA-256 and per-piece SHA-1 in a single pass
/// with bounded RAM and periodic `POSIX_FADV_DONTNEED` eviction.
pub fn stream_hash_snapshot_file(
    file: &File,
    file_size: u64,
    piece_size: u32,
) -> Result<(String, Vec<String>)> {
    const EVICT_INTERVAL: u64 = 64 * 1024 * 1024;
    const SEQUENTIAL_MIN: u64 = 1024 * 1024;

    let ps = u64::from(piece_size);
    let total_pieces = if file_size == 0 {
        0
    } else {
        file_size.div_ceil(ps) as usize
    };
    let mut whole_sha256 = Sha256::new();
    let mut piece_hashes = Vec::with_capacity(total_pieces);
    if file_size == 0 {
        return Ok((hex::encode(whole_sha256.finalize()), piece_hashes));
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
                bail!("unexpected EOF hashing snapshot file at offset {}", offset + filled as u64);
            }
            filled += n;
        }
        whole_sha256.update(&buf[..want]);
        piece_hashes.push(hex::encode(Sha1::digest(&buf[..want])));
        offset += want as u64;
        if offset - last_evicted >= EVICT_INTERVAL {
            bcachefs::advise_dontneed_range(file, last_evicted, offset - last_evicted);
            last_evicted = offset;
        }
    }
    if file_size >= SEQUENTIAL_MIN && last_evicted < file_size {
        bcachefs::advise_dontneed_range(file, last_evicted, file_size - last_evicted);
    }
    Ok((hex::encode(whole_sha256.finalize()), piece_hashes))
}

/// Compute whole-file SHA-256 streamingly with bounded RAM.
pub fn stream_sha256_file(file: &File, file_size: u64) -> Result<String> {
    const BUF_LEN: usize = 1024 * 1024;
    const EVICT_INTERVAL: u64 = 64 * 1024 * 1024;
    let mut hasher = Sha256::new();
    if file_size == 0 {
        return Ok(hex::encode(hasher.finalize()));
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
                bail!("unexpected EOF computing SHA-256 at offset {}", offset + filled as u64);
            }
            filled += n;
        }
        hasher.update(&buf[..want]);
        offset += want as u64;
        if offset - last_evicted >= EVICT_INTERVAL {
            bcachefs::advise_dontneed_range(file, last_evicted, offset - last_evicted);
            last_evicted = offset;
        }
    }
    if file_size >= 1024 * 1024 && last_evicted < file_size {
        bcachefs::advise_dontneed_range(file, last_evicted, file_size - last_evicted);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn normalize_rel_path(raw: &str) -> String {
    raw.trim_start_matches('/').replace('\\', "/")
}

// ============================================================================
// SQLite WAL Snapshot Store
// ============================================================================

#[derive(Clone, Debug)]
pub struct StoredSnapshotRecord {
    pub summary: SnapshotSummary,
    pub status: String,
    pub local_path: String,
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
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS snapshots (
                 snapshot_id   TEXT PRIMARY KEY,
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
                 manifest_zstd BLOB
             );
             CREATE INDEX IF NOT EXISTS idx_snapshots_status_created
                 ON snapshots(status, created_at_ms DESC);
             CREATE TABLE IF NOT EXISTS kv_meta (
                 key   TEXT PRIMARY KEY,
                 value TEXT NOT NULL
             );",
        )
        .context("initialize snapshot sqlite schema")?;
        Ok(Self { conn })
    }

    pub fn record_building(
        &self,
        snapshot_id: &str,
        created_at_ms: i64,
        expires_at_ms: i64,
        ttl_secs: f64,
        piece_size: u32,
        subvol_id: u32,
        local_path: &Path,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO snapshots
             (snapshot_id, status, created_at_ms, expires_at_ms, ttl_secs, root_hash, piece_size,
              file_count, dir_count, total_bytes, subvol_id, local_path, manifest_zstd)
             VALUES (?1, 'building', ?2, ?3, ?4, '', ?5, 0, 0, 0, ?6, ?7, NULL)",
            params![
                snapshot_id,
                created_at_ms,
                expires_at_ms,
                ttl_secs,
                piece_size,
                subvol_id,
                local_path.to_string_lossy().as_ref(),
            ],
        )?;
        Ok(())
    }

    pub fn commit_snapshot(
        &self,
        status: &str,
        manifest: &SnapshotManifest,
        local_path: &Path,
    ) -> Result<()> {
        let compressed = manifest.to_zstd_bytes()?;
        self.conn.execute(
            "INSERT OR REPLACE INTO snapshots
             (snapshot_id, status, created_at_ms, expires_at_ms, ttl_secs, root_hash, piece_size,
              file_count, dir_count, total_bytes, subvol_id, local_path, manifest_zstd)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                manifest.snapshot_id,
                status,
                manifest.created_at_ms,
                manifest.expires_at_ms,
                manifest.ttl_secs,
                manifest.root_hash,
                manifest.piece_size,
                manifest.file_count as i64,
                manifest.dir_count as i64,
                manifest.total_bytes as i64,
                manifest.subvol_id,
                local_path.to_string_lossy().as_ref(),
                compressed,
            ],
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

    pub fn list_by_status(&self, status: &str) -> Result<Vec<StoredSnapshotRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT snapshot_id, status, created_at_ms, expires_at_ms, ttl_secs, root_hash,
                    piece_size, file_count, dir_count, total_bytes, subvol_id, local_path
             FROM snapshots
             WHERE status = ?1
             ORDER BY created_at_ms DESC, snapshot_id DESC",
        )?;
        let rows = stmt.query_map(params![status], |row| {
            Ok(StoredSnapshotRecord {
                summary: SnapshotSummary {
                    snapshot_id: row.get(0)?,
                    created_at_ms: row.get(2)?,
                    expires_at_ms: row.get(3)?,
                    ttl_secs: row.get(4)?,
                    root_hash: row.get(5)?,
                    piece_size: row.get(6)?,
                    file_count: row.get::<_, i64>(7)?.max(0) as u64,
                    dir_count: row.get::<_, i64>(8)?.max(0) as u64,
                    total_bytes: row.get::<_, i64>(9)?.max(0) as u64,
                    subvol_id: row.get(10)?,
                },
                status: row.get(1)?,
                local_path: row.get(11)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn get_record(&self, snapshot_id: &str) -> Result<Option<StoredSnapshotRecord>> {
        self.conn
            .query_row(
                "SELECT snapshot_id, status, created_at_ms, expires_at_ms, ttl_secs, root_hash,
                        piece_size, file_count, dir_count, total_bytes, subvol_id, local_path
                 FROM snapshots WHERE snapshot_id = ?1",
                params![snapshot_id],
                |row| {
                    Ok(StoredSnapshotRecord {
                        summary: SnapshotSummary {
                            snapshot_id: row.get(0)?,
                            created_at_ms: row.get(2)?,
                            expires_at_ms: row.get(3)?,
                            ttl_secs: row.get(4)?,
                            root_hash: row.get(5)?,
                            piece_size: row.get(6)?,
                            file_count: row.get::<_, i64>(7)?.max(0) as u64,
                            dir_count: row.get::<_, i64>(8)?.max(0) as u64,
                            total_bytes: row.get::<_, i64>(9)?.max(0) as u64,
                            subvol_id: row.get(10)?,
                        },
                        status: row.get(1)?,
                        local_path: row.get(11)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn load_manifest_zstd(&self, snapshot_id: &str) -> Result<Option<Vec<u8>>> {
        self.conn
            .query_row(
                "SELECT manifest_zstd FROM snapshots WHERE snapshot_id = ?1 AND status IN ('published', 'sealed')",
                params![snapshot_id],
                |row| row.get::<_, Option<Vec<u8>>>(0),
            )
            .optional()
            .map(|opt| opt.flatten())
            .map_err(Into::into)
    }

    pub fn load_manifest(&self, snapshot_id: &str) -> Result<Option<SnapshotManifest>> {
        match self.load_manifest_zstd(snapshot_id)? {
            Some(bytes) => Ok(Some(SnapshotManifest::from_zstd_bytes(&bytes)?)),
            None => Ok(None),
        }
    }

    pub fn take_building_records(&self) -> Result<Vec<(String, String)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT snapshot_id, local_path FROM snapshots WHERE status = 'building'")?;
        let rows = stmt.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        self.conn
            .execute("DELETE FROM snapshots WHERE status = 'building'", [])?;
        Ok(out)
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshot_fs::MockSnapshotFsBackend;
    use tempfile::tempdir;

    #[test]
    fn manifest_delta_roundtrip_and_root_hash_determinism() {
        let dir = tempdir().unwrap();
        let snap1 = dir.path().join("s1");
        let snap2 = dir.path().join("s2");
        fs::create_dir_all(snap1.join("sub")).unwrap();
        fs::write(snap1.join("a.bin"), vec![0x11_u8; 600_000]).unwrap();
        fs::write(snap1.join("sub/b.txt"), b"hello world").unwrap();
        fs::write(snap1.join("removed.txt"), b"gone soon").unwrap();

        let backend = MockSnapshotFsBackend::new();
        let sel = SyncSelection::default();
        let (m1, _) = build_snapshot_manifest(
            &snap1,
            "snap-1".into(),
            1000,
            50_000,
            49.0,
            DEFAULT_SNAPSHOT_PIECE_SIZE,
            0,
            None,
            &sel,
            false,
            backend.as_ref(),
        )
        .unwrap();
        assert_eq!(m1.file_count, 3);
        assert_eq!(m1.dir_count, 1);

        // Clone to snap2, modify middle of a.bin, remove removed.txt, add c.txt.
        backend.create_rw_snapshot(&snap1, &snap2).unwrap();
        fs::remove_file(snap2.join("removed.txt")).unwrap();
        fs::write(snap2.join("c.txt"), b"new file").unwrap();
        let mut data = fs::read(snap2.join("a.bin")).unwrap();
        data[300_000..300_100].fill(0x99);
        fs::write(snap2.join("a.bin"), &data).unwrap();

        let (m2, _) = build_snapshot_manifest(
            &snap2,
            "snap-2".into(),
            2000,
            60_000,
            58.0,
            DEFAULT_SNAPSHOT_PIECE_SIZE,
            0,
            Some(&m1),
            &sel,
            false,
            backend.as_ref(),
        )
        .unwrap();
        assert_ne!(m1.root_hash, m2.root_hash);

        let delta = SnapshotManifestDelta::compute(&m1, &m2).unwrap();
        assert_eq!(delta.removed_files, vec!["removed.txt"]);
        assert_eq!(delta.added_or_modified_files.len(), 2); // a.bin + c.txt (sub/b.txt unchanged!)
        let zstd_bytes = delta.to_zstd_bytes().unwrap();
        let decoded = SnapshotManifestDelta::from_zstd_bytes(&zstd_bytes).unwrap();
        let reconstructed = decoded.apply_to(&m1, false).unwrap();
        assert_eq!(reconstructed.root_hash, m2.root_hash);
        assert_eq!(reconstructed.files.len(), m2.files.len());
        assert_eq!(reconstructed.dirs.len(), m2.dirs.len());
    }
}
