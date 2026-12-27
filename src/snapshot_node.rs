//! Snapshot Streaming v3 (`rustsync-snapshot/3`) Publisher (`publish-snapshots`)
//! and Subscriber (`subscribe-snapshots`) engines.
//!
//! Architecture highlights:
//! - **Zero O(N) SQLite database**: stores only `kv_meta` + `snapshots` (tens of KiB).
//! - **Zero pre-scan instant publish**: `create_ro_snapshot()` + 1-row insert (<10 ms).
//! - **Nearest common snapshot ancestor incremental diff**: publisher intersects
//!   `published_on_disk ∩ owned_snapshot_ids`, prefers closest predecessor
//!   (`created_at_ms <= target.created_at_ms`, or closest successor if none),
//!   holds simultaneous `ConnLease` on both `S_target` and `S_base`, and streams
//!   `BCHFS_IOC_SUBVOL_DIFF` + `BCHFS_IOC_EXTENT_DIFF` (strictly WITHOUT
//!   `EXTENT_DIFF_FLAG_SYNC`) dirty extents into subscriber's CoW RW `staging`.
//! - **Full-streaming pipelined cold sync**: when no common base exists, runs
//!   concurrent work-stealing traversal (`--io-concurrency`, default 16 pub / 8 sub),
//!   8-batch sliding window over `NonBlockingFrameConn`, xattr zero-DB resume
//!   (`user.rustsync.snap`), and `--seed-from` CoW zero-copy (`FICLONERANGE`) with
//!   `--seed-verify=mtime-size|blake3`.

use crate::bcachefs::{
    self, EXTENT_DIFF_FLAG_COALESCE, EXTENT_DIFF_KIND_HOLE, SUBVOL_DIFF_CHANGE_DELETED,
    SUBVOL_DIFF_CHANGE_META_CHANGED, SUBVOL_DIFF_FLAG_INCLUDE_DELETED,
};
use crate::secret::ShareKey;
use crate::selective::SyncSelection;
use crate::snapshot_fs::{
    detect_snapshot_backend, SnapshotFsBackend, SnapshotFsBackendChoice, SnapshotFsKind,
};
use crate::snapshot_manifest::{
    get_file_snap_xattr, normalize_subpath, resolve_index_root, set_file_snap_xattr,
    stream_blake3_file, validate_piece_size, SeedVerifyMode, SnapshotStore, StoredSnapshotRecord,
    DEFAULT_SNAPSHOT_PIECE_SIZE, STREAM_FADVISE_WINDOW_BYTES, STREAM_IO_BUF_SIZE,
};
use crate::snapshot_policy::{
    compute_expires_at_ms, pick_next_snapshot, sample_next_interval_secs_os, sample_ttl_secs_os,
    select_common_base_snapshot, select_expired_for_gc, SnapshotPickPolicy,
    SnapshotScheduleConfig, SnapshotSummary,
};
use crate::snapshot_protocol::{
    encode_frame_bytes, encode_full_batch_raw, read_frame_blocking, try_read_frame, write_frame,
    BatchDirMeta, BatchFileMeta, ExtentPatchRange, FullBatchMetaPayload,
    IncrDeletesAndDirsPayload, LargeFileChunkPayload, NonBlockingFrameConn,
    PatchFileExtentsPayload, SmallFileItem, SmallFilesBatchPayload, SnapshotControlMsg,
    SnapshotErrorCode, SnapshotFrame, CHUNK_FLAG_FIRST, CHUNK_FLAG_LAST, EXTENT_PATCH_DATA,
    EXTENT_PATCH_HOLE, LARGE_FILE_CHUNK_BYTES, SMALL_FILES_BATCH_TARGET_BYTES,
    SMALL_FILE_THRESHOLD, SNAPSHOT_PROTOCOL_VERSION,
};
use crate::tls::{accept_psk, connect_psk};
use crate::webui::{mask_share_key, SyncWebUiServer, WebNodeConfig, WebRuntimeState};
use anyhow::{bail, Context, Result};
use filetime::FileTime;
use openssl::ssl::SslStream;
use rand::RngCore;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use walkdir::WalkDir;

pub const DEFAULT_PUBLISHER_IO_CONCURRENCY: usize = 16;
pub const DEFAULT_SUBSCRIBER_IO_CONCURRENCY: usize = 8;
pub use crate::sync_session::random_peer_id as default_peer_id;
const DEFAULT_MAX_BATCH_ENTRIES: u32 = 1024;
const DEFAULT_MAX_BATCH_BYTES: u64 = 64 * 1024 * 1024;
const MAX_IN_FLIGHT_BATCHES: usize = 8;
const PING_INTERVAL_SECS: u64 = 15;
const CLIENT_IDLE_DROP_SECS: u64 = 300;
const SUBSCRIBER_IDLE_DROP_SECS: u64 = 120;
const PROGRESS_LOG_INTERVAL_SECS: u64 = 10;

pub fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

fn generate_snapshot_id(created_at_ms: i64) -> String {
    let secs = (created_at_ms / 1000).max(0);
    let ms = (created_at_ms % 1000).max(0);
    let (y, m, d, hh, mm, ss) = unix_secs_to_utc_ymdhms(secs);
    let mut rnd = [0_u8; 4];
    rand::rngs::OsRng.fill_bytes(&mut rnd);
    format!(
        "snap-{y:04}{m:02}{d:02}-{hh:02}{mm:02}{ss:02}-{ms:03}-{}",
        hex::encode(rnd)
    )
}

fn unix_secs_to_utc_ymdhms(secs: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400) as u32;
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d, hh, mm, ss)
}

fn metadata_mtime_ns(meta: &fs::Metadata) -> i64 {
    meta.mtime()
        .saturating_mul(1_000_000_000)
        .saturating_add(meta.mtime_nsec())
}

fn set_path_mtime_ns(path: &Path, mtime_ns: i64) {
    let secs = mtime_ns.div_euclid(1_000_000_000);
    let nanos = mtime_ns.rem_euclid(1_000_000_000) as u32;
    let ft = FileTime::from_unix_time(secs, nanos);
    let _ = filetime::set_file_mtime(path, ft);
}

fn normalize_rel_path(rel: &Path) -> String {
    rel.to_string_lossy().replace('\\', "/")
}

fn validate_safe_rel_path(rel: &str) -> Result<()> {
    if rel.is_empty() || rel.starts_with('/') || rel.contains('\0') {
        bail!("unsafe relative path '{rel}'");
    }
    for comp in rel.split('/') {
        if comp.is_empty() || comp == "." || comp == ".." {
            bail!("unsafe relative path component in '{rel}'");
        }
    }
    Ok(())
}

fn ensure_writable_parent(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            if let Ok(meta) = fs::symlink_metadata(parent) {
                if !meta.is_dir() {
                    let _ = fs::remove_file(parent);
                    fs::create_dir_all(parent)?;
                } else if (meta.mode() & 0o200) == 0 {
                    let _ = fs::set_permissions(
                        parent,
                        fs::Permissions::from_mode((meta.mode() & 0o7777) | 0o700),
                    );
                }
            } else {
                fs::create_dir_all(parent)?;
            }
        }
    }
    Ok(())
}

fn prepare_target_file_path(dst: &Path) -> Result<()> {
    ensure_writable_parent(dst)?;
    if let Ok(meta) = fs::symlink_metadata(dst) {
        if meta.is_dir() {
            fs::remove_dir_all(dst)?;
        } else if meta.file_type().is_symlink() {
            fs::remove_file(dst)?;
        } else if (meta.mode() & 0o200) == 0 {
            let _ = fs::set_permissions(
                dst,
                fs::Permissions::from_mode((meta.mode() & 0o7777) | 0o600),
            );
        }
    }
    Ok(())
}

fn punch_hole_or_zero(file: &File, offset: u64, len: u64) -> io::Result<()> {
    if len == 0 {
        return Ok(());
    }
    let rc = unsafe {
        libc::fallocate(
            file.as_raw_fd(),
            libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
            offset as libc::off_t,
            len as libc::off_t,
        )
    };
    if rc == 0 {
        return Ok(());
    }
    let zero = vec![0_u8; (len as usize).min(256 * 1024)];
    let mut pos = offset;
    let mut rem = len;
    while rem > 0 {
        let take = (rem as usize).min(zero.len());
        file.write_all_at(&zero[..take], pos)?;
        pos += take as u64;
        rem -= take as u64;
    }
    Ok(())
}

fn local_copy_file_fadvise(src: &File, dst: &File) -> io::Result<u64> {
    bcachefs::advise_sequential(src);
    let mut buf = vec![0_u8; STREAM_IO_BUF_SIZE];
    let mut offset = 0_u64;
    let mut last_evicted = 0_u64;
    loop {
        let n = src.read_at(&mut buf, offset)?;
        if n == 0 {
            break;
        }
        dst.write_all_at(&buf[..n], offset)?;
        offset += n as u64;
        if offset.saturating_sub(last_evicted) >= STREAM_FADVISE_WINDOW_BYTES {
            let win = offset - last_evicted;
            bcachefs::advise_dontneed_range(src, last_evicted, win);
            bcachefs::advise_dontneed_range(dst, last_evicted, win);
            last_evicted = offset;
        }
    }
    if offset > 1024 * 1024 {
        let win = offset.saturating_sub(last_evicted);
        bcachefs::advise_dontneed_range(src, last_evicted, win);
        bcachefs::advise_dontneed_range(dst, last_evicted, win);
    }
    Ok(offset)
}

/// Commutative per-transferred-file contribution to the full-streaming digest.
fn xor_file_transfer_digest(acc: &mut [u8; 32], batch_id: u32, file_index: u32, file_b3: &[u8; 32]) {
    let mut h = blake3::Hasher::new();
    h.update(&batch_id.to_be_bytes());
    h.update(&file_index.to_be_bytes());
    h.update(file_b3);
    let d = h.finalize();
    for (a, b) in acc.iter_mut().zip(d.as_bytes().iter()) {
        *a ^= *b;
    }
}

fn finalize_full_stream_digest(
    meta_hasher: &blake3::Hasher,
    transfer_xor: &[u8; 32],
    total_files: u64,
    total_dirs: u64,
    total_bytes: u64,
) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"rsnp3-full:");
    h.update(meta_hasher.finalize().as_bytes());
    h.update(transfer_xor);
    h.update(&total_files.to_be_bytes());
    h.update(&total_dirs.to_be_bytes());
    h.update(&total_bytes.to_be_bytes());
    hex::encode(h.finalize().as_bytes())
}

fn feed_incr_deletes_dirs_hash(h: &mut blake3::Hasher, p: &IncrDeletesAndDirsPayload) {
    h.update(b"del:");
    for rf in &p.removed_files {
        h.update(b"f");
        h.update(&(rf.len() as u32).to_be_bytes());
        h.update(rf.as_bytes());
    }
    for rd in &p.removed_dirs {
        h.update(b"d");
        h.update(&(rd.len() as u32).to_be_bytes());
        h.update(rd.as_bytes());
    }
    for d in &p.dirs {
        h.update(b"m");
        h.update(&(d.path.len() as u32).to_be_bytes());
        h.update(d.path.as_bytes());
        h.update(&d.mode.to_be_bytes());
        h.update(&d.mtime_ns.to_be_bytes());
    }
}

fn feed_incr_file_hash(
    h: &mut blake3::Hasher,
    path: &str,
    size: u64,
    mode: u32,
    mtime_ns: i64,
    file_b3: &[u8; 32],
) {
    h.update(b"file:");
    h.update(&(path.len() as u32).to_be_bytes());
    h.update(path.as_bytes());
    h.update(&size.to_be_bytes());
    h.update(&mode.to_be_bytes());
    h.update(&mtime_ns.to_be_bytes());
    h.update(file_b3);
}

fn feed_incr_patch_hash(h: &mut blake3::Hasher, p: &PatchFileExtentsPayload) {
    h.update(b"patch:");
    h.update(&[p.flags]);
    h.update(&(p.path.len() as u32).to_be_bytes());
    h.update(p.path.as_bytes());
    h.update(&p.final_size.to_be_bytes());
    h.update(&p.mode.to_be_bytes());
    h.update(&p.mtime_ns.to_be_bytes());
    for r in &p.ranges {
        h.update(&[r.kind]);
        h.update(&r.offset.to_be_bytes());
        h.update(&r.len.to_be_bytes());
        if r.kind == EXTENT_PATCH_DATA {
            h.update(&r.data);
        }
    }
}

// ============================================================================
// Shared WebUI Snapshot Runtime State DTOs
// ============================================================================

#[derive(Clone, Debug, Default, Serialize)]
pub struct SnapshotActiveOp {
    pub kind: String,
    pub sync_mode: Option<String>,
    pub snapshot_id: String,
    pub base_snapshot_id: Option<String>,
    pub progress_bytes: u64,
    pub total_bytes: u64,
    pub files_processed: u64,
    pub dirs_processed: u64,
    pub files_seeded_cow: u64,
    pub bytes_seeded_cow: u64,
    pub files_resumed_xattr: u64,
    pub files_downloaded: u64,
    pub completed_pieces: u64,
    pub total_pieces: u64,
    pub rate_bps: u64,
    pub started_at_ms: i64,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct SnapshotTransferStats {
    pub snapshots_published: u64,
    pub snapshots_received: u64,
    pub snapshots_zero_transfer_skips: u64,
    pub snapshots_expired_gc: u64,
    pub snapshots_aborted_expired: u64,
    pub bytes_downloaded: u64,
    pub bytes_cloned_cow: u64,
    pub bytes_seeded_cow: u64,
    pub files_seeded_cow: u64,
    pub files_resumed_xattr: u64,
    pub bytes_resumed_xattr: u64,
    pub bytes_uploaded: u64,
    pub pieces_downloaded: u64,
    pub pieces_cloned_cow: u64,
    pub subvol_diff_builds: u64,
    pub full_streaming_syncs: u64,
    pub extent_diff_files: u64,
    pub cow_savings_ratio: f64,
}

impl SnapshotTransferStats {
    pub fn recompute_ratio(&mut self) {
        let saved = self
            .bytes_cloned_cow
            .saturating_add(self.bytes_resumed_xattr);
        let denom = saved.saturating_add(self.bytes_downloaded);
        self.cow_savings_ratio = if denom == 0 {
            0.0
        } else {
            (saved as f64) / (denom as f64)
        };
    }
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct SnapshotWebState {
    pub role: String,
    pub fs_backend: String,
    pub root: String,
    pub subpath: Option<String>,
    pub snapshot_dir: String,
    pub endpoint: String,
    pub device_name: String,
    pub share_id: String,
    pub interval_secs: Option<f64>,
    pub exp_factor: Option<f64>,
    pub max_ttl_secs: Option<f64>,
    pub pick_policy: Option<String>,
    pub seed_verify: Option<String>,
    pub io_concurrency: usize,
    pub min_retain: usize,
    pub gc_grace_secs: Option<u64>,
    pub piece_size: u32,
    pub next_snapshot_at_ms: Option<i64>,
    pub local_latest_id: Option<String>,
    pub local_latest_created_at_ms: Option<i64>,
    pub last_sync_mode: Option<String>,
    pub last_base_snapshot_id: Option<String>,
    pub active_op: Option<SnapshotActiveOp>,
    pub stats: SnapshotTransferStats,
    pub snapshots: Vec<SnapshotSummary>,
    pub remote_snapshots: Vec<SnapshotSummary>,
}

// ============================================================================
// Publisher Engine (`publish-snapshots`)
// ============================================================================

#[derive(Clone, Debug)]
pub struct PublisherConfig {
    pub root: PathBuf,
    pub subpath: Option<PathBuf>,
    pub snapshot_dir: Option<PathBuf>,
    pub listen: String,
    pub key: ShareKey,
    pub device_name: String,
    pub peer_id: [u8; 20],
    pub schedule: SnapshotScheduleConfig,
    pub fs_backend_choice: SnapshotFsBackendChoice,
    pub piece_size: u32,
    pub io_concurrency: usize,
    pub selection: SyncSelection,
    pub ignore_file_path: Option<PathBuf>,
    pub ignore_perms: bool,
    pub web_listen: Option<String>,
    pub web_token: Option<String>,
}

impl PublisherConfig {
    pub fn resolve_snapshot_dir(&self) -> Result<PathBuf> {
        if let Some(dir) = &self.snapshot_dir {
            return Ok(dir.clone());
        }
        let canon = fs::canonicalize(&self.root)
            .with_context(|| format!("canonicalize publisher root {}", self.root.display()))?;
        let name = canon
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("root");
        if let Some(parent) = canon.parent() {
            if parent != canon {
                let root_dev = fs::symlink_metadata(&canon)?.dev();
                let parent_dev = fs::symlink_metadata(parent)?.dev();
                if root_dev == parent_dev {
                    return Ok(parent.join(format!(".{name}.rustsync-snapshots")));
                }
            }
        }
        Ok(canon.join(".rustsync-snapshots"))
    }
}

/// Tracks cloned active `TcpStream` handles for a managed folder or listener
/// so stopping the folder can immediately call `shutdown(Shutdown::Both)` on
/// every live socket, giving remote peers millisecond-level EOF instead of
/// leaving orphaned `ESTABLISHED` connections with Recv-Q buildup.
#[derive(Default)]
pub struct ActiveTcpTracker {
    next_id: AtomicU64,
    closed: AtomicBool,
    streams: Mutex<HashMap<u64, TcpStream>>,
}

impl ActiveTcpTracker {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    pub fn active_count(&self) -> usize {
        self.streams.lock().map(|m| m.len()).unwrap_or(0)
    }

    /// Register an active `TcpStream` by cloning its socket handle. Returns
    /// `None` (and immediately shuts down the stream) if the tracker has
    /// already been closed.
    pub fn register(self: &Arc<Self>, stream: &TcpStream) -> Option<ActiveTcpGuard> {
        let Ok(cloned) = stream.try_clone() else {
            return None;
        };
        let mut map = self.streams.lock().unwrap();
        if self.closed.load(Ordering::SeqCst) {
            drop(map);
            let _ = cloned.shutdown(Shutdown::Both);
            return None;
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        map.insert(id, cloned);
        Some(ActiveTcpGuard {
            tracker: Arc::clone(self),
            id,
        })
    }

    /// Mark the tracker closed and immediately `shutdown(Shutdown::Both)` every
    /// tracked socket. Returns the number of live sockets shut down.
    pub fn shutdown_all(&self) -> usize {
        self.closed.store(true, Ordering::SeqCst);
        let drained: Vec<TcpStream> = {
            let mut map = self.streams.lock().unwrap();
            map.drain().map(|(_, s)| s).collect()
        };
        let count = drained.len();
        for s in drained {
            let _ = s.shutdown(Shutdown::Both);
        }
        count
    }
}

pub struct ActiveTcpGuard {
    tracker: Arc<ActiveTcpTracker>,
    id: u64,
}

impl Drop for ActiveTcpGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.tracker.streams.lock() {
            map.remove(&self.id);
        }
    }
}

struct PublishedEntry {
    summary: SnapshotSummary,
    path: PathBuf,
}

struct PublisherInner {
    cfg: PublisherConfig,
    schedule: RwLock<SnapshotScheduleConfig>,
    schedule_notify: (Mutex<u64>, Condvar),
    active_streams: Arc<ActiveTcpTracker>,
    subpath: Option<PathBuf>,
    snapshot_dir: PathBuf,
    backend: Arc<dyn SnapshotFsBackend>,
    store: Mutex<SnapshotStore>,
    published: RwLock<HashMap<String, PublishedEntry>>,
    leases: Mutex<HashMap<String, usize>>,
    generation: AtomicU64,
    stop: Arc<AtomicBool>,
    web_runtime: Arc<WebRuntimeState>,
    web_state: RwLock<SnapshotWebState>,
}

/// Connection-scoped multi-snapshot lease holding both `S_target` and optional
/// `S_base` simultaneously so GC can never destroy either snapshot mid-transfer.
struct ConnLease<'a> {
    inner: &'a PublisherInner,
    active_ids: Vec<String>,
}

impl<'a> ConnLease<'a> {
    fn new(inner: &'a PublisherInner) -> Self {
        Self {
            inner,
            active_ids: Vec::new(),
        }
    }

    fn hold_ids(&mut self, ids: &[&str]) -> bool {
        let mut unique: Vec<String> = Vec::with_capacity(ids.len());
        for &id in ids {
            if !id.is_empty() && !unique.iter().any(|x| x == id) {
                unique.push(id.to_owned());
            }
        }
        if self.active_ids == unique {
            return self
                .inner
                .published
                .read()
                .map(|m| unique.iter().all(|id| m.contains_key(id)))
                .unwrap_or(false);
        }
        self.release();
        let ok = {
            let mut leases = self.inner.leases.lock().unwrap();
            let pub_map = self.inner.published.read().unwrap();
            if unique.iter().all(|id| pub_map.contains_key(id)) {
                for id in &unique {
                    *leases.entry(id.clone()).or_insert(0) += 1;
                }
                true
            } else {
                false
            }
        };
        if ok {
            self.active_ids = unique;
        }
        ok
    }

    fn release(&mut self) {
        if self.active_ids.is_empty() {
            return;
        }
        let prev = std::mem::take(&mut self.active_ids);
        if let Ok(mut leases) = self.inner.leases.lock() {
            for id in prev {
                if let Some(cnt) = leases.get_mut(&id) {
                    *cnt = cnt.saturating_sub(1);
                    if *cnt == 0 {
                        leases.remove(&id);
                    }
                }
            }
        }
    }
}

impl<'a> Drop for ConnLease<'a> {
    fn drop(&mut self) {
        self.release();
    }
}

impl PublisherInner {
    fn current_summaries(&self) -> Vec<SnapshotSummary> {
        let mut list: Vec<SnapshotSummary> = self
            .published
            .read()
            .unwrap()
            .values()
            .map(|e| e.summary.clone())
            .collect();
        list.sort_by(|a, b| {
            (b.created_at_ms, b.snapshot_id.as_str()).cmp(&(a.created_at_ms, a.snapshot_id.as_str()))
        });
        list
    }

    fn effective_selection(&self) -> SyncSelection {
        self.web_runtime
            .current_selection()
            .with_excluded_prefix(".rustsync-snapshots")
    }

    fn sync_web_state(&self) {
        let snaps = self.current_summaries();
        let latest = snaps.first().cloned();
        if let Ok(mut ws) = self.web_state.write() {
            ws.snapshots = snaps;
            ws.local_latest_id = latest.as_ref().map(|s| s.snapshot_id.clone());
            ws.local_latest_created_at_ms = latest.as_ref().map(|s| s.created_at_ms);
            ws.stats.recompute_ratio();
            self.web_runtime.set_snapshot_state(ws.clone());
        }
    }

    fn current_schedule(&self) -> SnapshotScheduleConfig {
        self.schedule.read().unwrap().clone()
    }

    fn bump_schedule_notify(&self) {
        if let Ok(mut gen) = self.schedule_notify.0.lock() {
            *gen = gen.wrapping_add(1);
        }
        self.schedule_notify.1.notify_all();
    }

    /// Hot-update Poisson schedule & GC retention parameters without stopping
    /// the folder, disconnecting active peers, or releasing `ConnLease`s.
    fn update_schedule(&self, new_schedule: SnapshotScheduleConfig) -> Result<()> {
        new_schedule.validate()?;
        {
            let mut guard = self.schedule.write().unwrap();
            *guard = new_schedule.clone();
        }
        self.web_runtime
            .set_rescan_interval_secs(new_schedule.interval_secs.round().max(1.0) as u64);
        if let Ok(mut ws) = self.web_state.write() {
            ws.interval_secs = Some(new_schedule.interval_secs);
            ws.exp_factor = Some(new_schedule.exp_factor);
            ws.max_ttl_secs = new_schedule.max_ttl_secs;
            ws.min_retain = new_schedule.min_retain;
            ws.gc_grace_secs = Some(new_schedule.gc_grace_secs);
            self.web_runtime.set_snapshot_state(ws.clone());
        }
        self.web_runtime.push_event(
            "config_reload",
            None,
            None,
            format!(
                "hot-updated snapshot schedule (interval={}s, exp_factor={:.6}, min_retain={}, max_ttl={:?}, gc_grace={}s)",
                new_schedule.interval_secs,
                new_schedule.exp_factor,
                new_schedule.min_retain,
                new_schedule.max_ttl_secs,
                new_schedule.gc_grace_secs,
            ),
        );
        self.bump_schedule_notify();
        eprintln!(
            "[rustsync-snap] hot-updated schedule in place (interval={}s, exp_factor={:.6}, min_retain={}, max_ttl={:?}, gc_grace={}s; active_conns={})",
            new_schedule.interval_secs,
            new_schedule.exp_factor,
            new_schedule.min_retain,
            new_schedule.max_ttl_secs,
            new_schedule.gc_grace_secs,
            self.active_streams.active_count(),
        );
        Ok(())
    }

    fn notify_stop(&self) -> usize {
        self.stop.store(true, Ordering::SeqCst);
        self.bump_schedule_notify();
        self.active_streams.shutdown_all()
    }
}

#[derive(Clone)]
pub struct SnapshotPublisherDispatcher {
    inner: Arc<PublisherInner>,
}

impl SnapshotPublisherDispatcher {
    pub fn handle_tls_connection(
        &self,
        tls: SslStream<TcpStream>,
        peer_addr: SocketAddr,
    ) -> Result<()> {
        handle_publisher_tls_client(Arc::clone(&self.inner), tls, peer_addr)
    }

    pub fn web_runtime(&self) -> Arc<WebRuntimeState> {
        Arc::clone(&self.inner.web_runtime)
    }

    pub fn update_schedule(&self, schedule: SnapshotScheduleConfig) -> Result<()> {
        self.inner.update_schedule(schedule)
    }

    pub fn current_schedule(&self) -> SnapshotScheduleConfig {
        self.inner.current_schedule()
    }

    pub fn shutdown_and_stop(&self) -> usize {
        self.inner.notify_stop()
    }

    pub fn active_connection_count(&self) -> usize {
        self.inner.active_streams.active_count()
    }

    pub fn active_lease_count(&self) -> usize {
        self.inner
            .leases
            .lock()
            .map(|m| m.values().sum())
            .unwrap_or(0)
    }
}

pub struct SnapshotPublisher {
    inner: Arc<PublisherInner>,
    listener: Option<TcpListener>,
    local_addr: SocketAddr,
    webui_addr: Option<SocketAddr>,
}

impl SnapshotPublisher {
    pub fn start(cfg: PublisherConfig) -> Result<Self> {
        let backend = detect_snapshot_backend(cfg.fs_backend_choice, &cfg.root)?;
        Self::start_with_backend(cfg, backend)
    }

    pub fn start_managed(
        cfg: PublisherConfig,
        external_listener: bool,
        external_webui: bool,
        stop: Arc<AtomicBool>,
    ) -> Result<Self> {
        let backend = detect_snapshot_backend(cfg.fs_backend_choice, &cfg.root)?;
        Self::start_managed_with_backend(cfg, backend, external_listener, external_webui, stop)
    }

    #[doc(hidden)]
    pub fn start_with_backend(
        cfg: PublisherConfig,
        backend: Arc<dyn SnapshotFsBackend>,
    ) -> Result<Self> {
        Self::start_managed_with_backend(cfg, backend, false, false, Arc::new(AtomicBool::new(false)))
    }

    #[doc(hidden)]
    pub fn start_managed_with_backend(
        mut cfg: PublisherConfig,
        backend: Arc<dyn SnapshotFsBackend>,
        external_listener: bool,
        external_webui: bool,
        stop: Arc<AtomicBool>,
    ) -> Result<Self> {
        cfg.schedule.validate()?;
        cfg.piece_size = validate_piece_size(cfg.piece_size)?;
        if cfg.io_concurrency == 0 {
            cfg.io_concurrency = DEFAULT_PUBLISHER_IO_CONCURRENCY;
        }
        cfg.io_concurrency = cfg.io_concurrency.clamp(1, 128);
        backend.validate_publisher_root(&cfg.root)?;

        let subpath = normalize_subpath(cfg.subpath.as_deref())?;
        if let Some(sp) = subpath.as_ref() {
            let target_sub = cfg.root.join(sp);
            if !target_sub.exists() || !target_sub.is_dir() {
                bail!(
                    "publisher --subpath '{}' does not exist or is not a directory under '{}'",
                    sp.display(),
                    cfg.root.display()
                );
            }
        }

        let snapshot_dir = cfg.resolve_snapshot_dir()?;
        fs::create_dir_all(&snapshot_dir)
            .with_context(|| format!("create snapshot dir {}", snapshot_dir.display()))?;
        let db_path = snapshot_dir.join(".rustsync-snapshots.db");
        let store = SnapshotStore::open(&db_path)?;

        // Recover previously published snapshots still present on disk.
        let mut published_map = HashMap::new();
        for rec in store.list_by_status("published")? {
            let p = PathBuf::from(&rec.local_path);
            if p.exists() {
                let mut summary = rec.summary;
                if summary.subvol_id == 0 {
                    if let Some(sv) = backend.subvol_id(&p) {
                        summary.subvol_id = sv;
                    }
                }
                published_map.insert(
                    summary.snapshot_id.clone(),
                    PublishedEntry { summary, path: p },
                );
            } else {
                let _ = store.delete_snapshot_record(&rec.summary.snapshot_id);
            }
        }
        // Clean any legacy v2 `building` records (v3 publishes instantaneously).
        for rec in store.list_by_status("building")? {
            let p = PathBuf::from(&rec.local_path);
            let _ = backend.destroy_snapshot(&p);
            let _ = store.delete_snapshot_record(&rec.summary.snapshot_id);
        }

        let (listener, local_addr) = if external_listener {
            let parsed = cfg
                .listen
                .parse::<SocketAddr>()
                .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
            (None, parsed)
        } else {
            let l = TcpListener::bind(&cfg.listen)
                .with_context(|| format!("bind snapshot publisher on {}", cfg.listen))?;
            let addr = l.local_addr()?;
            (Some(l), addr)
        };

        let caps = if backend.is_bcachefs() {
            bcachefs::detect_fs_capabilities(&cfg.root)
        } else {
            bcachefs::FsCapabilities::default()
        };
        let display_root = resolve_index_root(&cfg.root, subpath.as_deref());
        let node_cfg = WebNodeConfig {
            root: display_root.to_string_lossy().into_owned(),
            device_name: cfg.device_name.clone(),
            peer_id: hex::encode(cfg.peer_id),
            share_id: hex::encode(cfg.key.share_id()),
            key_type: cfg.key.key_type.to_string(),
            key_masked: mask_share_key(&format!(
                "{}{}",
                cfg.key.key_type,
                hex::encode(&cfg.key.body)
            )),
            read_only: false,
            role: "snapshot-publisher".to_owned(),
            endpoint: local_addr.to_string(),
            ignore_perms: cfg.ignore_perms,
            keep_alive: true,
            initial_conflict_policy: "snapshot-streaming-v3".to_owned(),
            rescan_interval_secs: cfg.schedule.interval_secs.round() as u64,
            watch_mode_requested: format!("snapshot-v3-{}", backend.name()),
            capabilities: caps.into(),
            versioning: (&crate::versioning::VersioningConfig::disabled()).into(),
            ignore_file: cfg
                .ignore_file_path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            started_at: now_unix_ms() / 1000,
        };
        let web_runtime = Arc::new(WebRuntimeState::new(
            display_root,
            node_cfg,
            cfg.selection.clone(),
            cfg.ignore_file_path.clone(),
            crate::versioning::VersioningConfig::disabled(),
        )?);
        web_runtime.set_watch_info(&format!("snapshot-v3-{}", backend.name()), 0, false, false);
        web_runtime.set_phase("idle");

        let mut webui_addr = None;
        if !external_webui {
            if let Some(listen_addr) = &cfg.web_listen {
                let server = SyncWebUiServer::bind(
                    listen_addr,
                    Arc::clone(&web_runtime),
                    cfg.web_token.clone(),
                )?;
                webui_addr = Some(server.local_addr()?);
                server.spawn();
            }
        }

        let init_ws = SnapshotWebState {
            role: "publisher".to_owned(),
            fs_backend: backend.name().to_owned(),
            root: cfg.root.to_string_lossy().into_owned(),
            subpath: subpath.as_ref().map(|p| p.to_string_lossy().into_owned()),
            snapshot_dir: snapshot_dir.to_string_lossy().into_owned(),
            endpoint: local_addr.to_string(),
            device_name: cfg.device_name.clone(),
            share_id: hex::encode(cfg.key.share_id()),
            interval_secs: Some(cfg.schedule.interval_secs),
            exp_factor: Some(cfg.schedule.exp_factor),
            max_ttl_secs: cfg.schedule.max_ttl_secs,
            pick_policy: None,
            seed_verify: None,
            io_concurrency: cfg.io_concurrency,
            min_retain: cfg.schedule.min_retain,
            gc_grace_secs: Some(cfg.schedule.gc_grace_secs),
            piece_size: cfg.piece_size,
            ..Default::default()
        };

        let init_schedule = cfg.schedule.clone();
        let inner = Arc::new(PublisherInner {
            cfg,
            schedule: RwLock::new(init_schedule),
            schedule_notify: (Mutex::new(0), Condvar::new()),
            active_streams: ActiveTcpTracker::new(),
            subpath,
            snapshot_dir,
            backend,
            store: Mutex::new(store),
            published: RwLock::new(published_map),
            leases: Mutex::new(HashMap::new()),
            generation: AtomicU64::new(1),
            stop,
            web_runtime,
            web_state: RwLock::new(init_ws),
        });
        inner.sync_web_state();

        Ok(Self {
            inner,
            listener,
            local_addr,
            webui_addr,
        })
    }

    pub fn web_runtime(&self) -> Arc<WebRuntimeState> {
        Arc::clone(&self.inner.web_runtime)
    }

    pub fn dispatcher(&self) -> SnapshotPublisherDispatcher {
        SnapshotPublisherDispatcher {
            inner: Arc::clone(&self.inner),
        }
    }

    pub fn share_key(&self) -> &ShareKey {
        &self.inner.cfg.key
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn webui_addr(&self) -> Option<SocketAddr> {
        self.webui_addr
    }

    pub fn stop_handle(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.inner.stop)
    }

    pub fn current_snapshots(&self) -> Vec<SnapshotSummary> {
        self.inner.current_summaries()
    }

    pub fn stats(&self) -> SnapshotTransferStats {
        self.inner.web_state.read().unwrap().stats.clone()
    }

    /// Instant zero-prescan publish of one RO CoW snapshot.
    pub fn publish_once(&self, ttl_override_secs: Option<f64>) -> Result<SnapshotSummary> {
        publish_snapshot_inner(&self.inner, ttl_override_secs)
    }

    pub fn run_gc_once(&self, now_ms: Option<i64>) -> Result<Vec<String>> {
        run_publisher_gc_inner(&self.inner, now_ms.unwrap_or_else(now_unix_ms))
    }

    pub fn spawn_background(self) -> PublisherHandle {
        let local_addr = self.local_addr;
        let webui_addr = self.webui_addr;
        let inner = Arc::clone(&self.inner);
        let listener = self.listener;

        let handle = thread::spawn(move || {
            let _ = run_publisher_loops(inner, listener);
        });
        PublisherHandle {
            inner: self.inner,
            local_addr,
            webui_addr,
            join: Some(handle),
        }
    }

    pub fn serve_forever(self) -> Result<()> {
        eprintln!(
            "[rustsync-snap] v3 publisher listening on {} (backend={}, root={}, subpath={:?}, dir={}, io_concurrency={}, interval={}s, exp_factor={:.6})",
            self.local_addr,
            self.inner.backend.name(),
            self.inner.cfg.root.display(),
            self.inner.subpath.as_ref().map(|p| p.display().to_string()),
            self.inner.snapshot_dir.display(),
            self.inner.cfg.io_concurrency,
            self.inner.cfg.schedule.interval_secs,
            self.inner.cfg.schedule.exp_factor,
        );
        run_publisher_loops(self.inner, self.listener)
    }
}

pub struct PublisherHandle {
    inner: Arc<PublisherInner>,
    local_addr: SocketAddr,
    webui_addr: Option<SocketAddr>,
    join: Option<thread::JoinHandle<()>>,
}

impl PublisherHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn webui_addr(&self) -> Option<SocketAddr> {
        self.webui_addr
    }

    pub fn publish_once(&self, ttl_override_secs: Option<f64>) -> Result<SnapshotSummary> {
        publish_snapshot_inner(&self.inner, ttl_override_secs)
    }

    pub fn run_gc_once(&self, now_ms: Option<i64>) -> Result<Vec<String>> {
        run_publisher_gc_inner(&self.inner, now_ms.unwrap_or_else(now_unix_ms))
    }

    pub fn current_snapshots(&self) -> Vec<SnapshotSummary> {
        self.inner.current_summaries()
    }

    pub fn stats(&self) -> SnapshotTransferStats {
        self.inner.web_state.read().unwrap().stats.clone()
    }

    pub fn update_schedule(&self, schedule: SnapshotScheduleConfig) -> Result<()> {
        self.inner.update_schedule(schedule)
    }

    pub fn active_connection_count(&self) -> usize {
        self.inner.active_streams.active_count()
    }

    pub fn stop(mut self) {
        self.inner.notify_stop();
        let _ = TcpStream::connect(self.local_addr);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

impl Drop for PublisherHandle {
    fn drop(&mut self) {
        self.inner.notify_stop();
        let _ = TcpStream::connect(self.local_addr);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ScheduleWaitOutcome {
    Elapsed,
    ScheduleUpdated,
    Stopped,
}

fn wait_schedule_or_stop(
    inner: &PublisherInner,
    dur: Duration,
    seen_gen: u64,
) -> ScheduleWaitOutcome {
    let deadline = Instant::now() + dur;
    let mut guard = inner.schedule_notify.0.lock().unwrap();
    loop {
        if inner.stop.load(Ordering::Relaxed) {
            return ScheduleWaitOutcome::Stopped;
        }
        if *guard != seen_gen {
            return ScheduleWaitOutcome::ScheduleUpdated;
        }
        let now = Instant::now();
        if now >= deadline {
            return ScheduleWaitOutcome::Elapsed;
        }
        let step = (deadline - now).min(Duration::from_millis(200));
        let (next_guard, _) = inner
            .schedule_notify
            .1
            .wait_timeout(guard, step)
            .unwrap();
        guard = next_guard;
    }
}

fn run_publisher_loops(inner: Arc<PublisherInner>, listener: Option<TcpListener>) -> Result<()> {
    let pub_inner = Arc::clone(&inner);
    let pub_thread = thread::spawn(move || {
        if pub_inner.current_schedule().publish_immediately {
            let t0 = Instant::now();
            match publish_snapshot_inner(&pub_inner, None) {
                Ok(snap) => {
                    eprintln!(
                        "[rustsync-snap] initial snapshot {} published in {:.2}ms (subvol={}, ttl={:.1}s, zero-prescan)",
                        snap.snapshot_id,
                        t0.elapsed().as_secs_f64() * 1000.0,
                        snap.subvol_id,
                        snap.ttl_secs,
                    );
                }
                Err(err) => {
                    eprintln!("[rustsync-snap] initial publish failed: {err:#}");
                    pub_inner.web_runtime.push_event(
                        "error",
                        None,
                        None,
                        format!("initial publish failed: {err}"),
                    );
                }
            }
        }

        while !pub_inner.stop.load(Ordering::Relaxed) {
            let seen_gen = *pub_inner.schedule_notify.0.lock().unwrap();
            let sched = pub_inner.current_schedule();
            let delay_secs = sample_next_interval_secs_os(&sched);
            let target_ms = now_unix_ms().saturating_add((delay_secs * 1000.0).round() as i64);
            if let Ok(mut ws) = pub_inner.web_state.write() {
                ws.next_snapshot_at_ms = Some(target_ms);
                pub_inner.web_runtime.set_snapshot_state(ws.clone());
            }
            match wait_schedule_or_stop(&pub_inner, Duration::from_secs_f64(delay_secs), seen_gen) {
                ScheduleWaitOutcome::Stopped => break,
                ScheduleWaitOutcome::ScheduleUpdated => continue,
                ScheduleWaitOutcome::Elapsed => {}
            }
            let t0 = Instant::now();
            match publish_snapshot_inner(&pub_inner, None) {
                Ok(snap) => {
                    eprintln!(
                        "[rustsync-snap] published {} in {:.2}ms (subvol={}, ttl={:.1}s)",
                        snap.snapshot_id,
                        t0.elapsed().as_secs_f64() * 1000.0,
                        snap.subvol_id,
                        snap.ttl_secs,
                    );
                }
                Err(err) => {
                    eprintln!("[rustsync-snap] publish error: {err:#}");
                    pub_inner.web_runtime.push_event(
                        "error",
                        None,
                        None,
                        format!("publish snapshot failed: {err}"),
                    );
                }
            }
        }
    });

    let gc_inner = Arc::clone(&inner);
    let gc_thread = thread::spawn(move || {
        while !gc_inner.stop.load(Ordering::Relaxed) {
            let seen_gen = *gc_inner.schedule_notify.0.lock().unwrap();
            let sched = gc_inner.current_schedule();
            let sweep_secs = (sched.interval_secs * 0.5).clamp(0.5, 5.0);
            match wait_schedule_or_stop(&gc_inner, Duration::from_secs_f64(sweep_secs), seen_gen) {
                ScheduleWaitOutcome::Stopped => break,
                ScheduleWaitOutcome::Elapsed | ScheduleWaitOutcome::ScheduleUpdated => {}
            }
            match run_publisher_gc_inner(&gc_inner, now_unix_ms()) {
                Ok(removed) if !removed.is_empty() => {
                    eprintln!(
                        "[rustsync-snap] GC destroyed {} expired snapshot(s): {:?}",
                        removed.len(),
                        removed
                    );
                }
                Ok(_) => {}
                Err(err) => {
                    eprintln!("[rustsync-snap] GC error: {err:#}");
                }
            }
        }
    });

    let mut client_threads = Vec::new();
    if let Some(listener) = listener {
        let _ = listener.set_nonblocking(true);
        while !inner.stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, peer_addr)) => {
                    let _ = stream.set_nonblocking(false);
                    let conn_inner = Arc::clone(&inner);
                    client_threads.push(thread::spawn(move || {
                        if let Err(err) = handle_publisher_client(conn_inner, stream, peer_addr) {
                            eprintln!("[rustsync-snap] peer {peer_addr} ended: {err}");
                        }
                    }));
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(50));
                }
                Err(err) => {
                    eprintln!("[rustsync-snap] accept error: {err}");
                    thread::sleep(Duration::from_millis(100));
                }
            }
        }
    } else {
        while !inner.stop.load(Ordering::Relaxed) {
            let seen_gen = *inner.schedule_notify.0.lock().unwrap();
            if wait_schedule_or_stop(&inner, Duration::from_millis(200), seen_gen)
                == ScheduleWaitOutcome::Stopped
            {
                break;
            }
        }
    }

    // Wake scheduler/GC threads and actively shut down all live client sockets.
    inner.notify_stop();
    let _ = pub_thread.join();
    let _ = gc_thread.join();
    for t in client_threads {
        let _ = t.join();
    }
    if let Ok(store) = inner.store.lock() {
        store.checkpoint_truncate();
    }
    Ok(())
}

/// Instantaneous zero-prescan RO snapshot creation & publication (<10 ms).
fn publish_snapshot_inner(
    inner: &PublisherInner,
    ttl_override_secs: Option<f64>,
) -> Result<SnapshotSummary> {
    let created_at_ms = now_unix_ms();
    let snapshot_id = generate_snapshot_id(created_at_ms);
    let snap_path = inner.snapshot_dir.join(&snapshot_id);

    let subvol_id = inner
        .backend
        .create_ro_snapshot(&inner.cfg.root, &snap_path)?;
    let sched = inner.current_schedule();
    let ttl_secs = ttl_override_secs.unwrap_or_else(|| sample_ttl_secs_os(&sched));
    let expires_at_ms = compute_expires_at_ms(created_at_ms, ttl_secs);

    let summary = SnapshotSummary {
        snapshot_id: snapshot_id.clone(),
        created_at_ms,
        expires_at_ms,
        ttl_secs,
        root_hash: String::new(),
        piece_size: inner.cfg.piece_size,
        file_count: 0,
        dir_count: 0,
        total_bytes: 0,
        subvol_id,
        base_snapshot_id: None,
        stream_digest: String::new(),
    };

    {
        let store = inner.store.lock().unwrap();
        let seq = store.next_seq()?;
        store.insert_snapshot(&StoredSnapshotRecord {
            seq,
            status: "published".to_owned(),
            local_path: snap_path.to_string_lossy().into_owned(),
            summary: summary.clone(),
        })?;
    }

    {
        let mut pub_map = inner.published.write().unwrap();
        pub_map.insert(
            snapshot_id.clone(),
            PublishedEntry {
                summary: summary.clone(),
                path: snap_path,
            },
        );
    }
    inner.generation.fetch_add(1, Ordering::SeqCst);

    if let Ok(mut ws) = inner.web_state.write() {
        ws.stats.snapshots_published = ws.stats.snapshots_published.saturating_add(1);
    }
    inner.web_runtime.push_event(
        "snapshot_publish",
        Some(&summary.snapshot_id),
        None,
        format!("instant RO snapshot (subvol={}, ttl={:.1}s)", subvol_id, ttl_secs),
    );
    inner.sync_web_state();

    Ok(summary)
}

fn run_publisher_gc_inner(inner: &PublisherInner, now_ms: i64) -> Result<Vec<String>> {
    let summaries = inner.current_summaries();
    let active_leases: HashSet<String> = inner.leases.lock().unwrap().keys().cloned().collect();
    let sched = inner.current_schedule();
    let grace_ms = (sched.gc_grace_secs as i64).saturating_mul(1000);
    let to_expire = select_expired_for_gc(
        &summaries,
        now_ms,
        sched.min_retain,
        &HashSet::new(),
        &active_leases,
        grace_ms,
    );
    if to_expire.is_empty() {
        return Ok(Vec::new());
    }

    let mut destroyed = Vec::new();
    for id in to_expire {
        let in_flight = inner
            .leases
            .lock()
            .unwrap()
            .get(&id)
            .copied()
            .unwrap_or(0)
            > 0;
        if in_flight {
            continue;
        }
        let removed_entry = inner.published.write().unwrap().remove(&id);
        if let Some(entry) = removed_entry {
            if let Err(err) = inner.backend.destroy_snapshot(&entry.path) {
                eprintln!(
                    "[rustsync-snap] failed to destroy expired snapshot {}: {err:#}",
                    entry.path.display()
                );
                inner.published.write().unwrap().insert(id, entry);
                continue;
            }
            let _ = inner.store.lock().unwrap().delete_snapshot_record(&id);
            destroyed.push(id.clone());
            inner.web_runtime.push_event(
                "snapshot_gc",
                Some(&id),
                None,
                "expired RO snapshot destroyed",
            );
        }
    }

    if !destroyed.is_empty() {
        inner.generation.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut ws) = inner.web_state.write() {
            ws.stats.snapshots_expired_gc = ws
                .stats
                .snapshots_expired_gc
                .saturating_add(destroyed.len() as u64);
        }
        inner.sync_web_state();
    }
    Ok(destroyed)
}

fn handle_publisher_client(
    inner: Arc<PublisherInner>,
    stream: TcpStream,
    peer_addr: SocketAddr,
) -> Result<()> {
    let tls = accept_psk(stream, &inner.cfg.key).context("TLS-PSK accept failed")?;
    handle_publisher_tls_client(inner, tls, peer_addr)
}

fn handle_publisher_tls_client(
    inner: Arc<PublisherInner>,
    mut tls: SslStream<TcpStream>,
    peer_addr: SocketAddr,
) -> Result<()> {
    let Some(_tcp_guard) = inner.active_streams.register(tls.get_ref()) else {
        bail!("publisher stopped before handling connection from {peer_addr}");
    };
    let peer_key = peer_addr.to_string();
    let _ = tls.get_ref().set_nodelay(true);
    let _ = tls.get_ref().set_read_timeout(Some(Duration::from_secs(30)));
    let _ = tls.get_ref().set_write_timeout(Some(Duration::from_secs(60)));
    inner
        .web_runtime
        .peer_connected(&peer_key, &peer_key, SNAPSHOT_PROTOCOL_VERSION);

    let res = handle_publisher_client_inner(&inner, &mut tls, &peer_key);
    let err_msg = res.as_ref().err().map(|e| format!("{e:#}"));
    inner
        .web_runtime
        .peer_disconnected(&peer_key, err_msg, false);
    res
}

fn handle_publisher_client_inner(
    inner: &PublisherInner,
    tls: &mut SslStream<TcpStream>,
    peer_key: &str,
) -> Result<()> {
    let expected_share = hex::encode(inner.cfg.key.share_id());
    let hello = read_frame_blocking(tls)?;
    match hello {
        SnapshotFrame::Control(SnapshotControlMsg::Hello {
            protocol,
            share_id_hex,
            device_name,
            peer_id_hex,
        }) => {
            if protocol != SNAPSHOT_PROTOCOL_VERSION {
                let _ = write_frame(
                    tls,
                    &SnapshotFrame::Control(SnapshotControlMsg::Error {
                        code: SnapshotErrorCode::ProtocolMismatch,
                        message: format!(
                            "expected {SNAPSHOT_PROTOCOL_VERSION}, got {protocol}"
                        ),
                    }),
                );
                bail!("protocol mismatch: {protocol}");
            }
            if !share_id_hex.eq_ignore_ascii_case(&expected_share) {
                let _ = write_frame(
                    tls,
                    &SnapshotFrame::Control(SnapshotControlMsg::Error {
                        code: SnapshotErrorCode::ShareMismatch,
                        message: "share_id mismatch".to_owned(),
                    }),
                );
                bail!("share_id mismatch");
            }
            inner
                .web_runtime
                .peer_identified(peer_key, &device_name, &peer_id_hex);
            write_frame(
                tls,
                &SnapshotFrame::Control(SnapshotControlMsg::HelloAck {
                    protocol: SNAPSHOT_PROTOCOL_VERSION.to_owned(),
                    share_id_hex: expected_share,
                    device_name: inner.cfg.device_name.clone(),
                    peer_id_hex: hex::encode(inner.cfg.peer_id),
                    server_now_ms: now_unix_ms(),
                    snapshots: inner.current_summaries(),
                }),
            )?;
        }
        other => bail!("expected Hello, got {other:?}"),
    }

    let mut seen_gen = inner.generation.load(Ordering::SeqCst);
    let mut last_activity = Instant::now();
    let mut conn_lease = ConnLease::new(inner);
    inner.web_runtime.peer_state(peer_key, "idle", None);

    while !inner.stop.load(Ordering::Relaxed) {
        let cur_gen = inner.generation.load(Ordering::SeqCst);
        if cur_gen != seen_gen {
            write_frame(
                tls,
                &SnapshotFrame::Control(SnapshotControlMsg::SnapshotListUpdate {
                    server_now_ms: now_unix_ms(),
                    snapshots: inner.current_summaries(),
                }),
            )?;
            seen_gen = cur_gen;
        }

        let _ = tls.get_ref().set_read_timeout(Some(Duration::from_millis(500)));
        match try_read_frame(tls) {
            Ok(Some(frame)) => {
                last_activity = Instant::now();
                let _ = tls.get_ref().set_read_timeout(Some(Duration::from_secs(120)));
                match frame {
                    SnapshotFrame::Control(SnapshotControlMsg::ListSnapshots) => {
                        seen_gen = inner.generation.load(Ordering::SeqCst);
                        write_frame(
                            tls,
                            &SnapshotFrame::Control(SnapshotControlMsg::SnapshotList {
                                server_now_ms: now_unix_ms(),
                                snapshots: inner.current_summaries(),
                            }),
                        )?;
                    }
                    SnapshotFrame::Control(SnapshotControlMsg::Ping {
                        seq,
                        lease_snapshot_id,
                        base_lease_snapshot_id,
                    }) => {
                        let mut want: Vec<&str> = Vec::new();
                        if let Some(ref sid) = lease_snapshot_id {
                            want.push(sid.as_str());
                        }
                        if let Some(ref bid) = base_lease_snapshot_id {
                            want.push(bid.as_str());
                        }
                        if !want.is_empty() && !conn_lease.hold_ids(&want) {
                            write_frame(
                                tls,
                                &SnapshotFrame::Control(SnapshotControlMsg::Error {
                                    code: SnapshotErrorCode::SnapshotExpired,
                                    message: format!("leased snapshot(s) {:?} expired", want),
                                }),
                            )?;
                            continue;
                        }
                        inner.web_runtime.peer_heartbeat(peer_key);
                        write_frame(
                            tls,
                            &SnapshotFrame::Control(SnapshotControlMsg::Pong {
                                seq,
                                server_now_ms: now_unix_ms(),
                            }),
                        )?;
                    }
                    SnapshotFrame::Control(SnapshotControlMsg::SyncSnapshot {
                        target_snapshot_id,
                        owned_snapshot_ids,
                        seed_verify,
                        ignore_perms,
                        max_batch_entries,
                        max_batch_bytes,
                    }) => {
                        inner.web_runtime.peer_state(peer_key, "syncing", None);
                        let res = serve_sync_snapshot(
                            inner,
                            tls,
                            peer_key,
                            &mut conn_lease,
                            &target_snapshot_id,
                            &owned_snapshot_ids,
                            &seed_verify,
                            ignore_perms || inner.cfg.ignore_perms,
                            max_batch_entries.clamp(64, 8192) as usize,
                            max_batch_bytes.clamp(1024 * 1024, 256 * 1024 * 1024),
                        );
                        conn_lease.release();
                        inner.web_runtime.peer_state(peer_key, "idle", None);
                        res?;
                        last_activity = Instant::now();
                    }
                    SnapshotFrame::Control(_) => {}
                    other => bail!("unexpected client frame: {other:?}"),
                }
            }
            Ok(None) => {
                if last_activity.elapsed() > Duration::from_secs(CLIENT_IDLE_DROP_SECS) {
                    bail!("client idle timeout");
                }
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn serve_sync_snapshot(
    inner: &PublisherInner,
    tls: &mut SslStream<TcpStream>,
    peer_key: &str,
    conn_lease: &mut ConnLease<'_>,
    target_id: &str,
    owned_ids: &[String],
    seed_verify_str: &str,
    ignore_perms: bool,
    max_batch_entries: usize,
    max_batch_bytes: u64,
) -> Result<()> {
    let seed_verify = SeedVerifyMode::parse(seed_verify_str).unwrap_or(SeedVerifyMode::MtimeSize);

    // 1. Lookup target snapshot & choose nearest common base snapshot under lock.
    let (target_summary, target_path, base_choice) = {
        let pub_map = inner.published.read().unwrap();
        let Some(target_entry) = pub_map.get(target_id) else {
            write_frame(
                tls,
                &SnapshotFrame::Control(SnapshotControlMsg::Error {
                    code: SnapshotErrorCode::SnapshotExpired,
                    message: format!("snapshot '{target_id}' expired or destroyed"),
                }),
            )?;
            return Ok(());
        };
        let summaries: Vec<SnapshotSummary> =
            pub_map.values().map(|e| e.summary.clone()).collect();
        let owned_set: HashSet<String> = owned_ids.iter().cloned().collect();
        let base = select_common_base_snapshot(&summaries, &owned_set, &target_entry.summary)
            .and_then(|bs| {
                pub_map
                    .get(&bs.snapshot_id)
                    .map(|be| (be.summary.clone(), be.path.clone()))
            });
        (target_entry.summary.clone(), target_entry.path.clone(), base)
    };

    // 2. Acquire simultaneous ConnLease on target (and base if incremental).
    let base_choice = if let Some((bs, bp)) = base_choice {
        if conn_lease.hold_ids(&[target_id, &bs.snapshot_id]) {
            Some((bs, bp))
        } else if conn_lease.hold_ids(&[target_id]) {
            None
        } else {
            write_frame(
                tls,
                &SnapshotFrame::Control(SnapshotControlMsg::Error {
                    code: SnapshotErrorCode::SnapshotExpired,
                    message: format!("snapshot '{target_id}' expired before lease"),
                }),
            )?;
            return Ok(());
        }
    } else if !conn_lease.hold_ids(&[target_id]) {
        write_frame(
            tls,
            &SnapshotFrame::Control(SnapshotControlMsg::Error {
                code: SnapshotErrorCode::SnapshotExpired,
                message: format!("snapshot '{target_id}' expired before lease"),
            }),
        )?;
        return Ok(());
    } else {
        None
    };

    let target_idx = resolve_index_root(&target_path, inner.subpath.as_deref());
    let selection = inner.effective_selection();

    if let Some((base_summary, base_path)) = base_choice {
        let base_idx = resolve_index_root(&base_path, inner.subpath.as_deref());
        serve_incremental_sync(
            inner,
            tls,
            peer_key,
            &target_summary,
            &target_idx,
            &base_summary,
            &base_idx,
            &selection,
            ignore_perms,
            seed_verify,
        )
    } else {
        serve_full_streaming_sync(
            inner,
            tls,
            peer_key,
            conn_lease,
            &target_summary,
            &target_idx,
            &selection,
            ignore_perms,
            seed_verify,
            max_batch_entries,
            max_batch_bytes,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn serve_incremental_sync(
    inner: &PublisherInner,
    tls: &mut SslStream<TcpStream>,
    peer_key: &str,
    target: &SnapshotSummary,
    target_idx: &Path,
    base: &SnapshotSummary,
    base_idx: &Path,
    selection: &SyncSelection,
    ignore_perms: bool,
    seed_verify: SeedVerifyMode,
) -> Result<()> {
    let t0 = Instant::now();
    let started_ms = now_unix_ms();

    let use_bcachefs_diff = inner.backend.is_bcachefs()
        && inner.backend.supports_bcachefs_subvol_diff(target_idx)
        && base.subvol_id > 0
        && target.subvol_id > 0;

    let mut removed_files: HashSet<String> = HashSet::new();
    let mut removed_dirs: HashSet<String> = HashSet::new();
    let mut changed_dirs: BTreeMap<String, (u32, i64)> = BTreeMap::new();
    let mut changed_files: BTreeMap<String, (u64, u32, i64, bool)> = BTreeMap::new(); // (size, mode, mtime_ns, existed_in_base)

    let mut skipped_meta_only = 0_u64;
    let mode_label = if use_bcachefs_diff {
        let dir = File::open(target_idx)
            .with_context(|| format!("open target snapshot index {}", target_idx.display()))?;
        match bcachefs::subvol_diff(&dir, 0, base.subvol_id, SUBVOL_DIFF_FLAG_INCLUDE_DELETED) {
            Ok(diff) => {
                skipped_meta_only = collect_bcachefs_subvol_diff_changes(
                    &diff.entries,
                    target_idx,
                    base_idx,
                    selection,
                    ignore_perms,
                    &mut removed_files,
                    &mut removed_dirs,
                    &mut changed_dirs,
                    &mut changed_files,
                )?;
                "incremental-subvol-diff"
            }
            Err(err) => {
                eprintln!(
                    "[rustsync-snap] SUBVOL_DIFF({} -> {}) fell back to tree diff: {err}",
                    base.snapshot_id, target.snapshot_id
                );
                collect_tree_diff_changes(
                    target_idx,
                    base_idx,
                    selection,
                    ignore_perms,
                    inner.backend.kind() == SnapshotFsKind::TestMock
                        || seed_verify == SeedVerifyMode::Blake3,
                    &mut removed_files,
                    &mut removed_dirs,
                    &mut changed_dirs,
                    &mut changed_files,
                )?;
                "incremental-tree-diff"
            }
        }
    } else {
        collect_tree_diff_changes(
            target_idx,
            base_idx,
            selection,
            ignore_perms,
            inner.backend.kind() == SnapshotFsKind::TestMock
                || seed_verify == SeedVerifyMode::Blake3,
            &mut removed_files,
            &mut removed_dirs,
            &mut changed_dirs,
            &mut changed_files,
        )?;
        "incremental-tree-diff"
    };

    // Zero changes after filtering -> O(1) SyncIdentical fast path!
    if removed_files.is_empty()
        && removed_dirs.is_empty()
        && changed_dirs.is_empty()
        && changed_files.is_empty()
    {
        write_frame(
            tls,
            &SnapshotFrame::Control(SnapshotControlMsg::SyncIdentical {
                target_snapshot_id: target.snapshot_id.clone(),
                base_snapshot_id: base.snapshot_id.clone(),
                created_at_ms: target.created_at_ms,
                expires_at_ms: target.expires_at_ms,
                ttl_secs: target.ttl_secs,
            }),
        )?;
        if let Ok(mut ws) = inner.web_state.write() {
            ws.last_sync_mode = Some("identical-cow".to_owned());
            ws.last_base_snapshot_id = Some(base.snapshot_id.clone());
            ws.stats.snapshots_zero_transfer_skips =
                ws.stats.snapshots_zero_transfer_skips.saturating_add(1);
            if mode_label == "incremental-subvol-diff" {
                ws.stats.subvol_diff_builds = ws.stats.subvol_diff_builds.saturating_add(1);
            }
            inner.web_runtime.set_snapshot_state(ws.clone());
        }
        eprintln!(
            "[rustsync-snap] {} identical to base {} ({}, skipped_meta_only={}, {:.2}ms, 0 B sent)",
            target.snapshot_id,
            base.snapshot_id,
            mode_label,
            skipped_meta_only,
            t0.elapsed().as_secs_f64() * 1000.0
        );
        return Ok(());
    }

    if let Ok(mut ws) = inner.web_state.write() {
        ws.active_op = Some(SnapshotActiveOp {
            kind: "uploading".to_owned(),
            sync_mode: Some(mode_label.to_owned()),
            snapshot_id: target.snapshot_id.clone(),
            base_snapshot_id: Some(base.snapshot_id.clone()),
            started_at_ms: started_ms,
            ..Default::default()
        });
        inner.web_runtime.set_snapshot_state(ws.clone());
    }

    write_frame(
        tls,
        &SnapshotFrame::Control(SnapshotControlMsg::SyncStart {
            target_snapshot_id: target.snapshot_id.clone(),
            base_snapshot_id: Some(base.snapshot_id.clone()),
            mode: mode_label.to_owned(),
            created_at_ms: target.created_at_ms,
            expires_at_ms: target.expires_at_ms,
            ttl_secs: target.ttl_secs,
            ignore_perms,
        }),
    )?;

    let mut stream_hasher = blake3::Hasher::new();
    stream_hasher.update(b"rsnp3-incr:");
    stream_hasher.update(base.snapshot_id.as_bytes());

    let mut rem_files_vec: Vec<String> = removed_files.into_iter().collect();
    rem_files_vec.sort();
    let mut rem_dirs_vec: Vec<String> = removed_dirs.into_iter().collect();
    // Deepest first for deletions.
    rem_dirs_vec.sort_by(|a, b| (b.len(), b.as_str()).cmp(&(a.len(), a.as_str())));
    let mut dirs_vec: Vec<BatchDirMeta> = changed_dirs
        .into_iter()
        .map(|(path, (mode, mtime_ns))| BatchDirMeta {
            path,
            mode,
            mtime_ns,
        })
        .collect();
    // Shallowest first for directory creations.
    dirs_vec.sort_by(|a, b| (a.path.len(), a.path.as_str()).cmp(&(b.path.len(), b.path.as_str())));

    let files_removed_cnt = rem_files_vec.len() as u64;
    let dirs_removed_cnt = rem_dirs_vec.len() as u64;
    let dirs_changed_cnt = dirs_vec.len() as u64;
    let files_changed_cnt = changed_files.len() as u64;

    if !rem_files_vec.is_empty() || !rem_dirs_vec.is_empty() || !dirs_vec.is_empty() {
        // Send deletes & dirs in bounded chunks of 4096 items.
        const CHUNK: usize = 4096;
        let max_len = rem_files_vec.len().max(rem_dirs_vec.len()).max(dirs_vec.len());
        let mut idx = 0;
        while idx < max_len {
            let rf_end = (idx + CHUNK).min(rem_files_vec.len());
            let rd_end = (idx + CHUNK).min(rem_dirs_vec.len());
            let d_end = (idx + CHUNK).min(dirs_vec.len());
            let payload = IncrDeletesAndDirsPayload {
                removed_files: if idx < rem_files_vec.len() {
                    rem_files_vec[idx..rf_end].to_vec()
                } else {
                    Vec::new()
                },
                removed_dirs: if idx < rem_dirs_vec.len() {
                    rem_dirs_vec[idx..rd_end].to_vec()
                } else {
                    Vec::new()
                },
                dirs: if idx < dirs_vec.len() {
                    dirs_vec[idx..d_end].to_vec()
                } else {
                    Vec::new()
                },
            };
            feed_incr_deletes_dirs_hash(&mut stream_hasher, &payload);
            write_frame(tls, &SnapshotFrame::IncrDeletesAndDirs(payload))?;
            idx += CHUNK;
        }
    }

    let can_extent_diff = inner.backend.is_bcachefs()
        && inner.backend.supports_bcachefs_extent_diff(target_idx)
        && base.subvol_id > 0;

    let mut small_batch: Vec<SmallFileItem> = Vec::new();
    let mut small_batch_bytes = 0_usize;
    let mut bytes_sent = 0_u64;
    let mut extent_diff_used = 0_u64;

    for (rel_path, (size, mode, mtime_ns, existed_in_base)) in changed_files {
        let abs_target = target_idx.join(&rel_path);

        // Try bcachefs EXTENT_DIFF (strictly WITHOUT EXTENT_DIFF_FLAG_SYNC!) for
        // existing modified files so only dirty extents cross the wire.
        if existed_in_base && can_extent_diff && size > 0 {
            if let Ok(file) = File::open(&abs_target) {
                if let Ok(ediff) =
                    bcachefs::extent_diff(&file, (0, 0), base.subvol_id, EXTENT_DIFF_FLAG_COALESCE)
                {
                    if !small_batch.is_empty() {
                        let sent = flush_small_batch(
                            tls,
                            0,
                            &mut small_batch,
                            &mut small_batch_bytes,
                            Some(&mut stream_hasher),
                        )?;
                        bytes_sent += sent;
                    }
                    let sent = stream_extent_patch_frames(
                        tls,
                        &file,
                        &rel_path,
                        size,
                        mode,
                        mtime_ns,
                        &ediff.ranges,
                        &mut stream_hasher,
                    )?;
                    bytes_sent += sent;
                    extent_diff_used += 1;
                    inner
                        .web_runtime
                        .record_transfer_chunk(&rel_path, peer_key, true, sent, None);
                    continue;
                }
            }
        }

        // Full file transfer (new file, small file, or non-bcachefs).
        if size <= SMALL_FILE_THRESHOLD {
            let data = fs::read(&abs_target)
                .with_context(|| format!("read RO snapshot file {}", abs_target.display()))?;
            let b3 = *blake3::hash(&data).as_bytes();
            let item_len = data.len();
            if !small_batch.is_empty()
                && small_batch_bytes + item_len > SMALL_FILES_BATCH_TARGET_BYTES
            {
                let sent = flush_small_batch(
                    tls,
                    0,
                    &mut small_batch,
                    &mut small_batch_bytes,
                    Some(&mut stream_hasher),
                )?;
                bytes_sent += sent;
                inner
                    .web_runtime
                    .record_transfer_chunk("", peer_key, true, sent, None);
            }
            small_batch_bytes += item_len;
            small_batch.push(SmallFileItem {
                file_index: 0,
                path: rel_path,
                mode,
                mtime_ns,
                blake3: b3,
                data,
            });
        } else {
            if !small_batch.is_empty() {
                let sent = flush_small_batch(
                    tls,
                    0,
                    &mut small_batch,
                    &mut small_batch_bytes,
                    Some(&mut stream_hasher),
                )?;
                bytes_sent += sent;
                inner
                    .web_runtime
                    .record_transfer_chunk("", peer_key, true, sent, None);
            }
            let (sent, file_b3) =
                stream_large_file_blocking(tls, &abs_target, &rel_path, 0, 0, size, mode, mtime_ns)?;
            feed_incr_file_hash(&mut stream_hasher, &rel_path, size, mode, mtime_ns, &file_b3);
            bytes_sent += sent;
            inner
                .web_runtime
                .record_transfer_chunk(&rel_path, peer_key, true, sent, None);
        }
    }

    if !small_batch.is_empty() {
        let sent = flush_small_batch(
            tls,
            0,
            &mut small_batch,
            &mut small_batch_bytes,
            Some(&mut stream_hasher),
        )?;
        bytes_sent += sent;
        inner
            .web_runtime
            .record_transfer_chunk("", peer_key, true, sent, None);
    }

    let stream_blake3 = hex::encode(stream_hasher.finalize().as_bytes());
    write_frame(
        tls,
        &SnapshotFrame::Control(SnapshotControlMsg::SyncEnd {
            target_snapshot_id: target.snapshot_id.clone(),
            stream_blake3,
            files_changed: files_changed_cnt,
            dirs_changed: dirs_changed_cnt,
            files_removed: files_removed_cnt,
            dirs_removed: dirs_removed_cnt,
            bytes_sent,
            total_files: 0,
            total_dirs: 0,
            total_bytes: 0,
        }),
    )?;

    if let Ok(mut ws) = inner.web_state.write() {
        ws.active_op = None;
        ws.last_sync_mode = Some(mode_label.to_owned());
        ws.last_base_snapshot_id = Some(base.snapshot_id.clone());
        ws.stats.bytes_uploaded = ws.stats.bytes_uploaded.saturating_add(bytes_sent);
        if mode_label == "incremental-subvol-diff" {
            ws.stats.subvol_diff_builds = ws.stats.subvol_diff_builds.saturating_add(1);
        }
        ws.stats.extent_diff_files = ws.stats.extent_diff_files.saturating_add(extent_diff_used);
        inner.web_runtime.set_snapshot_state(ws.clone());
    }

    eprintln!(
        "[rustsync-snap] {} incremental sync from {} complete ({}, {:.1}ms, +{}f/+{}d/-{}f/-{}d, skipped_meta_only={}, extent_diff={}, sent={} B)",
        target.snapshot_id,
        base.snapshot_id,
        mode_label,
        t0.elapsed().as_secs_f64() * 1000.0,
        files_changed_cnt,
        dirs_changed_cnt,
        files_removed_cnt,
        dirs_removed_cnt,
        skipped_meta_only,
        extent_diff_used,
        bytes_sent,
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn collect_bcachefs_subvol_diff_changes(
    entries: &[bcachefs::SubvolDiffEntry],
    target_idx: &Path,
    base_idx: &Path,
    selection: &SyncSelection,
    ignore_perms: bool,
    removed_files: &mut HashSet<String>,
    removed_dirs: &mut HashSet<String>,
    changed_dirs: &mut BTreeMap<String, (u32, i64)>,
    changed_files: &mut BTreeMap<String, (u64, u32, i64, bool)>,
) -> Result<u64> {
    let target_dev = fs::symlink_metadata(target_idx)?.dev();
    let mut skipped_meta_only = 0_u64;

    for e in entries {
        let rel = e.path.trim_matches('/').to_owned();
        if rel.is_empty() || validate_safe_rel_path(&rel).is_err() {
            continue;
        }
        if !selection.allows_path(&rel) {
            continue;
        }
        if (e.change_mask & SUBVOL_DIFF_CHANGE_DELETED) != 0 {
            let is_dir = e.d_type == (libc::DT_DIR as u8)
                || (e.bi_mode & (libc::S_IFMT as u32)) == (libc::S_IFDIR as u32)
                || base_idx
                    .join(&rel)
                    .symlink_metadata()
                    .is_ok_and(|m| m.is_dir());
            if is_dir {
                removed_dirs.insert(rel);
            } else {
                removed_files.insert(rel);
            }
            continue;
        }

        let abs_target = target_idx.join(&rel);
        let Ok(meta) = fs::symlink_metadata(&abs_target) else {
            continue;
        };
        if meta.dev() != target_dev || meta.file_type().is_symlink() {
            continue;
        }

        // Pure META_CHANGED (no CREATED/MODIFIED/DELETED/RENAMED) is most often
        // caused by `relatime` atime-only inode updates on read. Skip by default
        // whenever all synced fields (type, ino, size, mtime_ns, and mode when
        // !ignore_perms) match `S_base`.
        let meta_only = e.change_mask == SUBVOL_DIFF_CHANGE_META_CHANGED;
        let base_meta = base_idx.join(&rel).symlink_metadata().ok();

        if meta.is_dir() {
            let mode = meta.mode() & 0o7777;
            let mtime_ns = metadata_mtime_ns(&meta);
            let existed_as_dir_in_base = base_meta.as_ref().is_some_and(|m| m.is_dir());
            if meta_only {
                if let Some(bm) = base_meta.as_ref().filter(|m| m.is_dir()) {
                    let perms_same = ignore_perms || (bm.mode() & 0o7777) == mode;
                    if perms_same && metadata_mtime_ns(bm) == mtime_ns {
                        skipped_meta_only += 1;
                        continue;
                    }
                }
            }
            changed_dirs.insert(rel.clone(), (mode, mtime_ns));

            // Cross-`--subpath` `mv` boundary safeguard: if this directory did NOT
            // exist at this path in `S_base`, walk its subtree to include any files
            // moved in from outside `--subpath`.
            if !existed_as_dir_in_base {
                walk_new_subtree_into_changes(
                    target_idx,
                    &abs_target,
                    target_dev,
                    selection,
                    changed_dirs,
                    changed_files,
                );
            }
        } else if meta.is_file() {
            let mode = meta.mode() & 0o7777;
            let mtime_ns = metadata_mtime_ns(&meta);
            let existed_in_base = base_meta.as_ref().is_some_and(|m| m.is_file());
            if meta_only {
                if let Some(bm) = base_meta.as_ref().filter(|m| m.is_file()) {
                    let perms_same = ignore_perms || (bm.mode() & 0o7777) == mode;
                    if bm.ino() == meta.ino()
                        && bm.len() == meta.len()
                        && metadata_mtime_ns(bm) == mtime_ns
                        && perms_same
                    {
                        skipped_meta_only += 1;
                        continue;
                    }
                }
            }
            changed_files.insert(rel, (meta.len(), mode, mtime_ns, existed_in_base));
        }
    }
    Ok(skipped_meta_only)
}

fn walk_new_subtree_into_changes(
    target_idx: &Path,
    abs_dir: &Path,
    target_dev: u64,
    selection: &SyncSelection,
    changed_dirs: &mut BTreeMap<String, (u32, i64)>,
    changed_files: &mut BTreeMap<String, (u64, u32, i64, bool)>,
) {
    let mut it = WalkDir::new(abs_dir)
        .same_file_system(true)
        .follow_links(false)
        .into_iter();
    while let Some(entry_res) = it.next() {
        let Ok(entry) = entry_res else {
            continue;
        };
        if entry.depth() == 0 {
            continue;
        }
        let Ok(rel_p) = entry.path().strip_prefix(target_idx) else {
            continue;
        };
        let rel = normalize_rel_path(rel_p);
        if rel.is_empty() {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.dev() != target_dev || meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            if !selection.allows_traversal(&rel, true) {
                it.skip_current_dir();
                continue;
            }
            if selection.allows_path(&rel) {
                changed_dirs.insert(rel, (meta.mode() & 0o7777, metadata_mtime_ns(&meta)));
            }
        } else if meta.is_file() && selection.allows_path(&rel) {
            changed_files.insert(
                rel,
                (meta.len(), meta.mode() & 0o7777, metadata_mtime_ns(&meta), false),
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_tree_diff_changes(
    target_idx: &Path,
    base_idx: &Path,
    selection: &SyncSelection,
    ignore_perms: bool,
    verify_same_mtime_content: bool,
    removed_files: &mut HashSet<String>,
    removed_dirs: &mut HashSet<String>,
    changed_dirs: &mut BTreeMap<String, (u32, i64)>,
    changed_files: &mut BTreeMap<String, (u64, u32, i64, bool)>,
) -> Result<()> {
    let base_entries = scan_flat_tree_meta(base_idx, selection)?;
    let target_entries = scan_flat_tree_meta(target_idx, selection)?;

    for (path, (is_dir, _, _, _, _)) in &base_entries {
        match target_entries.get(path) {
            None => {
                if *is_dir {
                    removed_dirs.insert(path.clone());
                } else {
                    removed_files.insert(path.clone());
                }
            }
            Some((t_is_dir, _, _, _, _)) if t_is_dir != is_dir => {
                if *is_dir {
                    removed_dirs.insert(path.clone());
                } else {
                    removed_files.insert(path.clone());
                }
            }
            _ => {}
        }
    }

    for (path, (is_dir, size, mode, mtime_ns, ino)) in &target_entries {
        if *is_dir {
            let unchanged = base_entries.get(path).is_some_and(|(b_dir, _, b_mode, _, _)| {
                *b_dir && (ignore_perms || *b_mode == *mode)
            });
            if !unchanged {
                changed_dirs.insert(path.clone(), (*mode, *mtime_ns));
            }
        } else {
            let existed_in_base = base_entries
                .get(path)
                .is_some_and(|(b_dir, _, _, _, _)| !*b_dir);
            let unchanged = match base_entries.get(path) {
                Some((false, b_size, b_mode, b_mtime_ns, b_ino)) => {
                    if *b_size != *size
                        || *b_mtime_ns != *mtime_ns
                        || (!ignore_perms && *b_mode != *mode)
                    {
                        false
                    } else if verify_same_mtime_content && *b_ino != *ino {
                        let bh = stream_blake3_file(&base_idx.join(path), false).ok();
                        let th = stream_blake3_file(&target_idx.join(path), false).ok();
                        bh.is_some() && bh == th
                    } else {
                        true
                    }
                }
                _ => false,
            };
            if !unchanged {
                changed_files.insert(path.clone(), (*size, *mode, *mtime_ns, existed_in_base));
            }
        }
    }
    Ok(())
}

fn scan_flat_tree_meta(
    root: &Path,
    selection: &SyncSelection,
) -> Result<HashMap<String, (bool, u64, u32, i64, u64)>> {
    let mut out = HashMap::new();
    let root_dev = fs::symlink_metadata(root)?.dev();
    let mut it = WalkDir::new(root)
        .same_file_system(true)
        .follow_links(false)
        .into_iter();
    while let Some(entry_res) = it.next() {
        let Ok(entry) = entry_res else {
            continue;
        };
        if entry.depth() == 0 {
            continue;
        }
        let Ok(rel_p) = entry.path().strip_prefix(root) else {
            continue;
        };
        let rel = normalize_rel_path(rel_p);
        if rel.is_empty() {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.dev() != root_dev || meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            if !selection.allows_traversal(&rel, true) {
                it.skip_current_dir();
                continue;
            }
            if selection.allows_path(&rel) {
                out.insert(
                    rel,
                    (true, 0, meta.mode() & 0o7777, metadata_mtime_ns(&meta), meta.ino()),
                );
            }
        } else if meta.is_file() && selection.allows_path(&rel) {
            out.insert(
                rel,
                (
                    false,
                    meta.len(),
                    meta.mode() & 0o7777,
                    metadata_mtime_ns(&meta),
                    meta.ino(),
                ),
            );
        }
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn stream_extent_patch_frames(
    tls: &mut SslStream<TcpStream>,
    file: &File,
    rel_path: &str,
    final_size: u64,
    mode: u32,
    mtime_ns: i64,
    ranges: &[bcachefs::IoctlExtentDiffRange],
    stream_hasher: &mut blake3::Hasher,
) -> Result<u64> {
    // Clip 512B-aligned kernel ranges to `[0, final_size]` and split huge ranges into <= 2 MiB chunks.
    let mut clipped: Vec<(u8, u64, u64)> = Vec::new();
    for r in ranges {
        if r.offset >= final_size || r.len == 0 {
            continue;
        }
        let end = r.offset.saturating_add(r.len).min(final_size);
        let len = end.saturating_sub(r.offset);
        if len == 0 {
            continue;
        }
        if r.kind == EXTENT_DIFF_KIND_HOLE {
            clipped.push((EXTENT_PATCH_HOLE, r.offset, len));
        } else {
            let mut off = r.offset;
            let mut rem = len;
            while rem > 0 {
                let take = rem.min(LARGE_FILE_CHUNK_BYTES as u64);
                clipped.push((EXTENT_PATCH_DATA, off, take));
                off += take;
                rem -= take;
            }
        }
    }

    if clipped.is_empty() {
        let payload = PatchFileExtentsPayload {
            flags: CHUNK_FLAG_FIRST | CHUNK_FLAG_LAST,
            path: rel_path.to_owned(),
            final_size,
            mode,
            mtime_ns,
            ranges: Vec::new(),
        };
        feed_incr_patch_hash(stream_hasher, &payload);
        write_frame(tls, &SnapshotFrame::PatchFileExtents(payload))?;
        return Ok(0);
    }

    let mut total_sent = 0_u64;
    let mut read_since_fadvise = 0_u64;
    let mut fadvise_start = 0_u64;
    let mut cur_ranges: Vec<ExtentPatchRange> = Vec::new();
    let mut cur_bytes = 0_usize;
    let mut is_first = true;

    for (idx, (kind, offset, len)) in clipped.iter().copied().enumerate() {
        let is_last_item = idx + 1 == clipped.len();
        let data = if kind == EXTENT_PATCH_DATA {
            let mut buf = vec![0_u8; len as usize];
            let mut filled = 0;
            while filled < buf.len() {
                let n = file.read_at(&mut buf[filled..], offset + filled as u64)?;
                if n == 0 {
                    buf.truncate(filled);
                    break;
                }
                filled += n;
            }
            if read_since_fadvise == 0 {
                fadvise_start = offset;
            }
            read_since_fadvise += buf.len() as u64;
            if read_since_fadvise >= STREAM_FADVISE_WINDOW_BYTES {
                bcachefs::advise_dontneed_range(
                    file,
                    fadvise_start,
                    offset + buf.len() as u64 - fadvise_start,
                );
                read_since_fadvise = 0;
            }
            buf
        } else {
            Vec::new()
        };

        let real_len = if kind == EXTENT_PATCH_DATA {
            data.len() as u64
        } else {
            len
        };
        total_sent += data.len() as u64;

        if !cur_ranges.is_empty() && cur_bytes + data.len() > LARGE_FILE_CHUNK_BYTES {
            let flags = if is_first { CHUNK_FLAG_FIRST } else { 0 };
            is_first = false;
            let payload = PatchFileExtentsPayload {
                flags,
                path: rel_path.to_owned(),
                final_size,
                mode,
                mtime_ns,
                ranges: std::mem::take(&mut cur_ranges),
            };
            cur_bytes = 0;
            feed_incr_patch_hash(stream_hasher, &payload);
            write_frame(tls, &SnapshotFrame::PatchFileExtents(payload))?;
        }

        cur_bytes += data.len();
        cur_ranges.push(ExtentPatchRange {
            kind,
            offset,
            len: real_len,
            data,
        });

        if is_last_item {
            let mut flags = CHUNK_FLAG_LAST;
            if is_first {
                flags |= CHUNK_FLAG_FIRST;
            }
            let payload = PatchFileExtentsPayload {
                flags,
                path: rel_path.to_owned(),
                final_size,
                mode,
                mtime_ns,
                ranges: std::mem::take(&mut cur_ranges),
            };
            feed_incr_patch_hash(stream_hasher, &payload);
            write_frame(tls, &SnapshotFrame::PatchFileExtents(payload))?;
        }
    }

    if final_size > 1024 * 1024 {
        bcachefs::advise_dontneed(file);
    }
    Ok(total_sent)
}

fn flush_small_batch(
    tls: &mut SslStream<TcpStream>,
    batch_id: u32,
    items: &mut Vec<SmallFileItem>,
    batch_bytes: &mut usize,
    mut stream_hasher: Option<&mut blake3::Hasher>,
) -> Result<u64> {
    let taken = std::mem::take(items);
    let sent = *batch_bytes as u64;
    *batch_bytes = 0;
    if let Some(ref mut h) = stream_hasher {
        for item in &taken {
            feed_incr_file_hash(
                h,
                &item.path,
                item.data.len() as u64,
                item.mode,
                item.mtime_ns,
                &item.blake3,
            );
        }
    }
    write_frame(
        tls,
        &SnapshotFrame::SmallFilesBatch(SmallFilesBatchPayload {
            batch_id,
            items: taken,
        }),
    )?;
    Ok(sent)
}

#[allow(clippy::too_many_arguments)]
fn stream_large_file_blocking(
    tls: &mut SslStream<TcpStream>,
    abs_path: &Path,
    rel_path: &str,
    batch_id: u32,
    file_index: u32,
    total_size: u64,
    mode: u32,
    mtime_ns: i64,
) -> Result<(u64, [u8; 32])> {
    let mut file =
        File::open(abs_path).with_context(|| format!("open RO file {}", abs_path.display()))?;
    bcachefs::advise_sequential(&file);

    let mut hasher = blake3::Hasher::new();
    let mut offset = 0_u64;
    let mut last_evicted = 0_u64;
    let mut is_first = true;

    loop {
        let remaining = total_size.saturating_sub(offset);
        let want = remaining.min(LARGE_FILE_CHUNK_BYTES as u64) as usize;
        let mut buf = vec![0_u8; want];
        let mut filled = 0;
        while filled < want {
            let n = file.read(&mut buf[filled..])?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        buf.truncate(filled);
        hasher.update(&buf);

        let next_off = offset + buf.len() as u64;
        let is_last = next_off >= total_size || buf.is_empty();
        let mut flags = 0_u8;
        if is_first {
            flags |= CHUNK_FLAG_FIRST;
            is_first = false;
        }
        let file_blake3 = if is_last {
            flags |= CHUNK_FLAG_LAST;
            Some(*hasher.finalize().as_bytes())
        } else {
            None
        };

        write_frame(
            tls,
            &SnapshotFrame::LargeFileChunk(LargeFileChunkPayload {
                batch_id,
                file_index,
                flags,
                path: rel_path.to_owned(),
                total_size,
                mode,
                mtime_ns,
                offset,
                data: buf,
                file_blake3,
            }),
        )?;

        offset = next_off;
        if offset.saturating_sub(last_evicted) >= STREAM_FADVISE_WINDOW_BYTES {
            bcachefs::advise_dontneed_range(&file, last_evicted, offset - last_evicted);
            last_evicted = offset;
        }
        if is_last {
            if total_size > 1024 * 1024 {
                bcachefs::advise_dontneed_range(
                    &file,
                    last_evicted,
                    offset.saturating_sub(last_evicted),
                );
            }
            return Ok((offset, file_blake3.unwrap()));
        }
    }
}

// ============================================================================
// Publisher Full-Streaming Cold Sync (Concurrent Traversal + Sliding Window)
// ============================================================================

struct RawScannedBatch {
    dirs: Vec<BatchDirMeta>,
    files: Vec<BatchFileMeta>,
    logical_bytes: u64,
}

enum ReaderOutMsg {
    Frame {
        wire: Vec<u8>,
        data_bytes: u64,
        xor_contribs: Vec<(u32, u32, [u8; 32])>,
    },
    JobDone,
    Error(String),
}

struct ReadJob {
    batch_id: u32,
    files: Vec<(u32, BatchFileMeta)>,
}

#[allow(clippy::too_many_arguments)]
fn serve_full_streaming_sync(
    inner: &PublisherInner,
    tls: &mut SslStream<TcpStream>,
    peer_key: &str,
    conn_lease: &mut ConnLease<'_>,
    target: &SnapshotSummary,
    target_idx: &Path,
    selection: &SyncSelection,
    ignore_perms: bool,
    seed_verify: SeedVerifyMode,
    max_batch_entries: usize,
    max_batch_bytes: u64,
) -> Result<()> {
    let t0 = Instant::now();
    let started_ms = now_unix_ms();
    let io_conc = inner.cfg.io_concurrency.clamp(1, 128);
    let root_dev = fs::symlink_metadata(target_idx)
        .with_context(|| format!("stat publisher index root {}", target_idx.display()))?
        .dev();

    write_frame(
        tls,
        &SnapshotFrame::Control(SnapshotControlMsg::SyncStart {
            target_snapshot_id: target.snapshot_id.clone(),
            base_snapshot_id: None,
            mode: "full-streaming".to_owned(),
            created_at_ms: target.created_at_ms,
            expires_at_ms: target.expires_at_ms,
            ttl_secs: target.ttl_secs,
            ignore_perms,
        }),
    )?;

    if let Ok(mut ws) = inner.web_state.write() {
        ws.active_op = Some(SnapshotActiveOp {
            kind: "streaming-cold".to_owned(),
            sync_mode: Some("full-streaming".to_owned()),
            snapshot_id: target.snapshot_id.clone(),
            base_snapshot_id: None,
            started_at_ms: started_ms,
            ..Default::default()
        });
        inner.web_runtime.set_snapshot_state(ws.clone());
    }

    let cancel = AtomicBool::new(false);
    let (scan_tx, scan_rx) = mpsc::sync_channel::<RawScannedBatch>(MAX_IN_FLIGHT_BATCHES);
    let (read_req_tx, read_req_rx) = mpsc::sync_channel::<ReadJob>(MAX_IN_FLIGHT_BATCHES * 2);
    let read_req_rx = Mutex::new(read_req_rx);
    let (wire_out_tx, wire_out_rx) = mpsc::sync_channel::<ReaderOutMsg>(MAX_IN_FLIGHT_BATCHES * 2);

    let dir_state = Mutex::new((VecDeque::from([PathBuf::new()]), 0_usize));
    let dir_cv = Condvar::new();
    let scan_error: Mutex<Option<String>> = Mutex::new(None);

    let mut total_files = 0_u64;
    let mut total_dirs = 0_u64;
    let mut total_bytes = 0_u64;
    let mut bytes_sent = 0_u64;
    let mut files_sent = 0_u64;
    let mut stream_blake3 = String::new();

    let res: Result<()> = thread::scope(|scope| {
        // 1. Spawn `io_conc` concurrent directory scanner threads (0 file opens in mtime-size mode).
        for _ in 0..io_conc {
            let scan_tx = scan_tx.clone();
            let dir_state = &dir_state;
            let dir_cv = &dir_cv;
            let cancel = &cancel;
            let scan_error = &scan_error;
            scope.spawn(move || {
                let mut local_dirs: Vec<BatchDirMeta> = Vec::new();
                let mut local_files: Vec<BatchFileMeta> = Vec::new();
                let mut local_bytes = 0_u64;

                let flush_local = |dirs: &mut Vec<BatchDirMeta>,
                                   files: &mut Vec<BatchFileMeta>,
                                   lbytes: &mut u64|
                 -> bool {
                    if dirs.is_empty() && files.is_empty() {
                        return true;
                    }
                    let batch = RawScannedBatch {
                        dirs: std::mem::take(dirs),
                        files: std::mem::take(files),
                        logical_bytes: *lbytes,
                    };
                    *lbytes = 0;
                    scan_tx.send(batch).is_ok()
                };

                loop {
                    if cancel.load(Ordering::Relaxed) || inner.stop.load(Ordering::Relaxed) {
                        break;
                    }
                    let rel_dir = {
                        let mut guard = dir_state.lock().unwrap();
                        loop {
                            if cancel.load(Ordering::Relaxed) || inner.stop.load(Ordering::Relaxed)
                            {
                                break None;
                            }
                            if let Some(d) = guard.0.pop_front() {
                                guard.1 += 1;
                                break Some(d);
                            }
                            if guard.1 == 0 {
                                break None;
                            }
                            guard = dir_cv.wait(guard).unwrap();
                        }
                    };
                    let Some(rel_dir) = rel_dir else {
                        break;
                    };

                    let abs_dir = if rel_dir.as_os_str().is_empty() {
                        target_idx.to_path_buf()
                    } else {
                        target_idx.join(&rel_dir)
                    };

                    match fs::read_dir(&abs_dir) {
                        Ok(rd) => {
                            let mut subdirs_to_push = Vec::new();
                            for entry_res in rd {
                                if cancel.load(Ordering::Relaxed)
                                    || inner.stop.load(Ordering::Relaxed)
                                {
                                    break;
                                }
                                let Ok(entry) = entry_res else {
                                    continue;
                                };
                                let fname = entry.file_name();
                                let rel_path_buf = if rel_dir.as_os_str().is_empty() {
                                    PathBuf::from(&fname)
                                } else {
                                    rel_dir.join(&fname)
                                };
                                let rel = normalize_rel_path(&rel_path_buf);
                                if rel.is_empty() {
                                    continue;
                                }
                                let abs_path = entry.path();
                                let Ok(meta) = fs::symlink_metadata(&abs_path) else {
                                    continue;
                                };
                                if meta.dev() != root_dev || meta.file_type().is_symlink() {
                                    continue;
                                }
                                if meta.is_dir() {
                                    if !selection.allows_traversal(&rel, true) {
                                        continue;
                                    }
                                    subdirs_to_push.push(rel_path_buf);
                                    if selection.allows_path(&rel) {
                                        local_dirs.push(BatchDirMeta {
                                            path: rel,
                                            mode: meta.mode() & 0o7777,
                                            mtime_ns: metadata_mtime_ns(&meta),
                                        });
                                    }
                                } else if meta.is_file() {
                                    if !selection.allows_path(&rel) {
                                        continue;
                                    }
                                    let size = meta.len();
                                    let blake3_hash = if seed_verify == SeedVerifyMode::Blake3 {
                                        match stream_blake3_file(&abs_path, true) {
                                            Ok(h) => Some(h),
                                            Err(err) => {
                                                let mut se = scan_error.lock().unwrap();
                                                if se.is_none() {
                                                    *se = Some(format!(
                                                        "blake3 '{}': {err:#}",
                                                        abs_path.display()
                                                    ));
                                                }
                                                cancel.store(true, Ordering::SeqCst);
                                                break;
                                            }
                                        }
                                    } else {
                                        None
                                    };
                                    local_bytes = local_bytes.saturating_add(size);
                                    local_files.push(BatchFileMeta {
                                        path: rel,
                                        size,
                                        mode: meta.mode() & 0o7777,
                                        mtime_ns: metadata_mtime_ns(&meta),
                                        blake3: blake3_hash,
                                    });
                                }

                                if local_dirs.len() + local_files.len() >= max_batch_entries
                                    || (local_bytes >= max_batch_bytes && !local_files.is_empty())
                                {
                                    if !flush_local(&mut local_dirs, &mut local_files, &mut local_bytes)
                                    {
                                        cancel.store(true, Ordering::SeqCst);
                                        break;
                                    }
                                }
                            }

                            if !subdirs_to_push.is_empty() {
                                let mut guard = dir_state.lock().unwrap();
                                for sd in subdirs_to_push {
                                    guard.0.push_back(sd);
                                }
                                dir_cv.notify_all();
                            }
                        }
                        Err(err) => {
                            eprintln!(
                                "[rustsync-snap] warning: read_dir {} failed: {err}",
                                abs_dir.display()
                            );
                        }
                    }

                    let mut guard = dir_state.lock().unwrap();
                    guard.1 = guard.1.saturating_sub(1);
                    if guard.0.is_empty() && guard.1 == 0 {
                        dir_cv.notify_all();
                    }
                }

                if !cancel.load(Ordering::Relaxed) && !inner.stop.load(Ordering::Relaxed) {
                    let _ = flush_local(&mut local_dirs, &mut local_files, &mut local_bytes);
                }
            });
        }
        drop(scan_tx);

        // 2. Spawn `io_conc` concurrent file-reader & frame-encoder threads.
        for _ in 0..io_conc {
            let read_req_rx = &read_req_rx;
            let wire_out_tx = wire_out_tx.clone();
            let cancel = &cancel;
            scope.spawn(move || {
                loop {
                    if cancel.load(Ordering::Relaxed) || inner.stop.load(Ordering::Relaxed) {
                        break;
                    }
                    let job = {
                        let rx = read_req_rx.lock().unwrap();
                        rx.recv()
                    };
                    let Ok(job) = job else {
                        break;
                    };

                    let mut small_items: Vec<SmallFileItem> = Vec::new();
                    let mut small_bytes = 0_usize;
                    let mut job_ok = true;

                    let emit_small = |batch_id: u32,
                                      items: &mut Vec<SmallFileItem>,
                                      sbytes: &mut usize|
                     -> bool {
                        if items.is_empty() {
                            return true;
                        }
                        let taken = std::mem::take(items);
                        let data_bytes = *sbytes as u64;
                        *sbytes = 0;
                        let xors: Vec<(u32, u32, [u8; 32])> = taken
                            .iter()
                            .map(|it| (batch_id, it.file_index, it.blake3))
                            .collect();
                        match encode_frame_bytes(&SnapshotFrame::SmallFilesBatch(
                            SmallFilesBatchPayload {
                                batch_id,
                                items: taken,
                            },
                        )) {
                            Ok(wire) => wire_out_tx
                                .send(ReaderOutMsg::Frame {
                                    wire,
                                    data_bytes,
                                    xor_contribs: xors,
                                })
                                .is_ok(),
                            Err(err) => {
                                let _ = wire_out_tx.send(ReaderOutMsg::Error(format!("{err:#}")));
                                false
                            }
                        }
                    };

                    for (file_idx, fmeta) in job.files {
                        if cancel.load(Ordering::Relaxed) || inner.stop.load(Ordering::Relaxed) {
                            job_ok = false;
                            break;
                        }
                        let abs = target_idx.join(&fmeta.path);
                        if fmeta.size <= SMALL_FILE_THRESHOLD {
                            match fs::read(&abs) {
                                Ok(data) => {
                                    let b3 = fmeta
                                        .blake3
                                        .unwrap_or_else(|| *blake3::hash(&data).as_bytes());
                                    if !small_items.is_empty()
                                        && small_bytes + data.len() > SMALL_FILES_BATCH_TARGET_BYTES
                                        && !emit_small(job.batch_id, &mut small_items, &mut small_bytes)
                                    {
                                        job_ok = false;
                                        break;
                                    }
                                    small_bytes += data.len();
                                    small_items.push(SmallFileItem {
                                        file_index: file_idx,
                                        path: fmeta.path,
                                        mode: fmeta.mode,
                                        mtime_ns: fmeta.mtime_ns,
                                        blake3: b3,
                                        data,
                                    });
                                }
                                Err(err) => {
                                    let _ = wire_out_tx.send(ReaderOutMsg::Error(format!(
                                        "read '{}': {err}",
                                        abs.display()
                                    )));
                                    job_ok = false;
                                    break;
                                }
                            }
                        } else {
                            if !emit_small(job.batch_id, &mut small_items, &mut small_bytes) {
                                job_ok = false;
                                break;
                            }
                            if let Err(err) = stream_large_file_to_channel(
                                &abs,
                                &fmeta,
                                job.batch_id,
                                file_idx,
                                &wire_out_tx,
                                cancel,
                                &inner.stop,
                            ) {
                                let _ = wire_out_tx.send(ReaderOutMsg::Error(format!("{err:#}")));
                                job_ok = false;
                                break;
                            }
                        }
                    }

                    if job_ok && emit_small(job.batch_id, &mut small_items, &mut small_bytes) {
                        let _ = wire_out_tx.send(ReaderOutMsg::JobDone);
                    }
                }
            });
        }
        drop(wire_out_tx);

        // 3. Single-owner non-blocking full-duplex TLS coordinator.
        let mut conn = NonBlockingFrameConn::new(tls)?;
        let mut in_flight: HashMap<u32, Vec<BatchFileMeta>> = HashMap::new();
        let mut queued_read_jobs: VecDeque<ReadJob> = VecDeque::new();
        let mut next_batch_id = 0_u32;
        let mut scanner_done = false;
        let mut pending_reader_jobs = 0_usize;
        let mut meta_hasher = blake3::Hasher::new();
        let mut transfer_xor = [0_u8; 32];
        let mut last_log = Instant::now();
        let mut last_activity = Instant::now();

        let coord_res: Result<()> = (|| {
            loop {
                if inner.stop.load(Ordering::Relaxed) {
                    bail!("publisher stopped mid-stream");
                }
                if let Some(err) = scan_error.lock().unwrap().take() {
                    bail!("scanner error: {err}");
                }

                // A. Dispatch any queued reader jobs without ever blocking coordinator.
                while let Some(job) = queued_read_jobs.pop_front() {
                    match read_req_tx.try_send(job) {
                        Ok(()) => {
                            pending_reader_jobs += 1;
                        }
                        Err(mpsc::TrySendError::Full(returned)) => {
                            queued_read_jobs.push_front(returned);
                            break;
                        }
                        Err(mpsc::TrySendError::Disconnected(_)) => {
                            bail!("file reader workers exited unexpectedly");
                        }
                    }
                }

                // B. Pull scanned batches while sliding window has room.
                while !scanner_done
                    && in_flight.len() < MAX_IN_FLIGHT_BATCHES
                    && conn.pending_write_frames() < 16
                {
                    match scan_rx.try_recv() {
                        Ok(raw_batch) => {
                            let batch_id = next_batch_id;
                            next_batch_id = next_batch_id.wrapping_add(1);
                            total_dirs += raw_batch.dirs.len() as u64;
                            total_files += raw_batch.files.len() as u64;
                            total_bytes = total_bytes.saturating_add(raw_batch.logical_bytes);

                            let payload = FullBatchMetaPayload {
                                batch_id,
                                dirs: raw_batch.dirs,
                                files: raw_batch.files,
                            };
                            let canonical = encode_full_batch_raw(&payload);
                            meta_hasher.update(&canonical);

                            conn.enqueue(&SnapshotFrame::FullBatchMeta(payload.clone()))?;
                            in_flight.insert(batch_id, payload.files);
                            last_activity = Instant::now();
                        }
                        Err(mpsc::TryRecvError::Empty) => break,
                        Err(mpsc::TryRecvError::Disconnected) => {
                            scanner_done = true;
                            break;
                        }
                    }
                }

                // C. Drain encoded file frames from reader workers (bounded outbound queue).
                while conn.pending_write_frames() < 24 {
                    match wire_out_rx.try_recv() {
                        Ok(ReaderOutMsg::Frame {
                            wire,
                            data_bytes,
                            xor_contribs,
                        }) => {
                            for (bid, fidx, b3) in xor_contribs {
                                xor_file_transfer_digest(&mut transfer_xor, bid, fidx, &b3);
                                files_sent += 1;
                            }
                            bytes_sent = bytes_sent.saturating_add(data_bytes);
                            if data_bytes > 0 {
                                inner.web_runtime.record_transfer_chunk(
                                    "", peer_key, true, data_bytes, None,
                                );
                            }
                            conn.enqueue_raw(wire);
                            last_activity = Instant::now();
                        }
                        Ok(ReaderOutMsg::JobDone) => {
                            pending_reader_jobs = pending_reader_jobs.saturating_sub(1);
                        }
                        Ok(ReaderOutMsg::Error(msg)) => {
                            bail!("reader worker failed: {msg}");
                        }
                        Err(mpsc::TryRecvError::Empty) => break,
                        Err(mpsc::TryRecvError::Disconnected) => break,
                    }
                }

                // D. Drive non-blocking socket writes.
                let wrote = conn.drive_writes()?;
                if wrote > 0 {
                    last_activity = Instant::now();
                }

                // E. Drain incoming subscriber frames (`NeedFiles`, `Ping`).
                let mut read_any = false;
                while let Some(frame) = conn.try_read_one()? {
                    read_any = true;
                    last_activity = Instant::now();
                    match frame {
                        SnapshotFrame::Control(SnapshotControlMsg::NeedFiles {
                            batch_id,
                            indices,
                        }) => {
                            let Some(files) = in_flight.remove(&batch_id) else {
                                bail!("subscriber sent NeedFiles for unknown batch {batch_id}");
                            };
                            if !indices.is_empty() {
                                let mut selected = Vec::with_capacity(indices.len());
                                for idx in indices {
                                    let Some(fmeta) = files.get(idx as usize) else {
                                        bail!(
                                            "NeedFiles index {idx} out of range for batch {batch_id}"
                                        );
                                    };
                                    selected.push((idx, fmeta.clone()));
                                }
                                queued_read_jobs.push_back(ReadJob {
                                    batch_id,
                                    files: selected,
                                });
                            }
                        }
                        SnapshotFrame::Control(SnapshotControlMsg::Ping {
                            seq,
                            lease_snapshot_id,
                            base_lease_snapshot_id,
                        }) => {
                            let mut want: Vec<&str> = Vec::new();
                            if let Some(ref sid) = lease_snapshot_id {
                                want.push(sid.as_str());
                            }
                            if let Some(ref bid) = base_lease_snapshot_id {
                                want.push(bid.as_str());
                            }
                            if !want.is_empty() {
                                let _ = conn_lease.hold_ids(&want);
                            }
                            inner.web_runtime.peer_heartbeat(peer_key);
                            conn.enqueue(&SnapshotFrame::Control(SnapshotControlMsg::Pong {
                                seq,
                                server_now_ms: now_unix_ms(),
                            }))?;
                        }
                        SnapshotFrame::Control(SnapshotControlMsg::Error { code, message }) => {
                            bail!("subscriber reported error ({code:?}): {message}");
                        }
                        other => bail!("unexpected frame during full-streaming publish: {other:?}"),
                    }
                }

                // F. Periodic progress & WebUI update.
                if last_log.elapsed() >= Duration::from_secs(PROGRESS_LOG_INTERVAL_SECS) {
                    let elapsed = t0.elapsed().as_secs_f64().max(0.001);
                    let rate_bps = (bytes_sent as f64 / elapsed) as u64;
                    if let Ok(mut ws) = inner.web_state.write() {
                        ws.active_op = Some(SnapshotActiveOp {
                            kind: "streaming-cold".to_owned(),
                            sync_mode: Some("full-streaming".to_owned()),
                            snapshot_id: target.snapshot_id.clone(),
                            base_snapshot_id: None,
                            progress_bytes: bytes_sent,
                            total_bytes,
                            files_processed: total_files,
                            dirs_processed: total_dirs,
                            files_downloaded: files_sent,
                            rate_bps,
                            started_at_ms: started_ms,
                            ..Default::default()
                        });
                        inner.web_runtime.set_snapshot_state(ws.clone());
                    }
                    eprintln!(
                        "[rustsync-snap] pub streaming {}: {} files ({} dirs, {:.2} GiB scanned), sent {} files / {:.2} MiB ({:.1} MiB/s), in_flight={}",
                        target.snapshot_id,
                        total_files,
                        total_dirs,
                        total_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
                        files_sent,
                        bytes_sent as f64 / (1024.0 * 1024.0),
                        rate_bps as f64 / (1024.0 * 1024.0),
                        in_flight.len(),
                    );
                    last_log = Instant::now();
                }

                // G. Check completion.
                if scanner_done
                    && in_flight.is_empty()
                    && queued_read_jobs.is_empty()
                    && pending_reader_jobs == 0
                {
                    // Drain any final queued wire_out messages before finalizing.
                    let mut drained_any = false;
                    while let Ok(msg) = wire_out_rx.try_recv() {
                        drained_any = true;
                        match msg {
                            ReaderOutMsg::Frame {
                                wire,
                                data_bytes,
                                xor_contribs,
                            } => {
                                for (bid, fidx, b3) in xor_contribs {
                                    xor_file_transfer_digest(&mut transfer_xor, bid, fidx, &b3);
                                    files_sent += 1;
                                }
                                bytes_sent = bytes_sent.saturating_add(data_bytes);
                                conn.enqueue_raw(wire);
                            }
                            ReaderOutMsg::JobDone => {}
                            ReaderOutMsg::Error(e) => bail!("reader worker failed: {e}"),
                        }
                    }
                    if drained_any {
                        continue;
                    }
                    stream_blake3 = finalize_full_stream_digest(
                        &meta_hasher,
                        &transfer_xor,
                        total_files,
                        total_dirs,
                        total_bytes,
                    );
                    conn.enqueue(&SnapshotFrame::Control(SnapshotControlMsg::SyncEnd {
                        target_snapshot_id: target.snapshot_id.clone(),
                        stream_blake3: stream_blake3.clone(),
                        files_changed: files_sent,
                        dirs_changed: total_dirs,
                        files_removed: 0,
                        dirs_removed: 0,
                        bytes_sent,
                        total_files,
                        total_dirs,
                        total_bytes,
                    }))?;
                    conn.flush_all()?;
                    break;
                }

                if last_activity.elapsed() > Duration::from_secs(CLIENT_IDLE_DROP_SECS) {
                    bail!("full-streaming subscriber idle timeout");
                }

                if wrote == 0 && !read_any {
                    conn.poll_wait(15);
                }
            }
            Ok(())
        })();

        {
            let _guard = dir_state.lock().unwrap();
            cancel.store(true, Ordering::SeqCst);
            dir_cv.notify_all();
        }
        drop(read_req_tx);
        drop(scan_rx);
        drop(wire_out_rx);
        coord_res
    });

    if let Ok(mut ws) = inner.web_state.write() {
        ws.active_op = None;
        if res.is_ok() {
            ws.last_sync_mode = Some("full-streaming".to_owned());
            ws.last_base_snapshot_id = None;
            ws.stats.bytes_uploaded = ws.stats.bytes_uploaded.saturating_add(bytes_sent);
            ws.stats.full_streaming_syncs = ws.stats.full_streaming_syncs.saturating_add(1);
        }
        inner.web_runtime.set_snapshot_state(ws.clone());
    }

    if res.is_ok() {
        // Opportunistically persist discovered totals for WebUI display.
        if let Ok(mut pub_map) = inner.published.write() {
            if let Some(entry) = pub_map.get_mut(&target.snapshot_id) {
                entry.summary.file_count = total_files;
                entry.summary.dir_count = total_dirs;
                entry.summary.total_bytes = total_bytes;
                entry.summary.stream_digest = stream_blake3.clone();
                entry.summary.root_hash = stream_blake3.clone();
            }
        }
        if let Ok(store) = inner.store.lock() {
            let _ = store.update_snapshot_stats(
                &target.snapshot_id,
                total_files,
                total_dirs,
                total_bytes,
                &stream_blake3,
            );
        }
        inner.sync_web_state();
        eprintln!(
            "[rustsync-snap] pub full-streaming {} done in {:.1}s: {} files ({} dirs, {:.2} GiB), sent {} files / {:.2} MiB",
            target.snapshot_id,
            t0.elapsed().as_secs_f64(),
            total_files,
            total_dirs,
            total_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
            files_sent,
            bytes_sent as f64 / (1024.0 * 1024.0),
        );
    }

    res
}

fn stream_large_file_to_channel(
    abs_path: &Path,
    fmeta: &BatchFileMeta,
    batch_id: u32,
    file_index: u32,
    wire_out_tx: &mpsc::SyncSender<ReaderOutMsg>,
    cancel: &AtomicBool,
    stop: &AtomicBool,
) -> Result<()> {
    let mut file =
        File::open(abs_path).with_context(|| format!("open RO file {}", abs_path.display()))?;
    bcachefs::advise_sequential(&file);

    let mut hasher = blake3::Hasher::new();
    let mut offset = 0_u64;
    let mut last_evicted = 0_u64;
    let mut is_first = true;

    loop {
        if cancel.load(Ordering::Relaxed) || stop.load(Ordering::Relaxed) {
            bail!("cancelled");
        }
        let rem = fmeta.size.saturating_sub(offset);
        let want = rem.min(LARGE_FILE_CHUNK_BYTES as u64) as usize;
        let mut buf = vec![0_u8; want];
        let mut filled = 0;
        while filled < want {
            let n = file.read(&mut buf[filled..])?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        buf.truncate(filled);
        hasher.update(&buf);

        let data_bytes = buf.len() as u64;
        let next_off = offset + data_bytes;
        let is_last = next_off >= fmeta.size || buf.is_empty();
        let mut flags = 0_u8;
        if is_first {
            flags |= CHUNK_FLAG_FIRST;
            is_first = false;
        }
        let file_blake3 = if is_last {
            flags |= CHUNK_FLAG_LAST;
            Some(*hasher.finalize().as_bytes())
        } else {
            None
        };

        let wire = encode_frame_bytes(&SnapshotFrame::LargeFileChunk(LargeFileChunkPayload {
            batch_id,
            file_index,
            flags,
            path: fmeta.path.clone(),
            total_size: fmeta.size,
            mode: fmeta.mode,
            mtime_ns: fmeta.mtime_ns,
            offset,
            data: buf,
            file_blake3,
        }))?;

        let xor_contribs = if let Some(b3) = file_blake3 {
            vec![(batch_id, file_index, b3)]
        } else {
            Vec::new()
        };

        if wire_out_tx
            .send(ReaderOutMsg::Frame {
                wire,
                data_bytes,
                xor_contribs,
            })
            .is_err()
        {
            bail!("coordinator dropped");
        }

        offset = next_off;
        if offset.saturating_sub(last_evicted) >= STREAM_FADVISE_WINDOW_BYTES {
            bcachefs::advise_dontneed_range(&file, last_evicted, offset - last_evicted);
            last_evicted = offset;
        }
        if is_last {
            if fmeta.size > 1024 * 1024 {
                bcachefs::advise_dontneed_range(
                    &file,
                    last_evicted,
                    offset.saturating_sub(last_evicted),
                );
            }
            return Ok(());
        }
    }
}

// ============================================================================
// Subscriber Engine (`subscribe-snapshots`)
// ============================================================================

#[derive(Clone, Debug)]
pub struct SubscriberConfig {
    pub target: PathBuf,
    pub address: String,
    pub key: ShareKey,
    pub device_name: String,
    pub peer_id: [u8; 20],
    pub pick_policy: SnapshotPickPolicy,
    pub fs_backend_choice: SnapshotFsBackendChoice,
    pub min_retain: usize,
    pub ignore_perms: bool,
    pub seed_from: Option<PathBuf>,
    pub seed_verify: SeedVerifyMode,
    pub io_concurrency: usize,
    pub web_listen: Option<String>,
    pub web_token: Option<String>,
}

struct SubscriberInner {
    cfg: SubscriberConfig,
    min_retain: AtomicUsize,
    active_streams: Arc<ActiveTcpTracker>,
    snapshots_dir: PathBuf,
    staging_path: PathBuf,
    latest_link: PathBuf,
    backend: Arc<dyn SnapshotFsBackend>,
    store: Mutex<SnapshotStore>,
    owned: RwLock<HashMap<String, SnapshotSummary>>,
    local_latest: RwLock<Option<SnapshotSummary>>,
    stop: Arc<AtomicBool>,
    web_runtime: Arc<WebRuntimeState>,
    web_state: RwLock<SnapshotWebState>,
}

#[derive(Clone)]
pub struct SnapshotSubscriberControl {
    inner: Arc<SubscriberInner>,
}

impl SnapshotSubscriberControl {
    pub fn update_min_retain(&self, min_retain: usize) {
        let clamped = min_retain.max(1);
        self.inner.min_retain.store(clamped, Ordering::Relaxed);
        if let Ok(mut ws) = self.inner.web_state.write() {
            ws.min_retain = clamped;
            self.inner.web_runtime.set_snapshot_state(ws.clone());
        }
        self.inner.web_runtime.push_event(
            "config_reload",
            None,
            None,
            format!("hot-updated subscriber min_retain={clamped}"),
        );
    }

    pub fn shutdown_and_stop(&self) -> usize {
        self.inner.stop.store(true, Ordering::SeqCst);
        self.inner.active_streams.shutdown_all()
    }

    pub fn active_connection_count(&self) -> usize {
        self.inner.active_streams.active_count()
    }
}

impl SubscriberInner {
    fn sync_web_state(&self, remote_snapshots: Option<&[SnapshotSummary]>) {
        let mut local: Vec<SnapshotSummary> =
            self.owned.read().unwrap().values().cloned().collect();
        local.sort_by(|a, b| {
            (b.created_at_ms, b.snapshot_id.as_str()).cmp(&(a.created_at_ms, a.snapshot_id.as_str()))
        });
        let latest = self.local_latest.read().unwrap().clone();
        if let Ok(mut ws) = self.web_state.write() {
            ws.snapshots = local;
            if let Some(rem) = remote_snapshots {
                ws.remote_snapshots = rem.to_vec();
            }
            ws.local_latest_id = latest.as_ref().map(|s| s.snapshot_id.clone());
            ws.local_latest_created_at_ms = latest.as_ref().map(|s| s.created_at_ms);
            ws.stats.recompute_ratio();
            self.web_runtime.set_snapshot_state(ws.clone());
        }
    }
}

pub struct SnapshotSubscriber {
    inner: Arc<SubscriberInner>,
    webui_addr: Option<SocketAddr>,
}

impl SnapshotSubscriber {
    pub fn new(cfg: SubscriberConfig) -> Result<Self> {
        let backend = detect_snapshot_backend(cfg.fs_backend_choice, &cfg.target)?;
        Self::new_with_backend(cfg, backend)
    }

    pub fn new_managed(
        cfg: SubscriberConfig,
        external_webui: bool,
        stop: Arc<AtomicBool>,
    ) -> Result<Self> {
        let backend = detect_snapshot_backend(cfg.fs_backend_choice, &cfg.target)?;
        Self::new_managed_with_backend(cfg, backend, external_webui, stop)
    }

    #[doc(hidden)]
    pub fn new_with_backend(
        cfg: SubscriberConfig,
        backend: Arc<dyn SnapshotFsBackend>,
    ) -> Result<Self> {
        Self::new_managed_with_backend(cfg, backend, false, Arc::new(AtomicBool::new(false)))
    }

    #[doc(hidden)]
    pub fn new_managed_with_backend(
        mut cfg: SubscriberConfig,
        backend: Arc<dyn SnapshotFsBackend>,
        external_webui: bool,
        stop: Arc<AtomicBool>,
    ) -> Result<Self> {
        if cfg.io_concurrency == 0 {
            cfg.io_concurrency = DEFAULT_SUBSCRIBER_IO_CONCURRENCY;
        }
        cfg.io_concurrency = cfg.io_concurrency.clamp(1, 128);
        backend.validate_subscriber_root(&cfg.target)?;
        fs::create_dir_all(&cfg.target)
            .with_context(|| format!("create subscriber target {}", cfg.target.display()))?;
        let snapshots_dir = cfg.target.join("snapshots");
        fs::create_dir_all(&snapshots_dir)
            .with_context(|| format!("create {}", snapshots_dir.display()))?;
        let staging_path = cfg.target.join("staging");
        let latest_link = cfg.target.join("latest");

        let db_path = cfg.target.join(".rustsync-snapshots.db");
        let store = SnapshotStore::open(&db_path)?;

        // Keep `staging` if it belongs to a resumable full-streaming cold sync.
        let staging_target = store.get_meta("staging_target_id")?;
        let staging_base = store.get_meta("staging_base_id")?.unwrap_or_default();
        if let Some(ref tid) = staging_target {
            if staging_base.is_empty() && staging_path.exists() {
                eprintln!(
                    "[rustsync-snap] preserved staging for zero-DB xattr resume of {tid}"
                );
            } else {
                let _ = backend.destroy_snapshot(&staging_path);
                let _ = store.delete_meta("staging_target_id");
                let _ = store.delete_meta("staging_base_id");
            }
        } else if staging_path.exists() {
            let _ = backend.destroy_snapshot(&staging_path);
        }

        let mut owned = HashMap::new();
        let mut latest_summary: Option<SnapshotSummary> = None;
        for rec in store.list_by_status("sealed")? {
            let p = PathBuf::from(&rec.local_path);
            if p.exists() {
                if latest_summary
                    .as_ref()
                    .is_none_or(|cur| rec.summary.created_at_ms > cur.created_at_ms)
                {
                    latest_summary = Some(rec.summary.clone());
                }
                owned.insert(rec.summary.snapshot_id.clone(), rec.summary);
            } else {
                let _ = store.delete_snapshot_record(&rec.summary.snapshot_id);
            }
        }
        if let Ok(Some(saved_id)) = store.get_meta("local_latest_id") {
            if let Some(s) = owned.get(&saved_id) {
                latest_summary = Some(s.clone());
            }
        }

        let caps = if backend.is_bcachefs() {
            bcachefs::detect_fs_capabilities(&cfg.target)
        } else {
            bcachefs::FsCapabilities::default()
        };
        let node_cfg = WebNodeConfig {
            root: cfg.target.to_string_lossy().into_owned(),
            device_name: cfg.device_name.clone(),
            peer_id: hex::encode(cfg.peer_id),
            share_id: hex::encode(cfg.key.share_id()),
            key_type: cfg.key.key_type.to_string(),
            key_masked: mask_share_key(&format!(
                "{}{}",
                cfg.key.key_type,
                hex::encode(&cfg.key.body)
            )),
            read_only: true,
            role: "snapshot-subscriber".to_owned(),
            endpoint: cfg.address.clone(),
            ignore_perms: cfg.ignore_perms,
            keep_alive: true,
            initial_conflict_policy: cfg.pick_policy.as_str().to_owned(),
            rescan_interval_secs: 0,
            watch_mode_requested: format!("snapshot-v3-{}", backend.name()),
            capabilities: caps.into(),
            versioning: (&crate::versioning::VersioningConfig::disabled()).into(),
            ignore_file: None,
            started_at: now_unix_ms() / 1000,
        };
        let web_runtime = Arc::new(WebRuntimeState::new(
            cfg.target.clone(),
            node_cfg,
            SyncSelection::default(),
            None,
            crate::versioning::VersioningConfig::disabled(),
        )?);
        web_runtime.set_watch_info(&format!("snapshot-v3-{}", backend.name()), 0, false, false);
        web_runtime.set_phase("connecting");

        let mut webui_addr = None;
        if !external_webui {
            if let Some(listen_addr) = &cfg.web_listen {
                let server = SyncWebUiServer::bind(
                    listen_addr,
                    Arc::clone(&web_runtime),
                    cfg.web_token.clone(),
                )?;
                webui_addr = Some(server.local_addr()?);
                server.spawn();
            }
        }

        let init_ws = SnapshotWebState {
            role: "subscriber".to_owned(),
            fs_backend: backend.name().to_owned(),
            root: cfg.target.to_string_lossy().into_owned(),
            subpath: None,
            snapshot_dir: snapshots_dir.to_string_lossy().into_owned(),
            endpoint: cfg.address.clone(),
            device_name: cfg.device_name.clone(),
            share_id: hex::encode(cfg.key.share_id()),
            interval_secs: None,
            exp_factor: None,
            max_ttl_secs: None,
            pick_policy: Some(cfg.pick_policy.as_str().to_owned()),
            seed_verify: Some(cfg.seed_verify.as_str().to_owned()),
            io_concurrency: cfg.io_concurrency,
            min_retain: cfg.min_retain.max(1),
            gc_grace_secs: None,
            piece_size: DEFAULT_SNAPSHOT_PIECE_SIZE,
            ..Default::default()
        };

        let init_min_retain = cfg.min_retain.max(1);
        let inner = Arc::new(SubscriberInner {
            cfg,
            min_retain: AtomicUsize::new(init_min_retain),
            active_streams: ActiveTcpTracker::new(),
            snapshots_dir,
            staging_path,
            latest_link,
            backend,
            store: Mutex::new(store),
            owned: RwLock::new(owned),
            local_latest: RwLock::new(latest_summary),
            stop,
            web_runtime,
            web_state: RwLock::new(init_ws),
        });
        inner.sync_web_state(None);

        Ok(Self { inner, webui_addr })
    }

    pub fn web_runtime(&self) -> Arc<WebRuntimeState> {
        Arc::clone(&self.inner.web_runtime)
    }

    pub fn control(&self) -> SnapshotSubscriberControl {
        SnapshotSubscriberControl {
            inner: Arc::clone(&self.inner),
        }
    }

    pub fn webui_addr(&self) -> Option<SocketAddr> {
        self.webui_addr
    }

    pub fn stop_handle(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.inner.stop)
    }

    pub fn local_snapshots(&self) -> Vec<SnapshotSummary> {
        let mut v: Vec<SnapshotSummary> = self
            .inner
            .owned
            .read()
            .unwrap()
            .values()
            .cloned()
            .collect();
        v.sort_by(|a, b| {
            (b.created_at_ms, b.snapshot_id.as_str()).cmp(&(a.created_at_ms, a.snapshot_id.as_str()))
        });
        v
    }

    pub fn local_latest(&self) -> Option<SnapshotSummary> {
        self.inner.local_latest.read().unwrap().clone()
    }

    pub fn stats(&self) -> SnapshotTransferStats {
        self.inner.web_state.read().unwrap().stats.clone()
    }

    pub fn run_gc_once(&self, now_ms: Option<i64>) -> Result<Vec<String>> {
        run_subscriber_gc_inner(&self.inner, now_ms.unwrap_or_else(now_unix_ms))
    }

    /// Connect once, catch up all eligible snapshots according to `pick_policy`,
    /// run local GC, and return the ordered list of newly committed snapshot IDs.
    pub fn sync_until_caught_up(&self) -> Result<Vec<String>> {
        let mut tls = connect_and_handshake(&self.inner)?;
        let (mut server_now_ms, mut remote_snaps) = request_snapshot_list(&mut tls)?;
        self.inner.sync_web_state(Some(&remote_snaps));

        let mut committed = Vec::new();
        let mut skip_ids: HashSet<String> = HashSet::new();

        loop {
            if self.inner.stop.load(Ordering::Relaxed) {
                break;
            }
            let Some(target) = choose_target_preferring_resumable(
                &self.inner,
                &remote_snaps,
                server_now_ms,
                &skip_ids,
            ) else {
                break;
            };
            match sync_single_snapshot(
                &self.inner,
                &mut tls,
                &target,
                &mut remote_snaps,
                &mut server_now_ms,
            )? {
                SyncOutcome::Committed => {
                    committed.push(target.snapshot_id);
                    skip_ids.clear();
                    let (now2, list2) = request_snapshot_list(&mut tls)?;
                    server_now_ms = now2;
                    remote_snaps = list2;
                }
                SyncOutcome::ExpiredRemote => {
                    skip_ids.insert(target.snapshot_id);
                    let (now2, list2) = request_snapshot_list(&mut tls)?;
                    server_now_ms = now2;
                    remote_snaps = list2;
                }
            }
            self.inner.sync_web_state(Some(&remote_snaps));
        }

        let _ = run_subscriber_gc_inner(&self.inner, now_unix_ms());
        self.inner.web_runtime.set_phase("idle");
        self.inner
            .web_runtime
            .peer_disconnected(&self.inner.cfg.address, None, false);
        Ok(committed)
    }

    pub fn run_forever(&self) -> Result<()> {
        eprintln!(
            "[rustsync-snap] v3 subscriber starting (backend={}, target={}, peer={}, policy={}, seed_verify={}, io_concurrency={}, seed_from={:?})",
            self.inner.backend.name(),
            self.inner.cfg.target.display(),
            self.inner.cfg.address,
            self.inner.cfg.pick_policy.as_str(),
            self.inner.cfg.seed_verify.as_str(),
            self.inner.cfg.io_concurrency,
            self.inner.cfg.seed_from,
        );
        let mut backoff = Duration::from_secs(1);
        while !self.inner.stop.load(Ordering::Relaxed) {
            match run_subscriber_session(&self.inner) {
                Ok(()) => {
                    backoff = Duration::from_secs(1);
                }
                Err(err) => {
                    if self.inner.stop.load(Ordering::Relaxed) {
                        break;
                    }
                    let msg = format!("{err:#}");
                    eprintln!(
                        "[rustsync-snap] subscriber session ended ({msg}); retrying in {}s",
                        backoff.as_secs()
                    );
                    self.inner
                        .web_runtime
                        .peer_disconnected(&self.inner.cfg.address, Some(msg), true);
                    self.inner.web_runtime.set_phase("reconnecting");
                    if !sleep_interruptible(backoff, &self.inner.stop) {
                        break;
                    }
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                }
            }
        }
        if let Ok(store) = self.inner.store.lock() {
            store.checkpoint_truncate();
        }
        Ok(())
    }
}

fn choose_target_preferring_resumable(
    inner: &SubscriberInner,
    remote_snaps: &[SnapshotSummary],
    server_now_ms: i64,
    skip_ids: &HashSet<String>,
) -> Option<SnapshotSummary> {
    let owned_ids: HashSet<String> = inner.owned.read().unwrap().keys().cloned().collect();
    let (staging_id, staging_base) = {
        let store = inner.store.lock().unwrap();
        let tid = store.get_meta("staging_target_id").ok().flatten();
        let bid = store
            .get_meta("staging_base_id")
            .ok()
            .flatten()
            .unwrap_or_default();
        (tid, bid)
    };
    if let Some(staging_id) = staging_id {
        if staging_base.is_empty()
            && inner.staging_path.exists()
            && !owned_ids.contains(&staging_id)
            && !skip_ids.contains(&staging_id)
        {
            if let Some(found) = remote_snaps.iter().find(|s| s.snapshot_id == staging_id) {
                return Some(found.clone());
            }
        }
    }

    let local_latest_ms = inner
        .local_latest
        .read()
        .unwrap()
        .as_ref()
        .map(|s| s.created_at_ms)
        .unwrap_or(0);
    pick_next_snapshot(
        inner.cfg.pick_policy,
        remote_snaps,
        &owned_ids,
        local_latest_ms,
        server_now_ms,
        skip_ids,
    )
}

fn connect_and_handshake(inner: &SubscriberInner) -> Result<SslStream<TcpStream>> {
    inner.web_runtime.peer_connecting(
        &inner.cfg.address,
        &inner.cfg.address,
        SNAPSHOT_PROTOCOL_VERSION,
    );
    let stream = TcpStream::connect(&inner.cfg.address)
        .with_context(|| format!("connect snapshot publisher {}", inner.cfg.address))?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));
    let mut tls = connect_psk(stream, &inner.cfg.key).context("TLS-PSK connect failed")?;

    let expected_share = hex::encode(inner.cfg.key.share_id());
    write_frame(
        &mut tls,
        &SnapshotFrame::Control(SnapshotControlMsg::Hello {
            protocol: SNAPSHOT_PROTOCOL_VERSION.to_owned(),
            share_id_hex: expected_share.clone(),
            device_name: inner.cfg.device_name.clone(),
            peer_id_hex: hex::encode(inner.cfg.peer_id),
        }),
    )?;

    match read_frame_blocking(&mut tls)? {
        SnapshotFrame::Control(SnapshotControlMsg::HelloAck {
            protocol,
            share_id_hex,
            device_name,
            peer_id_hex,
            server_now_ms: _,
            snapshots,
        }) => {
            if protocol != SNAPSHOT_PROTOCOL_VERSION {
                bail!("publisher protocol mismatch: {protocol}");
            }
            if !share_id_hex.eq_ignore_ascii_case(&expected_share) {
                bail!("publisher share_id mismatch");
            }
            inner.web_runtime.peer_connected(
                &inner.cfg.address,
                &inner.cfg.address,
                SNAPSHOT_PROTOCOL_VERSION,
            );
            inner
                .web_runtime
                .peer_identified(&inner.cfg.address, &device_name, &peer_id_hex);
            inner.sync_web_state(Some(&snapshots));
            Ok(tls)
        }
        SnapshotFrame::Control(SnapshotControlMsg::Error { code, message }) => {
            bail!("publisher rejected handshake ({code:?}): {message}");
        }
        other => bail!("unexpected handshake response: {other:?}"),
    }
}

fn request_snapshot_list(tls: &mut SslStream<TcpStream>) -> Result<(i64, Vec<SnapshotSummary>)> {
    write_frame(
        tls,
        &SnapshotFrame::Control(SnapshotControlMsg::ListSnapshots),
    )?;
    loop {
        match read_frame_blocking(tls)? {
            SnapshotFrame::Control(SnapshotControlMsg::SnapshotList {
                server_now_ms,
                snapshots,
            }) => return Ok((server_now_ms, snapshots)),
            SnapshotFrame::Control(SnapshotControlMsg::SnapshotListUpdate { .. }) => {}
            SnapshotFrame::Control(SnapshotControlMsg::Pong { .. }) => {}
            SnapshotFrame::Control(SnapshotControlMsg::Error { code, message }) => {
                bail!("ListSnapshots error ({code:?}): {message}");
            }
            other => bail!("unexpected frame in ListSnapshots: {other:?}"),
        }
    }
}

fn run_subscriber_session(inner: &SubscriberInner) -> Result<()> {
    let mut tls = connect_and_handshake(inner)?;
    let Some(_tcp_guard) = inner.active_streams.register(tls.get_ref()) else {
        return Ok(());
    };
    let (mut server_now_ms, mut remote_snaps) = request_snapshot_list(&mut tls)?;
    inner.sync_web_state(Some(&remote_snaps));

    let mut skip_ids: HashSet<String> = HashSet::new();
    let mut ping_seq = 1_u64;
    let mut last_ping = Instant::now();
    let mut last_peer_rx = Instant::now();
    let mut last_gc = Instant::now();

    while !inner.stop.load(Ordering::Relaxed) {
        if last_gc.elapsed() >= Duration::from_secs(5) {
            let _ = run_subscriber_gc_inner(inner, now_unix_ms());
            last_gc = Instant::now();
        }

        if let Some(target) =
            choose_target_preferring_resumable(inner, &remote_snaps, server_now_ms, &skip_ids)
        {
            let _ = tls.get_ref().set_read_timeout(Some(Duration::from_secs(120)));
            match sync_single_snapshot(
                inner,
                &mut tls,
                &target,
                &mut remote_snaps,
                &mut server_now_ms,
            )? {
                SyncOutcome::Committed => {
                    skip_ids.clear();
                    let (now2, list2) = request_snapshot_list(&mut tls)?;
                    server_now_ms = now2;
                    remote_snaps = list2;
                }
                SyncOutcome::ExpiredRemote => {
                    skip_ids.insert(target.snapshot_id);
                    let (now2, list2) = request_snapshot_list(&mut tls)?;
                    server_now_ms = now2;
                    remote_snaps = list2;
                }
            }
            last_peer_rx = Instant::now();
            inner.sync_web_state(Some(&remote_snaps));
            continue;
        }

        inner.web_runtime.set_phase("idle");
        let _ = tls
            .get_ref()
            .set_read_timeout(Some(Duration::from_millis(500)));
        if let Some(frame) = try_read_frame(&mut tls)? {
            last_peer_rx = Instant::now();
            match frame {
                SnapshotFrame::Control(SnapshotControlMsg::SnapshotListUpdate {
                    server_now_ms: now2,
                    snapshots,
                }) => {
                    server_now_ms = now2;
                    remote_snaps = snapshots;
                    skip_ids.clear();
                    inner.sync_web_state(Some(&remote_snaps));
                }
                SnapshotFrame::Control(SnapshotControlMsg::Pong {
                    seq: _,
                    server_now_ms: now2,
                }) => {
                    server_now_ms = now2;
                    inner.web_runtime.peer_heartbeat(&inner.cfg.address);
                }
                _ => {}
            }
        } else {
            if last_peer_rx.elapsed() > Duration::from_secs(SUBSCRIBER_IDLE_DROP_SECS) {
                bail!(
                    "publisher idle timeout in session loop (no frames/Pong for {}s)",
                    last_peer_rx.elapsed().as_secs()
                );
            }
            if last_ping.elapsed() >= Duration::from_secs(PING_INTERVAL_SECS) {
                write_frame(
                    &mut tls,
                    &SnapshotFrame::Control(SnapshotControlMsg::Ping {
                        seq: ping_seq,
                        lease_snapshot_id: None,
                        base_lease_snapshot_id: None,
                    }),
                )?;
                ping_seq += 1;
                last_ping = Instant::now();
            }
        }
    }
    Ok(())
}

enum SyncOutcome {
    Committed,
    ExpiredRemote,
}

fn read_response_handling_push(
    tls: &mut SslStream<TcpStream>,
    remote_snaps: &mut Vec<SnapshotSummary>,
    server_now_ms: &mut i64,
) -> Result<SnapshotFrame> {
    loop {
        let frame = read_frame_blocking(tls)?;
        if let SnapshotFrame::Control(SnapshotControlMsg::SnapshotListUpdate {
            server_now_ms: now2,
            snapshots,
        }) = frame
        {
            *server_now_ms = now2;
            *remote_snaps = snapshots;
            continue;
        }
        return Ok(frame);
    }
}

fn sync_single_snapshot(
    inner: &SubscriberInner,
    tls: &mut SslStream<TcpStream>,
    target: &SnapshotSummary,
    remote_snaps: &mut Vec<SnapshotSummary>,
    server_now_ms: &mut i64,
) -> Result<SyncOutcome> {
    inner.web_runtime.set_phase("syncing");
    let final_snap_path = inner.snapshots_dir.join(&target.snapshot_id);
    if final_snap_path.exists() {
        let _ = inner.backend.destroy_snapshot(&final_snap_path);
    }

    // Advertise ALL locally owned snapshot IDs so publisher chooses the nearest common ancestor!
    let owned_snapshot_ids: Vec<String> = inner.owned.read().unwrap().keys().cloned().collect();
    write_frame(
        tls,
        &SnapshotFrame::Control(SnapshotControlMsg::SyncSnapshot {
            target_snapshot_id: target.snapshot_id.clone(),
            owned_snapshot_ids,
            seed_verify: inner.cfg.seed_verify.as_str().to_owned(),
            ignore_perms: inner.cfg.ignore_perms,
            max_batch_entries: DEFAULT_MAX_BATCH_ENTRIES,
            max_batch_bytes: DEFAULT_MAX_BATCH_BYTES,
        }),
    )?;

    match read_response_handling_push(tls, remote_snaps, server_now_ms)? {
        SnapshotFrame::Control(SnapshotControlMsg::Error {
            code: SnapshotErrorCode::SnapshotExpired,
            message,
        }) => {
            eprintln!(
                "[rustsync-snap] target {} expired on publisher: {message}",
                target.snapshot_id
            );
            record_aborted_expired(inner, &target.snapshot_id);
            Ok(SyncOutcome::ExpiredRemote)
        }
        SnapshotFrame::Control(SnapshotControlMsg::Error { code, message }) => {
            bail!("SyncSnapshot({}) failed ({code:?}): {message}", target.snapshot_id);
        }
        SnapshotFrame::Control(SnapshotControlMsg::SyncIdentical {
            target_snapshot_id,
            base_snapshot_id,
            created_at_ms,
            expires_at_ms,
            ttl_secs,
        }) => {
            let base_path = inner.snapshots_dir.join(&base_snapshot_id);
            if !base_path.exists() {
                bail!("SyncIdentical base snapshot {} missing locally", base_path.display());
            }
            let subvol_id = inner
                .backend
                .create_ro_snapshot(&base_path, &final_snap_path)?;
            let base_stats = inner.owned.read().unwrap().get(&base_snapshot_id).cloned();
            let sealed = SnapshotSummary {
                snapshot_id: target_snapshot_id,
                created_at_ms,
                expires_at_ms,
                ttl_secs,
                root_hash: base_stats
                    .as_ref()
                    .map(|b| b.root_hash.clone())
                    .unwrap_or_default(),
                piece_size: target.piece_size,
                file_count: base_stats.as_ref().map(|b| b.file_count).unwrap_or(0),
                dir_count: base_stats.as_ref().map(|b| b.dir_count).unwrap_or(0),
                total_bytes: base_stats.as_ref().map(|b| b.total_bytes).unwrap_or(0),
                subvol_id,
                base_snapshot_id: Some(base_snapshot_id.clone()),
                stream_digest: base_stats
                    .as_ref()
                    .map(|b| b.stream_digest.clone())
                    .unwrap_or_default(),
            };
            commit_sealed_snapshot(inner, sealed.clone(), &final_snap_path)?;
            if let Ok(mut ws) = inner.web_state.write() {
                ws.active_op = None;
                ws.last_sync_mode = Some("identical-cow".to_owned());
                ws.last_base_snapshot_id = Some(base_snapshot_id.clone());
                ws.stats.snapshots_received = ws.stats.snapshots_received.saturating_add(1);
                ws.stats.snapshots_zero_transfer_skips =
                    ws.stats.snapshots_zero_transfer_skips.saturating_add(1);
                ws.stats.bytes_cloned_cow =
                    ws.stats.bytes_cloned_cow.saturating_add(sealed.total_bytes);
                ws.stats.recompute_ratio();
            }
            inner.web_runtime.push_event(
                "snapshot_sync",
                Some(&sealed.snapshot_id),
                Some(&inner.cfg.address),
                format!("O(1) identical CoW snapshot from {base_snapshot_id} (0 B transferred)"),
            );
            eprintln!(
                "[rustsync-snap] {} committed via SyncIdentical from {} (0 B)",
                sealed.snapshot_id, base_snapshot_id
            );
            Ok(SyncOutcome::Committed)
        }
        SnapshotFrame::Control(SnapshotControlMsg::SyncStart {
            target_snapshot_id,
            base_snapshot_id,
            mode,
            created_at_ms,
            expires_at_ms,
            ttl_secs,
            ignore_perms,
        }) => {
            if target_snapshot_id != target.snapshot_id {
                bail!("SyncStart snapshot_id mismatch");
            }
            if let Some(base_id) = base_snapshot_id {
                receive_incremental_stream(
                    inner,
                    tls,
                    target,
                    &base_id,
                    &mode,
                    created_at_ms,
                    expires_at_ms,
                    ttl_secs,
                    ignore_perms || inner.cfg.ignore_perms,
                    &final_snap_path,
                    remote_snaps,
                    server_now_ms,
                )
            } else {
                receive_full_streaming(
                    inner,
                    tls,
                    target,
                    created_at_ms,
                    expires_at_ms,
                    ttl_secs,
                    ignore_perms || inner.cfg.ignore_perms,
                    &final_snap_path,
                    remote_snaps,
                    server_now_ms,
                )
            }
        }
        other => bail!("unexpected SyncSnapshot response: {other:?}"),
    }
}

struct ActiveLargeFile {
    path: String,
    abs_path: PathBuf,
    file: File,
    total_size: u64,
    mode: u32,
    mtime_ns: i64,
    written: u64,
    last_evicted: u64,
    hasher: blake3::Hasher,
}

#[allow(clippy::too_many_arguments)]
fn receive_incremental_stream(
    inner: &SubscriberInner,
    tls: &mut SslStream<TcpStream>,
    target: &SnapshotSummary,
    base_id: &str,
    mode_label: &str,
    created_at_ms: i64,
    expires_at_ms: i64,
    ttl_secs: f64,
    ignore_perms: bool,
    final_snap_path: &Path,
    remote_snaps: &mut Vec<SnapshotSummary>,
    server_now_ms: &mut i64,
) -> Result<SyncOutcome> {
    let t0 = Instant::now();
    let started_ms = now_unix_ms();
    let base_path = inner.snapshots_dir.join(base_id);
    if !base_path.exists() {
        bail!("incremental base snapshot {} missing locally", base_path.display());
    }

    if inner.staging_path.exists() {
        let _ = inner.backend.destroy_snapshot(&inner.staging_path);
    }
    inner.backend.create_rw_snapshot(&base_path, &inner.staging_path)?;
    if let Ok(meta) = fs::symlink_metadata(&inner.staging_path) {
        if (meta.mode() & 0o200) == 0 {
            let _ = fs::set_permissions(
                &inner.staging_path,
                fs::Permissions::from_mode((meta.mode() & 0o7777) | 0o700),
            );
        }
    }
    {
        let store = inner.store.lock().unwrap();
        let _ = store.set_meta("staging_target_id", &target.snapshot_id);
        let _ = store.set_meta("staging_base_id", base_id);
    }

    if let Ok(mut ws) = inner.web_state.write() {
        ws.active_op = Some(SnapshotActiveOp {
            kind: "receiving-delta".to_owned(),
            sync_mode: Some(mode_label.to_owned()),
            snapshot_id: target.snapshot_id.clone(),
            base_snapshot_id: Some(base_id.to_owned()),
            started_at_ms: started_ms,
            ..Default::default()
        });
        inner.web_runtime.set_snapshot_state(ws.clone());
    }

    let mut stream_hasher = blake3::Hasher::new();
    stream_hasher.update(b"rsnp3-incr:");
    stream_hasher.update(base_id.as_bytes());

    let mut open_large: HashMap<(u32, u32), ActiveLargeFile> = HashMap::new();
    let mut open_patches: HashMap<String, (File, PathBuf)> = HashMap::new();
    let mut bytes_downloaded = 0_u64;
    let mut extent_diff_files = 0_u64;

    let sync_end = loop {
        match read_response_handling_push(tls, remote_snaps, server_now_ms)? {
            SnapshotFrame::IncrDeletesAndDirs(p) => {
                feed_incr_deletes_dirs_hash(&mut stream_hasher, &p);
                for rf in &p.removed_files {
                    validate_safe_rel_path(rf)?;
                    let abs = inner.staging_path.join(rf);
                    if let Ok(meta) = fs::symlink_metadata(&abs) {
                        let _ = ensure_writable_parent(&abs);
                        if meta.is_dir() {
                            let _ = fs::remove_dir_all(&abs);
                        } else {
                            let _ = fs::remove_file(&abs);
                        }
                    }
                }
                for rd in &p.removed_dirs {
                    validate_safe_rel_path(rd)?;
                    let abs = inner.staging_path.join(rd);
                    if abs.exists() {
                        let _ = ensure_writable_parent(&abs);
                        let _ = fs::remove_dir_all(&abs);
                    }
                }
                for d in &p.dirs {
                    validate_safe_rel_path(&d.path)?;
                    let abs = inner.staging_path.join(&d.path);
                    ensure_writable_parent(&abs)?;
                    if let Ok(meta) = fs::symlink_metadata(&abs) {
                        if !meta.is_dir() {
                            let _ = fs::remove_file(&abs);
                        }
                    }
                    fs::create_dir_all(&abs)?;
                    if !ignore_perms {
                        let _ = fs::set_permissions(&abs, fs::Permissions::from_mode(d.mode));
                    }
                    set_path_mtime_ns(&abs, d.mtime_ns);
                }
            }
            SnapshotFrame::SmallFilesBatch(batch) => {
                for item in batch.items {
                    validate_safe_rel_path(&item.path)?;
                    let got = *blake3::hash(&item.data).as_bytes();
                    if got != item.blake3 {
                        bail!("BLAKE3 mismatch for incremental file '{}'", item.path);
                    }
                    feed_incr_file_hash(
                        &mut stream_hasher,
                        &item.path,
                        item.data.len() as u64,
                        item.mode,
                        item.mtime_ns,
                        &item.blake3,
                    );
                    let abs = inner.staging_path.join(&item.path);
                    prepare_target_file_path(&abs)?;
                    fs::write(&abs, &item.data)?;
                    if !ignore_perms {
                        let _ = fs::set_permissions(&abs, fs::Permissions::from_mode(item.mode));
                    }
                    set_path_mtime_ns(&abs, item.mtime_ns);
                    let len = item.data.len() as u64;
                    bytes_downloaded += len;
                    inner.web_runtime.record_transfer_chunk(
                        &item.path,
                        &inner.cfg.address,
                        false,
                        len,
                        None,
                    );
                }
            }
            SnapshotFrame::LargeFileChunk(chunk) => {
                let len = chunk.data.len() as u64;
                bytes_downloaded += len;
                if let Some((path, size, mode, mtime_ns, file_b3)) = apply_large_file_chunk(
                    &inner.staging_path,
                    &mut open_large,
                    chunk,
                    ignore_perms,
                    None,
                )? {
                    feed_incr_file_hash(&mut stream_hasher, &path, size, mode, mtime_ns, &file_b3);
                }
                inner.web_runtime.record_transfer_chunk(
                    "",
                    &inner.cfg.address,
                    false,
                    len,
                    None,
                );
            }
            SnapshotFrame::PatchFileExtents(patch) => {
                validate_safe_rel_path(&patch.path)?;
                feed_incr_patch_hash(&mut stream_hasher, &patch);
                let abs = inner.staging_path.join(&patch.path);
                if (patch.flags & CHUNK_FLAG_FIRST) != 0 || !open_patches.contains_key(&patch.path)
                {
                    prepare_target_file_path(&abs)?;
                    let file = OpenOptions::new()
                        .read(true)
                        .write(true)
                        .create(true)
                        .open(&abs)
                        .with_context(|| format!("open staging patch file {}", abs.display()))?;
                    open_patches.insert(patch.path.clone(), (file, abs.clone()));
                }
                let (file, _) = open_patches.get(&patch.path).unwrap();
                for r in &patch.ranges {
                    if r.kind == EXTENT_PATCH_HOLE {
                        punch_hole_or_zero(file, r.offset, r.len)?;
                    } else {
                        file.write_all_at(&r.data, r.offset)?;
                        bytes_downloaded += r.data.len() as u64;
                    }
                }
                if (patch.flags & CHUNK_FLAG_LAST) != 0 {
                    let (file, p) = open_patches.remove(&patch.path).unwrap();
                    file.set_len(patch.final_size)?;
                    if patch.final_size > 1024 * 1024 {
                        bcachefs::advise_dontneed(&file);
                    }
                    drop(file);
                    if !ignore_perms {
                        let _ = fs::set_permissions(&p, fs::Permissions::from_mode(patch.mode));
                    }
                    set_path_mtime_ns(&p, patch.mtime_ns);
                    extent_diff_files += 1;
                }
            }
            SnapshotFrame::Control(SnapshotControlMsg::SyncEnd {
                target_snapshot_id,
                stream_blake3,
                files_changed,
                dirs_changed,
                files_removed,
                dirs_removed,
                bytes_sent,
                ..
            }) => {
                if target_snapshot_id != target.snapshot_id {
                    bail!("SyncEnd snapshot_id mismatch");
                }
                break (
                    stream_blake3,
                    files_changed,
                    dirs_changed,
                    files_removed,
                    dirs_removed,
                    bytes_sent,
                );
            }
            SnapshotFrame::Control(SnapshotControlMsg::Error {
                code: SnapshotErrorCode::SnapshotExpired,
                message,
            }) => {
                let _ = inner.backend.destroy_snapshot(&inner.staging_path);
                eprintln!(
                    "[rustsync-snap] incremental sync {} aborted (expired): {message}",
                    target.snapshot_id
                );
                record_aborted_expired(inner, &target.snapshot_id);
                return Ok(SyncOutcome::ExpiredRemote);
            }
            SnapshotFrame::Control(SnapshotControlMsg::Error { code, message }) => {
                bail!("incremental sync error ({code:?}): {message}");
            }
            other => bail!("unexpected frame during incremental receive: {other:?}"),
        }
    };

    if !open_large.is_empty() || !open_patches.is_empty() {
        bail!("incremental stream ended with incomplete open files");
    }
    let expected_b3 = hex::encode(stream_hasher.finalize().as_bytes());
    if expected_b3 != sync_end.0 {
        let _ = inner.backend.destroy_snapshot(&inner.staging_path);
        bail!(
            "incremental stream BLAKE3 mismatch for {}: computed {}, publisher sent {}",
            target.snapshot_id,
            expected_b3,
            sync_end.0
        );
    }

    let subvol_id = inner
        .backend
        .create_ro_snapshot(&inner.staging_path, final_snap_path)?;
    let base_stats = inner.owned.read().unwrap().get(base_id).cloned();
    let sealed = SnapshotSummary {
        snapshot_id: target.snapshot_id.clone(),
        created_at_ms,
        expires_at_ms,
        ttl_secs,
        root_hash: expected_b3.clone(),
        piece_size: target.piece_size,
        file_count: base_stats.as_ref().map(|b| b.file_count).unwrap_or(0),
        dir_count: base_stats.as_ref().map(|b| b.dir_count).unwrap_or(0),
        total_bytes: base_stats.as_ref().map(|b| b.total_bytes).unwrap_or(0),
        subvol_id,
        base_snapshot_id: Some(base_id.to_owned()),
        stream_digest: expected_b3,
    };
    commit_sealed_snapshot(inner, sealed.clone(), final_snap_path)?;
    let _ = inner.backend.destroy_snapshot(&inner.staging_path);
    {
        let store = inner.store.lock().unwrap();
        let _ = store.delete_meta("staging_target_id");
        let _ = store.delete_meta("staging_base_id");
    }

    if let Ok(mut ws) = inner.web_state.write() {
        ws.active_op = None;
        ws.last_sync_mode = Some(mode_label.to_owned());
        ws.last_base_snapshot_id = Some(base_id.to_owned());
        ws.stats.snapshots_received = ws.stats.snapshots_received.saturating_add(1);
        ws.stats.bytes_downloaded = ws.stats.bytes_downloaded.saturating_add(bytes_downloaded);
        ws.stats.extent_diff_files = ws.stats.extent_diff_files.saturating_add(extent_diff_files);
        if mode_label == "incremental-subvol-diff" {
            ws.stats.subvol_diff_builds = ws.stats.subvol_diff_builds.saturating_add(1);
        }
        let cloned_est = sealed.total_bytes.saturating_sub(bytes_downloaded);
        ws.stats.bytes_cloned_cow = ws.stats.bytes_cloned_cow.saturating_add(cloned_est);
        ws.stats.recompute_ratio();
    }
    inner.web_runtime.push_event(
        "snapshot_sync",
        Some(&sealed.snapshot_id),
        Some(&inner.cfg.address),
        format!(
            "incremental ({mode_label}) from {base_id}: +{}f/+{}d/-{}f/-{}d, {} B downloaded",
            sync_end.1, sync_end.2, sync_end.3, sync_end.4, bytes_downloaded
        ),
    );
    eprintln!(
        "[rustsync-snap] {} committed incremental ({}) from {} in {:.1}ms (+{}f/+{}d/-{}f/-{}d, extent_diff={}, downloaded={} B)",
        sealed.snapshot_id,
        mode_label,
        base_id,
        t0.elapsed().as_secs_f64() * 1000.0,
        sync_end.1,
        sync_end.2,
        sync_end.3,
        sync_end.4,
        extent_diff_files,
        bytes_downloaded,
    );
    Ok(SyncOutcome::Committed)
}

// ============================================================================
// Subscriber Full-Streaming Cold Sync (Pipelined Seed + Xattr Resume)
// ============================================================================

struct BatchWorkerResult {
    batch_id: u32,
    need_indices: Vec<u32>,
    files_count: u64,
    dirs_count: u64,
    resumed_files: u64,
    resumed_bytes: u64,
    seeded_files: u64,
    seeded_bytes: u64,
}

#[allow(clippy::too_many_arguments)]
fn receive_full_streaming(
    inner: &SubscriberInner,
    tls: &mut SslStream<TcpStream>,
    target: &SnapshotSummary,
    created_at_ms: i64,
    expires_at_ms: i64,
    ttl_secs: f64,
    ignore_perms: bool,
    final_snap_path: &Path,
    remote_snaps: &mut Vec<SnapshotSummary>,
    server_now_ms: &mut i64,
) -> Result<SyncOutcome> {
    let t0 = Instant::now();
    let started_ms = now_unix_ms();
    let io_conc = inner.cfg.io_concurrency.clamp(1, 128);

    // Check if existing staging matches this target snapshot for zero-DB xattr resume!
    let resumed_staging = {
        let store = inner.store.lock().unwrap();
        let st_id = store.get_meta("staging_target_id")?;
        let st_base = store.get_meta("staging_base_id")?.unwrap_or_default();
        st_id.as_deref() == Some(target.snapshot_id.as_str())
            && st_base.is_empty()
            && inner.staging_path.exists()
    };
    if !resumed_staging {
        if inner.staging_path.exists() {
            let _ = inner.backend.destroy_snapshot(&inner.staging_path);
        }
        inner.backend.create_empty_subvolume(&inner.staging_path)?;
        let store = inner.store.lock().unwrap();
        store.set_meta("staging_target_id", &target.snapshot_id)?;
        store.set_meta("staging_base_id", "")?;
    } else {
        eprintln!(
            "[rustsync-snap] resuming full-streaming {} via staging xattr user.rustsync.snap",
            target.snapshot_id
        );
    }

    if let Ok(mut ws) = inner.web_state.write() {
        ws.active_op = Some(SnapshotActiveOp {
            kind: if resumed_staging {
                "resuming-streaming".to_owned()
            } else {
                "receiving-streaming".to_owned()
            },
            sync_mode: Some("full-streaming".to_owned()),
            snapshot_id: target.snapshot_id.clone(),
            base_snapshot_id: None,
            started_at_ms: started_ms,
            ..Default::default()
        });
        inner.web_runtime.set_snapshot_state(ws.clone());
    }

    let (batch_tx, batch_rx) = mpsc::sync_channel::<FullBatchMetaPayload>(MAX_IN_FLIGHT_BATCHES * 2);
    let batch_rx = Mutex::new(batch_rx);
    let (res_tx, res_rx) = mpsc::sync_channel::<Result<BatchWorkerResult>>(MAX_IN_FLIGHT_BATCHES * 2);
    let cancel = AtomicBool::new(false);
    let deferred_dir_modes: Mutex<Vec<(PathBuf, u32, i64)>> = Mutex::new(Vec::new());

    let mut files_processed = 0_u64;
    let mut dirs_processed = 0_u64;
    let mut files_resumed = 0_u64;
    let mut bytes_resumed = 0_u64;
    let mut files_seeded = 0_u64;
    let mut bytes_seeded = 0_u64;
    let mut files_downloaded = 0_u64;
    let mut bytes_downloaded = 0_u64;
    let mut total_files = 0_u64;
    let mut total_dirs = 0_u64;
    let mut total_bytes = 0_u64;
    let mut stream_blake3 = String::new();

    let run_res: Result<SyncOutcome> = thread::scope(|scope| {
        // Spawn `io_conc` subscriber workers for concurrent xattr-resume + `--seed-from` CoW clone!
        for _ in 0..io_conc {
            let batch_rx = &batch_rx;
            let res_tx = res_tx.clone();
            let cancel = &cancel;
            let deferred_dir_modes = &deferred_dir_modes;
            let target_id = target.snapshot_id.clone();
            scope.spawn(move || {
                loop {
                    if cancel.load(Ordering::Relaxed) || inner.stop.load(Ordering::Relaxed) {
                        break;
                    }
                    let batch = {
                        let rx = batch_rx.lock().unwrap();
                        rx.recv()
                    };
                    let Ok(batch) = batch else {
                        break;
                    };
                    let out = process_subscriber_batch(
                        inner,
                        &target_id,
                        &batch,
                        ignore_perms,
                        cancel,
                        deferred_dir_modes,
                    );
                    if res_tx.send(out).is_err() {
                        break;
                    }
                }
            });
        }
        drop(res_tx);

        let mut conn = NonBlockingFrameConn::new(tls)?;
        let mut meta_hasher = blake3::Hasher::new();
        let mut transfer_xor = [0_u8; 32];
        let mut open_large: HashMap<(u32, u32), ActiveLargeFile> = HashMap::new();
        let mut pending_worker_batches = 0_usize;
        let mut queued_to_workers: VecDeque<FullBatchMetaPayload> = VecDeque::new();
        let mut ping_seq = 1_u64;
        let mut last_ping = Instant::now();
        let mut last_peer_rx = Instant::now();
        let mut last_log = Instant::now();
        let mut sync_end_received: Option<(String, u64, u64, u64)> = None;
        let mut expired_remote = false;

        let coord_res: Result<SyncOutcome> = (|| {
            loop {
                if inner.stop.load(Ordering::Relaxed) {
                    bail!("subscriber stopped mid-stream");
                }

                // A. Dispatch queued batches to worker pool without blocking I/O loop.
                while let Some(b) = queued_to_workers.pop_front() {
                    match batch_tx.try_send(b) {
                        Ok(()) => {
                            pending_worker_batches += 1;
                        }
                        Err(mpsc::TrySendError::Full(returned)) => {
                            queued_to_workers.push_front(returned);
                            break;
                        }
                        Err(mpsc::TrySendError::Disconnected(_)) => {
                            bail!("subscriber worker pool exited unexpectedly");
                        }
                    }
                }

                // B. Collect completed worker batches and enqueue `NeedFiles` replies!
                while let Ok(worker_res) = res_rx.try_recv() {
                    pending_worker_batches = pending_worker_batches.saturating_sub(1);
                    let r = worker_res?;
                    files_processed += r.files_count;
                    dirs_processed += r.dirs_count;
                    files_resumed += r.resumed_files;
                    bytes_resumed += r.resumed_bytes;
                    files_seeded += r.seeded_files;
                    bytes_seeded += r.seeded_bytes;
                    conn.enqueue(&SnapshotFrame::Control(SnapshotControlMsg::NeedFiles {
                        batch_id: r.batch_id,
                        indices: r.need_indices,
                    }))?;
                }

                // C. Periodic Ping keepalive + lease renewal for `S_target`.
                if last_ping.elapsed() >= Duration::from_secs(PING_INTERVAL_SECS) {
                    conn.enqueue(&SnapshotFrame::Control(SnapshotControlMsg::Ping {
                        seq: ping_seq,
                        lease_snapshot_id: Some(target.snapshot_id.clone()),
                        base_lease_snapshot_id: None,
                    }))?;
                    ping_seq += 1;
                    last_ping = Instant::now();
                }

                // D. Drive non-blocking writes.
                let wrote = conn.drive_writes()?;

                // E. Read incoming frames from publisher (backpressure if too many batches queued).
                let mut read_any = false;
                while queued_to_workers.len() < MAX_IN_FLIGHT_BATCHES * 2 {
                    let Some(frame) = conn.try_read_one()? else {
                        break;
                    };
                    read_any = true;
                    last_peer_rx = Instant::now();
                    match frame {
                        SnapshotFrame::FullBatchMeta(batch) => {
                            let canonical = encode_full_batch_raw(&batch);
                            meta_hasher.update(&canonical);
                            queued_to_workers.push_back(batch);
                        }
                        SnapshotFrame::SmallFilesBatch(batch) => {
                            for item in batch.items {
                                validate_safe_rel_path(&item.path)?;
                                let got = *blake3::hash(&item.data).as_bytes();
                                if got != item.blake3 {
                                    bail!("BLAKE3 mismatch for '{}'", item.path);
                                }
                                let abs = inner.staging_path.join(&item.path);
                                prepare_target_file_path(&abs)?;
                                fs::write(&abs, &item.data)?;
                                if !ignore_perms {
                                    let _ = fs::set_permissions(
                                        &abs,
                                        fs::Permissions::from_mode(item.mode),
                                    );
                                }
                                set_path_mtime_ns(&abs, item.mtime_ns);
                                let _ = set_file_snap_xattr(&abs, &target.snapshot_id);
                                xor_file_transfer_digest(
                                    &mut transfer_xor,
                                    batch.batch_id,
                                    item.file_index,
                                    &item.blake3,
                                );
                                let len = item.data.len() as u64;
                                bytes_downloaded += len;
                                files_downloaded += 1;
                                inner.web_runtime.record_transfer_chunk(
                                    &item.path,
                                    &inner.cfg.address,
                                    false,
                                    len,
                                    None,
                                );
                            }
                        }
                        SnapshotFrame::LargeFileChunk(chunk) => {
                            let batch_id = chunk.batch_id;
                            let file_index = chunk.file_index;
                            let len = chunk.data.len() as u64;
                            bytes_downloaded += len;
                            if let Some((_, _, _, _, file_b3)) = apply_large_file_chunk(
                                &inner.staging_path,
                                &mut open_large,
                                chunk,
                                ignore_perms,
                                Some(&target.snapshot_id),
                            )? {
                                xor_file_transfer_digest(
                                    &mut transfer_xor,
                                    batch_id,
                                    file_index,
                                    &file_b3,
                                );
                                files_downloaded += 1;
                            }
                            inner.web_runtime.record_transfer_chunk(
                                "",
                                &inner.cfg.address,
                                false,
                                len,
                                None,
                            );
                        }
                        SnapshotFrame::Control(SnapshotControlMsg::SyncEnd {
                            target_snapshot_id,
                            stream_blake3: sb3,
                            total_files: tf,
                            total_dirs: td,
                            total_bytes: tb,
                            ..
                        }) => {
                            if target_snapshot_id != target.snapshot_id {
                                bail!("SyncEnd snapshot_id mismatch");
                            }
                            sync_end_received = Some((sb3, tf, td, tb));
                            break;
                        }
                        SnapshotFrame::Control(SnapshotControlMsg::SnapshotListUpdate {
                            server_now_ms: now2,
                            snapshots,
                        }) => {
                            *server_now_ms = now2;
                            *remote_snaps = snapshots;
                        }
                        SnapshotFrame::Control(SnapshotControlMsg::Pong {
                            seq: _,
                            server_now_ms: now2,
                        }) => {
                            *server_now_ms = now2;
                            inner.web_runtime.peer_heartbeat(&inner.cfg.address);
                        }
                        SnapshotFrame::Control(SnapshotControlMsg::Error {
                            code: SnapshotErrorCode::SnapshotExpired,
                            message,
                        }) => {
                            eprintln!(
                                "[rustsync-snap] target {} expired mid-stream: {message}",
                                target.snapshot_id
                            );
                            expired_remote = true;
                            break;
                        }
                        SnapshotFrame::Control(SnapshotControlMsg::Error { code, message }) => {
                            bail!("full-streaming error ({code:?}): {message}");
                        }
                        other => bail!("unexpected frame during full-streaming receive: {other:?}"),
                    }
                }

                if expired_remote {
                    return Ok(SyncOutcome::ExpiredRemote);
                }

                // F. Periodic progress log & WebUI update.
                if last_log.elapsed() >= Duration::from_secs(PROGRESS_LOG_INTERVAL_SECS) {
                    let elapsed = t0.elapsed().as_secs_f64().max(0.001);
                    let rate_bps = (bytes_downloaded as f64 / elapsed) as u64;
                    if let Ok(mut ws) = inner.web_state.write() {
                        ws.active_op = Some(SnapshotActiveOp {
                            kind: "receiving-streaming".to_owned(),
                            sync_mode: Some("full-streaming".to_owned()),
                            snapshot_id: target.snapshot_id.clone(),
                            base_snapshot_id: None,
                            progress_bytes: bytes_seeded + bytes_resumed + bytes_downloaded,
                            total_bytes: 0,
                            files_processed,
                            dirs_processed,
                            files_seeded_cow: files_seeded,
                            bytes_seeded_cow: bytes_seeded,
                            files_resumed_xattr: files_resumed,
                            files_downloaded,
                            rate_bps,
                            started_at_ms: started_ms,
                            ..Default::default()
                        });
                        inner.web_runtime.set_snapshot_state(ws.clone());
                    }
                    eprintln!(
                        "[rustsync-snap] sub streaming {}: {} files ({} dirs) | seeded_cow={} ({:.2} GiB) | resumed={} | downloaded={} ({:.2} MiB, {:.1} MiB/s)",
                        target.snapshot_id,
                        files_processed,
                        dirs_processed,
                        files_seeded,
                        bytes_seeded as f64 / (1024.0 * 1024.0 * 1024.0),
                        files_resumed,
                        files_downloaded,
                        bytes_downloaded as f64 / (1024.0 * 1024.0),
                        rate_bps as f64 / (1024.0 * 1024.0),
                    );
                    last_log = Instant::now();
                }

                // G. Check completion.
                if let Some((ref sb3, tf, td, tb)) = sync_end_received {
                    if queued_to_workers.is_empty() && pending_worker_batches == 0 {
                        if !open_large.is_empty() {
                            bail!(
                                "full-streaming ended with {} incomplete large file(s)",
                                open_large.len()
                            );
                        }
                        let computed =
                            finalize_full_stream_digest(&meta_hasher, &transfer_xor, tf, td, tb);
                        if &computed != sb3 {
                            bail!(
                                "full-streaming BLAKE3 mismatch for {}: computed {}, publisher sent {}",
                                target.snapshot_id,
                                computed,
                                sb3
                            );
                        }
                        total_files = tf;
                        total_dirs = td;
                        total_bytes = tb;
                        stream_blake3 = computed;
                        conn.flush_all()?;
                        return Ok(SyncOutcome::Committed);
                    }
                }

                if last_peer_rx.elapsed() > Duration::from_secs(SUBSCRIBER_IDLE_DROP_SECS) {
                    bail!(
                        "full-streaming publisher idle timeout (no frames/Pong for {}s)",
                        last_peer_rx.elapsed().as_secs()
                    );
                }

                if wrote == 0 && !read_any {
                    conn.poll_wait(15);
                }
            }
        })();

        cancel.store(true, Ordering::SeqCst);
        drop(batch_tx);
        drop(res_rx);
        coord_res
    });

    match run_res {
        Ok(SyncOutcome::ExpiredRemote) => {
            let _ = inner.backend.destroy_snapshot(&inner.staging_path);
            let store = inner.store.lock().unwrap();
            let _ = store.delete_meta("staging_target_id");
            let _ = store.delete_meta("staging_base_id");
            record_aborted_expired(inner, &target.snapshot_id);
            Ok(SyncOutcome::ExpiredRemote)
        }
        Err(err) => {
            // Transient error: PRESERVE `staging` with xattrs for zero-DB resume!
            if let Ok(mut ws) = inner.web_state.write() {
                ws.active_op = None;
                inner.web_runtime.set_snapshot_state(ws.clone());
            }
            Err(err)
        }
        Ok(SyncOutcome::Committed) => {
            if !ignore_perms {
                let mut dirs = deferred_dir_modes.into_inner().unwrap_or_default();
                // Apply restricted directory modes deepest-first right before sealing RO snapshot.
                dirs.sort_by(|a, b| b.0.as_os_str().len().cmp(&a.0.as_os_str().len()));
                for (abs, mode, mtime_ns) in dirs {
                    let _ = fs::set_permissions(&abs, fs::Permissions::from_mode(mode));
                    set_path_mtime_ns(&abs, mtime_ns);
                }
            }
            let subvol_id = inner
                .backend
                .create_ro_snapshot(&inner.staging_path, final_snap_path)?;
            let sealed = SnapshotSummary {
                snapshot_id: target.snapshot_id.clone(),
                created_at_ms,
                expires_at_ms,
                ttl_secs,
                root_hash: stream_blake3.clone(),
                piece_size: target.piece_size,
                file_count: total_files,
                dir_count: total_dirs,
                total_bytes,
                subvol_id,
                base_snapshot_id: None,
                stream_digest: stream_blake3,
            };
            commit_sealed_snapshot(inner, sealed.clone(), final_snap_path)?;
            let _ = inner.backend.destroy_snapshot(&inner.staging_path);
            {
                let store = inner.store.lock().unwrap();
                let _ = store.delete_meta("staging_target_id");
                let _ = store.delete_meta("staging_base_id");
            }
            if let Ok(mut ws) = inner.web_state.write() {
                ws.active_op = None;
                ws.last_sync_mode = Some("full-streaming".to_owned());
                ws.last_base_snapshot_id = None;
                ws.stats.snapshots_received = ws.stats.snapshots_received.saturating_add(1);
                ws.stats.full_streaming_syncs = ws.stats.full_streaming_syncs.saturating_add(1);
                ws.stats.bytes_downloaded =
                    ws.stats.bytes_downloaded.saturating_add(bytes_downloaded);
                ws.stats.bytes_seeded_cow = ws.stats.bytes_seeded_cow.saturating_add(bytes_seeded);
                ws.stats.files_seeded_cow = ws.stats.files_seeded_cow.saturating_add(files_seeded);
                ws.stats.bytes_cloned_cow = ws.stats.bytes_cloned_cow.saturating_add(bytes_seeded);
                ws.stats.files_resumed_xattr =
                    ws.stats.files_resumed_xattr.saturating_add(files_resumed);
                ws.stats.bytes_resumed_xattr =
                    ws.stats.bytes_resumed_xattr.saturating_add(bytes_resumed);
                ws.stats.recompute_ratio();
            }
            inner.web_runtime.push_event(
                "snapshot_sync",
                Some(&sealed.snapshot_id),
                Some(&inner.cfg.address),
                format!(
                    "full-streaming committed: {} files ({:.2} GiB), seeded_cow={} ({:.2} GiB), resumed={}, downloaded={} ({:.2} MiB)",
                    total_files,
                    total_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
                    files_seeded,
                    bytes_seeded as f64 / (1024.0 * 1024.0 * 1024.0),
                    files_resumed,
                    files_downloaded,
                    bytes_downloaded as f64 / (1024.0 * 1024.0),
                ),
            );
            eprintln!(
                "[rustsync-snap] {} committed full-streaming in {:.1}s: {} files ({} dirs, {:.2} GiB), seeded_cow={} ({:.2} GiB), resumed={} ({:.2} MiB), downloaded={} ({:.2} MiB)",
                sealed.snapshot_id,
                t0.elapsed().as_secs_f64(),
                total_files,
                total_dirs,
                total_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
                files_seeded,
                bytes_seeded as f64 / (1024.0 * 1024.0 * 1024.0),
                files_resumed,
                bytes_resumed as f64 / (1024.0 * 1024.0),
                files_downloaded,
                bytes_downloaded as f64 / (1024.0 * 1024.0),
            );
            Ok(SyncOutcome::Committed)
        }
    }
}

fn process_subscriber_batch(
    inner: &SubscriberInner,
    target_id: &str,
    batch: &FullBatchMetaPayload,
    ignore_perms: bool,
    cancel: &AtomicBool,
    deferred_dir_modes: &Mutex<Vec<(PathBuf, u32, i64)>>,
) -> Result<BatchWorkerResult> {
    // 1. Create directories first.
    for d in &batch.dirs {
        if cancel.load(Ordering::Relaxed) || inner.stop.load(Ordering::Relaxed) {
            bail!("cancelled");
        }
        validate_safe_rel_path(&d.path)?;
        let abs = inner.staging_path.join(&d.path);
        ensure_writable_parent(&abs)?;
        if let Ok(meta) = fs::symlink_metadata(&abs) {
            if !meta.is_dir() {
                let _ = fs::remove_file(&abs);
            }
        }
        fs::create_dir_all(&abs)?;
        if !ignore_perms {
            // Keep owner rwx (`0o700`) while concurrent workers are still populating
            // staging; defer restricted modes (e.g. `0o555`) until right before seal.
            let _ = fs::set_permissions(&abs, fs::Permissions::from_mode(d.mode | 0o700));
            if (d.mode & 0o700) != 0o700 {
                if let Ok(mut guard) = deferred_dir_modes.lock() {
                    guard.push((abs.clone(), d.mode, d.mtime_ns));
                }
            }
        }
        set_path_mtime_ns(&abs, d.mtime_ns);
    }

    let mut need_indices = Vec::new();
    let mut resumed_files = 0_u64;
    let mut resumed_bytes = 0_u64;
    let mut seeded_files = 0_u64;
    let mut seeded_bytes = 0_u64;

    for (idx, f) in batch.files.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) || inner.stop.load(Ordering::Relaxed) {
            bail!("cancelled");
        }
        validate_safe_rel_path(&f.path)?;
        let dst = inner.staging_path.join(&f.path);

        // Step A: Zero-DB xattr resume check (`user.rustsync.snap == target_id` & size match).
        if let Ok(meta) = fs::symlink_metadata(&dst) {
            if meta.is_file() && meta.len() == f.size {
                if get_file_snap_xattr(&dst).ok().flatten().as_deref() == Some(target_id) {
                    resumed_files += 1;
                    resumed_bytes = resumed_bytes.saturating_add(f.size);
                    continue;
                }
            }
        }

        // Step B: `--seed-from` CoW zero-copy seeding (`mtime-size` or `blake3`).
        if let Some(seed_dir) = inner.cfg.seed_from.as_deref() {
            let seed_path = seed_dir.join(&f.path);
            if try_seed_file_into_staging(
                inner.backend.as_ref(),
                &seed_path,
                &dst,
                f,
                inner.cfg.seed_verify,
                ignore_perms,
                target_id,
            )? {
                seeded_files += 1;
                seeded_bytes = seeded_bytes.saturating_add(f.size);
                continue;
            }
        }

        need_indices.push(idx as u32);
    }

    Ok(BatchWorkerResult {
        batch_id: batch.batch_id,
        need_indices,
        files_count: batch.files.len() as u64,
        dirs_count: batch.dirs.len() as u64,
        resumed_files,
        resumed_bytes,
        seeded_files,
        seeded_bytes,
    })
}

fn try_seed_file_into_staging(
    backend: &dyn SnapshotFsBackend,
    seed_path: &Path,
    dst_path: &Path,
    meta: &BatchFileMeta,
    verify: SeedVerifyMode,
    ignore_perms: bool,
    target_id: &str,
) -> Result<bool> {
    let Ok(seed_meta) = fs::symlink_metadata(seed_path) else {
        return Ok(false);
    };
    if !seed_meta.is_file() || seed_meta.file_type().is_symlink() || seed_meta.len() != meta.size {
        return Ok(false);
    }

    match verify {
        SeedVerifyMode::MtimeSize => {
            if metadata_mtime_ns(&seed_meta) != meta.mtime_ns {
                return Ok(false);
            }
        }
        SeedVerifyMode::Blake3 => {
            let Some(expected_b3) = meta.blake3 else {
                return Ok(false);
            };
            let Ok(actual_b3) = stream_blake3_file(seed_path, true) else {
                return Ok(false);
            };
            if actual_b3 != expected_b3 {
                return Ok(false);
            }
        }
    }

    prepare_target_file_path(dst_path)?;
    let dst_file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(dst_path)
        .with_context(|| format!("create seeded file {}", dst_path.display()))?;

    if meta.size > 0 {
        let src_file = File::open(seed_path)
            .with_context(|| format!("open seed file {}", seed_path.display()))?;
        if backend
            .clone_whole_file(&src_file, &dst_file, meta.size)
            .is_err()
        {
            local_copy_file_fadvise(&src_file, &dst_file)?;
        }
    }
    drop(dst_file);

    if !ignore_perms {
        let _ = fs::set_permissions(dst_path, fs::Permissions::from_mode(meta.mode));
    }
    set_path_mtime_ns(dst_path, meta.mtime_ns);
    let _ = set_file_snap_xattr(dst_path, target_id);
    Ok(true)
}

/// Apply one `LargeFileChunk` into `staging`. When the `LAST` chunk finishes,
/// verifies BLAKE3, sets mode/mtime/xattr, and returns `Some((path, size, mode, mtime_ns, blake3))`.
fn apply_large_file_chunk(
    staging_path: &Path,
    open_large: &mut HashMap<(u32, u32), ActiveLargeFile>,
    chunk: LargeFileChunkPayload,
    ignore_perms: bool,
    mark_xattr_snap_id: Option<&str>,
) -> Result<Option<(String, u64, u32, i64, [u8; 32])>> {
    validate_safe_rel_path(&chunk.path)?;
    let key = (chunk.batch_id, chunk.file_index);

    if (chunk.flags & CHUNK_FLAG_FIRST) != 0 {
        let abs = staging_path.join(&chunk.path);
        prepare_target_file_path(&abs)?;
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&abs)
            .with_context(|| format!("create staging large file {}", abs.display()))?;
        open_large.insert(
            key,
            ActiveLargeFile {
                path: chunk.path.clone(),
                abs_path: abs,
                file,
                total_size: chunk.total_size,
                mode: chunk.mode,
                mtime_ns: chunk.mtime_ns,
                written: 0,
                last_evicted: 0,
                hasher: blake3::Hasher::new(),
            },
        );
    }

    let active = open_large
        .get_mut(&key)
        .ok_or_else(|| anyhow::anyhow!("LargeFileChunk without FIRST for '{}'", chunk.path))?;
    if chunk.offset != active.written {
        bail!(
            "LargeFileChunk out-of-order offset for '{}': expected {}, got {}",
            chunk.path,
            active.written,
            chunk.offset
        );
    }
    if !chunk.data.is_empty() {
        active.file.write_all_at(&chunk.data, chunk.offset)?;
        active.hasher.update(&chunk.data);
        active.written += chunk.data.len() as u64;
        if active.written.saturating_sub(active.last_evicted) >= STREAM_FADVISE_WINDOW_BYTES {
            bcachefs::advise_dontneed_range(
                &active.file,
                active.last_evicted,
                active.written - active.last_evicted,
            );
            active.last_evicted = active.written;
        }
    }

    if (chunk.flags & CHUNK_FLAG_LAST) != 0 {
        let finished = open_large.remove(&key).unwrap();
        let expected = chunk
            .file_blake3
            .context("LargeFileChunk LAST missing file_blake3")?;
        let computed = *finished.hasher.finalize().as_bytes();
        if computed != expected {
            let _ = fs::remove_file(&finished.abs_path);
            bail!(
                "large file BLAKE3 mismatch for '{}': expected {}, computed {}",
                finished.path,
                hex::encode(expected),
                hex::encode(computed)
            );
        }
        if finished.written != finished.total_size {
            let _ = fs::remove_file(&finished.abs_path);
            bail!(
                "large file size mismatch for '{}': expected {}, got {}",
                finished.path,
                finished.total_size,
                finished.written
            );
        }
        if finished.total_size > 1024 * 1024 {
            bcachefs::advise_dontneed_range(
                &finished.file,
                finished.last_evicted,
                finished.written.saturating_sub(finished.last_evicted),
            );
        }
        drop(finished.file);
        if !ignore_perms {
            let _ = fs::set_permissions(&finished.abs_path, fs::Permissions::from_mode(finished.mode));
        }
        set_path_mtime_ns(&finished.abs_path, finished.mtime_ns);
        if let Some(snap_id) = mark_xattr_snap_id {
            let _ = set_file_snap_xattr(&finished.abs_path, snap_id);
        }
        return Ok(Some((
            finished.path,
            finished.total_size,
            finished.mode,
            finished.mtime_ns,
            computed,
        )));
    }

    Ok(None)
}

fn commit_sealed_snapshot(
    inner: &SubscriberInner,
    sealed: SnapshotSummary,
    final_snap_path: &Path,
) -> Result<()> {
    {
        let store = inner.store.lock().unwrap();
        let seq = store.next_seq()?;
        store.insert_snapshot(&StoredSnapshotRecord {
            seq,
            status: "sealed".to_owned(),
            local_path: final_snap_path.to_string_lossy().into_owned(),
            summary: sealed.clone(),
        })?;
        store.set_meta("local_latest_id", &sealed.snapshot_id)?;
    }

    // Atomically flip `latest` symlink via `symlink + rename`.
    let rel_target = PathBuf::from("snapshots").join(&sealed.snapshot_id);
    let tmp_link = inner.cfg.target.join(format!(
        ".latest.tmp.{}.{}",
        std::process::id(),
        now_unix_ms()
    ));
    let _ = fs::remove_file(&tmp_link);
    std::os::unix::fs::symlink(&rel_target, &tmp_link).with_context(|| {
        format!(
            "create temp latest symlink {} -> {}",
            tmp_link.display(),
            rel_target.display()
        )
    })?;
    fs::rename(&tmp_link, &inner.latest_link).with_context(|| {
        format!(
            "atomically replace {} with {}",
            inner.latest_link.display(),
            tmp_link.display()
        )
    })?;

    {
        let mut owned = inner.owned.write().unwrap();
        owned.insert(sealed.snapshot_id.clone(), sealed.clone());
    }
    {
        let mut latest = inner.local_latest.write().unwrap();
        if latest
            .as_ref()
            .is_none_or(|cur| sealed.created_at_ms >= cur.created_at_ms)
        {
            *latest = Some(sealed);
        }
    }
    inner.sync_web_state(None);
    Ok(())
}

fn record_aborted_expired(inner: &SubscriberInner, snap_id: &str) {
    if let Ok(mut ws) = inner.web_state.write() {
        ws.active_op = None;
        ws.stats.snapshots_aborted_expired = ws.stats.snapshots_aborted_expired.saturating_add(1);
        inner.web_runtime.set_snapshot_state(ws.clone());
    }
    inner.web_runtime.push_event(
        "snapshot_expired",
        Some(snap_id),
        Some(&inner.cfg.address),
        "aborted transfer because snapshot expired on publisher",
    );
}

fn run_subscriber_gc_inner(inner: &SubscriberInner, now_ms: i64) -> Result<Vec<String>> {
    let summaries: Vec<SnapshotSummary> = inner.owned.read().unwrap().values().cloned().collect();
    let mut protected = HashSet::new();
    if let Some(latest) = inner.local_latest.read().unwrap().as_ref() {
        protected.insert(latest.snapshot_id.clone());
    }
    let to_expire = select_expired_for_gc(
        &summaries,
        now_ms,
        inner.min_retain.load(Ordering::Relaxed).max(1),
        &protected,
        &HashSet::new(),
        0,
    );
    if to_expire.is_empty() {
        return Ok(Vec::new());
    }

    let mut destroyed = Vec::new();
    for id in to_expire {
        let p = inner.snapshots_dir.join(&id);
        if let Err(err) = inner.backend.destroy_snapshot(&p) {
            eprintln!(
                "[rustsync-snap] failed to destroy expired local snapshot {}: {err:#}",
                p.display()
            );
            continue;
        }
        inner.owned.write().unwrap().remove(&id);
        let _ = inner.store.lock().unwrap().delete_snapshot_record(&id);
        destroyed.push(id.clone());
        inner.web_runtime.push_event(
            "snapshot_gc",
            Some(&id),
            None,
            "expired local RO snapshot destroyed",
        );
    }

    if !destroyed.is_empty() {
        if let Ok(mut ws) = inner.web_state.write() {
            ws.stats.snapshots_expired_gc = ws
                .stats
                .snapshots_expired_gc
                .saturating_add(destroyed.len() as u64);
        }
        inner.sync_web_state(None);
    }
    Ok(destroyed)
}

fn sleep_interruptible(dur: Duration, stop: &AtomicBool) -> bool {
    let deadline = Instant::now() + dur;
    while !stop.load(Ordering::Relaxed) {
        let now = Instant::now();
        if now >= deadline {
            return true;
        }
        let step = (deadline - now).min(Duration::from_millis(100));
        thread::sleep(step);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshot_fs::MockSnapshotFsBackend;
    use crate::sync_session::random_peer_id;
    use tempfile::tempdir;

    fn test_key() -> ShareKey {
        ShareKey::generate_read_write()
    }

    fn mk_pub_cfg(root: PathBuf, snap_dir: PathBuf, key: ShareKey) -> PublisherConfig {
        PublisherConfig {
            root,
            subpath: None,
            snapshot_dir: Some(snap_dir),
            listen: "127.0.0.1:0".to_owned(),
            key,
            device_name: "pub-test".to_owned(),
            peer_id: random_peer_id(),
            schedule: SnapshotScheduleConfig {
                interval_secs: 3600.0,
                publish_immediately: false,
                ..Default::default()
            },
            fs_backend_choice: SnapshotFsBackendChoice::Auto,
            piece_size: DEFAULT_SNAPSHOT_PIECE_SIZE,
            io_concurrency: 4,
            selection: SyncSelection::default(),
            ignore_file_path: None,
            ignore_perms: false,
            web_listen: None,
            web_token: None,
        }
    }

    fn mk_sub_cfg(target: PathBuf, addr: String, key: ShareKey) -> SubscriberConfig {
        SubscriberConfig {
            target,
            address: addr,
            key,
            device_name: "sub-test".to_owned(),
            peer_id: random_peer_id(),
            pick_policy: SnapshotPickPolicy::NewerLongestTtl,
            fs_backend_choice: SnapshotFsBackendChoice::Auto,
            min_retain: 1,
            ignore_perms: false,
            seed_from: None,
            seed_verify: SeedVerifyMode::MtimeSize,
            io_concurrency: 4,
            web_listen: None,
            web_token: None,
        }
    }

    #[test]
    fn v3_instant_publish_zero_on_db_and_nearest_common_ancestor_fallback() {
        let tmp = tempdir().unwrap();
        let src = tmp.path().join("src");
        let snap_dir = tmp.path().join("pub-snaps");
        let dst = tmp.path().join("dst");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("a.txt"), b"v1-alpha").unwrap();
        fs::write(src.join("sub/big.bin"), vec![0x42_u8; 600_000]).unwrap();

        let key = test_key();
        let backend = MockSnapshotFsBackend::new();

        let pub_node =
            SnapshotPublisher::start_with_backend(mk_pub_cfg(src.clone(), snap_dir.clone(), key.clone()), backend.clone())
                .unwrap();
        let handle = pub_node.spawn_background();

        // 1. Instant zero-prescan publish (<100ms even on MockFS) with long TTL.
        let t0 = Instant::now();
        let s1 = handle.publish_once(Some(3600.0)).unwrap();
        assert!(t0.elapsed() < Duration::from_secs(2));

        // Verify publisher DB has strictly zero O(N) tables and stays tiny (<128 KiB).
        let pub_db = snap_dir.join(".rustsync-snapshots.db");
        let store = SnapshotStore::open(&pub_db).unwrap();
        assert_eq!(store.table_names().unwrap(), vec!["kv_meta", "snapshots"]);
        assert!(fs::metadata(&pub_db).unwrap().len() < 128 * 1024);

        let sub = SnapshotSubscriber::new_with_backend(
            mk_sub_cfg(dst.clone(), handle.local_addr().to_string(), key.clone()),
            backend.clone(),
        )
        .unwrap();

        let got1 = sub.sync_until_caught_up().unwrap();
        assert_eq!(got1, vec![s1.snapshot_id.clone()]);
        assert_eq!(fs::read(dst.join("latest/a.txt")).unwrap(), b"v1-alpha");
        assert_eq!(
            fs::read(dst.join("latest/sub/big.bin")).unwrap(),
            vec![0x42_u8; 600_000]
        );

        // 2. Identical snapshot S2 (short TTL) -> O(1) SyncIdentical!
        thread::sleep(Duration::from_millis(5));
        let s2 = handle.publish_once(Some(5.0)).unwrap();
        let got2 = sub.sync_until_caught_up().unwrap();
        assert_eq!(got2, vec![s2.snapshot_id.clone()]);
        assert_eq!(sub.stats().snapshots_zero_transfer_skips, 1);

        // 3. Modify files & publish S3 (long TTL), then GC S2 on publisher so subscriber's
        //    local_latest (S2) is GONE on publisher while older long-TTL S1 still exists on both!
        thread::sleep(Duration::from_millis(5));
        fs::write(src.join("a.txt"), b"v3-updated").unwrap();
        fs::write(src.join("new.txt"), b"hello-v3").unwrap();
        fs::remove_file(src.join("sub/big.bin")).unwrap();
        let s3 = handle.publish_once(Some(3600.0)).unwrap();

        // Advance time so S2 expires on publisher while S1 (3600s) and S3 (3600s) remain.
        let gc_removed = handle.run_gc_once(Some(s2.expires_at_ms + 10_000)).unwrap();
        assert_eq!(gc_removed, vec![s2.snapshot_id.clone()]);

        // Subscriber owns {S1, S2}; publisher has {S1, S3}.
        // Publisher MUST automatically pick S1 as common base for incremental sync!
        let got3 = sub.sync_until_caught_up().unwrap();
        assert_eq!(got3, vec![s3.snapshot_id.clone()]);
        assert_eq!(fs::read(dst.join("latest/a.txt")).unwrap(), b"v3-updated");
        assert_eq!(fs::read(dst.join("latest/new.txt")).unwrap(), b"hello-v3");
        assert!(!dst.join("latest/sub/big.bin").exists());
        assert_eq!(
            sub.local_latest().unwrap().base_snapshot_id.as_deref(),
            Some(s1.snapshot_id.as_str())
        );

        // Verify subscriber DB also stays zero-O(N) and tiny.
        let sub_db = dst.join(".rustsync-snapshots.db");
        let sub_store = SnapshotStore::open(&sub_db).unwrap();
        assert_eq!(sub_store.table_names().unwrap(), vec!["kv_meta", "snapshots"]);
        assert!(fs::metadata(&sub_db).unwrap().len() < 128 * 1024);

        handle.stop();
    }

    #[test]
    fn v3_seed_from_mtime_size_and_blake3_with_partial_diff_and_xattr_resume() {
        let tmp = tempdir().unwrap();
        let src = tmp.path().join("src");
        let snap_dir = tmp.path().join("pub-snaps");
        let seed_dir = tmp.path().join("seed");
        let dst_ms = tmp.path().join("dst-mtime");
        let dst_b3 = tmp.path().join("dst-blake3");

        fs::create_dir_all(src.join("dir")).unwrap();
        fs::create_dir_all(seed_dir.join("dir")).unwrap();

        let big_payload = vec![0x7E_u8; 400_000];
        let small_payload = b"same-small-file".to_vec();
        let changed_payload = b"newer-content-on-publisher".to_vec();

        fs::write(src.join("dir/big.bin"), &big_payload).unwrap();
        fs::write(src.join("dir/small.txt"), &small_payload).unwrap();
        fs::write(src.join("dir/changed.txt"), &changed_payload).unwrap();

        // Populate seed_dir with identical big.bin & small.txt (exact mtime_ns),
        // and stale changed.txt.
        for rel in ["dir/big.bin", "dir/small.txt"] {
            fs::copy(src.join(rel), seed_dir.join(rel)).unwrap();
            let meta = fs::symlink_metadata(src.join(rel)).unwrap();
            set_path_mtime_ns(&seed_dir.join(rel), metadata_mtime_ns(&meta));
        }
        fs::write(seed_dir.join("dir/changed.txt"), b"old-stale-content").unwrap();

        let key = test_key();
        let backend = MockSnapshotFsBackend::new();
        let pub_node =
            SnapshotPublisher::start_with_backend(mk_pub_cfg(src.clone(), snap_dir, key.clone()), backend.clone())
                .unwrap();
        let handle = pub_node.spawn_background();
        let s1 = handle.publish_once(Some(3600.0)).unwrap();

        // 1. Test `--seed-verify=mtime-size`: seeds big.bin + small.txt (0 net bytes for them),
        //    downloads ONLY changed.txt!
        let mut cfg_ms = mk_sub_cfg(dst_ms.clone(), handle.local_addr().to_string(), key.clone());
        cfg_ms.seed_from = Some(seed_dir.clone());
        cfg_ms.seed_verify = SeedVerifyMode::MtimeSize;
        let sub_ms = SnapshotSubscriber::new_with_backend(cfg_ms, backend.clone()).unwrap();
        sub_ms.sync_until_caught_up().unwrap();

        assert_eq!(sub_ms.stats().files_seeded_cow, 2);
        assert_eq!(
            sub_ms.stats().bytes_seeded_cow,
            (big_payload.len() + small_payload.len()) as u64
        );
        assert_eq!(sub_ms.stats().bytes_downloaded, changed_payload.len() as u64);
        assert_eq!(
            fs::read(dst_ms.join("latest/dir/changed.txt")).unwrap(),
            changed_payload
        );

        // 2. Test `--seed-verify=blake3`: perturb mtime on seed big.bin (same content!) ->
        //    blake3 mode STILL seeds big.bin by content digest!
        set_path_mtime_ns(&seed_dir.join("dir/big.bin"), 1_600_000_000_000_000_000);
        let mut cfg_b3 = mk_sub_cfg(dst_b3.clone(), handle.local_addr().to_string(), key.clone());
        cfg_b3.seed_from = Some(seed_dir.clone());
        cfg_b3.seed_verify = SeedVerifyMode::Blake3;
        let sub_b3 = SnapshotSubscriber::new_with_backend(cfg_b3, backend.clone()).unwrap();
        sub_b3.sync_until_caught_up().unwrap();

        assert_eq!(sub_b3.stats().files_seeded_cow, 2);
        assert_eq!(sub_b3.stats().bytes_downloaded, changed_payload.len() as u64);
        assert_eq!(fs::read(dst_b3.join("latest/dir/big.bin")).unwrap(), big_payload);

        // 3. Test zero-DB staging xattr resume (`user.rustsync.snap`):
        //    Pre-populate staging with `dir/big.bin` marked with xattr for s1, no seed_from!
        let dst_res = tmp.path().join("dst-resume");
        fs::create_dir_all(dst_res.join("staging/dir")).unwrap();
        fs::write(dst_res.join("staging/dir/big.bin"), &big_payload).unwrap();
        let xattr_ok =
            set_file_snap_xattr(&dst_res.join("staging/dir/big.bin"), &s1.snapshot_id).unwrap();
        if xattr_ok {
            let st = SnapshotStore::open(&dst_res.join(".rustsync-snapshots.db")).unwrap();
            st.set_meta("staging_target_id", &s1.snapshot_id).unwrap();
            st.set_meta("staging_base_id", "").unwrap();
            drop(st);

            let sub_res = SnapshotSubscriber::new_with_backend(
                mk_sub_cfg(dst_res.clone(), handle.local_addr().to_string(), key),
                backend,
            )
            .unwrap();
            sub_res.sync_until_caught_up().unwrap();
            assert_eq!(sub_res.stats().files_resumed_xattr, 1);
            assert_eq!(sub_res.stats().bytes_resumed_xattr, big_payload.len() as u64);
            assert_eq!(
                sub_res.stats().bytes_downloaded,
                (small_payload.len() + changed_payload.len()) as u64
            );
            assert_eq!(fs::read(dst_res.join("latest/dir/big.bin")).unwrap(), big_payload);
        }

        handle.stop();
    }

    #[test]
    fn v3_subpath_stignore_and_cross_boundary_mv() {
        let tmp = tempdir().unwrap();
        let root = tmp.path().join("vol");
        let sync_all = root.join("Sync/all");
        let outside = root.join("outside-dir");
        let snap_dir = tmp.path().join("snaps");
        let dst = tmp.path().join("dst");

        fs::create_dir_all(sync_all.join("keep")).unwrap();
        fs::create_dir_all(sync_all.join("node_modules/pkg")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(sync_all.join("keep/ok.txt"), b"hello").unwrap();
        fs::write(sync_all.join("node_modules/pkg/skip.js"), b"ignored").unwrap();
        fs::write(outside.join("moved.txt"), b"from-outside").unwrap();
        fs::write(sync_all.join(".stignore"), "(?i)**/node_modules\n").unwrap();

        let sel = SyncSelection::default()
            .with_ignore_file(&sync_all.join(".stignore"))
            .unwrap();
        let key = test_key();
        let backend = MockSnapshotFsBackend::new();
        let mut pcfg = mk_pub_cfg(root.clone(), snap_dir, key.clone());
        pcfg.subpath = Some(PathBuf::from("Sync/all"));
        pcfg.selection = sel;

        let pub_node = SnapshotPublisher::start_with_backend(pcfg, backend.clone()).unwrap();
        let handle = pub_node.spawn_background();
        handle.publish_once(Some(3600.0)).unwrap();

        let sub = SnapshotSubscriber::new_with_backend(
            mk_sub_cfg(dst.clone(), handle.local_addr().to_string(), key),
            backend,
        )
        .unwrap();
        sub.sync_until_caught_up().unwrap();
        assert_eq!(fs::read(dst.join("latest/keep/ok.txt")).unwrap(), b"hello");
        assert!(!dst.join("latest/node_modules").exists());
        assert!(!dst.join("latest/outside-dir").exists());

        // Move `outside-dir` from outside `--subpath` into `Sync/all/moved-in`!
        fs::rename(&outside, sync_all.join("moved-in")).unwrap();
        handle.publish_once(Some(3600.0)).unwrap();
        sub.sync_until_caught_up().unwrap();
        assert_eq!(
            fs::read(dst.join("latest/moved-in/moved.txt")).unwrap(),
            b"from-outside"
        );

        handle.stop();
    }

    #[test]
    fn subvol_diff_skips_atime_only_meta_changed_by_default() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempdir().unwrap();
        let base = tmp.path().join("base");
        let target = tmp.path().join("target");
        fs::create_dir_all(base.join("sub")).unwrap();
        fs::create_dir_all(target.join("sub")).unwrap();

        // Sync timestamps on `sub` so dir mtime_ns matches.
        let base_sub_meta = fs::symlink_metadata(base.join("sub")).unwrap();
        let base_sub_mtime = metadata_mtime_ns(&base_sub_meta);
        set_path_mtime_ns(&target.join("sub"), base_sub_mtime);

        // Same-inode file (simulates unchanged file across two bcachefs snapshots
        // whose only change was an atime update -> SUBVOL_DIFF_CHANGE_META_CHANGED).
        fs::write(base.join("sub/atime_only.txt"), b"hello-world").unwrap();
        fs::hard_link(
            base.join("sub/atime_only.txt"),
            target.join("sub/atime_only.txt"),
        )
        .unwrap();

        // File with genuine mode change (chmod) on a separate copy (different mode).
        fs::write(base.join("sub/chmod_file.txt"), b"abc").unwrap();
        fs::write(target.join("sub/chmod_file.txt"), b"abc").unwrap();
        let mtime =
            metadata_mtime_ns(&fs::symlink_metadata(base.join("sub/chmod_file.txt")).unwrap());
        set_path_mtime_ns(&target.join("sub/chmod_file.txt"), mtime);
        fs::set_permissions(
            base.join("sub/chmod_file.txt"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        fs::set_permissions(
            target.join("sub/chmod_file.txt"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();

        // Real modified file (SUBVOL_DIFF_CHANGE_MODIFIED).
        fs::write(base.join("sub/mod.txt"), b"v1").unwrap();
        fs::hard_link(base.join("sub/mod.txt"), target.join("sub/mod.txt")).unwrap();

        let mk_entry = |path: &str, mask: u32| bcachefs::SubvolDiffEntry {
            inum: 1,
            change_mask: mask,
            d_type: 0,
            bi_mode: 0,
            bi_size: 0,
            bi_mtime_ns: 0,
            bi_version: 0,
            bi_journal_seq: 0,
            path: path.to_owned(),
        };

        let entries = vec![
            mk_entry("sub", SUBVOL_DIFF_CHANGE_META_CHANGED),
            mk_entry("sub/atime_only.txt", SUBVOL_DIFF_CHANGE_META_CHANGED),
            mk_entry("sub/chmod_file.txt", SUBVOL_DIFF_CHANGE_META_CHANGED),
            mk_entry("sub/mod.txt", crate::bcachefs::SUBVOL_DIFF_CHANGE_MODIFIED),
        ];

        // 1. ignore_perms = true: atime-only dir & file skipped, mod.txt kept.
        let (mut rf, mut rd, mut cd, mut cf) = Default::default();
        let skipped = collect_bcachefs_subvol_diff_changes(
            &entries,
            &target,
            &base,
            &SyncSelection::default(),
            true,
            &mut rf,
            &mut rd,
            &mut cd,
            &mut cf,
        )
        .unwrap();
        assert_eq!(skipped, 2, "expected dir + atime_only.txt skipped");
        assert!(!cd.contains_key("sub"));
        assert!(!cf.contains_key("sub/atime_only.txt"));
        assert!(cf.contains_key("sub/mod.txt"));

        // 2. ignore_perms = false with dir chmod -> dir NOT skipped!
        fs::set_permissions(target.join("sub"), fs::Permissions::from_mode(0o700)).unwrap();
        set_path_mtime_ns(&target.join("sub"), base_sub_mtime);
        let (mut rf2, mut rd2, mut cd2, mut cf2) = Default::default();
        let skipped2 = collect_bcachefs_subvol_diff_changes(
            &entries,
            &target,
            &base,
            &SyncSelection::default(),
            false,
            &mut rf2,
            &mut rd2,
            &mut cd2,
            &mut cf2,
        )
        .unwrap();
        assert_eq!(
            skipped2, 1,
            "only atime_only.txt should be skipped when dir mode changed"
        );
        assert!(cd2.contains_key("sub"));
        assert!(!cf2.contains_key("sub/atime_only.txt"));
        assert!(cf2.contains_key("sub/mod.txt"));
    }
}
