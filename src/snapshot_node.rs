//! Snapshot Folder Mode Publisher (`publish-snapshots`) and Subscriber
//! (`subscribe-snapshots`) engines with 3M-file normalized SQLite catalog,
//! 4096-bucket Merkle verification, chunked binary streaming (`rustsync-snapshot/2`),
//! `--subpath` & `--seed-from` CoW zero-copy seeding, resumable cold-scan & staging,
//! TLS-PSK transport, Poisson/heavy-tailed GC, and WebUI runtime state reporting.

use crate::bcachefs::{
    self, COMMIT_TMPFILE_FLAG_REINHERIT_OPTS, COMMIT_TMPFILE_FLAG_REPLACE,
    COMMIT_TMPFILE_FLAG_SYNC_DATA,
};
use crate::secret::ShareKey;
use crate::selective::SyncSelection;
use crate::snapshot_fs::{detect_snapshot_backend, SnapshotFsBackend, SnapshotFsBackendChoice};
use crate::snapshot_manifest::{
    normalize_subpath, resolve_index_root, stream_sha256_file_raw, validate_piece_size,
    ManifestBuildStats, ManifestStreamEvent, PartialGiantFile, PendingManifestMeta, SnapshotStore,
    StoredSnapshotRecord, DEFAULT_SNAPSHOT_PIECE_SIZE,
};
use crate::snapshot_policy::{
    compute_expires_at_ms, pick_next_snapshot, sample_next_interval_secs_os, sample_ttl_secs_os,
    select_expired_for_gc, SnapshotPickPolicy, SnapshotScheduleConfig, SnapshotSummary,
    DEFAULT_MIN_RETAIN,
};
use crate::snapshot_protocol::{
    read_frame_blocking, try_read_frame, write_frame, PieceData, PieceRequest, SnapshotControlMsg,
    SnapshotErrorCode, SnapshotFrame, SNAPSHOT_PROTOCOL_VERSION,
};
use crate::sync_session::random_peer_id;
use crate::tls::{accept_psk, connect_psk};
use crate::webui::{mask_share_key, SyncWebUiServer, WebNodeConfig, WebRuntimeState};
use anyhow::{bail, Context, Result};
use openssl::ssl::SslStream;
use rand::RngCore;
use serde::Serialize;
use sha1::{Digest as Sha1Digest, Sha1};
use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_PIECE_BATCH_BYTES: usize = 4 * 1024 * 1024;
const MAX_PIECE_BATCH_COUNT: usize = 32;
const PING_INTERVAL_SECS: u64 = 15;
const CLIENT_IDLE_DROP_SECS: u64 = 180;
const STAGING_DONE_FLUSH_FILES: usize = 500;
const STAGING_DONE_FLUSH_BYTES: u64 = 256 * 1024 * 1024;
const LARGE_FILE_IMMEDIATE_FLUSH_BYTES: u64 = 16 * 1024 * 1024;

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

// ============================================================================
// Shared WebUI Snapshot Runtime State DTOs
// ============================================================================

#[derive(Clone, Debug, Default, Serialize)]
pub struct SnapshotActiveOp {
    pub kind: String,
    pub snapshot_id: String,
    pub progress_bytes: u64,
    pub total_bytes: u64,
    pub completed_pieces: u64,
    pub total_pieces: u64,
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
    pub bytes_uploaded: u64,
    pub pieces_downloaded: u64,
    pub pieces_cloned_cow: u64,
    pub subvol_diff_builds: u64,
    pub extent_diff_files: u64,
    pub cow_savings_ratio: f64,
}

impl SnapshotTransferStats {
    pub fn recompute_ratio(&mut self) {
        let denom = self.bytes_cloned_cow.saturating_add(self.bytes_downloaded);
        self.cow_savings_ratio = if denom == 0 {
            0.0
        } else {
            (self.bytes_cloned_cow as f64) / (denom as f64)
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
    pub min_retain: usize,
    pub gc_grace_secs: Option<u64>,
    pub piece_size: u32,
    pub next_snapshot_at_ms: Option<i64>,
    pub local_latest_id: Option<String>,
    pub local_latest_created_at_ms: Option<i64>,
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
    /// Optional relative subdirectory inside `root` (e.g. `Sync/all`) to index
    /// and serve while snapshotting `root` atomically.
    pub subpath: Option<PathBuf>,
    pub snapshot_dir: Option<PathBuf>,
    pub listen: String,
    pub key: ShareKey,
    pub device_name: String,
    pub peer_id: [u8; 20],
    pub schedule: SnapshotScheduleConfig,
    pub fs_backend_choice: SnapshotFsBackendChoice,
    pub piece_size: u32,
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
        // Fallback when `root` itself is the filesystem mount point (e.g. `/data`):
        Ok(canon.join(".rustsync-snapshots"))
    }
}

struct PublishedEntry {
    summary: SnapshotSummary,
    path: PathBuf,
}

struct PublisherInner {
    cfg: PublisherConfig,
    subpath: Option<PathBuf>,
    snapshot_dir: PathBuf,
    db_path: PathBuf,
    backend: Arc<dyn SnapshotFsBackend>,
    store: Mutex<SnapshotStore>,
    published: RwLock<HashMap<String, PublishedEntry>>,
    pending_resume_building: Mutex<Option<StoredSnapshotRecord>>,
    leases: Mutex<HashMap<String, usize>>,
    generation: AtomicU64,
    stop: Arc<AtomicBool>,
    web_runtime: Arc<WebRuntimeState>,
    web_state: RwLock<SnapshotWebState>,
}

struct LeaseGuard<'a> {
    inner: &'a PublisherInner,
    snapshot_id: String,
}

impl<'a> Drop for LeaseGuard<'a> {
    fn drop(&mut self) {
        self.inner.release_lease_id(&self.snapshot_id);
    }
}

/// Connection-scoped lease held while a subscriber is streaming a manifest,
/// locally seeding (`--seed-from`), or downloading pieces for a snapshot.
struct ConnLease<'a> {
    inner: &'a PublisherInner,
    active_id: Option<String>,
}

impl<'a> ConnLease<'a> {
    fn new(inner: &'a PublisherInner) -> Self {
        Self {
            inner,
            active_id: None,
        }
    }

    fn hold(&mut self, snapshot_id: &str) -> bool {
        if self.active_id.as_deref() == Some(snapshot_id) {
            return self
                .inner
                .published
                .read()
                .map(|m| m.contains_key(snapshot_id))
                .unwrap_or(false);
        }
        self.release();
        let ok = {
            let mut leases = self.inner.leases.lock().unwrap();
            let pub_map = self.inner.published.read().unwrap();
            if pub_map.contains_key(snapshot_id) {
                *leases.entry(snapshot_id.to_owned()).or_insert(0) += 1;
                true
            } else {
                false
            }
        };
        if ok {
            self.active_id = Some(snapshot_id.to_owned());
        }
        ok
    }

    fn release(&mut self) {
        if let Some(prev) = self.active_id.take() {
            self.inner.release_lease_id(&prev);
        }
    }
}

impl<'a> Drop for ConnLease<'a> {
    fn drop(&mut self) {
        self.release();
    }
}

impl PublisherInner {
    fn release_lease_id(&self, snapshot_id: &str) {
        if let Ok(mut leases) = self.leases.lock() {
            if let Some(cnt) = leases.get_mut(snapshot_id) {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    leases.remove(snapshot_id);
                }
            }
        }
    }

    fn try_acquire_lease(&self, snapshot_id: &str) -> Option<(LeaseGuard<'_>, PathBuf)> {
        let mut leases = self.leases.lock().ok()?;
        let published = self.published.read().ok()?;
        let entry = published.get(snapshot_id)?;
        let path = entry.path.clone();
        *leases.entry(snapshot_id.to_owned()).or_insert(0) += 1;
        drop(published);
        drop(leases);
        Some((
            LeaseGuard {
                inner: self,
                snapshot_id: snapshot_id.to_owned(),
            },
            path,
        ))
    }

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
}

/// Shareable connection dispatcher for `SnapshotPublisher`, used by the
/// unified daemon `SharedListener` to dispatch pre-handshaked TLS-PSK
/// connections without binding a separate per-folder TCP port.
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

    /// Construct publisher in unified daemon mode, optionally delegating TCP
    /// listening to a shared `SharedListener` and WebUI hosting to the daemon.
    pub fn start_managed(
        cfg: PublisherConfig,
        external_listener: bool,
        external_webui: bool,
        stop: Arc<AtomicBool>,
    ) -> Result<Self> {
        let backend = detect_snapshot_backend(cfg.fs_backend_choice, &cfg.root)?;
        Self::start_managed_with_backend(cfg, backend, external_listener, external_webui, stop)
    }

    /// Construct publisher with an explicit backend (used by tests to inject
    /// `MockSnapshotFsBackend` without weakening production `auto` validation).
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
                published_map.insert(
                    rec.summary.snapshot_id.clone(),
                    PublishedEntry {
                        summary: rec.summary,
                        path: p,
                    },
                );
            } else {
                let _ = store.delete_snapshot_record(&rec.summary.snapshot_id);
            }
        }

        // Handle any leftover `building` snapshots:
        // If cold start (no published snapshot yet) and the building RO snapshot
        // still exists on disk, preserve it for zero-waste checkpoint resume!
        let building_records = store.list_by_status("building")?;
        let mut resume_candidate: Option<StoredSnapshotRecord> = None;
        for rec in building_records {
            let p = PathBuf::from(&rec.local_path);
            let idx_root = resolve_index_root(&p, subpath.as_deref());
            if published_map.is_empty()
                && resume_candidate.is_none()
                && rec.summary.piece_size == cfg.piece_size
                && p.exists()
                && idx_root.is_dir()
            {
                eprintln!(
                    "[rustsync-snap] preserved incomplete cold-scan snapshot {} at {} for checkpoint resume",
                    rec.summary.snapshot_id,
                    p.display()
                );
                resume_candidate = Some(rec);
            } else {
                let _ = backend.destroy_snapshot(&p);
                let _ = store.delete_snapshot_record(&rec.summary.snapshot_id);
                eprintln!(
                    "[rustsync-snap] cleaned leftover building snapshot {}",
                    rec.summary.snapshot_id
                );
            }
        }
        if resume_candidate.is_none() {
            let _ = store.clear_building_tables();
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
            initial_conflict_policy: "snapshot-atomic".to_owned(),
            rescan_interval_secs: cfg.schedule.interval_secs.round() as u64,
            watch_mode_requested: format!("snapshot-{}", backend.name()),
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
        web_runtime.set_watch_info(
            &format!("snapshot-{}", backend.name()),
            0,
            false,
            false,
        );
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
            min_retain: cfg.schedule.min_retain,
            gc_grace_secs: Some(cfg.schedule.gc_grace_secs),
            piece_size: cfg.piece_size,
            ..Default::default()
        };

        let inner = Arc::new(PublisherInner {
            cfg,
            subpath,
            snapshot_dir,
            db_path,
            backend,
            store: Mutex::new(store),
            published: RwLock::new(published_map),
            pending_resume_building: Mutex::new(resume_candidate),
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

    /// Publish one read-only snapshot right now (with optional TTL override for testing).
    pub fn publish_once(
        &self,
        ttl_override_secs: Option<f64>,
    ) -> Result<(SnapshotSummary, ManifestBuildStats)> {
        publish_snapshot_inner(&self.inner, ttl_override_secs)
    }

    /// Run one GC sweep right now (using `now_ms` or wall clock).
    pub fn run_gc_once(&self, now_ms: Option<i64>) -> Result<Vec<String>> {
        run_publisher_gc_inner(&self.inner, now_ms.unwrap_or_else(now_unix_ms))
    }

    /// Spawn the TLS-PSK accept loop, Poisson publish loop, and GC loop in
    /// background threads and return their join handles (useful for tests).
    pub fn spawn_background(self) -> PublisherHandle {
        let stop = Arc::clone(&self.inner.stop);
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
            stop,
            join: Some(handle),
        }
    }

    /// Run publisher indefinitely until stopped (CLI foreground mode).
    pub fn serve_forever(self) -> Result<()> {
        eprintln!(
            "[rustsync-snap] publisher listening on {} (backend={}, root={}, subpath={:?}, dir={}, interval={}s, exp_factor={:.6})",
            self.local_addr,
            self.inner.backend.name(),
            self.inner.cfg.root.display(),
            self.inner.subpath.as_ref().map(|p| p.display().to_string()),
            self.inner.snapshot_dir.display(),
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
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl PublisherHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn webui_addr(&self) -> Option<SocketAddr> {
        self.webui_addr
    }

    pub fn publish_once(
        &self,
        ttl_override_secs: Option<f64>,
    ) -> Result<(SnapshotSummary, ManifestBuildStats)> {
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

    pub fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.local_addr);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

impl Drop for PublisherHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.local_addr);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

fn run_publisher_loops(inner: Arc<PublisherInner>, listener: Option<TcpListener>) -> Result<()> {
    // Spawn publish & GC threads BEFORE accept loop so subscribers can connect
    // and inspect status/WebUI even during a multi-hour initial cold scan!
    let pub_inner = Arc::clone(&inner);
    let pub_thread = thread::spawn(move || {
        // 1. Optional immediate initial publish (or resume incomplete cold-scan).
        let has_resume = pub_inner
            .pending_resume_building
            .lock()
            .unwrap()
            .is_some();
        if pub_inner.cfg.schedule.publish_immediately || has_resume {
            match publish_snapshot_inner(&pub_inner, None) {
                Ok((snap, stats)) => {
                    eprintln!(
                        "[rustsync-snap] initial snapshot {} published (files={}, dirs={}, bytes={}, ttl={:.1}s, subvol_diff={}, resumed={})",
                        snap.snapshot_id,
                        snap.file_count,
                        snap.dir_count,
                        snap.total_bytes,
                        snap.ttl_secs,
                        stats.used_bcachefs_subvol_diff,
                        stats.resumed_files
                    );
                }
                Err(err) if pub_inner.stop.load(Ordering::Relaxed) => {
                    eprintln!("[rustsync-snap] initial publish paused on stop: {err}");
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

        // 2. Memoryless Poisson publish loop.
        while !pub_inner.stop.load(Ordering::Relaxed) {
            let delay_secs = sample_next_interval_secs_os(&pub_inner.cfg.schedule);
            let target_ms = now_unix_ms().saturating_add((delay_secs * 1000.0).round() as i64);
            if let Ok(mut ws) = pub_inner.web_state.write() {
                ws.next_snapshot_at_ms = Some(target_ms);
                pub_inner.web_runtime.set_snapshot_state(ws.clone());
            }
            if !sleep_interruptible(Duration::from_secs_f64(delay_secs), &pub_inner.stop) {
                break;
            }
            match publish_snapshot_inner(&pub_inner, None) {
                Ok((snap, stats)) => {
                    eprintln!(
                        "[rustsync-snap] published {} (files={}, bytes={}, ttl={:.1}s, subvol_diff={}, extent_diff_files={}, dirty_buckets={})",
                        snap.snapshot_id,
                        snap.file_count,
                        snap.total_bytes,
                        snap.ttl_secs,
                        stats.used_bcachefs_subvol_diff,
                        stats.extent_diff_files,
                        stats.dirty_buckets
                    );
                }
                Err(err) if pub_inner.stop.load(Ordering::Relaxed) => {
                    eprintln!("[rustsync-snap] publish paused on stop: {err}");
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

    // 3. GC thread.
    let gc_inner = Arc::clone(&inner);
    let gc_thread = thread::spawn(move || {
        let sweep_secs = (gc_inner.cfg.schedule.interval_secs * 0.5).clamp(0.5, 5.0);
        while sleep_interruptible(Duration::from_secs_f64(sweep_secs), &gc_inner.stop) {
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

    // 4. TLS-PSK accept loop (when owning a dedicated listener; in shared-port
    // daemon mode `SharedListener` dispatches connections directly).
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
            thread::sleep(Duration::from_millis(100));
        }
    }

    let _ = pub_thread.join();
    let _ = gc_thread.join();
    for t in client_threads {
        let _ = t.join();
    }
    Ok(())
}

fn publish_snapshot_inner(
    inner: &PublisherInner,
    ttl_override_secs: Option<f64>,
) -> Result<(SnapshotSummary, ManifestBuildStats)> {
    let resume_rec = inner.pending_resume_building.lock().unwrap().take();
    let selection = inner
        .cfg
        .selection
        .clone()
        .with_excluded_prefix(".rustsync-snapshots");

    // Resume an incomplete cold-scan snapshot if one survived restart.
    if let Some(rec) = resume_rec {
        let snap_path = PathBuf::from(&rec.local_path);
        let snapshot_id = rec.summary.snapshot_id.clone();
        let ttl_secs = ttl_override_secs.unwrap_or(rec.summary.ttl_secs);
        inner.web_runtime.set_phase("scanning");
        inner.web_runtime.start_scan(0, 0, 0);
        if let Ok(mut ws) = inner.web_state.write() {
            ws.active_op = Some(SnapshotActiveOp {
                kind: "resuming-cold-scan".to_owned(),
                snapshot_id: snapshot_id.clone(),
                progress_bytes: 0,
                total_bytes: 0,
                completed_pieces: 0,
                total_pieces: 0,
                started_at_ms: rec.summary.created_at_ms,
            });
            inner.web_runtime.set_snapshot_state(ws.clone());
        }

        let res = {
            let mut store = inner.store.lock().unwrap();
            let mut prev_hashed_bytes = 0_u64;
            let mut on_prog = |prog: &crate::snapshot_manifest::ColdScanProgress| {
                let delta = prog.hashed_bytes.saturating_sub(prev_hashed_bytes);
                prev_hashed_bytes = prog.hashed_bytes;
                inner.web_runtime.add_scan_hashed_bytes(delta);
                inner.web_runtime.update_scan(
                    prog.processed_entries,
                    prog.resumed_files,
                    prog.hashed_files,
                    prog.dir_count,
                    prog.checkpoints,
                    prog.elapsed_secs,
                    &prog.current_file,
                );
                if let Ok(mut ws) = inner.web_state.write() {
                    if let Some(op) = ws.active_op.as_mut() {
                        op.progress_bytes = prog.hashed_bytes;
                    }
                    inner.web_runtime.set_snapshot_state(ws.clone());
                }
            };
            store.build_cold_snapshot_with_stop(
                &snap_path,
                inner.subpath.as_deref(),
                &snapshot_id,
                rec.seq,
                rec.summary.created_at_ms,
                ttl_secs,
                inner.cfg.piece_size,
                rec.summary.subvol_id,
                &selection,
                inner.cfg.ignore_perms,
                inner.backend.as_ref(),
                true,
                Some(&mut on_prog),
                Some(&inner.stop),
            )
        };
        return finalize_published_snapshot(inner, snap_path, res);
    }

    let created_at_ms = now_unix_ms();
    let snapshot_id = generate_snapshot_id(created_at_ms);
    let snap_path = inner.snapshot_dir.join(&snapshot_id);

    inner.web_runtime.set_phase("scanning");
    if let Ok(mut ws) = inner.web_state.write() {
        ws.active_op = Some(SnapshotActiveOp {
            kind: "publishing".to_owned(),
            snapshot_id: snapshot_id.clone(),
            progress_bytes: 0,
            total_bytes: 0,
            completed_pieces: 0,
            total_pieces: 0,
            started_at_ms: created_at_ms,
        });
        inner.web_runtime.set_snapshot_state(ws.clone());
    }

    // Step 1: Atomically create RO CoW snapshot of source root.
    let subvol_id = inner
        .backend
        .create_ro_snapshot(&inner.cfg.root, &snap_path)?;

    // Step 2: Immediately sample TTL & expires_at after snapshot creation.
    let ttl_secs = ttl_override_secs.unwrap_or_else(|| sample_ttl_secs_os(&inner.cfg.schedule));
    let expires_at_ms = compute_expires_at_ms(created_at_ms, ttl_secs);

    // Step 3: Index ONLY the RO snapshot (`<snap_path>/<subpath>`), never live `root`.
    let build_res = {
        let mut store = inner.store.lock().unwrap();
        let seq = store.next_seq()?;
        let prev_published = store.get_latest_by_status("published")?;
        if let Some(prev) = prev_published {
            store.build_incremental_snapshot(
                &snap_path,
                inner.subpath.as_deref(),
                &snapshot_id,
                seq,
                created_at_ms,
                expires_at_ms,
                ttl_secs,
                inner.cfg.piece_size,
                subvol_id,
                &prev,
                &selection,
                inner.cfg.ignore_perms,
                inner.backend.as_ref(),
            )
        } else {
            inner.web_runtime.start_scan(0, 0, 0);
            let mut prev_hashed_bytes = 0_u64;
            let mut on_prog = |prog: &crate::snapshot_manifest::ColdScanProgress| {
                let delta = prog.hashed_bytes.saturating_sub(prev_hashed_bytes);
                prev_hashed_bytes = prog.hashed_bytes;
                inner.web_runtime.add_scan_hashed_bytes(delta);
                inner.web_runtime.update_scan(
                    prog.processed_entries,
                    prog.resumed_files,
                    prog.hashed_files,
                    prog.dir_count,
                    prog.checkpoints,
                    prog.elapsed_secs,
                    &prog.current_file,
                );
                if let Ok(mut ws) = inner.web_state.write() {
                    if let Some(op) = ws.active_op.as_mut() {
                        op.progress_bytes = prog.hashed_bytes;
                    }
                    inner.web_runtime.set_snapshot_state(ws.clone());
                }
            };
            store.build_cold_snapshot_with_stop(
                &snap_path,
                inner.subpath.as_deref(),
                &snapshot_id,
                seq,
                created_at_ms,
                ttl_secs,
                inner.cfg.piece_size,
                subvol_id,
                &selection,
                inner.cfg.ignore_perms,
                inner.backend.as_ref(),
                false,
                Some(&mut on_prog),
                Some(&inner.stop),
            )
        }
    };

    finalize_published_snapshot(inner, snap_path, build_res)
}

fn finalize_published_snapshot(
    inner: &PublisherInner,
    snap_path: PathBuf,
    build_res: Result<(SnapshotSummary, ManifestBuildStats)>,
) -> Result<(SnapshotSummary, ManifestBuildStats)> {
    let (summary, stats) = match build_res {
        Ok(res) => res,
        Err(err) => {
            if !inner.stop.load(Ordering::Relaxed) {
                let _ = inner.backend.destroy_snapshot(&snap_path);
                let _ = inner.store.lock().unwrap().clear_building_tables();
            } else {
                eprintln!(
                    "[rustsync-snap] preserving in-progress cold-scan snapshot at {} for next resume",
                    snap_path.display()
                );
            }
            inner.web_runtime.set_phase("idle");
            if let Ok(mut ws) = inner.web_state.write() {
                ws.active_op = None;
                inner.web_runtime.set_snapshot_state(ws.clone());
            }
            return Err(err);
        }
    };

    {
        let mut pub_map = inner.published.write().unwrap();
        pub_map.insert(
            summary.snapshot_id.clone(),
            PublishedEntry {
                summary: summary.clone(),
                path: snap_path,
            },
        );
    }
    inner.generation.fetch_add(1, Ordering::SeqCst);

    if let Ok(mut ws) = inner.web_state.write() {
        ws.active_op = None;
        ws.stats.snapshots_published = ws.stats.snapshots_published.saturating_add(1);
        if stats.used_bcachefs_subvol_diff {
            ws.stats.subvol_diff_builds = ws.stats.subvol_diff_builds.saturating_add(1);
        }
        ws.stats.extent_diff_files = ws
            .stats
            .extent_diff_files
            .saturating_add(stats.extent_diff_files as u64);
    }
    inner.web_runtime.finish_scan(
        (summary.file_count + summary.dir_count) as usize,
        0.0,
    );
    inner.web_runtime.set_phase("idle");
    inner.web_runtime.push_event(
        "snapshot_publish",
        Some(&summary.snapshot_id),
        None,
        format!(
            "files={}, bytes={}, ttl={:.1}s, subvol_diff={}, dirty_buckets={}",
            summary.file_count,
            summary.total_bytes,
            summary.ttl_secs,
            stats.used_bcachefs_subvol_diff,
            stats.dirty_buckets
        ),
    );
    inner.sync_web_state();

    Ok((summary, stats))
}

fn run_publisher_gc_inner(inner: &PublisherInner, now_ms: i64) -> Result<Vec<String>> {
    let summaries = inner.current_summaries();
    let active_leases: HashSet<String> = inner.leases.lock().unwrap().keys().cloned().collect();
    let grace_ms = (inner.cfg.schedule.gc_grace_secs as i64).saturating_mul(1000);
    let to_expire = select_expired_for_gc(
        &summaries,
        now_ms,
        inner.cfg.schedule.min_retain,
        &HashSet::new(),
        &active_leases,
        grace_ms,
    );
    if to_expire.is_empty() {
        return Ok(Vec::new());
    }

    let mut destroyed = Vec::new();
    for id in to_expire {
        // Never destroy while a subscriber holds an active live transfer/seeding lease.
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
        if let Ok(mut store) = inner.store.lock() {
            let _ = store.gc_deltas_and_blobs("published");
        }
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
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(120)));
    let tls = accept_psk(stream, &inner.cfg.key)
        .with_context(|| format!("TLS-PSK handshake failed from {peer_addr}"))?;
    handle_publisher_tls_client(inner, tls, peer_addr)
}

fn handle_publisher_tls_client(
    inner: Arc<PublisherInner>,
    mut tls: SslStream<TcpStream>,
    peer_addr: SocketAddr,
) -> Result<()> {
    let _ = tls.get_ref().set_nodelay(true);
    let _ = tls.get_ref().set_read_timeout(Some(Duration::from_secs(30)));
    let _ = tls.get_ref().set_write_timeout(Some(Duration::from_secs(120)));

    let hello = match read_frame_blocking(&mut tls)? {
        SnapshotFrame::Control(SnapshotControlMsg::Hello {
            protocol,
            share_id_hex,
            device_name,
            peer_id_hex,
        }) => (protocol, share_id_hex, device_name, peer_id_hex),
        other => {
            let _ = write_frame(
                &mut tls,
                &SnapshotFrame::Control(SnapshotControlMsg::Error {
                    code: SnapshotErrorCode::ProtocolMismatch,
                    message: format!("expected Hello, got {other:?}"),
                }),
            );
            bail!("unexpected first frame from {peer_addr}");
        }
    };

    let expected_share = hex::encode(inner.cfg.key.share_id());
    if hello.0 != SNAPSHOT_PROTOCOL_VERSION {
        let _ = write_frame(
            &mut tls,
            &SnapshotFrame::Control(SnapshotControlMsg::Error {
                code: SnapshotErrorCode::ProtocolMismatch,
                message: format!("unsupported protocol {}", hello.0),
            }),
        );
        bail!("protocol mismatch from {peer_addr}: {}", hello.0);
    }
    if hello.1 != expected_share {
        let _ = write_frame(
            &mut tls,
            &SnapshotFrame::Control(SnapshotControlMsg::Error {
                code: SnapshotErrorCode::ShareMismatch,
                message: "share_id mismatch".to_owned(),
            }),
        );
        bail!("share_id mismatch from {peer_addr}");
    }

    let peer_key = peer_addr.to_string();
    inner
        .web_runtime
        .peer_connected(&peer_key, &peer_key, SNAPSHOT_PROTOCOL_VERSION);
    inner
        .web_runtime
        .peer_identified(&peer_key, &hello.2, &hello.3);

    let mut last_sent_gen = inner.generation.load(Ordering::SeqCst);
    write_frame(
        &mut tls,
        &SnapshotFrame::Control(SnapshotControlMsg::HelloAck {
            protocol: SNAPSHOT_PROTOCOL_VERSION.to_owned(),
            share_id_hex: expected_share,
            device_name: inner.cfg.device_name.clone(),
            peer_id_hex: hex::encode(inner.cfg.peer_id),
            server_now_ms: now_unix_ms(),
            snapshots: inner.current_summaries(),
        }),
    )?;

    let _ = tls
        .get_ref()
        .set_read_timeout(Some(Duration::from_millis(200)));

    let mut conn_lease = ConnLease::new(&inner);
    let mut last_activity = Instant::now();

    let res = (|| -> Result<()> {
        while !inner.stop.load(Ordering::Relaxed) {
            let cur_gen = inner.generation.load(Ordering::SeqCst);
            if cur_gen != last_sent_gen {
                write_frame(
                    &mut tls,
                    &SnapshotFrame::Control(SnapshotControlMsg::SnapshotListUpdate {
                        server_now_ms: now_unix_ms(),
                        snapshots: inner.current_summaries(),
                    }),
                )?;
                last_sent_gen = cur_gen;
            }

            let Some(frame) = try_read_frame(&mut tls)? else {
                if last_activity.elapsed() >= Duration::from_secs(CLIENT_IDLE_DROP_SECS) {
                    bail!("peer {peer_addr} idle timeout ({CLIENT_IDLE_DROP_SECS}s)");
                }
                continue;
            };
            last_activity = Instant::now();

            match frame {
                SnapshotFrame::Control(SnapshotControlMsg::ListSnapshots) => {
                    conn_lease.release();
                    last_sent_gen = inner.generation.load(Ordering::SeqCst);
                    write_frame(
                        &mut tls,
                        &SnapshotFrame::Control(SnapshotControlMsg::SnapshotList {
                            server_now_ms: now_unix_ms(),
                            snapshots: inner.current_summaries(),
                        }),
                    )?;
                }
                SnapshotFrame::Control(SnapshotControlMsg::Ping {
                    seq,
                    lease_snapshot_id,
                }) => {
                    inner.web_runtime.peer_heartbeat(&peer_key);
                    if let Some(lid) = lease_snapshot_id.as_deref() {
                        conn_lease.hold(lid);
                    }
                    write_frame(
                        &mut tls,
                        &SnapshotFrame::Control(SnapshotControlMsg::Pong {
                            seq,
                            server_now_ms: now_unix_ms(),
                        }),
                    )?;
                }
                SnapshotFrame::Control(SnapshotControlMsg::GetManifest {
                    snapshot_id,
                    base_snapshot_id,
                }) => {
                    conn_lease.hold(&snapshot_id);
                    serve_get_manifest(
                        &inner,
                        &mut tls,
                        &snapshot_id,
                        base_snapshot_id.as_deref(),
                    )?;
                }
                SnapshotFrame::Control(SnapshotControlMsg::GetPieces { snapshot_id, reqs }) => {
                    conn_lease.hold(&snapshot_id);
                    serve_get_pieces(&inner, &mut tls, &peer_key, &snapshot_id, &reqs)?;
                }
                _ => {
                    write_frame(
                        &mut tls,
                        &SnapshotFrame::Control(SnapshotControlMsg::Error {
                            code: SnapshotErrorCode::ProtocolMismatch,
                            message: "unexpected client frame".to_owned(),
                        }),
                    )?;
                }
            }
        }
        Ok(())
    })();

    drop(conn_lease);
    inner
        .web_runtime
        .peer_disconnected(&peer_key, res.as_ref().err().map(|e| e.to_string()), false);
    res
}

fn serve_get_manifest(
    inner: &PublisherInner,
    tls: &mut SslStream<TcpStream>,
    snapshot_id: &str,
    base_snapshot_id: Option<&str>,
) -> Result<()> {
    let Some((_lease, _snap_path)) = inner.try_acquire_lease(snapshot_id) else {
        write_frame(
            tls,
            &SnapshotFrame::Control(SnapshotControlMsg::Error {
                code: SnapshotErrorCode::SnapshotExpired,
                message: format!("snapshot '{snapshot_id}' is expired or no longer available"),
            }),
        )?;
        return Ok(());
    };

    // Open a dedicated read-only WAL connection so streaming 3M entries never
    // blocks concurrent 60s snapshot publishing or GC on the main writer handle!
    let ro_store = SnapshotStore::open_readonly(&inner.db_path)?;
    let mut sent_header = false;
    let stream_res = ro_store.stream_manifest_or_delta(snapshot_id, base_snapshot_id, |ev| {
        match ev {
            ManifestStreamEvent::Header(h) => {
                sent_header = true;
                write_frame(
                    tls,
                    &SnapshotFrame::Control(SnapshotControlMsg::ManifestStreamStart {
                        snapshot_id: h.snapshot_id,
                        base_snapshot_id: h.base_snapshot_id,
                        is_delta: h.is_delta,
                        created_at_ms: h.created_at_ms,
                        expires_at_ms: h.expires_at_ms,
                        ttl_secs: h.ttl_secs,
                        piece_size: h.piece_size,
                        ignore_perms: h.ignore_perms,
                        root_hash: h.root_hash,
                        file_count: h.file_count,
                        dir_count: h.dir_count,
                        total_bytes: h.total_bytes,
                    }),
                )
            }
            ManifestStreamEvent::Chunk(seq, zstd_data) => write_frame(
                tls,
                &SnapshotFrame::ManifestChunk {
                    snapshot_id: snapshot_id.to_owned(),
                    seq,
                    zstd_data,
                },
            ),
        }
    });

    match stream_res {
        Ok(chunk_count) => write_frame(
            tls,
            &SnapshotFrame::Control(SnapshotControlMsg::ManifestStreamEnd {
                snapshot_id: snapshot_id.to_owned(),
                chunk_count,
            }),
        ),
        Err(err) if !sent_header => write_frame(
            tls,
            &SnapshotFrame::Control(SnapshotControlMsg::Error {
                code: SnapshotErrorCode::SnapshotExpired,
                message: format!("manifest for '{snapshot_id}' unavailable: {err}"),
            }),
        ),
        Err(err) => Err(err),
    }
}

fn serve_get_pieces(
    inner: &PublisherInner,
    tls: &mut SslStream<TcpStream>,
    peer_key: &str,
    snapshot_id: &str,
    reqs: &[PieceRequest],
) -> Result<()> {
    let Some((_lease, snap_path)) = inner.try_acquire_lease(snapshot_id) else {
        write_frame(
            tls,
            &SnapshotFrame::Control(SnapshotControlMsg::Error {
                code: SnapshotErrorCode::SnapshotExpired,
                message: format!("snapshot '{snapshot_id}' expired before piece read"),
            }),
        )?;
        return Ok(());
    };

    let index_root = resolve_index_root(&snap_path, inner.subpath.as_deref());
    let piece_size = inner
        .published
        .read()
        .unwrap()
        .get(snapshot_id)
        .map(|e| u64::from(e.summary.piece_size))
        .unwrap_or_else(|| u64::from(inner.cfg.piece_size));

    let mut open_files: HashMap<String, (File, u64)> = HashMap::new();
    let mut pieces = Vec::with_capacity(reqs.len());
    let mut uploaded_bytes = 0_u64;

    for req in reqs {
        if req.path.is_empty()
            || req.path.starts_with('/')
            || req.path.split('/').any(|seg| seg == "..")
        {
            write_frame(
                tls,
                &SnapshotFrame::Control(SnapshotControlMsg::Error {
                    code: SnapshotErrorCode::NotFound,
                    message: format!("invalid piece path '{}'", req.path),
                }),
            )?;
            return Ok(());
        }
        if !open_files.contains_key(&req.path) {
            let full = index_root.join(&req.path);
            let file = match File::open(&full) {
                Ok(f) => f,
                Err(_) => {
                    write_frame(
                        tls,
                        &SnapshotFrame::Control(SnapshotControlMsg::Error {
                            code: SnapshotErrorCode::NotFound,
                            message: format!(
                                "file '{}' missing in snapshot '{}'",
                                req.path, snapshot_id
                            ),
                        }),
                    )?;
                    return Ok(());
                }
            };
            let len = file.metadata()?.len();
            open_files.insert(req.path.clone(), (file, len));
        }

        let (file, file_len) = open_files.get(&req.path).unwrap();
        let offset = u64::from(req.piece_index).saturating_mul(piece_size);
        if offset >= *file_len && *file_len > 0 {
            write_frame(
                tls,
                &SnapshotFrame::Control(SnapshotControlMsg::Error {
                    code: SnapshotErrorCode::NotFound,
                    message: format!("piece {} out of range for '{}'", req.piece_index, req.path),
                }),
            )?;
            return Ok(());
        }
        let want = if *file_len == 0 {
            0
        } else {
            (*file_len - offset).min(piece_size) as usize
        };
        let mut buf = vec![0_u8; want];
        let mut filled = 0;
        while filled < want {
            let n = file.read_at(&mut buf[filled..want], offset + filled as u64)?;
            if n == 0 {
                bail!("unexpected EOF reading RO snapshot '{}'", req.path);
            }
            filled += n;
        }
        uploaded_bytes = uploaded_bytes.saturating_add(buf.len() as u64);
        pieces.push(PieceData {
            path: req.path.clone(),
            piece_index: req.piece_index,
            data: buf,
        });
    }

    write_frame(tls, &SnapshotFrame::Pieces { pieces })?;
    if uploaded_bytes > 0 {
        inner
            .web_runtime
            .record_transfer_chunk("", peer_key, true, uploaded_bytes, None);
        if let Ok(mut ws) = inner.web_state.write() {
            ws.stats.bytes_uploaded = ws.stats.bytes_uploaded.saturating_add(uploaded_bytes);
            inner.web_runtime.set_snapshot_state(ws.clone());
        }
    }
    Ok(())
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
    /// Optional local directory (e.g. `/mnt/disk/all-new`) for zero-copy CoW
    /// seeding (`FICLONERANGE`) after streaming SHA-256 verification.
    pub seed_from: Option<PathBuf>,
    pub web_listen: Option<String>,
    pub web_token: Option<String>,
}

struct SubscriberInner {
    cfg: SubscriberConfig,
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
        cfg: SubscriberConfig,
        backend: Arc<dyn SnapshotFsBackend>,
        external_webui: bool,
        stop: Arc<AtomicBool>,
    ) -> Result<Self> {
        backend.validate_subscriber_root(&cfg.target)?;
        fs::create_dir_all(&cfg.target)
            .with_context(|| format!("create subscriber target {}", cfg.target.display()))?;
        let snapshots_dir = cfg.target.join("snapshots");
        fs::create_dir_all(&snapshots_dir)
            .with_context(|| format!("create {}", snapshots_dir.display()))?;
        let staging_path = cfg.target.join("staging");
        let latest_link = cfg.target.join("latest");

        let db_path = cfg.target.join(".rustsync-snapshots.db");
        let mut store = SnapshotStore::open(&db_path)?;

        // Preserve `staging` if it matches a complete resumable pending manifest!
        let resumable = store.load_resumable_staging()?;
        if let Some(ref meta) = resumable {
            if staging_path.exists() {
                let (todo_f, todo_b, done_f) = store.pending_todo_stats().unwrap_or((0, 0, 0));
                eprintln!(
                    "[rustsync-snap] preserved resumable staging for {} (done_files={}, todo_files={}, todo_bytes={})",
                    meta.snapshot_id, done_f, todo_f, todo_b
                );
            } else {
                let _ = store.clear_pending_staging();
            }
        } else if staging_path.exists() {
            let _ = backend.destroy_snapshot(&staging_path);
            let _ = store.clear_pending_staging();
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
            watch_mode_requested: format!("snapshot-{}", backend.name()),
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
        web_runtime.set_watch_info(
            &format!("snapshot-{}", backend.name()),
            0,
            false,
            false,
        );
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
            min_retain: cfg.min_retain.max(1),
            gc_grace_secs: None,
            piece_size: DEFAULT_SNAPSHOT_PIECE_SIZE,
            ..Default::default()
        };

        let inner = Arc::new(SubscriberInner {
            cfg,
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

    pub fn webui_addr(&self) -> Option<SocketAddr> {
        self.webui_addr
    }

    pub fn stop_handle(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.inner.stop)
    }

    pub fn local_snapshots(&self) -> Vec<SnapshotSummary> {
        let mut v: Vec<SnapshotSummary> =
            self.inner.owned.read().unwrap().values().cloned().collect();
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

    /// Run one local subscriber GC sweep (strictly protecting `local_latest`
    /// and `min_retain >= 1`).
    pub fn run_gc_once(&self, now_ms: Option<i64>) -> Result<Vec<String>> {
        run_subscriber_gc_inner(&self.inner, now_ms.unwrap_or_else(now_unix_ms))
    }

    /// Connect once, drain all currently eligible snapshots according to
    /// `pick_policy`, run GC, and return the list of newly committed snapshot IDs.
    pub fn sync_until_caught_up(&self) -> Result<Vec<String>> {
        let mut tls = connect_and_handshake(&self.inner)?;
        let (mut server_now_ms, mut remote_snaps) = request_snapshot_list(&mut tls)?;
        self.inner.sync_web_state(Some(&remote_snaps));
        let mut committed = Vec::new();
        let mut skip_ids = HashSet::new();

        loop {
            let target = choose_target_preferring_resumable(
                &self.inner,
                &remote_snaps,
                server_now_ms,
                &skip_ids,
            );
            let Some(target) = target else {
                break;
            };

            match download_and_commit_snapshot(
                &self.inner,
                &mut tls,
                &target,
                &mut remote_snaps,
                &mut server_now_ms,
            )? {
                DownloadOutcome::Committed => {
                    committed.push(target.snapshot_id);
                }
                DownloadOutcome::ExpiredRemote => {
                    skip_ids.insert(target.snapshot_id);
                    let (now2, list2) = request_snapshot_list(&mut tls)?;
                    server_now_ms = now2;
                    remote_snaps = list2;
                }
            }
            self.inner.sync_web_state(Some(&remote_snaps));
        }
        let _ = run_subscriber_gc_inner(&self.inner, now_unix_ms());
        Ok(committed)
    }

    /// Run subscriber continuously with persistent TLS-PSK connection,
    /// `Ping`/`Pong` keep-alive, server push handling, and periodic local GC.
    pub fn run_forever(self) -> Result<()> {
        eprintln!(
            "[rustsync-snap] subscriber targeting {} -> {} (backend={}, policy={}, seed_from={:?})",
            self.inner.cfg.target.display(),
            self.inner.cfg.address,
            self.inner.backend.name(),
            self.inner.cfg.pick_policy.as_str(),
            self.inner.cfg.seed_from.as_ref().map(|p| p.display().to_string()),
        );
        let mut backoff_ms = 500_u64;
        while !self.inner.stop.load(Ordering::Relaxed) {
            self.inner.web_runtime.set_phase("connecting");
            match run_subscriber_session(&self.inner) {
                Ok(()) => {
                    backoff_ms = 500;
                }
                Err(err) => {
                    eprintln!(
                        "[rustsync-snap] session error ({}): {err:#}",
                        self.inner.cfg.address
                    );
                    self.inner.web_runtime.peer_disconnected(
                        &self.inner.cfg.address,
                        Some(err.to_string()),
                        true,
                    );
                    self.inner.web_runtime.set_phase("reconnecting");
                    if !sleep_interruptible(Duration::from_millis(backoff_ms), &self.inner.stop) {
                        break;
                    }
                    backoff_ms = (backoff_ms * 2).min(15_000);
                }
            }
        }
        Ok(())
    }
}

/// If a resumable `staging` exists AND its `snapshot_id` is still published on
/// the server (and not in `skip_ids` or `owned`), prefer resuming it first!
fn choose_target_preferring_resumable(
    inner: &SubscriberInner,
    remote_snaps: &[SnapshotSummary],
    server_now_ms: i64,
    skip_ids: &HashSet<String>,
) -> Option<SnapshotSummary> {
    let owned_ids: HashSet<String> = inner.owned.read().unwrap().keys().cloned().collect();
    if inner.staging_path.exists() {
        if let Ok(Some(resumable)) = inner.store.lock().unwrap().load_resumable_staging() {
            if !owned_ids.contains(&resumable.snapshot_id)
                && !skip_ids.contains(&resumable.snapshot_id)
            {
                if let Some(found) = remote_snaps
                    .iter()
                    .find(|s| s.snapshot_id == resumable.snapshot_id)
                {
                    return Some(found.clone());
                }
            }
        }
    }
    let local_latest_created = inner
        .local_latest
        .read()
        .unwrap()
        .as_ref()
        .map_or(0, |s| s.created_at_ms);

    pick_next_snapshot(
        inner.cfg.pick_policy,
        remote_snaps,
        &owned_ids,
        local_latest_created,
        server_now_ms,
        skip_ids,
    )
}

fn connect_and_handshake(inner: &SubscriberInner) -> Result<SslStream<TcpStream>> {
    let stream = TcpStream::connect(&inner.cfg.address)
        .with_context(|| format!("connect to snapshot publisher {}", inner.cfg.address))?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(120)));
    let mut tls = connect_psk(stream, &inner.cfg.key)
        .with_context(|| format!("TLS-PSK connect to {}", inner.cfg.address))?;

    let share_id_hex = hex::encode(inner.cfg.key.share_id());
    write_frame(
        &mut tls,
        &SnapshotFrame::Control(SnapshotControlMsg::Hello {
            protocol: SNAPSHOT_PROTOCOL_VERSION.to_owned(),
            share_id_hex: share_id_hex.clone(),
            device_name: inner.cfg.device_name.clone(),
            peer_id_hex: hex::encode(inner.cfg.peer_id),
        }),
    )?;

    match read_frame_blocking(&mut tls)? {
        SnapshotFrame::Control(SnapshotControlMsg::HelloAck {
            protocol,
            share_id_hex: remote_share,
            device_name,
            peer_id_hex,
            server_now_ms: _,
            snapshots,
        }) => {
            if protocol != SNAPSHOT_PROTOCOL_VERSION {
                bail!("publisher protocol mismatch: {protocol}");
            }
            if remote_share != share_id_hex {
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
    let (mut server_now_ms, mut remote_snaps) = request_snapshot_list(&mut tls)?;
    inner.sync_web_state(Some(&remote_snaps));

    let mut skip_ids: HashSet<String> = HashSet::new();
    let mut ping_seq = 1_u64;
    let mut last_ping = Instant::now();
    let mut last_gc = Instant::now();

    while !inner.stop.load(Ordering::Relaxed) {
        if last_gc.elapsed() >= Duration::from_secs(5) {
            let _ = run_subscriber_gc_inner(inner, now_unix_ms());
            last_gc = Instant::now();
        }

        if let Some(target) =
            choose_target_preferring_resumable(inner, &remote_snaps, server_now_ms, &skip_ids)
        {
            let _ = tls
                .get_ref()
                .set_read_timeout(Some(Duration::from_secs(120)));
            match download_and_commit_snapshot(
                inner,
                &mut tls,
                &target,
                &mut remote_snaps,
                &mut server_now_ms,
            )? {
                DownloadOutcome::Committed => {
                    skip_ids.clear();
                    let (now2, list2) = request_snapshot_list(&mut tls)?;
                    server_now_ms = now2;
                    remote_snaps = list2;
                }
                DownloadOutcome::ExpiredRemote => {
                    skip_ids.insert(target.snapshot_id);
                    let (now2, list2) = request_snapshot_list(&mut tls)?;
                    server_now_ms = now2;
                    remote_snaps = list2;
                }
            }
            inner.sync_web_state(Some(&remote_snaps));
            continue;
        }

        // Idle: wait for server push `SnapshotListUpdate` or send keep-alive Ping.
        inner.web_runtime.set_phase("idle");
        let _ = tls
            .get_ref()
            .set_read_timeout(Some(Duration::from_millis(500)));
        if let Some(frame) = try_read_frame(&mut tls)? {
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
        } else if last_ping.elapsed() >= Duration::from_secs(PING_INTERVAL_SECS) {
            write_frame(
                &mut tls,
                &SnapshotFrame::Control(SnapshotControlMsg::Ping {
                    seq: ping_seq,
                    lease_snapshot_id: None,
                }),
            )?;
            ping_seq += 1;
            last_ping = Instant::now();
        }
    }
    Ok(())
}

enum DownloadOutcome {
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

struct KeepalivePinger<'a> {
    tls: &'a mut SslStream<TcpStream>,
    snapshot_id: String,
    remote_snaps: &'a mut Vec<SnapshotSummary>,
    server_now_ms: &'a mut i64,
    web_runtime: &'a WebRuntimeState,
    peer_addr: &'a str,
    last_ping: Instant,
    seq: u64,
}

impl<'a> KeepalivePinger<'a> {
    fn maybe_ping(&mut self) -> Result<()> {
        if self.last_ping.elapsed() < Duration::from_secs(PING_INTERVAL_SECS) {
            return Ok(());
        }
        self.force_ping()
    }

    fn force_ping(&mut self) -> Result<()> {
        self.seq += 1;
        write_frame(
            self.tls,
            &SnapshotFrame::Control(SnapshotControlMsg::Ping {
                seq: self.seq,
                lease_snapshot_id: Some(self.snapshot_id.clone()),
            }),
        )?;
        loop {
            match read_response_handling_push(self.tls, self.remote_snaps, self.server_now_ms)? {
                SnapshotFrame::Control(SnapshotControlMsg::Pong {
                    seq: _,
                    server_now_ms,
                }) => {
                    *self.server_now_ms = server_now_ms;
                    self.web_runtime.peer_heartbeat(self.peer_addr);
                    self.last_ping = Instant::now();
                    return Ok(());
                }
                SnapshotFrame::Control(SnapshotControlMsg::Error { code, message }) => {
                    bail!("keepalive ping error ({code:?}): {message}");
                }
                other => bail!("unexpected frame awaiting Pong: {other:?}"),
            }
        }
    }
}

fn download_and_commit_snapshot(
    inner: &SubscriberInner,
    tls: &mut SslStream<TcpStream>,
    target: &SnapshotSummary,
    remote_snaps: &mut Vec<SnapshotSummary>,
    server_now_ms: &mut i64,
) -> Result<DownloadOutcome> {
    inner.web_runtime.set_phase("syncing");
    let started_at_ms = now_unix_ms();

    let base_summary = inner.local_latest.read().unwrap().clone();
    let final_snap_path = inner.snapshots_dir.join(&target.snapshot_id);
    if final_snap_path.exists() {
        let _ = inner.backend.destroy_snapshot(&final_snap_path);
    }

    // 1. Check if we can RESUME an existing staging subvolume + completed pending manifest!
    let resumable_meta = {
        let store = inner.store.lock().unwrap();
        store.load_resumable_staging()?
    };
    let can_resume = resumable_meta.as_ref().is_some_and(|m| {
        m.snapshot_id == target.snapshot_id
            && inner.staging_path.exists()
            && m.base_snapshot_id == base_summary.as_ref().map(|b| b.snapshot_id.clone())
    });

    let (meta, resumed_staging) = if can_resume {
        let m = resumable_meta.unwrap();
        // Acquire/renew publisher lease immediately upon resuming.
        let mut pinger = KeepalivePinger {
            tls,
            snapshot_id: m.snapshot_id.clone(),
            remote_snaps,
            server_now_ms,
            web_runtime: &inner.web_runtime,
            peer_addr: &inner.cfg.address,
            last_ping: Instant::now(),
            seq: 1,
        };
        pinger.force_ping()?;
        eprintln!(
            "[rustsync-snap] resuming staging for {} (delta={})",
            m.snapshot_id, m.is_delta
        );
        (m, true)
    } else {
        // Fresh target: clean up any previous unfinished staging first.
        if inner.staging_path.exists() {
            let _ = inner.backend.destroy_snapshot(&inner.staging_path);
        }
        inner.store.lock().unwrap().clear_pending_staging()?;

        // Zero-transfer fast path BEFORE fetching full manifest chunks if `root_hash` already matches!
        if let Some(base_s) = base_summary.as_ref() {
            if base_s.root_hash == target.root_hash && base_s.piece_size == target.piece_size {
                let base_path = inner.snapshots_dir.join(&base_s.snapshot_id);
                if base_path.exists() {
                    let subvol_id = inner
                        .backend
                        .create_ro_snapshot(&base_path, &final_snap_path)?;
                    let zmeta = PendingManifestMeta {
                        snapshot_id: target.snapshot_id.clone(),
                        base_snapshot_id: Some(base_s.snapshot_id.clone()),
                        is_delta: true,
                        created_at_ms: target.created_at_ms,
                        expires_at_ms: target.expires_at_ms,
                        ttl_secs: target.ttl_secs,
                        piece_size: target.piece_size,
                        ignore_perms: inner.cfg.ignore_perms,
                        root_hash: target.root_hash.clone(),
                        file_count: target.file_count,
                        dir_count: target.dir_count,
                        total_bytes: target.total_bytes,
                    };
                    let sealed = inner.store.lock().unwrap().commit_subscriber_zero_transfer(
                        &zmeta,
                        subvol_id,
                        &final_snap_path,
                    )?;
                    update_latest_symlink_and_memory(inner, sealed.clone())?;
                    if let Ok(mut ws) = inner.web_state.write() {
                        ws.active_op = None;
                        ws.stats.snapshots_received = ws.stats.snapshots_received.saturating_add(1);
                        ws.stats.snapshots_zero_transfer_skips =
                            ws.stats.snapshots_zero_transfer_skips.saturating_add(1);
                        ws.stats.bytes_cloned_cow = ws
                            .stats
                            .bytes_cloned_cow
                            .saturating_add(sealed.total_bytes);
                        ws.stats.recompute_ratio();
                    }
                    inner.web_runtime.push_event(
                        "snapshot_sync",
                        Some(&sealed.snapshot_id),
                        Some(&inner.cfg.address),
                        format!(
                            "zero-transfer identical root_hash (saved {} B via O(1) CoW snapshot)",
                            sealed.total_bytes
                        ),
                    );
                    return Ok(DownloadOutcome::Committed);
                }
            }
        }

        // Request chunked binary manifest / delta stream from publisher.
        write_frame(
            tls,
            &SnapshotFrame::Control(SnapshotControlMsg::GetManifest {
                snapshot_id: target.snapshot_id.clone(),
                base_snapshot_id: base_summary.as_ref().map(|s| s.snapshot_id.clone()),
            }),
        )?;

        let meta = match read_response_handling_push(tls, remote_snaps, server_now_ms)? {
            SnapshotFrame::Control(SnapshotControlMsg::Error {
                code: SnapshotErrorCode::SnapshotExpired,
                message,
            }) => {
                eprintln!(
                    "[rustsync-snap] target {} expired before manifest fetch: {message}",
                    target.snapshot_id
                );
                record_aborted_expired(inner, &target.snapshot_id);
                return Ok(DownloadOutcome::ExpiredRemote);
            }
            SnapshotFrame::Control(SnapshotControlMsg::Error { code, message }) => {
                bail!("GetManifest({}) failed ({code:?}): {message}", target.snapshot_id);
            }
            SnapshotFrame::Control(SnapshotControlMsg::ManifestStreamStart {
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
            }) => {
                if snapshot_id != target.snapshot_id {
                    bail!(
                        "manifest snapshot_id mismatch: expected {}, got {snapshot_id}",
                        target.snapshot_id
                    );
                }
                PendingManifestMeta {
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
                }
            }
            other => bail!("unexpected manifest stream start frame: {other:?}"),
        };

        // Stream chunks directly into SQLite `pending_dirs` / `pending_files` / `content_blobs`!
        inner.store.lock().unwrap().begin_pending_receive(&meta)?;
        let mut expected_seq = 0_u32;
        let mut partial: Option<PartialGiantFile> = None;
        loop {
            match read_response_handling_push(tls, remote_snaps, server_now_ms)? {
                SnapshotFrame::ManifestChunk {
                    snapshot_id,
                    seq,
                    zstd_data,
                } => {
                    if snapshot_id != meta.snapshot_id {
                        bail!("ManifestChunk snapshot_id mismatch");
                    }
                    if seq != expected_seq {
                        bail!(
                            "ManifestChunk sequence mismatch: expected {expected_seq}, got {seq}"
                        );
                    }
                    expected_seq += 1;
                    inner.store.lock().unwrap().ingest_pending_chunk(
                        &zstd_data,
                        meta.piece_size,
                        &mut partial,
                    )?;
                }
                SnapshotFrame::Control(SnapshotControlMsg::ManifestStreamEnd {
                    snapshot_id,
                    chunk_count,
                }) => {
                    if snapshot_id != meta.snapshot_id {
                        bail!("ManifestStreamEnd snapshot_id mismatch");
                    }
                    if chunk_count != expected_seq {
                        bail!(
                            "ManifestStreamEnd chunk count mismatch: expected {expected_seq}, got {chunk_count}"
                        );
                    }
                    if partial.is_some() {
                        bail!("ManifestStreamEnd reached with incomplete giant file pieces");
                    }
                    break;
                }
                SnapshotFrame::Control(SnapshotControlMsg::Error {
                    code: SnapshotErrorCode::SnapshotExpired,
                    message,
                }) => {
                    let _ = inner.store.lock().unwrap().clear_pending_staging();
                    eprintln!(
                        "[rustsync-snap] target {} expired during manifest stream: {message}",
                        target.snapshot_id
                    );
                    record_aborted_expired(inner, &target.snapshot_id);
                    return Ok(DownloadOutcome::ExpiredRemote);
                }
                SnapshotFrame::Control(SnapshotControlMsg::Error { code, message }) => {
                    let _ = inner.store.lock().unwrap().clear_pending_staging();
                    bail!("manifest stream error ({code:?}): {message}");
                }
                other => {
                    let _ = inner.store.lock().unwrap().clear_pending_staging();
                    bail!("unexpected frame during manifest stream: {other:?}");
                }
            }
        }
        inner.store.lock().unwrap().finish_pending_receive()?;

        // Prepare private RW CoW `staging` subvolume.
        if meta.is_delta {
            let base_id = meta
                .base_snapshot_id
                .as_deref()
                .context("received delta manifest without base_snapshot_id")?;
            let base_path = inner.snapshots_dir.join(base_id);
            if !base_path.exists() {
                bail!("delta base snapshot {} missing on disk", base_path.display());
            }
            inner
                .backend
                .create_rw_snapshot(&base_path, &inner.staging_path)?;
        } else {
            inner.backend.create_empty_subvolume(&inner.staging_path)?;
        }

        (meta, false)
    };

    let base_snap_path = base_summary.as_ref().and_then(|bs| {
        let p = inner.snapshots_dir.join(&bs.snapshot_id);
        p.exists().then_some(p)
    });

    // Execute strictly O(Δ) (or full cold-start resumable) materialization into `staging`.
    let materialize_res = materialize_into_staging(
        inner,
        tls,
        &meta,
        base_summary.as_ref(),
        base_snap_path.as_deref(),
        started_at_ms,
        resumed_staging,
        remote_snaps,
        server_now_ms,
    );

    let metrics = match materialize_res {
        Ok(Some(m)) => m,
        Ok(None) => {
            // Remote snapshot expired mid-download: discard staging and re-pick.
            let _ = inner.backend.destroy_snapshot(&inner.staging_path);
            let _ = inner.store.lock().unwrap().clear_pending_staging();
            record_aborted_expired(inner, &meta.snapshot_id);
            return Ok(DownloadOutcome::ExpiredRemote);
        }
        Err(err) => {
            // Transient network/IO error: PRESERVE `staging` & `pending_*` for seamless resume!
            if let Ok(mut ws) = inner.web_state.write() {
                ws.active_op = None;
                inner.web_runtime.set_snapshot_state(ws.clone());
            }
            return Err(err);
        }
    };

    // Seal `staging` as RO snapshot `<target>/snapshots/<snap_id>`, verify 4096-bucket Merkle root_hash,
    // commit metadata atomically, destroy `staging`, and flip `latest` symlink!
    let subvol_id = inner
        .backend
        .create_ro_snapshot(&inner.staging_path, &final_snap_path)?;
    let sealed = match inner
        .store
        .lock()
        .unwrap()
        .commit_subscriber_pending(&meta, subvol_id, &final_snap_path)
    {
        Ok(s) => s,
        Err(err) => {
            let _ = inner.backend.destroy_snapshot(&final_snap_path);
            return Err(err);
        }
    };
    let _ = inner.backend.destroy_snapshot(&inner.staging_path);
    update_latest_symlink_and_memory(inner, sealed.clone())?;

    if let Ok(mut ws) = inner.web_state.write() {
        ws.active_op = None;
        ws.stats.snapshots_received = ws.stats.snapshots_received.saturating_add(1);
        ws.stats.bytes_downloaded = ws
            .stats
            .bytes_downloaded
            .saturating_add(metrics.downloaded_bytes);
        ws.stats.bytes_cloned_cow = ws
            .stats
            .bytes_cloned_cow
            .saturating_add(metrics.cloned_bytes);
        ws.stats.bytes_seeded_cow = ws
            .stats
            .bytes_seeded_cow
            .saturating_add(metrics.seeded_bytes);
        ws.stats.files_seeded_cow = ws
            .stats
            .files_seeded_cow
            .saturating_add(metrics.seeded_files);
        ws.stats.pieces_downloaded = ws
            .stats
            .pieces_downloaded
            .saturating_add(metrics.downloaded_pieces);
        ws.stats.pieces_cloned_cow = ws
            .stats
            .pieces_cloned_cow
            .saturating_add(metrics.cloned_pieces);
        ws.stats.recompute_ratio();
    }
    inner.web_runtime.push_event(
        "snapshot_sync",
        Some(&sealed.snapshot_id),
        Some(&inner.cfg.address),
        format!(
            "sealed RO snapshot (dl={} B, cow={} B, seeded={} B [{} files], files={})",
            metrics.downloaded_bytes,
            metrics.cloned_bytes,
            metrics.seeded_bytes,
            metrics.seeded_files,
            sealed.file_count
        ),
    );
    Ok(DownloadOutcome::Committed)
}

#[derive(Default)]
struct MaterializeMetrics {
    downloaded_bytes: u64,
    cloned_bytes: u64,
    seeded_bytes: u64,
    seeded_files: u64,
    downloaded_pieces: u64,
    cloned_pieces: u64,
}

#[allow(clippy::too_many_arguments)]
fn materialize_into_staging(
    inner: &SubscriberInner,
    tls: &mut SslStream<TcpStream>,
    meta: &PendingManifestMeta,
    base_summary: Option<&SnapshotSummary>,
    base_snap_path: Option<&Path>,
    started_at_ms: i64,
    resumed: bool,
    remote_snaps: &mut Vec<SnapshotSummary>,
    server_now_ms: &mut i64,
) -> Result<Option<MaterializeMetrics>> {
    let mut metrics = MaterializeMetrics::default();
    let piece_size = u64::from(meta.piece_size);
    let is_bcachefs = inner.backend.is_bcachefs();
    let started = Instant::now();

    // 1. Strictly O(Δ) deletions (only executed in delta mode; empty on full cold-start).
    if meta.is_delta && !resumed {
        let mut cursor = String::new();
        loop {
            let batch = inner
                .store
                .lock()
                .unwrap()
                .fetch_pending_removed_files_page(&cursor, 4000)?;
            if batch.is_empty() {
                break;
            }
            cursor = batch.last().unwrap().clone();
            for rel in batch {
                let _ = fs::remove_file(inner.staging_path.join(&rel));
            }
        }
        let rem_dirs = inner.store.lock().unwrap().fetch_pending_removed_dirs()?;
        for d in rem_dirs {
            let _ = fs::remove_dir_all(inner.staging_path.join(&d));
        }
    }

    // 2. Strictly O(Δ) directory creation (only pending added/modified dirs!).
    if !resumed {
        let mut cursor = String::new();
        loop {
            let batch = inner
                .store
                .lock()
                .unwrap()
                .fetch_pending_added_dirs_page(&cursor, 4000)?;
            if batch.is_empty() {
                break;
            }
            cursor = batch.last().unwrap().path.clone();
            for d in batch {
                let p = inner.staging_path.join(&d.path);
                fs::create_dir_all(&p).with_context(|| format!("mkdir staging {}", p.display()))?;
            }
        }
    }

    let (todo_files, todo_bytes, already_done_files) =
        inner.store.lock().unwrap().pending_todo_stats()?;

    // Account for unchanged base bytes inherited via O(1) CoW `create_rw_snapshot` in delta mode!
    if meta.is_delta {
        if let Some(bs) = base_summary {
            let unchanged_est = bs.total_bytes.saturating_sub(todo_bytes);
            metrics.cloned_bytes = metrics.cloned_bytes.saturating_add(unchanged_est);
        }
    }

    if let Ok(mut ws) = inner.web_state.write() {
        ws.active_op = Some(SnapshotActiveOp {
            kind: if inner.cfg.seed_from.is_some() && !meta.is_delta {
                "seeding-and-downloading".to_owned()
            } else {
                "downloading".to_owned()
            },
            snapshot_id: meta.snapshot_id.clone(),
            progress_bytes: 0,
            total_bytes: todo_bytes,
            completed_pieces: 0,
            total_pieces: todo_bytes.div_ceil(piece_size.max(1)),
            started_at_ms,
        });
        inner.web_runtime.set_snapshot_state(ws.clone());
    }

    let mut pinger = KeepalivePinger {
        tls,
        snapshot_id: meta.snapshot_id.clone(),
        remote_snaps,
        server_now_ms,
        web_runtime: &inner.web_runtime,
        peer_addr: &inner.cfg.address,
        last_ping: Instant::now(),
        seq: 100,
    };

    // 3. Strictly O(Δ) paginated file materialization (only `op = 1 AND done = 0`!).
    let mut done_batch: Vec<String> = Vec::with_capacity(STAGING_DONE_FLUSH_FILES);
    let mut done_batch_bytes = 0_u64;
    let mut last_done_flush = Instant::now();
    let mut last_log = Instant::now();
    let mut processed_files = already_done_files;
    let mut processed_bytes = 0_u64;
    let mut file_cursor = String::new();

    loop {
        let batch = inner
            .store
            .lock()
            .unwrap()
            .fetch_pending_todo_files_page(&file_cursor, 500)?;
        if batch.is_empty() {
            break;
        }
        file_cursor = batch.last().unwrap().path.clone();

        for f in batch {
            pinger.maybe_ping()?;

            let dest_path = inner.staging_path.join(&f.path);
            let parent = dest_path
                .parent()
                .context("staging target file has no parent")?;
            fs::create_dir_all(parent)?;

            let mut materialized = false;

            // 3a. Check if `base_snap_path` already holds the exact whole file (e.g. full manifest or metadata-only update).
            let old_base_file = if base_snap_path.is_some() {
                inner.store.lock().unwrap().get_current_file(&f.path)?
            } else {
                None
            };
            if let (Some(base_dir), Some(bf)) = (base_snap_path, old_base_file.as_ref()) {
                if bf.size == f.size && bf.sha256 == f.sha256 {
                    if meta.is_delta && dest_path.exists() {
                        // Already present in `staging` via O(1) CoW `create_rw_snapshot`!
                        if !inner.cfg.ignore_perms {
                            let _ = fs::set_permissions(
                                &dest_path,
                                fs::Permissions::from_mode(f.mode & 0o7777),
                            );
                        }
                        let ft = filetime::FileTime::from_unix_time(
                            f.mtime_ns.div_euclid(1_000_000_000),
                            f.mtime_ns.rem_euclid(1_000_000_000) as u32,
                        );
                        let _ = filetime::set_file_mtime(&dest_path, ft);
                        metrics.cloned_bytes = metrics.cloned_bytes.saturating_add(f.size);
                        metrics.cloned_pieces = metrics
                            .cloned_pieces
                            .saturating_add(f.size.div_ceil(piece_size));
                        materialized = true;
                    } else if let Ok(src_file) = File::open(base_dir.join(&f.path)) {
                        let (tmp_file, fallback_tmp) = create_subvol_local_temp(parent, f.size)?;
                        let cloned = if f.size == 0 {
                            true
                        } else {
                            inner
                                .backend
                                .clone_whole_file(&src_file, &tmp_file, f.size)
                                .is_ok()
                        };
                        if cloned {
                            commit_subvol_local_temp(
                                tmp_file,
                                fallback_tmp,
                                &dest_path,
                                f.mode,
                                f.mtime_ns,
                                is_bcachefs,
                                inner.cfg.ignore_perms,
                            )?;
                            metrics.cloned_bytes = metrics.cloned_bytes.saturating_add(f.size);
                            metrics.cloned_pieces = metrics
                                .cloned_pieces
                                .saturating_add(f.size.div_ceil(piece_size));
                            materialized = true;
                        } else if let Some(p) = fallback_tmp {
                            let _ = fs::remove_file(p);
                        }
                    }
                }
            }

            // 3b. Local `--seed-from` CoW zero-copy seeding (streaming SHA-256 + 64 MiB fadvise + 15s Ping)!
            if !materialized {
                if let Some(seed_dir) = inner.cfg.seed_from.as_ref() {
                    let seed_path = seed_dir.join(&f.path);
                    if let Ok(seed_meta) = fs::symlink_metadata(&seed_path) {
                        if seed_meta.is_file() && seed_meta.len() == f.size {
                            if let Ok(seed_file) = File::open(&seed_path) {
                                let verified = stream_sha256_file_raw(
                                    &seed_file,
                                    f.size,
                                    Some(&mut |_chunk| pinger.maybe_ping()),
                                )
                                .ok()
                                .is_some_and(|digest| digest == f.sha256);
                                if verified {
                                    let (tmp_file, fallback_tmp) =
                                        create_subvol_local_temp(parent, f.size)?;
                                    let ok = if f.size == 0 {
                                        true
                                    } else if inner
                                        .backend
                                        .clone_whole_file(&seed_file, &tmp_file, f.size)
                                        .is_ok()
                                    {
                                        metrics.cloned_bytes =
                                            metrics.cloned_bytes.saturating_add(f.size);
                                        metrics.cloned_pieces = metrics
                                            .cloned_pieces
                                            .saturating_add(f.size.div_ceil(piece_size));
                                        true
                                    } else {
                                        // Local copy fallback (e.g. tiny inline extent) — still 0 network bytes!
                                        copy_file_segmented(&seed_file, &tmp_file, f.size).is_ok()
                                    };
                                    if ok {
                                        commit_subvol_local_temp(
                                            tmp_file,
                                            fallback_tmp,
                                            &dest_path,
                                            f.mode,
                                            f.mtime_ns,
                                            is_bcachefs,
                                            inner.cfg.ignore_perms,
                                        )?;
                                        metrics.seeded_bytes =
                                            metrics.seeded_bytes.saturating_add(f.size);
                                        metrics.seeded_files =
                                            metrics.seeded_files.saturating_add(1);
                                        materialized = true;
                                    } else if let Some(p) = fallback_tmp {
                                        let _ = fs::remove_file(p);
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // 3c. Piece-level CoW reuse from `base_snap_path` + network `GetPieces` download!
            if !materialized {
                let target_pieces_raw = inner
                    .store
                    .lock()
                    .unwrap()
                    .get_content_pieces(&f.sha256, meta.piece_size)?
                    .with_context(|| format!("missing content_blob pieces for '{}'", f.path))?;
                let total_pieces = target_pieces_raw.len() / 20;

                let (tmp_file, fallback_tmp_path) = create_subvol_local_temp(parent, f.size)?;

                // Clone matching full pieces from `base_snap_path` via FICLONERANGE.
                let mut cloned_piece_flags = vec![false; total_pieces];
                if let (Some(base_dir), Some(bf)) = (base_snap_path, old_base_file.as_ref()) {
                    if base_summary.is_some_and(|b| b.piece_size == meta.piece_size)
                        && total_pieces > 0
                    {
                        if let Some(base_pieces_raw) = inner
                            .store
                            .lock()
                            .unwrap()
                            .get_content_pieces(&bf.sha256, meta.piece_size)?
                        {
                            let base_piece_cnt = base_pieces_raw.len() / 20;
                            let base_file_path = base_dir.join(&f.path);
                            if let Ok(src_file) = File::open(&base_file_path) {
                                let src_len = src_file.metadata().map(|m| m.len()).unwrap_or(0);
                                let full_pieces = (f.size / piece_size) as usize;
                                let limit = full_pieces
                                    .min(base_piece_cnt)
                                    .min(total_pieces)
                                    .min((src_len / piece_size) as usize);

                                let mut idx = 0_usize;
                                while idx < limit {
                                    if base_pieces_raw[idx * 20..(idx + 1) * 20]
                                        != target_pieces_raw[idx * 20..(idx + 1) * 20]
                                    {
                                        idx += 1;
                                        continue;
                                    }
                                    let run_start = idx;
                                    while idx < limit
                                        && base_pieces_raw[idx * 20..(idx + 1) * 20]
                                            == target_pieces_raw[idx * 20..(idx + 1) * 20]
                                    {
                                        idx += 1;
                                    }
                                    let byte_off = (run_start as u64) * piece_size;
                                    let byte_len = ((idx - run_start) as u64) * piece_size;
                                    match inner.backend.clone_file_range(
                                        &src_file,
                                        byte_off,
                                        &tmp_file,
                                        byte_off,
                                        byte_len,
                                    ) {
                                        Ok(()) => {
                                            for flag in
                                                cloned_piece_flags.iter_mut().take(idx).skip(run_start)
                                            {
                                                *flag = true;
                                            }
                                            metrics.cloned_bytes =
                                                metrics.cloned_bytes.saturating_add(byte_len);
                                            metrics.cloned_pieces = metrics
                                                .cloned_pieces
                                                .saturating_add((idx - run_start) as u64);
                                        }
                                        Err(_) => break,
                                    }
                                }
                            }
                        }
                    }
                }

                // Fetch all missing pieces via `GetPieces`.
                let missing: Vec<u32> = cloned_piece_flags
                    .iter()
                    .enumerate()
                    .filter_map(|(i, &cloned)| (!cloned).then_some(i as u32))
                    .collect();

                let mut mcursor = 0_usize;
                while mcursor < missing.len() {
                    pinger.maybe_ping()?;

                    let mut batch_reqs = Vec::new();
                    let mut est_bytes = 0_usize;
                    while mcursor < missing.len()
                        && batch_reqs.len() < MAX_PIECE_BATCH_COUNT
                        && (est_bytes == 0
                            || est_bytes + (meta.piece_size as usize) <= MAX_PIECE_BATCH_BYTES)
                    {
                        batch_reqs.push(PieceRequest {
                            path: f.path.clone(),
                            piece_index: missing[mcursor],
                        });
                        est_bytes += meta.piece_size as usize;
                        mcursor += 1;
                    }

                    write_frame(
                        pinger.tls,
                        &SnapshotFrame::Control(SnapshotControlMsg::GetPieces {
                            snapshot_id: meta.snapshot_id.clone(),
                            reqs: batch_reqs.clone(),
                        }),
                    )?;

                    let pieces_data = match read_response_handling_push(
                        pinger.tls,
                        pinger.remote_snaps,
                        pinger.server_now_ms,
                    )? {
                        SnapshotFrame::Control(SnapshotControlMsg::Error {
                            code: SnapshotErrorCode::SnapshotExpired,
                            message,
                        }) => {
                            eprintln!(
                                "[rustsync-snap] target {} expired during piece download: {message}",
                                meta.snapshot_id
                            );
                            if let Some(p) = fallback_tmp_path {
                                let _ = fs::remove_file(p);
                            }
                            return Ok(None);
                        }
                        SnapshotFrame::Control(SnapshotControlMsg::Error { code, message }) => {
                            if let Some(p) = fallback_tmp_path {
                                let _ = fs::remove_file(p);
                            }
                            bail!(
                                "GetPieces({}, {}) failed ({code:?}): {message}",
                                meta.snapshot_id,
                                f.path
                            );
                        }
                        SnapshotFrame::Pieces { pieces } => pieces,
                        other => {
                            if let Some(p) = fallback_tmp_path {
                                let _ = fs::remove_file(p);
                            }
                            bail!("unexpected GetPieces response: {other:?}");
                        }
                    };

                    if pieces_data.len() != batch_reqs.len() {
                        if let Some(p) = fallback_tmp_path {
                            let _ = fs::remove_file(p);
                        }
                        bail!(
                            "piece count mismatch for '{}': requested {}, received {}",
                            f.path,
                            batch_reqs.len(),
                            pieces_data.len()
                        );
                    }

                    for pd in pieces_data {
                        let pidx = pd.piece_index as usize;
                        if pidx >= total_pieces {
                            if let Some(p) = fallback_tmp_path {
                                let _ = fs::remove_file(p);
                            }
                            bail!("received out-of-range piece index {pidx} for '{}'", f.path);
                        }
                        let expected_slice = &target_pieces_raw[pidx * 20..(pidx + 1) * 20];
                        let actual_digest: [u8; 20] = Sha1::digest(&pd.data).into();
                        if actual_digest.as_slice() != expected_slice {
                            if let Some(p) = fallback_tmp_path {
                                let _ = fs::remove_file(p);
                            }
                            bail!(
                                "SHA-1 mismatch on '{}'[piece {}]: expected {}, got {}",
                                f.path,
                                pd.piece_index,
                                hex::encode(expected_slice),
                                hex::encode(actual_digest)
                            );
                        }
                        let offset = u64::from(pd.piece_index) * piece_size;
                        tmp_file
                            .write_all_at(&pd.data, offset)
                            .with_context(|| format!("pwrite staging '{}'", f.path))?;
                        let nbytes = pd.data.len() as u64;
                        metrics.downloaded_bytes = metrics.downloaded_bytes.saturating_add(nbytes);
                        metrics.downloaded_pieces = metrics.downloaded_pieces.saturating_add(1);
                        inner.web_runtime.record_transfer_chunk(
                            "",
                            &inner.cfg.address,
                            false,
                            nbytes,
                            None,
                        );
                    }
                }

                // Verify whole-file SHA-256 on assembled file (with 64 MiB fadvise + keepalive Ping!).
                let actual_sha256 = stream_sha256_file_raw(
                    &tmp_file,
                    f.size,
                    Some(&mut |_chunk| pinger.maybe_ping()),
                )?;
                if actual_sha256 != f.sha256 {
                    if let Some(p) = fallback_tmp_path {
                        let _ = fs::remove_file(p);
                    }
                    bail!(
                        "whole-file SHA-256 verification failed for '{}': expected {}, got {}",
                        f.path,
                        hex::encode(f.sha256),
                        hex::encode(actual_sha256)
                    );
                }

                commit_subvol_local_temp(
                    tmp_file,
                    fallback_tmp_path,
                    &dest_path,
                    f.mode,
                    f.mtime_ns,
                    is_bcachefs,
                    inner.cfg.ignore_perms,
                )?;
            }

            processed_files += 1;
            processed_bytes = processed_bytes.saturating_add(f.size);
            done_batch.push(f.path);
            done_batch_bytes = done_batch_bytes.saturating_add(f.size);

            if done_batch.len() >= STAGING_DONE_FLUSH_FILES
                || done_batch_bytes >= STAGING_DONE_FLUSH_BYTES
                || f.size >= LARGE_FILE_IMMEDIATE_FLUSH_BYTES
                || last_done_flush.elapsed() >= Duration::from_secs(5)
            {
                inner.store.lock().unwrap().mark_pending_files_done(&done_batch)?;
                done_batch.clear();
                done_batch_bytes = 0;
                last_done_flush = Instant::now();

                if let Ok(mut ws) = inner.web_state.write() {
                    if let Some(op) = ws.active_op.as_mut() {
                        op.progress_bytes = processed_bytes;
                        op.completed_pieces = metrics
                            .downloaded_pieces
                            .saturating_add(metrics.cloned_pieces);
                    }
                    inner.web_runtime.set_snapshot_state(ws.clone());
                }
            }

            if last_log.elapsed() >= Duration::from_secs(60)
                || (processed_files > 0 && processed_files % 5_000 == 0)
            {
                let elapsed = started.elapsed().as_secs_f64();
                let rate_mibs = if elapsed > 0.1 {
                    (processed_bytes as f64 / (1024.0 * 1024.0)) / elapsed
                } else {
                    0.0
                };
                eprintln!(
                    "[rustsync-snap] staging {}: {}/{} files ({:.2}/{:.2} GiB, {:.1} MiB/s), seeded={} ({:.2} GiB), dl={:.2} GiB",
                    meta.snapshot_id,
                    processed_files,
                    todo_files + already_done_files,
                    processed_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
                    todo_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
                    rate_mibs,
                    metrics.seeded_files,
                    metrics.seeded_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
                    metrics.downloaded_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
                );
                last_log = Instant::now();
            }
        }
    }

    if !done_batch.is_empty() {
        inner
            .store
            .lock()
            .unwrap()
            .mark_pending_files_done(&done_batch)?;
        done_batch.clear();
    }

    // 4. Strictly O(Δ) directory mode & mtime updates bottom-up (ONLY `pending_dirs WHERE op = 1`)!
    let mut dir_offset = 0_usize;
    loop {
        let batch = inner
            .store
            .lock()
            .unwrap()
            .fetch_pending_added_dirs_bottom_up_page(dir_offset, 4000)?;
        if batch.is_empty() {
            break;
        }
        dir_offset += batch.len();
        for d in batch {
            let p = inner.staging_path.join(&d.path);
            if !inner.cfg.ignore_perms {
                let _ = fs::set_permissions(&p, fs::Permissions::from_mode(d.mode & 0o7777));
            }
            let ft = filetime::FileTime::from_unix_time(
                d.mtime_ns.div_euclid(1_000_000_000),
                d.mtime_ns.rem_euclid(1_000_000_000) as u32,
            );
            let _ = filetime::set_file_mtime(&p, ft);
        }
    }

    Ok(Some(metrics))
}

fn copy_file_segmented(src: &File, dst: &File, size: u64) -> Result<()> {
    const BUF_LEN: usize = 1024 * 1024;
    const EVICT: u64 = 64 * 1024 * 1024;
    let mut buf = vec![0_u8; BUF_LEN.min(size as usize).max(1)];
    let mut offset = 0_u64;
    let mut last_evict = 0_u64;
    while offset < size {
        let want = (size - offset).min(buf.len() as u64) as usize;
        let mut filled = 0;
        while filled < want {
            let n = src.read_at(&mut buf[filled..want], offset + filled as u64)?;
            if n == 0 {
                bail!("unexpected EOF copying local seed file");
            }
            filled += n;
        }
        dst.write_all_at(&buf[..want], offset)?;
        offset += want as u64;
        if offset - last_evict >= EVICT {
            bcachefs::advise_dontneed_range(src, last_evict, offset - last_evict);
            last_evict = offset;
        }
    }
    Ok(())
}

fn create_subvol_local_temp(parent: &Path, expected_size: u64) -> Result<(File, Option<PathBuf>)> {
    let (file, fallback) = match bcachefs::open_o_tmpfile(parent) {
        Ok(f) => (f, None),
        Err(_) => {
            let mut rnd = [0_u8; 8];
            rand::rngs::OsRng.fill_bytes(&mut rnd);
            let tmp_path = parent.join(format!(
                ".rustsync-snap-tmp-{}-{}",
                std::process::id(),
                hex::encode(rnd)
            ));
            let f = OpenOptions::new()
                .create_new(true)
                .read(true)
                .write(true)
                .mode(0o600)
                .open(&tmp_path)
                .with_context(|| format!("create staging temp {}", tmp_path.display()))?;
            (f, Some(tmp_path))
        }
    };
    let _ = bcachefs::set_write_life_hint(&file, bcachefs::write_life_hint_for_size(expected_size));
    if expected_size > 0 {
        file.set_len(expected_size)?;
    }
    Ok((file, fallback))
}

fn commit_subvol_local_temp(
    file: File,
    fallback_path: Option<PathBuf>,
    target: &Path,
    mode: u32,
    mtime_ns: i64,
    is_bcachefs: bool,
    ignore_perms: bool,
) -> Result<()> {
    let parent = target.parent().context("target has no parent")?;
    let name = target
        .file_name()
        .and_then(|n| n.to_str())
        .context("target name is not valid UTF-8")?;

    let eff_mode = if ignore_perms { 0o644 } else { mode & 0o7777 };
    if ignore_perms {
        let _ = file.set_permissions(fs::Permissions::from_mode(eff_mode));
    } else {
        file.set_permissions(fs::Permissions::from_mode(eff_mode))
            .with_context(|| format!("fchmod {}", target.display()))?;
    }
    set_fd_mtime_ns(&file, mtime_ns)?;
    // Sync data before atomic replace (note: for 2.6M files on bcachefs/CoW staging,
    // sealing staging as an RO snapshot flushes the entire subvolume atomically, so
    // only sync large/replaced files individually unless COMMIT_TMPFILE handles it).
    if fallback_path.is_some() {
        let _ = file.sync_data();
    }

    let parent_dir = File::open(parent)?;
    if fallback_path.is_none() {
        if is_bcachefs {
            let flags = COMMIT_TMPFILE_FLAG_REPLACE
                | COMMIT_TMPFILE_FLAG_REINHERIT_OPTS
                | COMMIT_TMPFILE_FLAG_SYNC_DATA;
            match bcachefs::commit_tmpfile(&parent_dir, &file, name, flags) {
                Ok(()) => return Ok(()),
                Err(err) if bcachefs::is_unsupported_error(&err) => {}
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!("BCHFS_IOC_COMMIT_TMPFILE {}", target.display())
                    });
                }
            }
        }
        let mut rnd = [0_u8; 4];
        rand::rngs::OsRng.fill_bytes(&mut rnd);
        let link_tmp = format!(".{name}.snap-link-{}", hex::encode(rnd));
        let proc_fd = format!("/proc/self/fd/{}", file.as_raw_fd());
        let c_proc = CString::new(proc_fd).unwrap();
        let c_tmp = CString::new(link_tmp.as_bytes()).unwrap();
        let rc = unsafe {
            libc::linkat(
                libc::AT_FDCWD,
                c_proc.as_ptr(),
                parent_dir.as_raw_fd(),
                c_tmp.as_ptr(),
                libc::AT_SYMLINK_FOLLOW,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error())
                .with_context(|| format!("linkat staging tmpfile for {}", target.display()));
        }
        let link_path = parent.join(&link_tmp);
        if let Err(err) = fs::rename(&link_path, target) {
            let _ = fs::remove_file(&link_path);
            return Err(err).with_context(|| format!("rename {}", target.display()));
        }
        return Ok(());
    }

    let src_path = fallback_path.unwrap();
    if let Err(err) = fs::rename(&src_path, target) {
        let _ = fs::remove_file(&src_path);
        return Err(err).with_context(|| format!("rename {}", target.display()));
    }
    Ok(())
}

fn set_fd_mtime_ns(file: &File, mtime_ns: i64) -> Result<()> {
    let times = [
        libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT,
        },
        libc::timespec {
            tv_sec: mtime_ns.div_euclid(1_000_000_000),
            tv_nsec: mtime_ns.rem_euclid(1_000_000_000),
        },
    ];
    let rc = unsafe { libc::futimens(file.as_raw_fd(), times.as_ptr()) };
    if rc != 0 {
        return Err(io::Error::last_os_error()).context("futimens staging file");
    }
    Ok(())
}

fn update_latest_symlink_and_memory(
    inner: &SubscriberInner,
    summary: SnapshotSummary,
) -> Result<()> {
    // Atomic symlink update: `<target>/latest -> snapshots/<snap_id>`.
    let rel_target = PathBuf::from("snapshots").join(&summary.snapshot_id);
    let mut rnd = [0_u8; 4];
    rand::rngs::OsRng.fill_bytes(&mut rnd);
    let tmp_link = inner.cfg.target.join(format!(
        ".latest.tmp.{}.{}",
        std::process::id(),
        hex::encode(rnd)
    ));
    let _ = fs::remove_file(&tmp_link);
    std::os::unix::fs::symlink(&rel_target, &tmp_link)
        .with_context(|| format!("symlink {} -> {}", tmp_link.display(), rel_target.display()))?;
    fs::rename(&tmp_link, &inner.latest_link).with_context(|| {
        format!(
            "atomically replace {} -> {}",
            inner.latest_link.display(),
            rel_target.display()
        )
    })?;
    if let Ok(dir) = File::open(&inner.cfg.target) {
        let _ = dir.sync_all();
    }

    inner
        .owned
        .write()
        .unwrap()
        .insert(summary.snapshot_id.clone(), summary.clone());

    let mut latest = inner.local_latest.write().unwrap();
    let should_advance = latest
        .as_ref()
        .is_none_or(|cur| summary.created_at_ms >= cur.created_at_ms);
    if should_advance {
        *latest = Some(summary);
    }
    Ok(())
}

fn record_aborted_expired(inner: &SubscriberInner, snapshot_id: &str) {
    if let Ok(mut ws) = inner.web_state.write() {
        ws.active_op = None;
        ws.stats.snapshots_aborted_expired = ws.stats.snapshots_aborted_expired.saturating_add(1);
        inner.web_runtime.set_snapshot_state(ws.clone());
    }
    inner.web_runtime.push_event(
        "snapshot_expired",
        Some(snapshot_id),
        Some(&inner.cfg.address),
        "remote snapshot expired mid-transfer; aborted staging and re-selecting",
    );
}

fn run_subscriber_gc_inner(inner: &SubscriberInner, now_ms: i64) -> Result<Vec<String>> {
    let summaries: Vec<SnapshotSummary> = inner.owned.read().unwrap().values().cloned().collect();
    let mut protected = HashSet::new();
    if let Some(latest) = inner.local_latest.read().unwrap().as_ref() {
        protected.insert(latest.snapshot_id.clone());
    }
    let min_retain = inner.cfg.min_retain.max(DEFAULT_MIN_RETAIN);
    let to_expire = select_expired_for_gc(
        &summaries,
        now_ms,
        min_retain,
        &protected,
        &HashSet::new(),
        0,
    );
    if to_expire.is_empty() {
        return Ok(Vec::new());
    }

    let mut destroyed = Vec::new();
    for id in to_expire {
        let snap_path = inner.snapshots_dir.join(&id);
        if let Err(err) = inner.backend.destroy_snapshot(&snap_path) {
            eprintln!(
                "[rustsync-snap] subscriber GC destroy {} failed: {err:#}",
                snap_path.display()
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
        if let Ok(mut store) = inner.store.lock() {
            let _ = store.gc_deltas_and_blobs("sealed");
        }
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
        let step = (deadline - now).min(Duration::from_millis(50));
        thread::sleep(step);
    }
    false
}

/// Helper to create a default `PublisherConfig` with random peer ID.
pub fn default_peer_id() -> [u8; 20] {
    random_peer_id()
}
