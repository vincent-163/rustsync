//! Snapshot Folder Mode Publisher (`publish-snapshots`) and Subscriber
//! (`subscribe-snapshots`) engines with CoW delta sync, TLS-PSK transport,
//! Poisson/heavy-tailed GC, and WebUI runtime state reporting.

use crate::bcachefs::{
    self, COMMIT_TMPFILE_FLAG_REINHERIT_OPTS, COMMIT_TMPFILE_FLAG_REPLACE,
    COMMIT_TMPFILE_FLAG_SYNC_DATA,
};
use crate::secret::ShareKey;
use crate::selective::SyncSelection;
use crate::snapshot_fs::{detect_snapshot_backend, SnapshotFsBackend, SnapshotFsBackendChoice};
use crate::snapshot_manifest::{
    build_snapshot_manifest, stream_sha256_file, validate_piece_size, ManifestBuildStats,
    SnapshotFileEntry, SnapshotManifest, SnapshotManifestDelta, SnapshotStore,
    DEFAULT_SNAPSHOT_PIECE_SIZE,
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
    // Howard Hinnant civil_from_days algorithm (exact UTC calendar date).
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
        // Fallback when `root` itself is the filesystem mount point:
        Ok(canon.join(".rustsync-snapshots"))
    }
}

struct PublishedEntry {
    summary: SnapshotSummary,
    path: PathBuf,
}

struct PublisherInner {
    cfg: PublisherConfig,
    snapshot_dir: PathBuf,
    backend: Arc<dyn SnapshotFsBackend>,
    store: Mutex<SnapshotStore>,
    published: RwLock<HashMap<String, PublishedEntry>>,
    latest_manifest: RwLock<Option<SnapshotManifest>>,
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
        if let Ok(mut leases) = self.inner.leases.lock() {
            if let Some(cnt) = leases.get_mut(&self.snapshot_id) {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    leases.remove(&self.snapshot_id);
                }
            }
        }
    }
}

impl PublisherInner {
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

pub struct SnapshotPublisher {
    inner: Arc<PublisherInner>,
    listener: TcpListener,
    local_addr: SocketAddr,
    webui_addr: Option<SocketAddr>,
}

impl SnapshotPublisher {
    pub fn start(cfg: PublisherConfig) -> Result<Self> {
        let backend = detect_snapshot_backend(cfg.fs_backend_choice, &cfg.root)?;
        Self::start_with_backend(cfg, backend)
    }

    /// Construct publisher with an explicit backend (used by tests to inject
    /// `MockSnapshotFsBackend` without weakening production `auto` validation).
    #[doc(hidden)]
    pub fn start_with_backend(
        mut cfg: PublisherConfig,
        backend: Arc<dyn SnapshotFsBackend>,
    ) -> Result<Self> {
        cfg.schedule.validate()?;
        cfg.piece_size = validate_piece_size(cfg.piece_size)?;
        backend.validate_publisher_root(&cfg.root)?;

        // Always exclude `.rustsync-snapshots` from indexed content.
        let snapshot_dir = cfg.resolve_snapshot_dir()?;
        fs::create_dir_all(&snapshot_dir)
            .with_context(|| format!("create snapshot dir {}", snapshot_dir.display()))?;
        let db_path = snapshot_dir.join(".rustsync-snapshots.db");
        let store = SnapshotStore::open(&db_path)?;

        // Clean up any leftover partial `building` snapshots from prior crash.
        for (id, stale_path) in store.take_building_records()? {
            let p = PathBuf::from(&stale_path);
            let _ = backend.destroy_snapshot(&p);
            eprintln!("[rustsync-snap] cleaned leftover building snapshot {id}");
        }

        // Recover previously published snapshots still present on disk.
        let mut published_map = HashMap::new();
        let mut latest_manifest: Option<SnapshotManifest> = None;
        for rec in store.list_by_status("published")? {
            let p = PathBuf::from(&rec.local_path);
            if p.exists() {
                if latest_manifest.is_none() {
                    latest_manifest = store.load_manifest(&rec.summary.snapshot_id)?;
                }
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

        let listener = TcpListener::bind(&cfg.listen)
            .with_context(|| format!("bind snapshot publisher on {}", cfg.listen))?;
        let local_addr = listener.local_addr()?;

        let caps = if backend.is_bcachefs() {
            bcachefs::detect_fs_capabilities(&cfg.root)
        } else {
            bcachefs::FsCapabilities::default()
        };
        let node_cfg = WebNodeConfig {
            root: cfg.root.to_string_lossy().into_owned(),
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
            cfg.root.clone(),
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
        if let Some(listen_addr) = &cfg.web_listen {
            let server = SyncWebUiServer::bind(
                listen_addr,
                Arc::clone(&web_runtime),
                cfg.web_token.clone(),
            )?;
            webui_addr = Some(server.local_addr()?);
            server.spawn();
        }

        let init_ws = SnapshotWebState {
            role: "publisher".to_owned(),
            fs_backend: backend.name().to_owned(),
            root: cfg.root.to_string_lossy().into_owned(),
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
            snapshot_dir,
            backend,
            store: Mutex::new(store),
            published: RwLock::new(published_map),
            latest_manifest: RwLock::new(latest_manifest),
            leases: Mutex::new(HashMap::new()),
            generation: AtomicU64::new(1),
            stop: Arc::new(AtomicBool::new(false)),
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
    pub fn publish_once(&self, ttl_override_secs: Option<f64>) -> Result<(SnapshotSummary, ManifestBuildStats)> {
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
            "[rustsync-snap] publisher listening on {} (backend={}, root={}, dir={}, interval={}s, exp_factor={:.6})",
            self.local_addr,
            self.inner.backend.name(),
            self.inner.cfg.root.display(),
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

    pub fn publish_once(&self, ttl_override_secs: Option<f64>) -> Result<(SnapshotSummary, ManifestBuildStats)> {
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

fn run_publisher_loops(inner: Arc<PublisherInner>, listener: TcpListener) -> Result<()> {
    // 1. Optional immediate initial publish.
    if inner.cfg.schedule.publish_immediately {
        match publish_snapshot_inner(&inner, None) {
            Ok((snap, stats)) => {
                eprintln!(
                    "[rustsync-snap] initial snapshot {} published (files={}, bytes={}, ttl={:.1}s, subvol_diff={})",
                    snap.snapshot_id,
                    snap.file_count,
                    snap.total_bytes,
                    snap.ttl_secs,
                    stats.used_bcachefs_subvol_diff
                );
            }
            Err(err) => {
                eprintln!("[rustsync-snap] initial publish failed: {err:#}");
            }
        }
    }

    // 2. Poisson publish thread.
    let pub_inner = Arc::clone(&inner);
    let pub_thread = thread::spawn(move || {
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
                        "[rustsync-snap] published {} (files={}, bytes={}, ttl={:.1}s, subvol_diff={}, extent_diff_files={})",
                        snap.snapshot_id,
                        snap.file_count,
                        snap.total_bytes,
                        snap.ttl_secs,
                        stats.used_bcachefs_subvol_diff,
                        stats.extent_diff_files
                    );
                }
                Err(err) => {
                    eprintln!("[rustsync-snap] publish error: {err:#}");
                    pub_inner
                        .web_runtime
                        .push_event("error", None, None, format!("publish snapshot failed: {err}"));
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

    // 4. TLS-PSK accept loop.
    let _ = listener.set_nonblocking(true);
    let mut client_threads = Vec::new();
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

    // Record `building` in SQLite so crashes leave no orphaned RO snapshots.
    {
        let store = inner.store.lock().unwrap();
        store.record_building(
            &snapshot_id,
            created_at_ms,
            expires_at_ms,
            ttl_secs,
            inner.cfg.piece_size,
            subvol_id,
            &snap_path,
        )?;
    }

    // Step 3: Build deterministic manifest reading ONLY `snap_path` (never live `root`).
    let prev_manifest = inner.latest_manifest.read().unwrap().clone();
    let selection = inner
        .cfg
        .selection
        .clone()
        .with_excluded_prefix(".rustsync-snapshots");

    let build_res = build_snapshot_manifest(
        &snap_path,
        snapshot_id.clone(),
        created_at_ms,
        expires_at_ms,
        ttl_secs,
        inner.cfg.piece_size,
        subvol_id,
        prev_manifest.as_ref(),
        &selection,
        inner.cfg.ignore_perms,
        inner.backend.as_ref(),
    );

    let (manifest, stats) = match build_res {
        Ok(res) => res,
        Err(err) => {
            let _ = inner.backend.destroy_snapshot(&snap_path);
            let _ = inner.store.lock().unwrap().delete_snapshot_record(&snapshot_id);
            inner.web_runtime.set_phase("idle");
            if let Ok(mut ws) = inner.web_state.write() {
                ws.active_op = None;
                inner.web_runtime.set_snapshot_state(ws.clone());
            }
            return Err(err);
        }
    };

    // Step 4: Persist manifest to SQLite WAL & atomically switch to `Published`.
    {
        let store = inner.store.lock().unwrap();
        store.commit_snapshot("published", &manifest, &snap_path)?;
    }

    let summary = manifest.summary();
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
    *inner.latest_manifest.write().unwrap() = Some(manifest);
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
    inner.web_runtime.set_phase("idle");
    inner.web_runtime.push_event(
        "snapshot_publish",
        Some(&snapshot_id),
        None,
        format!(
            "files={}, bytes={}, ttl={:.1}s, subvol_diff={}",
            summary.file_count, summary.total_bytes, summary.ttl_secs, stats.used_bcachefs_subvol_diff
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
        // Ensure no in-flight pread is actively touching this snapshot right now.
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
                // Re-insert so a later sweep retries cleanly.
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
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));
    let mut tls = accept_psk(stream, &inner.cfg.key)
        .with_context(|| format!("TLS-PSK handshake failed from {peer_addr}"))?;

    // Expect Hello.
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

    // Short read timeout at idle boundary so we can push SnapshotListUpdate promptly.
    let _ = tls
        .get_ref()
        .set_read_timeout(Some(Duration::from_millis(200)));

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
                continue;
            };

            match frame {
                SnapshotFrame::Control(SnapshotControlMsg::ListSnapshots) => {
                    last_sent_gen = inner.generation.load(Ordering::SeqCst);
                    write_frame(
                        &mut tls,
                        &SnapshotFrame::Control(SnapshotControlMsg::SnapshotList {
                            server_now_ms: now_unix_ms(),
                            snapshots: inner.current_summaries(),
                        }),
                    )?;
                }
                SnapshotFrame::Control(SnapshotControlMsg::Ping { seq }) => {
                    inner.web_runtime.peer_heartbeat(&peer_key);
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
                    serve_get_manifest(&inner, &mut tls, &snapshot_id, base_snapshot_id.as_deref())?;
                }
                SnapshotFrame::Control(SnapshotControlMsg::GetPieces { snapshot_id, reqs }) => {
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

    let (is_delta, zstd_data) = {
        let store = inner.store.lock().unwrap();
        let Some(target_zstd) = store.load_manifest_zstd(snapshot_id)? else {
            write_frame(
                tls,
                &SnapshotFrame::Control(SnapshotControlMsg::Error {
                    code: SnapshotErrorCode::SnapshotExpired,
                    message: format!("manifest for '{snapshot_id}' not found"),
                }),
            )?;
            return Ok(());
        };
        if let Some(base_id) = base_snapshot_id {
            if let Ok(Some(base_manifest)) = store.load_manifest(base_id) {
                let target_manifest = SnapshotManifest::from_zstd_bytes(&target_zstd)?;
                if let Ok(delta) = SnapshotManifestDelta::compute(&base_manifest, &target_manifest) {
                    let delta_zstd = delta.to_zstd_bytes()?;
                    if delta_zstd.len() < target_zstd.len() {
                        (true, delta_zstd)
                    } else {
                        (false, target_zstd)
                    }
                } else {
                    (false, target_zstd)
                }
            } else {
                (false, target_zstd)
            }
        } else {
            (false, target_zstd)
        }
    };

    write_frame(
        tls,
        &SnapshotFrame::Manifest {
            snapshot_id: snapshot_id.to_owned(),
            is_delta,
            zstd_data,
        },
    )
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
            let full = snap_path.join(&req.path);
            let file = match File::open(&full) {
                Ok(f) => f,
                Err(_) => {
                    write_frame(
                        tls,
                        &SnapshotFrame::Control(SnapshotControlMsg::Error {
                            code: SnapshotErrorCode::NotFound,
                            message: format!("file '{}' missing in snapshot '{}'", req.path, snapshot_id),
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
        let mut local: Vec<SnapshotSummary> = self
            .owned
            .read()
            .unwrap()
            .values()
            .cloned()
            .collect();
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

    #[doc(hidden)]
    pub fn new_with_backend(
        cfg: SubscriberConfig,
        backend: Arc<dyn SnapshotFsBackend>,
    ) -> Result<Self> {
        backend.validate_subscriber_root(&cfg.target)?;
        fs::create_dir_all(&cfg.target)
            .with_context(|| format!("create subscriber target {}", cfg.target.display()))?;
        let snapshots_dir = cfg.target.join("snapshots");
        fs::create_dir_all(&snapshots_dir)
            .with_context(|| format!("create {}", snapshots_dir.display()))?;
        let staging_path = cfg.target.join("staging");
        let latest_link = cfg.target.join("latest");

        // Destroy any leftover staging subvolume from a previous interrupted run.
        if staging_path.exists() {
            let _ = backend.destroy_snapshot(&staging_path);
        }

        let db_path = cfg.target.join(".rustsync-snapshots.db");
        let store = SnapshotStore::open(&db_path)?;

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
        // Prefer persisted `local_latest_id` if still present on disk.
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
        if let Some(listen_addr) = &cfg.web_listen {
            let server = SyncWebUiServer::bind(
                listen_addr,
                Arc::clone(&web_runtime),
                cfg.web_token.clone(),
            )?;
            webui_addr = Some(server.local_addr()?);
            server.spawn();
        }

        let init_ws = SnapshotWebState {
            role: "subscriber".to_owned(),
            fs_backend: backend.name().to_owned(),
            root: cfg.target.to_string_lossy().into_owned(),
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
            stop: Arc::new(AtomicBool::new(false)),
            web_runtime,
            web_state: RwLock::new(init_ws),
        });
        inner.sync_web_state(None);

        Ok(Self { inner, webui_addr })
    }

    pub fn webui_addr(&self) -> Option<SocketAddr> {
        self.webui_addr
    }

    pub fn stop_handle(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.inner.stop)
    }

    pub fn local_snapshots(&self) -> Vec<SnapshotSummary> {
        let mut v: Vec<SnapshotSummary> = self.inner.owned.read().unwrap().values().cloned().collect();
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
    /// Useful for deterministic integration & QEMU testing!
    pub fn sync_until_caught_up(&self) -> Result<Vec<String>> {
        let mut tls = connect_and_handshake(&self.inner)?;
        let (mut server_now_ms, mut remote_snaps) = request_snapshot_list(&mut tls)?;
        self.inner.sync_web_state(Some(&remote_snaps));
        let mut committed = Vec::new();
        let mut skip_ids = HashSet::new();

        loop {
            let owned_ids: HashSet<String> = self.inner.owned.read().unwrap().keys().cloned().collect();
            let local_latest_created = self
                .inner
                .local_latest
                .read()
                .unwrap()
                .as_ref()
                .map_or(0, |s| s.created_at_ms);

            let Some(target) = pick_next_snapshot(
                self.inner.cfg.pick_policy,
                &remote_snaps,
                &owned_ids,
                local_latest_created,
                server_now_ms,
                &skip_ids,
            ) else {
                break;
            };

            match download_and_commit_snapshot(&self.inner, &mut tls, &target, &mut remote_snaps, &mut server_now_ms)? {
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
            "[rustsync-snap] subscriber targeting {} -> {} (backend={}, policy={})",
            self.inner.cfg.target.display(),
            self.inner.cfg.address,
            self.inner.backend.name(),
            self.inner.cfg.pick_policy.as_str(),
        );
        let mut backoff_ms = 500_u64;
        while !self.inner.stop.load(Ordering::Relaxed) {
            self.inner.web_runtime.set_phase("connecting");
            match run_subscriber_session(&self.inner) {
                Ok(()) => {
                    backoff_ms = 500;
                }
                Err(err) => {
                    eprintln!("[rustsync-snap] session error ({}): {err:#}", self.inner.cfg.address);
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

fn connect_and_handshake(inner: &SubscriberInner) -> Result<SslStream<TcpStream>> {
    let stream = TcpStream::connect(&inner.cfg.address)
        .with_context(|| format!("connect to snapshot publisher {}", inner.cfg.address))?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));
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

fn request_snapshot_list(
    tls: &mut SslStream<TcpStream>,
) -> Result<(i64, Vec<SnapshotSummary>)> {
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
            SnapshotFrame::Control(SnapshotControlMsg::SnapshotListUpdate { .. }) => {
                // Ignore superseded push while waiting for fresh ListSnapshots reply.
            }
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
        // Periodic local GC.
        if last_gc.elapsed() >= Duration::from_secs(5) {
            let _ = run_subscriber_gc_inner(inner, now_unix_ms());
            last_gc = Instant::now();
        }

        // Check if there is an eligible snapshot to download.
        let owned_ids: HashSet<String> = inner.owned.read().unwrap().keys().cloned().collect();
        let local_latest_created = inner
            .local_latest
            .read()
            .unwrap()
            .as_ref()
            .map_or(0, |s| s.created_at_ms);

        if let Some(target) = pick_next_snapshot(
            inner.cfg.pick_policy,
            &remote_snaps,
            &owned_ids,
            local_latest_created,
            server_now_ms,
            &skip_ids,
        ) {
            let _ = tls
                .get_ref()
                .set_read_timeout(Some(Duration::from_secs(60)));
            match download_and_commit_snapshot(
                inner,
                &mut tls,
                &target,
                &mut remote_snaps,
                &mut server_now_ms,
            )? {
                DownloadOutcome::Committed => {
                    skip_ids.clear();
                    // Refresh snapshot list so server_now_ms and newly published snapshots are current.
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
                &SnapshotFrame::Control(SnapshotControlMsg::Ping { seq: ping_seq }),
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
    let base_manifest = match &base_summary {
        Some(bs) => inner.store.lock().unwrap().load_manifest(&bs.snapshot_id)?,
        None => None,
    };

    // 1. Fetch manifest (preferring zstd delta from `local_latest`).
    write_frame(
        tls,
        &SnapshotFrame::Control(SnapshotControlMsg::GetManifest {
            snapshot_id: target.snapshot_id.clone(),
            base_snapshot_id: base_manifest.as_ref().map(|m| m.snapshot_id.clone()),
        }),
    )?;

    let target_manifest = match read_response_handling_push(tls, remote_snaps, server_now_ms)? {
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
        SnapshotFrame::Manifest {
            snapshot_id,
            is_delta,
            zstd_data,
        } => {
            if snapshot_id != target.snapshot_id {
                bail!("manifest snapshot_id mismatch: expected {}, got {snapshot_id}", target.snapshot_id);
            }
            if is_delta {
                let delta = SnapshotManifestDelta::from_zstd_bytes(&zstd_data)?;
                let base = base_manifest.as_ref().context("received delta without local base manifest")?;
                delta.apply_to(base, inner.cfg.ignore_perms)?
            } else {
                SnapshotManifest::from_zstd_bytes(&zstd_data)?
            }
        }
        other => bail!("unexpected manifest response: {other:?}"),
    };

    let final_snap_path = inner.snapshots_dir.join(&target_manifest.snapshot_id);
    if final_snap_path.exists() {
        let _ = inner.backend.destroy_snapshot(&final_snap_path);
    }

    // 2. Zero-transfer fast path when `root_hash` is identical to `local_latest`!
    if let (Some(base_s), Some(base_m)) = (&base_summary, &base_manifest) {
        if base_m.root_hash == target_manifest.root_hash {
            let base_path = inner.snapshots_dir.join(&base_s.snapshot_id);
            if base_path.exists() {
                let subvol_id = inner
                    .backend
                    .create_ro_snapshot(&base_path, &final_snap_path)?;
                let mut sealed_manifest = target_manifest.clone();
                sealed_manifest.subvol_id = subvol_id;
                commit_local_snapshot_metadata(inner, &sealed_manifest, &final_snap_path)?;
                if let Ok(mut ws) = inner.web_state.write() {
                    ws.active_op = None;
                    ws.stats.snapshots_received = ws.stats.snapshots_received.saturating_add(1);
                    ws.stats.snapshots_zero_transfer_skips =
                        ws.stats.snapshots_zero_transfer_skips.saturating_add(1);
                    ws.stats.bytes_cloned_cow = ws
                        .stats
                        .bytes_cloned_cow
                        .saturating_add(sealed_manifest.total_bytes);
                    ws.stats.recompute_ratio();
                }
                inner.web_runtime.push_event(
                    "snapshot_sync",
                    Some(&sealed_manifest.snapshot_id),
                    Some(&inner.cfg.address),
                    format!(
                        "zero-transfer identical root_hash (saved {} B via O(1) CoW snapshot)",
                        sealed_manifest.total_bytes
                    ),
                );
                return Ok(DownloadOutcome::Committed);
            }
        }
    }

    // 3. Prepare private RW CoW `staging` subvolume.
    if inner.staging_path.exists() {
        inner.backend.destroy_snapshot(&inner.staging_path)?;
    }
    let base_snap_path = match &base_summary {
        Some(bs) => {
            let p = inner.snapshots_dir.join(&bs.snapshot_id);
            if p.exists() {
                inner.backend.create_rw_snapshot(&p, &inner.staging_path)?;
                Some(p)
            } else {
                inner.backend.create_empty_subvolume(&inner.staging_path)?;
                None
            }
        }
        None => {
            inner.backend.create_empty_subvolume(&inner.staging_path)?;
            None
        }
    };

    // Execute delta materialization into `staging`; always destroy `staging` on any abort/error.
    let materialize_res = materialize_into_staging(
        inner,
        tls,
        &target_manifest,
        base_manifest.as_ref(),
        base_snap_path.as_deref(),
        started_at_ms,
        remote_snaps,
        server_now_ms,
    );

    let (downloaded_bytes, cloned_bytes, downloaded_pieces, cloned_pieces) = match materialize_res {
        Ok(Some(metrics)) => metrics,
        Ok(None) => {
            // Remote snapshot expired mid-download: clean up staging without touching snapshots/ or latest!
            let _ = inner.backend.destroy_snapshot(&inner.staging_path);
            record_aborted_expired(inner, &target_manifest.snapshot_id);
            return Ok(DownloadOutcome::ExpiredRemote);
        }
        Err(err) => {
            let _ = inner.backend.destroy_snapshot(&inner.staging_path);
            if let Ok(mut ws) = inner.web_state.write() {
                ws.active_op = None;
                inner.web_runtime.set_snapshot_state(ws.clone());
            }
            return Err(err);
        }
    };

    // 4. Atomically seal `staging` as read-only snapshot `<target>/snapshots/<snap_id>`, then destroy `staging`.
    let subvol_id = inner
        .backend
        .create_ro_snapshot(&inner.staging_path, &final_snap_path)?;
    let _ = inner.backend.destroy_snapshot(&inner.staging_path);

    let mut sealed_manifest = target_manifest;
    sealed_manifest.subvol_id = subvol_id;
    commit_local_snapshot_metadata(inner, &sealed_manifest, &final_snap_path)?;

    if let Ok(mut ws) = inner.web_state.write() {
        ws.active_op = None;
        ws.stats.snapshots_received = ws.stats.snapshots_received.saturating_add(1);
        ws.stats.bytes_downloaded = ws.stats.bytes_downloaded.saturating_add(downloaded_bytes);
        ws.stats.bytes_cloned_cow = ws.stats.bytes_cloned_cow.saturating_add(cloned_bytes);
        ws.stats.pieces_downloaded = ws.stats.pieces_downloaded.saturating_add(downloaded_pieces);
        ws.stats.pieces_cloned_cow = ws.stats.pieces_cloned_cow.saturating_add(cloned_pieces);
        ws.stats.recompute_ratio();
    }
    inner.web_runtime.push_event(
        "snapshot_sync",
        Some(&sealed_manifest.snapshot_id),
        Some(&inner.cfg.address),
        format!(
            "sealed RO snapshot (downloaded={} B, cow_cloned={} B, files={})",
            downloaded_bytes, cloned_bytes, sealed_manifest.file_count
        ),
    );
    Ok(DownloadOutcome::Committed)
}

#[allow(clippy::too_many_arguments)]
fn materialize_into_staging(
    inner: &SubscriberInner,
    tls: &mut SslStream<TcpStream>,
    target: &SnapshotManifest,
    base: Option<&SnapshotManifest>,
    base_snap_path: Option<&Path>,
    started_at_ms: i64,
    remote_snaps: &mut Vec<SnapshotSummary>,
    server_now_ms: &mut i64,
) -> Result<Option<(u64, u64, u64, u64)>> {
    let base_files: HashMap<&str, &SnapshotFileEntry> = base
        .map(|b| b.files.iter().map(|f| (f.path.as_str(), f)).collect())
        .unwrap_or_default();
    let target_files: HashSet<&str> = target.files.iter().map(|f| f.path.as_str()).collect();
    let target_dirs: HashSet<&str> = target.dirs.iter().map(|d| d.path.as_str()).collect();

    // 1. Remove deleted files from `staging`.
    if let Some(b) = base {
        for bf in &b.files {
            if !target_files.contains(bf.path.as_str()) {
                let p = inner.staging_path.join(&bf.path);
                let _ = fs::remove_file(&p);
            }
        }
        // Remove deleted directories deepest-first.
        let mut del_dirs: Vec<&str> = b
            .dirs
            .iter()
            .filter(|d| !target_dirs.contains(d.path.as_str()))
            .map(|d| d.path.as_str())
            .collect();
        del_dirs.sort_by_key(|p| std::cmp::Reverse(p.len()));
        for d in del_dirs {
            let p = inner.staging_path.join(d);
            let _ = fs::remove_dir_all(&p);
        }
    }

    // 2. Ensure all target directories exist.
    for d in &target.dirs {
        let p = inner.staging_path.join(&d.path);
        fs::create_dir_all(&p).with_context(|| format!("mkdir staging {}", p.display()))?;
    }

    let mut total_downloaded_bytes = 0_u64;
    let mut total_cloned_bytes = 0_u64;
    let mut total_downloaded_pieces = 0_u64;
    let mut total_cloned_pieces = 0_u64;

    let mut changed_files: Vec<&SnapshotFileEntry> = Vec::new();
    for f in &target.files {
        let identical_in_base = base_files.get(f.path.as_str()).is_some_and(|bf| {
            bf.size == f.size
                && bf.sha256 == f.sha256
                && bf.piece_hashes == f.piece_hashes
                && (inner.cfg.ignore_perms || bf.mode == f.mode)
        });
        if identical_in_base && base_snap_path.is_some() {
            // Already inherited via O(1) CoW `create_rw_snapshot`!
            total_cloned_bytes = total_cloned_bytes.saturating_add(f.size);
            total_cloned_pieces = total_cloned_pieces.saturating_add(f.piece_hashes.len() as u64);
            // Update mtime if changed while content remained identical.
            if base_files
                .get(f.path.as_str())
                .is_some_and(|bf| bf.mtime_ns != f.mtime_ns)
            {
                let p = inner.staging_path.join(&f.path);
                let ft = filetime::FileTime::from_unix_time(
                    f.mtime_ns.div_euclid(1_000_000_000),
                    f.mtime_ns.rem_euclid(1_000_000_000) as u32,
                );
                let _ = filetime::set_file_mtime(&p, ft);
            }
            continue;
        }
        changed_files.push(f);
    }

    let total_delta_pieces: u64 = changed_files
        .iter()
        .map(|f| f.piece_hashes.len() as u64)
        .sum();
    let total_delta_bytes: u64 = changed_files.iter().map(|f| f.size).sum();

    if let Ok(mut ws) = inner.web_state.write() {
        ws.active_op = Some(SnapshotActiveOp {
            kind: "downloading".to_owned(),
            snapshot_id: target.snapshot_id.clone(),
            progress_bytes: 0,
            total_bytes: total_delta_bytes,
            completed_pieces: 0,
            total_pieces: total_delta_pieces,
            started_at_ms,
        });
        inner.web_runtime.set_snapshot_state(ws.clone());
    }

    let piece_size = u64::from(target.piece_size);
    let is_bcachefs = inner.backend.is_bcachefs();

    // 3. Materialize each added or modified file into `staging`.
    for f in changed_files {
        let dest_path = inner.staging_path.join(&f.path);
        let parent = dest_path
            .parent()
            .context("staging target file has no parent")?;
        fs::create_dir_all(parent)?;

        // Open O_TMPFILE directly in `parent` (same subvolume as `staging`!),
        // falling back to a unique hidden sibling temp file if O_TMPFILE unavailable.
        let (tmp_file, fallback_tmp_path) = create_subvol_local_temp(parent, f.size)?;

        // Determine which pieces can be zero-copy cloned via FICLONERANGE from `base_snap_path`.
        let mut cloned_piece_flags = vec![false; f.piece_hashes.len()];
        if let (Some(base_dir), Some(bf)) = (base_snap_path, base_files.get(f.path.as_str()).copied())
        {
            if base.is_some_and(|b| b.piece_size == target.piece_size)
                && !bf.piece_hashes.is_empty()
                && !f.piece_hashes.is_empty()
            {
                let base_file_path = base_dir.join(&f.path);
                if let Ok(src_file) = File::open(&base_file_path) {
                    let src_len = src_file.metadata().map(|m| m.len()).unwrap_or(0);
                    let full_pieces = (f.size / piece_size) as usize;
                    let limit = full_pieces
                        .min(bf.piece_hashes.len())
                        .min(f.piece_hashes.len())
                        .min((src_len / piece_size) as usize);

                    let mut idx = 0_usize;
                    while idx < limit {
                        if bf.piece_hashes[idx] != f.piece_hashes[idx] {
                            idx += 1;
                            continue;
                        }
                        let run_start = idx;
                        while idx < limit && bf.piece_hashes[idx] == f.piece_hashes[idx] {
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
                                for flag in cloned_piece_flags.iter_mut().take(idx).skip(run_start) {
                                    *flag = true;
                                }
                                total_cloned_bytes = total_cloned_bytes.saturating_add(byte_len);
                                total_cloned_pieces =
                                    total_cloned_pieces.saturating_add((idx - run_start) as u64);
                            }
                            Err(_) => {
                                // Filesystem rejected FICLONERANGE for this run; download normally.
                                break;
                            }
                        }
                    }
                }
            }
        }

        // Batch-fetch all non-cloned pieces via `GetPieces`.
        let missing: Vec<u32> = cloned_piece_flags
            .iter()
            .enumerate()
            .filter_map(|(i, &cloned)| (!cloned).then_some(i as u32))
            .collect();

        let mut cursor = 0_usize;
        while cursor < missing.len() {
            let mut batch_reqs = Vec::new();
            let mut est_bytes = 0_usize;
            while cursor < missing.len()
                && batch_reqs.len() < MAX_PIECE_BATCH_COUNT
                && (est_bytes == 0 || est_bytes + (target.piece_size as usize) <= MAX_PIECE_BATCH_BYTES)
            {
                batch_reqs.push(PieceRequest {
                    path: f.path.clone(),
                    piece_index: missing[cursor],
                });
                est_bytes += target.piece_size as usize;
                cursor += 1;
            }

            write_frame(
                tls,
                &SnapshotFrame::Control(SnapshotControlMsg::GetPieces {
                    snapshot_id: target.snapshot_id.clone(),
                    reqs: batch_reqs.clone(),
                }),
            )?;

            let pieces_data = match read_response_handling_push(tls, remote_snaps, server_now_ms)? {
                SnapshotFrame::Control(SnapshotControlMsg::Error {
                    code: SnapshotErrorCode::SnapshotExpired,
                    message,
                }) => {
                    eprintln!(
                        "[rustsync-snap] target {} expired during piece download: {message}",
                        target.snapshot_id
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
                        target.snapshot_id,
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
                let expected_hash = f
                    .piece_hashes
                    .get(pd.piece_index as usize)
                    .context("received out-of-range piece index")?;
                let actual_hash = hex::encode(Sha1::digest(&pd.data));
                if &actual_hash != expected_hash {
                    if let Some(p) = fallback_tmp_path {
                        let _ = fs::remove_file(p);
                    }
                    bail!(
                        "SHA-1 mismatch on '{}'[piece {}]: expected {}, got {}",
                        f.path,
                        pd.piece_index,
                        expected_hash,
                        actual_hash
                    );
                }
                let offset = u64::from(pd.piece_index) * piece_size;
                tmp_file
                    .write_all_at(&pd.data, offset)
                    .with_context(|| format!("pwrite staging '{}'", f.path))?;
                let nbytes = pd.data.len() as u64;
                total_downloaded_bytes = total_downloaded_bytes.saturating_add(nbytes);
                total_downloaded_pieces = total_downloaded_pieces.saturating_add(1);
                inner.web_runtime.record_transfer_chunk(
                    "",
                    &inner.cfg.address,
                    false,
                    nbytes,
                    None,
                );
            }

            if let Ok(mut ws) = inner.web_state.write() {
                if let Some(op) = ws.active_op.as_mut() {
                    op.progress_bytes = total_downloaded_bytes;
                    op.completed_pieces = total_downloaded_pieces;
                }
                inner.web_runtime.set_snapshot_state(ws.clone());
            }
        }

        // Verify whole-file SHA-256 on the assembled file (catches any clone/assembly corruption!).
        let actual_sha256 = stream_sha256_file(&tmp_file, f.size)?;
        if actual_sha256 != f.sha256 {
            if let Some(p) = fallback_tmp_path {
                let _ = fs::remove_file(p);
            }
            bail!(
                "whole-file SHA-256 verification failed for '{}': expected {}, got {}",
                f.path,
                f.sha256,
                actual_sha256
            );
        }

        // Atomically commit tmp_file into `staging/<rel>` using BCHFS_IOC_COMMIT_TMPFILE when available.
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

    // 4. Apply directory modes & mtimes bottom-up so parent mtimes are preserved.
    let mut dirs_bottom_up = target.dirs.clone();
    dirs_bottom_up.sort_by_key(|d| std::cmp::Reverse(d.path.len()));
    for d in &dirs_bottom_up {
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

    // 5. Final whole-tree manifest root_hash check.
    let recomputed = SnapshotManifest::compute_root_hash(
        &target.dirs,
        &target.files,
        target.piece_size,
        inner.cfg.ignore_perms,
    );
    if recomputed != target.root_hash {
        let alt = SnapshotManifest::compute_root_hash(
            &target.dirs,
            &target.files,
            target.piece_size,
            !inner.cfg.ignore_perms,
        );
        if alt != target.root_hash {
            bail!(
                "whole-tree root_hash verification failed for {}",
                target.snapshot_id
            );
        }
    }

    Ok(Some((
        total_downloaded_bytes,
        total_cloned_bytes,
        total_downloaded_pieces,
        total_cloned_pieces,
    )))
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
    file.sync_all()?;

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
        // Fallback: linkat(/proc/self/fd/N -> tmp) + atomic rename -> target.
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

fn commit_local_snapshot_metadata(
    inner: &SubscriberInner,
    manifest: &SnapshotManifest,
    final_snap_path: &Path,
) -> Result<()> {
    let summary = manifest.summary();
    {
        let store = inner.store.lock().unwrap();
        store.commit_snapshot("sealed", manifest, final_snap_path)?;
        store.set_meta("local_latest_id", &summary.snapshot_id)?;
    }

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
