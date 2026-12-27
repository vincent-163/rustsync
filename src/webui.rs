//! Built-in WebUI HTTP server and shared thread-safe runtime state for
//! `rustsync` (`serve-upstream` / `connect-upstream`).
//!
//! Design goals for 3.5M+ file trees:
//! - Zero external CDN dependencies (SPA embedded via `include_str!`).
//! - Dedicated read-only WAL SQLite connections (`query_only=ON`,
//!   `busy_timeout=5000`) so WebUI requests never block scanning or syncing.
//! - O(1) directory recursive statistics via `tree_index` + `dir_stats` tables.
//! - Non-destructive selective sync persisted atomically to
//!   `.sync/webui-selection.json` with instant hot-reload into `SyncNode`.

use crate::bcachefs::{self, FsCapabilities};
use crate::daemon::{
    DaemonManager, DaemonSummaryJson, FolderConfig, FolderSummaryJson, FoldersListResponse,
};
use crate::operations::{generate_key, GenerateKeyRequest};
use crate::selective::{
    CheckTriState, SelectionExplanation, SelectionReason, SyncSelection, WebSelectionConfig,
    WebSelectionRule,
};
use crate::snapshot_node::SnapshotWebState;
use crate::sync_state::{self, open_readonly_connection};
use crate::versioning::{self, VersioningConfig};
use anyhow::{bail, Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tiny_http::{Header, Method, Request, Response, Server as HttpServer, StatusCode};

const MAX_WEB_REQUEST_BODY: u64 = 2 * 1024 * 1024;
const MAX_EVENTS: usize = 200;
const MAX_DISK_MERGE_ENTRIES: usize = 50_000;
const MAX_REMOTE_ONLY_TRACKED: usize = 50_000;
const DEFAULT_PAGE_LIMIT: usize = 100;
const MAX_PAGE_LIMIT: usize = 500;
const AUTH_COOKIE_NAME: &str = "rustsync_token";
/// 10 years persistence for browser Cookie after first URL auth-key visit.
const AUTH_COOKIE_MAX_AGE_SECS: u64 = 315_360_000;
const EMBEDDED_INDEX_HTML: &str = include_str!("webui_assets/index.html");

#[derive(Clone, Debug, Serialize)]
pub struct WebNodeConfig {
    pub root: String,
    pub device_name: String,
    pub peer_id: String,
    pub share_id: String,
    pub key_type: String,
    pub key_masked: String,
    pub read_only: bool,
    pub role: String,
    pub endpoint: String,
    pub ignore_perms: bool,
    pub keep_alive: bool,
    pub initial_conflict_policy: String,
    pub rescan_interval_secs: u64,
    pub watch_mode_requested: String,
    pub capabilities: CapabilitiesJson,
    pub versioning: VersioningSummaryJson,
    pub ignore_file: Option<String>,
    pub started_at: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct CapabilitiesJson {
    pub is_bcachefs: bool,
    pub journal_changes: bool,
    pub subvol_diff: bool,
    pub extent_diff: bool,
    pub commit_tmpfile: bool,
    pub change_cookie: bool,
    pub reflink: bool,
}

impl From<FsCapabilities> for CapabilitiesJson {
    fn from(c: FsCapabilities) -> Self {
        Self {
            is_bcachefs: c.is_bcachefs,
            journal_changes: c.supports_journal_changes,
            subvol_diff: c.supports_subvol_diff,
            extent_diff: c.supports_extent_diff,
            commit_tmpfile: c.supports_commit_tmpfile,
            change_cookie: c.supports_change_cookie,
            reflink: c.supports_reflink,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct VersioningSummaryJson {
    pub enabled: bool,
    pub mode: String,
    pub archive_dir: String,
    pub max_age_secs: u64,
    pub cleanup_interval_secs: u64,
}

impl From<&VersioningConfig> for VersioningSummaryJson {
    fn from(v: &VersioningConfig) -> Self {
        Self {
            enabled: v.is_enabled(),
            mode: if v.is_enabled() {
                "staggered".to_owned()
            } else {
                "none".to_owned()
            },
            archive_dir: v.archive_dir.to_string_lossy().into_owned(),
            max_age_secs: v.max_age_secs,
            cleanup_interval_secs: v.cleanup_interval_secs,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct WatchRuntimeInfo {
    pub active_mode: String,
    pub inotify_watches: usize,
    pub fanotify_mark: bool,
    pub anchor_snapshot: bool,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct ScanProgressSnapshot {
    pub active: bool,
    pub started_at: i64,
    pub elapsed_secs: f64,
    pub total_entries: usize,
    pub processed_entries: usize,
    pub cached_hits: usize,
    pub rehashed_files: usize,
    pub dir_count: usize,
    pub skipped_symlinks: usize,
    pub skipped_special: usize,
    pub hashed_bytes: u64,
    pub current_file: String,
    pub rate_mib_s: f64,
    pub checkpoints: usize,
    pub eta_secs: Option<f64>,
    pub last_completed_at: Option<i64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct PeerStatusSnapshot {
    pub id: String,
    pub address: String,
    pub device_name: String,
    pub peer_id: String,
    pub protocol: String,
    pub state: String,
    pub connected_at: Option<i64>,
    pub disconnected_at: Option<i64>,
    pub reconnect_count: u64,
    pub last_heartbeat_at: Option<i64>,
    pub last_sync_at: Option<i64>,
    pub last_error: Option<String>,
    pub remote_root_hash: Option<String>,
    pub bytes_uploaded: u64,
    pub bytes_downloaded: u64,
    pub files_uploaded: u64,
    pub files_downloaded: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct TransferProgress {
    pub key: String,
    pub direction: String,
    pub peer_address: String,
    pub path: String,
    pub total_bytes: u64,
    pub transferred_bytes: u64,
    pub completed_pieces: usize,
    pub total_pieces: usize,
    pub started_at: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct SyncEvent {
    pub id: u64,
    pub timestamp: i64,
    pub kind: String,
    pub path: Option<String>,
    pub peer: Option<String>,
    pub detail: String,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct TransferTotalsJson {
    pub bytes_uploaded: u64,
    pub bytes_downloaded: u64,
    pub files_uploaded: u64,
    pub files_downloaded: u64,
    pub upload_rate_bps: u64,
    pub download_rate_bps: u64,
}

#[derive(Default)]
struct RateTracker {
    buckets: VecDeque<(i64, u64, u64)>,
}

impl RateTracker {
    fn record(&mut self, now: i64, up: u64, down: u64) {
        if let Some(back) = self.buckets.back_mut() {
            if back.0 == now {
                back.1 = back.1.saturating_add(up);
                back.2 = back.2.saturating_add(down);
                return;
            }
        }
        self.buckets.push_back((now, up, down));
        self.prune(now);
    }

    fn prune(&mut self, now: i64) {
        let cutoff = now.saturating_sub(10);
        while self.buckets.front().is_some_and(|b| b.0 < cutoff) {
            self.buckets.pop_front();
        }
    }

    fn rates(&mut self, now: i64) -> (u64, u64) {
        self.prune(now);
        let up: u64 = self.buckets.iter().map(|b| b.1).sum();
        let down: u64 = self.buckets.iter().map(|b| b.2).sum();
        let window = 10_u64;
        (up / window, down / window)
    }
}

/// Shared runtime state observed by the embedded WebUI HTTP server and updated
/// incrementally by `SyncNode` during scanning, watching, and peer syncing.
pub struct WebRuntimeState {
    root: PathBuf,
    ignore_file_path: Option<PathBuf>,
    versioning_cfg: VersioningConfig,
    config: RwLock<WebNodeConfig>,
    phase: RwLock<String>,
    watch: RwLock<WatchRuntimeInfo>,
    scan: RwLock<ScanProgressSnapshot>,
    scan_hashed_bytes: AtomicU64,
    last_sync_at: AtomicI64,
    local_root_hash: RwLock<String>,
    selection_generation: AtomicU64,
    selection: RwLock<SyncSelection>,
    web_selection: RwLock<WebSelectionConfig>,
    peers: RwLock<HashMap<String, PeerStatusSnapshot>>,
    active_transfers: RwLock<HashMap<String, TransferProgress>>,
    total_bytes_uploaded: AtomicU64,
    total_bytes_downloaded: AtomicU64,
    total_files_uploaded: AtomicU64,
    total_files_downloaded: AtomicU64,
    rate_tracker: Mutex<RateTracker>,
    event_seq: AtomicU64,
    events: RwLock<VecDeque<SyncEvent>>,
    remote_only_paths: RwLock<HashSet<String>>,
    snapshot_state: RwLock<Option<SnapshotWebState>>,
}

impl WebRuntimeState {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        root: PathBuf,
        config: WebNodeConfig,
        mut base_selection: SyncSelection,
        ignore_file_path: Option<PathBuf>,
        versioning_cfg: VersioningConfig,
    ) -> Result<Self> {
        let web_sel = WebSelectionConfig::load(&root).unwrap_or_default();
        if !web_sel.rules.is_empty() {
            base_selection = base_selection.with_web_rules(web_sel.rules.clone());
        }
        Ok(Self {
            root,
            ignore_file_path,
            versioning_cfg,
            config: RwLock::new(config),
            phase: RwLock::new("initializing".to_owned()),
            watch: RwLock::new(WatchRuntimeInfo {
                active_mode: "initializing".to_owned(),
                ..WatchRuntimeInfo::default()
            }),
            scan: RwLock::new(ScanProgressSnapshot::default()),
            scan_hashed_bytes: AtomicU64::new(0),
            last_sync_at: AtomicI64::new(0),
            local_root_hash: RwLock::new(String::new()),
            selection_generation: AtomicU64::new(1),
            selection: RwLock::new(base_selection),
            web_selection: RwLock::new(web_sel),
            peers: RwLock::new(HashMap::new()),
            active_transfers: RwLock::new(HashMap::new()),
            total_bytes_uploaded: AtomicU64::new(0),
            total_bytes_downloaded: AtomicU64::new(0),
            total_files_uploaded: AtomicU64::new(0),
            total_files_downloaded: AtomicU64::new(0),
            rate_tracker: Mutex::new(RateTracker::default()),
            event_seq: AtomicU64::new(1),
            events: RwLock::new(VecDeque::with_capacity(MAX_EVENTS)),
            remote_only_paths: RwLock::new(HashSet::new()),
            snapshot_state: RwLock::new(None),
        })
    }

    pub fn set_snapshot_state(&self, state: SnapshotWebState) {
        if let Ok(mut guard) = self.snapshot_state.write() {
            *guard = Some(state);
        }
    }

    pub fn snapshot_state(&self) -> Option<SnapshotWebState> {
        self.snapshot_state.read().ok().and_then(|g| g.clone())
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Directory used for live Files Explorer browsing in zero-DB snapshot mode:
    /// subscriber browses `<target>/latest` when present; publisher and normal
    /// sync browse `self.root`.
    pub fn browse_root(&self) -> PathBuf {
        if let Some(snap) = self.snapshot_state() {
            if snap.role == "subscriber" {
                let latest = self.root.join("latest");
                if latest.is_dir() {
                    return latest;
                }
            }
        }
        self.root.clone()
    }

    pub fn db_path(&self) -> PathBuf {
        self.root.join(".sync").join("rustsync-state.db")
    }

    pub fn set_role_and_endpoint(&self, role: &str, endpoint: &str) {
        if let Ok(mut cfg) = self.config.write() {
            cfg.role = role.to_owned();
            cfg.endpoint = endpoint.to_owned();
        }
    }

    pub fn set_rescan_interval_secs(&self, secs: u64) {
        if let Ok(mut cfg) = self.config.write() {
            cfg.rescan_interval_secs = secs;
        }
    }

    pub fn set_phase(&self, phase: &str) {
        if let Ok(mut guard) = self.phase.write() {
            if guard.as_str() != phase {
                *guard = phase.to_owned();
            }
        }
    }

    pub fn set_local_root_hash(&self, hash: [u8; 20]) {
        if let Ok(mut guard) = self.local_root_hash.write() {
            *guard = hex::encode(hash);
        }
    }

    pub fn set_watch_info(
        &self,
        mode: &str,
        inotify_watches: usize,
        fanotify_mark: bool,
        anchor_snapshot: bool,
    ) {
        if let Ok(mut guard) = self.watch.write() {
            guard.active_mode = mode.to_owned();
            guard.inotify_watches = inotify_watches;
            guard.fanotify_mark = fanotify_mark;
            guard.anchor_snapshot = anchor_snapshot;
        }
    }

    pub fn current_selection(&self) -> SyncSelection {
        self.selection.read().unwrap().clone()
    }

    pub fn selection_generation(&self) -> u64 {
        self.selection_generation.load(Ordering::Acquire)
    }

    pub fn web_selection_snapshot(&self) -> WebSelectionConfig {
        self.web_selection.read().unwrap().clone()
    }

    pub fn apply_web_selection_changes(
        &self,
        changes: &[WebSelectionRule],
    ) -> Result<WebSelectionConfig> {
        let mut cfg = self.web_selection.write().unwrap();
        let mut next = cfg.clone();
        next.apply_changes(changes)?;
        next.save_atomic(&self.root)?;
        *cfg = next.clone();
        drop(cfg);

        {
            let mut sel = self.selection.write().unwrap();
            sel.set_web_rules(next.rules.clone());
        }
        self.selection_generation.fetch_add(1, Ordering::Release);
        self.push_event(
            "selection",
            changes.first().map(|c| c.path.as_str()),
            None,
            format!(
                "updated selective sync ({} change(s), {} active rule(s))",
                changes.len(),
                next.rules.len()
            ),
        );
        Ok(next)
    }

    pub fn replace_web_selection(
        &self,
        rules: Vec<WebSelectionRule>,
    ) -> Result<WebSelectionConfig> {
        let mut next = WebSelectionConfig {
            version: 1,
            updated_at: now_unix(),
            rules,
        };
        next.normalize()?;
        next.save_atomic(&self.root)?;
        *self.web_selection.write().unwrap() = next.clone();
        {
            let mut sel = self.selection.write().unwrap();
            sel.set_web_rules(next.rules.clone());
        }
        self.selection_generation.fetch_add(1, Ordering::Release);
        self.push_event(
            "selection",
            None,
            None,
            format!("replaced selective sync rules ({} active rule(s))", next.rules.len()),
        );
        Ok(next)
    }

    pub fn stignore_path(&self) -> PathBuf {
        self.ignore_file_path
            .clone()
            .unwrap_or_else(|| self.root.join(".stignore"))
    }

    pub fn update_stignore(&self, content: &str) -> Result<(PathBuf, Option<PathBuf>, usize)> {
        if content.len() as u64 > MAX_WEB_REQUEST_BODY {
            bail!(".stignore content exceeds maximum allowed size");
        }
        if content.as_bytes().contains(&0) {
            bail!(".stignore content cannot contain NUL bytes");
        }
        let target = self.stignore_path();
        let mut backup_path = None;
        if target.exists() {
            let stamp = format_utc_timestamp(now_unix());
            let name = target
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(".stignore");
            let bak = target
                .parent()
                .unwrap_or(&self.root)
                .join(format!("{name}.bak-{stamp}"));
            fs::copy(&target, &bak)
                .with_context(|| format!("backup {} -> {}", target.display(), bak.display()))?;
            backup_path = Some(bak);
        }
        let tmp = target.with_extension(format!("tmp-{}", std::process::id()));
        let mut f = File::create(&tmp).with_context(|| format!("create {}", tmp.display()))?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, &target)
            .with_context(|| format!("rename {} -> {}", tmp.display(), target.display()))?;

        let rule_count = {
            let mut sel = self.selection.write().unwrap();
            sel.replace_ignore_lines(content);
            sel.ignore_rule_count()
        };
        self.selection_generation.fetch_add(1, Ordering::Release);
        self.push_event(
            "selection",
            Some(".stignore"),
            None,
            format!("reloaded .stignore ({rule_count} rules)"),
        );
        Ok((target, backup_path, rule_count))
    }

    pub fn start_scan(&self, total_entries: usize, skipped_symlinks: usize, skipped_special: usize) {
        self.set_phase("scanning");
        self.scan_hashed_bytes.store(0, Ordering::Relaxed);
        if let Ok(mut s) = self.scan.write() {
            s.active = true;
            s.started_at = now_unix();
            s.elapsed_secs = 0.0;
            s.total_entries = total_entries;
            s.processed_entries = 0;
            s.cached_hits = 0;
            s.rehashed_files = 0;
            s.dir_count = 0;
            s.skipped_symlinks = skipped_symlinks;
            s.skipped_special = skipped_special;
            s.hashed_bytes = 0;
            s.current_file.clear();
            s.rate_mib_s = 0.0;
            s.checkpoints = 0;
            s.eta_secs = None;
        }
        self.push_event(
            "scan",
            None,
            None,
            format!(
                "scan started: {total_entries} entries ({skipped_symlinks} symlinks, {skipped_special} special skipped)"
            ),
        );
    }

    pub fn add_scan_hashed_bytes(&self, delta: u64) {
        self.scan_hashed_bytes.fetch_add(delta, Ordering::Relaxed);
    }

    pub fn set_scan_current_file(&self, rel: &str) {
        if let Ok(mut s) = self.scan.write() {
            s.current_file.clear();
            s.current_file.push_str(rel);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update_scan(
        &self,
        processed: usize,
        cached_hits: usize,
        rehashed_files: usize,
        dir_count: usize,
        checkpoints: usize,
        elapsed_secs: f64,
        current_file: &str,
    ) {
        let hashed_bytes = self.scan_hashed_bytes.load(Ordering::Relaxed);
        let rate_mib_s = if elapsed_secs > 0.1 {
            (hashed_bytes as f64 / (1024.0 * 1024.0)) / elapsed_secs
        } else {
            0.0
        };
        if let Ok(mut s) = self.scan.write() {
            s.processed_entries = processed;
            s.cached_hits = cached_hits;
            s.rehashed_files = rehashed_files;
            s.dir_count = dir_count;
            s.checkpoints = checkpoints;
            s.elapsed_secs = elapsed_secs;
            s.hashed_bytes = hashed_bytes;
            s.rate_mib_s = rate_mib_s;
            s.current_file.clear();
            s.current_file.push_str(current_file);
            if s.total_entries > processed && processed > 0 && elapsed_secs > 1.0 {
                let remaining = (s.total_entries - processed) as f64;
                let entries_per_sec = processed as f64 / elapsed_secs;
                if entries_per_sec > 0.01 {
                    s.eta_secs = Some(remaining / entries_per_sec);
                }
            } else {
                s.eta_secs = None;
            }
        }
    }

    pub fn finish_scan(&self, total_entries: usize, elapsed_secs: f64) {
        let now = now_unix();
        let hashed_bytes = self.scan_hashed_bytes.load(Ordering::Relaxed);
        if let Ok(mut s) = self.scan.write() {
            s.active = false;
            s.total_entries = total_entries;
            s.processed_entries = total_entries;
            s.elapsed_secs = elapsed_secs;
            s.hashed_bytes = hashed_bytes;
            s.rate_mib_s = if elapsed_secs > 0.1 {
                (hashed_bytes as f64 / (1024.0 * 1024.0)) / elapsed_secs
            } else {
                0.0
            };
            s.current_file.clear();
            s.eta_secs = Some(0.0);
            s.last_completed_at = Some(now);
        }
        self.set_phase("idle");
        self.push_event(
            "scan",
            None,
            None,
            format!(
                "scan complete: {total_entries} entries, {:.2} GiB hashed in {:.1}s",
                hashed_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
                elapsed_secs
            ),
        );
    }

    pub fn peer_connecting(&self, key: &str, address: &str, protocol: &str) {
        let now = now_unix();
        if let Ok(mut map) = self.peers.write() {
            let entry = map
                .entry(key.to_owned())
                .or_insert_with(|| PeerStatusSnapshot {
                    id: key.to_owned(),
                    address: address.to_owned(),
                    device_name: String::new(),
                    peer_id: String::new(),
                    protocol: protocol.to_owned(),
                    state: "connecting".to_owned(),
                    connected_at: None,
                    disconnected_at: None,
                    reconnect_count: 0,
                    last_heartbeat_at: None,
                    last_sync_at: None,
                    last_error: None,
                    remote_root_hash: None,
                    bytes_uploaded: 0,
                    bytes_downloaded: 0,
                    files_uploaded: 0,
                    files_downloaded: 0,
                });
            entry.address = address.to_owned();
            entry.protocol = protocol.to_owned();
            if entry.state == "disconnected" || entry.state == "reconnecting" {
                entry.reconnect_count += 1;
            }
            entry.state = "handshaking".to_owned();
            entry.last_heartbeat_at = Some(now);
        }
    }

    pub fn peer_connected(&self, key: &str, address: &str, protocol: &str) {
        let now = now_unix();
        if let Ok(mut map) = self.peers.write() {
            let entry = map
                .entry(key.to_owned())
                .or_insert_with(|| PeerStatusSnapshot {
                    id: key.to_owned(),
                    address: address.to_owned(),
                    device_name: String::new(),
                    peer_id: String::new(),
                    protocol: protocol.to_owned(),
                    state: "connected".to_owned(),
                    connected_at: Some(now),
                    disconnected_at: None,
                    reconnect_count: 0,
                    last_heartbeat_at: Some(now),
                    last_sync_at: None,
                    last_error: None,
                    remote_root_hash: None,
                    bytes_uploaded: 0,
                    bytes_downloaded: 0,
                    files_uploaded: 0,
                    files_downloaded: 0,
                });
            entry.address = address.to_owned();
            entry.protocol = protocol.to_owned();
            entry.state = "connected".to_owned();
            entry.connected_at = Some(now);
            entry.disconnected_at = None;
            entry.last_heartbeat_at = Some(now);
            entry.last_error = None;
        }
        self.push_event("peer", None, Some(address), format!("peer connected ({protocol})"));
    }

    pub fn peer_identified(&self, key: &str, device_name: &str, peer_id_hex: &str) {
        if let Ok(mut map) = self.peers.write() {
            if let Some(entry) = map.get_mut(key) {
                if !device_name.is_empty() {
                    entry.device_name = device_name.to_owned();
                }
                if !peer_id_hex.is_empty() {
                    entry.peer_id = peer_id_hex.to_owned();
                }
            }
        }
    }

    pub fn peer_state(&self, key: &str, state: &str, remote_root: Option<[u8; 20]>) {
        let now = now_unix();
        if let Ok(mut map) = self.peers.write() {
            if let Some(entry) = map.get_mut(key) {
                entry.state = state.to_owned();
                entry.last_heartbeat_at = Some(now);
                if let Some(root) = remote_root {
                    entry.remote_root_hash = Some(hex::encode(root));
                }
                if state == "idle" {
                    entry.last_sync_at = Some(now);
                    self.last_sync_at.store(now, Ordering::Relaxed);
                }
            }
        }
        if state == "syncing" {
            self.set_phase("syncing");
        } else if state == "idle" {
            self.set_phase("idle");
        }
    }

    pub fn peer_heartbeat(&self, key: &str) {
        let now = now_unix();
        if let Ok(mut map) = self.peers.write() {
            if let Some(entry) = map.get_mut(key) {
                entry.last_heartbeat_at = Some(now);
            }
        }
    }

    pub fn peer_disconnected(&self, key: &str, error: Option<String>, will_reconnect: bool) {
        let now = now_unix();
        let mut addr = key.to_owned();
        if let Ok(mut map) = self.peers.write() {
            if let Some(entry) = map.get_mut(key) {
                addr = entry.address.clone();
                entry.state = if will_reconnect {
                    "reconnecting".to_owned()
                } else {
                    "disconnected".to_owned()
                };
                entry.disconnected_at = Some(now);
                if let Some(err) = error.clone() {
                    entry.last_error = Some(err);
                }
            }
        }
        if will_reconnect {
            self.set_phase("reconnecting");
        } else {
            self.set_phase("idle");
        }
        if let Some(err) = error {
            self.push_event("error", None, Some(&addr), format!("peer disconnected: {err}"));
        } else {
            self.push_event("peer", None, Some(&addr), "peer disconnected");
        }
    }

    pub fn start_transfer(
        &self,
        key: &str,
        direction: &str,
        peer_address: &str,
        path: &str,
        total_bytes: u64,
        total_pieces: usize,
    ) {
        if let Ok(mut map) = self.active_transfers.write() {
            map.insert(
                key.to_owned(),
                TransferProgress {
                    key: key.to_owned(),
                    direction: direction.to_owned(),
                    peer_address: peer_address.to_owned(),
                    path: path.to_owned(),
                    total_bytes,
                    transferred_bytes: 0,
                    completed_pieces: 0,
                    total_pieces,
                    started_at: now_unix(),
                },
            );
        }
        self.set_phase("syncing");
    }

    pub fn record_transfer_chunk(
        &self,
        transfer_key: &str,
        peer_key: &str,
        is_upload: bool,
        delta_bytes: u64,
        completed_pieces: Option<usize>,
    ) {
        let now = now_unix();
        if let Ok(mut map) = self.active_transfers.write() {
            if let Some(tr) = map.get_mut(transfer_key) {
                tr.transferred_bytes = tr.transferred_bytes.saturating_add(delta_bytes);
                if let Some(cp) = completed_pieces {
                    tr.completed_pieces = cp;
                }
            }
        }
        if is_upload {
            self.total_bytes_uploaded
                .fetch_add(delta_bytes, Ordering::Relaxed);
            if let Ok(mut tracker) = self.rate_tracker.lock() {
                tracker.record(now, delta_bytes, 0);
            }
            if let Ok(mut peers) = self.peers.write() {
                if let Some(p) = peers.get_mut(peer_key) {
                    p.bytes_uploaded = p.bytes_uploaded.saturating_add(delta_bytes);
                }
            }
        } else {
            self.total_bytes_downloaded
                .fetch_add(delta_bytes, Ordering::Relaxed);
            if let Ok(mut tracker) = self.rate_tracker.lock() {
                tracker.record(now, 0, delta_bytes);
            }
            if let Ok(mut peers) = self.peers.write() {
                if let Some(p) = peers.get_mut(peer_key) {
                    p.bytes_downloaded = p.bytes_downloaded.saturating_add(delta_bytes);
                }
            }
        }
    }

    pub fn finish_transfer(&self, transfer_key: &str, peer_key: &str, is_upload: bool, succeeded: bool) {
        let removed = self
            .active_transfers
            .write()
            .ok()
            .and_then(|mut m| m.remove(transfer_key));
        if succeeded {
            let now = now_unix();
            self.last_sync_at.store(now, Ordering::Relaxed);
            if is_upload {
                self.total_files_uploaded.fetch_add(1, Ordering::Relaxed);
                if let Ok(mut peers) = self.peers.write() {
                    if let Some(p) = peers.get_mut(peer_key) {
                        p.files_uploaded += 1;
                        p.last_sync_at = Some(now);
                    }
                }
            } else {
                self.total_files_downloaded.fetch_add(1, Ordering::Relaxed);
                if let Ok(mut peers) = self.peers.write() {
                    if let Some(p) = peers.get_mut(peer_key) {
                        p.files_downloaded += 1;
                        p.last_sync_at = Some(now);
                    }
                }
            }
            if let Some(tr) = removed {
                let kind = if is_upload { "upload" } else { "download" };
                self.push_event(
                    kind,
                    Some(&tr.path),
                    Some(&tr.peer_address),
                    format!(
                        "{} {} ({} bytes)",
                        if is_upload { "uploaded" } else { "downloaded" },
                        tr.path,
                        tr.total_bytes
                    ),
                );
            }
        }
    }

    pub fn mark_remote_only(&self, path: &str) {
        if let Ok(mut set) = self.remote_only_paths.write() {
            if set.len() < MAX_REMOTE_ONLY_TRACKED {
                set.insert(path.to_owned());
            }
        }
    }

    pub fn clear_remote_only(&self, path: &str) {
        if let Ok(mut set) = self.remote_only_paths.write() {
            set.remove(path);
        }
    }

    pub fn clear_all_remote_only(&self) {
        if let Ok(mut set) = self.remote_only_paths.write() {
            set.clear();
        }
    }

    pub fn push_event(
        &self,
        kind: &str,
        path: Option<&str>,
        peer: Option<&str>,
        detail: impl Into<String>,
    ) {
        let id = self.event_seq.fetch_add(1, Ordering::Relaxed);
        let ev = SyncEvent {
            id,
            timestamp: now_unix(),
            kind: kind.to_owned(),
            path: path.map(str::to_owned),
            peer: peer.map(str::to_owned),
            detail: detail.into(),
        };
        if let Ok(mut q) = self.events.write() {
            if q.len() >= MAX_EVENTS {
                q.pop_front();
            }
            q.push_back(ev);
        }
    }

    fn totals_snapshot(&self) -> TransferTotalsJson {
        let (up_rate, down_rate) = self
            .rate_tracker
            .lock()
            .map(|mut t| t.rates(now_unix()))
            .unwrap_or((0, 0));
        TransferTotalsJson {
            bytes_uploaded: self.total_bytes_uploaded.load(Ordering::Relaxed),
            bytes_downloaded: self.total_bytes_downloaded.load(Ordering::Relaxed),
            files_uploaded: self.total_files_uploaded.load(Ordering::Relaxed),
            files_downloaded: self.total_files_downloaded.load(Ordering::Relaxed),
            upload_rate_bps: up_rate,
            download_rate_bps: down_rate,
        }
    }

    fn scan_snapshot(&self) -> ScanProgressSnapshot {
        let mut s = self.scan.read().unwrap().clone();
        if s.active {
            let live_bytes = self.scan_hashed_bytes.load(Ordering::Relaxed);
            s.hashed_bytes = live_bytes;
            let elapsed = (now_unix() - s.started_at).max(0) as f64;
            if elapsed > s.elapsed_secs {
                s.elapsed_secs = elapsed;
            }
            if s.elapsed_secs > 0.1 {
                s.rate_mib_s = (live_bytes as f64 / (1024.0 * 1024.0)) / s.elapsed_secs;
            }
        }
        s
    }

    pub fn config_snapshot(&self) -> WebNodeConfig {
        self.config.read().unwrap().clone()
    }

    pub fn phase_snapshot(&self) -> String {
        self.phase.read().unwrap().clone()
    }

    pub fn peers_connected_count(&self) -> usize {
        self.peers
            .read()
            .map(|map| {
                map.values()
                    .filter(|p| matches!(p.state.as_str(), "connected" | "syncing" | "idle"))
                    .count()
            })
            .unwrap_or(0)
    }

    pub fn is_scan_active(&self) -> bool {
        self.scan.read().map(|s| s.active).unwrap_or(false)
    }

    pub fn quick_root_stats(&self) -> (u64, u64, u64) {
        let db_path = self.db_path();
        if !db_path.exists() {
            return (0, 0, 0);
        }
        open_readonly_connection(&db_path)
            .ok()
            .map(|conn| {
                let s = query_dir_stats(&conn, "");
                (s.file_count, s.dir_count, s.total_size)
            })
            .unwrap_or((0, 0, 0))
    }
}

#[derive(Clone)]
enum WebUiBackend {
    Single(Arc<WebRuntimeState>),
    Daemon(Arc<DaemonManager>),
}

impl WebUiBackend {
    fn resolve_runtime(
        &self,
        folder_id: Option<&str>,
    ) -> std::result::Result<(String, Arc<WebRuntimeState>), Response<std::io::Cursor<Vec<u8>>>>
    {
        match self {
            Self::Single(rt) => Ok(("default".to_owned(), Arc::clone(rt))),
            Self::Daemon(mgr) => mgr.resolve_runtime(folder_id).ok_or_else(|| {
                if let Some(id) = folder_id.filter(|s| !s.trim().is_empty()) {
                    json_error(404, "folder_not_found", &format!("folder '{id}' not found"))
                } else {
                    json_error(404, "no_folders", "no folders configured in daemon")
                }
            }),
        }
    }

    fn list_folders(&self) -> FoldersListResponse {
        match self {
            Self::Daemon(mgr) => mgr.list_folders(),
            Self::Single(rt) => {
                let cfg = rt.config_snapshot();
                let (file_count, dir_count, total_size, snapshot_count, latest_snapshot, subpath) =
                    if let Some(snap) = rt.snapshot_state() {
                        let latest = snap.snapshots.first();
                        (
                            latest.map_or(0, |s| s.file_count),
                            latest.map_or(0, |s| s.dir_count),
                            latest.map_or(0, |s| s.total_bytes),
                            snap.snapshots.len(),
                            snap.local_latest_id.clone(),
                            snap.subpath.clone(),
                        )
                    } else {
                        let st = rt.quick_root_stats();
                        (st.0, st.1, st.2, 0, None, None)
                    };
                FoldersListResponse {
                    daemon: DaemonSummaryJson {
                        daemon_mode: false,
                        device_name: cfg.device_name.clone(),
                        listen: Some(cfg.endpoint.clone()),
                        listen_actual: Some(cfg.endpoint.clone()),
                        config_path: None,
                        default_folder_id: Some("default".to_owned()),
                    },
                    folders: vec![FolderSummaryJson {
                        id: "default".to_owned(),
                        label: cfg.device_name.clone(),
                        mode: cfg.role.clone(),
                        enabled: true,
                        running: true,
                        last_error: None,
                        root: cfg.root.clone(),
                        subpath,
                        share_id: cfg.share_id.clone(),
                        role: cfg.role.clone(),
                        endpoint: cfg.endpoint.clone(),
                        phase: rt.phase_snapshot(),
                        file_count,
                        dir_count,
                        total_size,
                        snapshot_count,
                        latest_snapshot,
                        peers_connected: rt.peers_connected_count(),
                        scan_active: rt.is_scan_active(),
                    }],
                }
            }
        }
    }
}

/// Mask a share key so the WebUI displays key type + prefix/suffix without
/// exposing the secret.
pub fn mask_share_key(raw_key: &str) -> String {
    let trimmed = raw_key.trim();
    if trimmed.len() <= 8 {
        return "****".to_owned();
    }
    format!("{}…{}", &trimmed[..4], &trimmed[trimmed.len() - 4..])
}

/// Embedded HTTP server serving the WebUI SPA and JSON REST API.
pub struct SyncWebUiServer {
    http: Arc<HttpServer>,
    backend: WebUiBackend,
    token: Option<String>,
}

impl SyncWebUiServer {
    pub fn bind(
        listen: &str,
        runtime: Arc<WebRuntimeState>,
        token: Option<String>,
    ) -> Result<Self> {
        Self::bind_backend(listen, WebUiBackend::Single(runtime), token)
    }

    pub fn bind_daemon(
        listen: &str,
        manager: Arc<DaemonManager>,
        token: Option<String>,
    ) -> Result<Self> {
        Self::bind_backend(listen, WebUiBackend::Daemon(manager), token)
    }

    fn bind_backend(listen: &str, backend: WebUiBackend, token: Option<String>) -> Result<Self> {
        let http = HttpServer::http(listen)
            .map_err(|err| anyhow::anyhow!("bind webui listener on {listen}: {err}"))?;
        let token = token
            .map(|t| t.trim().to_owned())
            .filter(|t| !t.is_empty());
        Ok(Self {
            http: Arc::new(http),
            backend,
            token,
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        self.http
            .server_addr()
            .to_ip()
            .context("webui listener has no IP socket address")
    }

    pub fn spawn(self) -> thread::JoinHandle<()> {
        let addr_str = self
            .local_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|_| "unknown".to_owned());
        let mode_label = match self.backend {
            WebUiBackend::Single(_) => "single",
            WebUiBackend::Daemon(_) => "daemon",
        };
        eprintln!(
            "[rustsync] WebUI listening on http://{addr_str}/ (mode={mode_label}, auth={})",
            if self.token.is_some() { "token" } else { "open-wg" }
        );
        thread::spawn(move || {
            for request in self.http.incoming_requests() {
                let backend = self.backend.clone();
                let token = self.token.clone();
                thread::spawn(move || {
                    if let Err(err) = handle_http_request(request, &backend, token.as_deref()) {
                        eprintln!("[rustsync] webui request error: {err:#}");
                    }
                });
            }
        })
    }
}

fn handle_http_request(
    mut request: Request,
    backend: &WebUiBackend,
    expected_token: Option<&str>,
) -> Result<()> {
    let method = request.method().clone();
    let full_url = request.url().to_owned();
    let (path, query_str) = match full_url.split_once('?') {
        Some((p, q)) => (p.to_owned(), q.to_owned()),
        None => (full_url.clone(), String::new()),
    };

    let query = parse_query(&query_str);

    // Serve the embedded SPA unconditionally so the browser can either
    // auto-persist a valid URL auth key or render the login overlay.
    if method == Method::Get && (path == "/" || path == "/index.html") {
        let mut response = Response::from_string(EMBEDDED_INDEX_HTML)
            .with_status_code(StatusCode(200))
            .with_header(header("Content-Type", "text/html; charset=utf-8"))
            .with_header(header("Cache-Control", "no-store"));
        if let Some(expected) = expected_token {
            if let Some(candidate) = extract_query_token(&query) {
                if constant_time_eq(candidate.as_bytes(), expected.as_bytes()) {
                    let cookie = build_auth_cookie(expected);
                    response = response.with_header(header("Set-Cookie", &cookie));
                }
            }
        }
        request.respond(response)?;
        return Ok(());
    }

    if path == "/api/v1/auth/login" && method == Method::Post {
        let resp = handle_auth_login(&mut request, expected_token);
        request.respond(resp)?;
        return Ok(());
    }
    if path == "/api/v1/auth/logout" && method == Method::Post {
        let resp = Response::from_string(r#"{"ok":true}"#)
            .with_status_code(StatusCode(200))
            .with_header(header("Content-Type", "application/json; charset=utf-8"))
            .with_header(header("Cache-Control", "no-store"))
            .with_header(header("Set-Cookie", &build_clear_cookie()));
        request.respond(resp)?;
        return Ok(());
    }

    if let Some(tok) = expected_token {
        if !request_is_authorized(&request, &query, tok) {
            let resp = json_error(401, "unauthorized", "authentication token required");
            request.respond(resp)?;
            return Ok(());
        }
    }

    let folder_param = query.get("folder").map(String::as_str);

    let response = match (method.clone(), path.as_str()) {
        (Method::Get, "/api/v1/auth/check") => {
            let has_cookie = expected_token
                .is_some_and(|tok| request_has_valid_cookie(&request, tok));
            json_ok(&serde_json::json!({
                "ok": true,
                "authenticated": true,
                "auth_required": expected_token.is_some(),
                "has_cookie": has_cookie,
                "daemon_mode": matches!(backend, WebUiBackend::Daemon(_)),
            }))
        }
        (Method::Get, "/api/v1/folders") => json_ok(&backend.list_folders()),
        (Method::Post, "/api/v1/folders") => handle_add_folder(backend, &mut request),
        (Method::Post, "/api/v1/keys/generate") => handle_generate_key(&mut request),
        (Method::Get, "/api/v1/status") => match backend.resolve_runtime(folder_param) {
            Ok((fid, rt)) => handle_status(&rt, Some(&fid)),
            Err(resp) => resp,
        },
        (Method::Get, "/api/v1/snapshots") => match backend.resolve_runtime(folder_param) {
            Ok((_, rt)) => handle_snapshots(&rt),
            Err(resp) => resp,
        },
        (Method::Get, "/api/v1/tree") => match backend.resolve_runtime(folder_param) {
            Ok((_, rt)) => handle_tree(&rt, &query),
            Err(resp) => resp,
        },
        (Method::Get, "/api/v1/entry") => match backend.resolve_runtime(folder_param) {
            Ok((_, rt)) => handle_entry(&rt, &query),
            Err(resp) => resp,
        },
        (Method::Get, "/api/v1/peers") => match backend.resolve_runtime(folder_param) {
            Ok((_, rt)) => handle_peers(&rt),
            Err(resp) => resp,
        },
        (Method::Get, "/api/v1/selection") => match backend.resolve_runtime(folder_param) {
            Ok((_, rt)) => handle_get_selection(&rt),
            Err(resp) => resp,
        },
        (Method::Put, "/api/v1/selection") => match backend.resolve_runtime(folder_param) {
            Ok((_, rt)) => handle_put_selection(&rt, &mut request),
            Err(resp) => resp,
        },
        (Method::Get, "/api/v1/selection/test") => match backend.resolve_runtime(folder_param) {
            Ok((_, rt)) => handle_selection_test(&rt, &query),
            Err(resp) => resp,
        },
        (Method::Get, "/api/v1/stignore") => match backend.resolve_runtime(folder_param) {
            Ok((_, rt)) => handle_get_stignore(&rt),
            Err(resp) => resp,
        },
        (Method::Put, "/api/v1/stignore") => match backend.resolve_runtime(folder_param) {
            Ok((_, rt)) => handle_put_stignore(&rt, &mut request),
            Err(resp) => resp,
        },
        _ => {
            if let Some(rest) = path.strip_prefix("/api/v1/folders/") {
                handle_folder_item_route(backend, method, rest, &mut request)
            } else {
                json_error(404, "not_found", "endpoint not found")
            }
        }
    };
    request.respond(response)?;
    Ok(())
}

fn handle_add_folder(
    backend: &WebUiBackend,
    request: &mut Request,
) -> Response<std::io::Cursor<Vec<u8>>> {
    let WebUiBackend::Daemon(mgr) = backend else {
        return json_error(
            400,
            "not_daemon_mode",
            "folder management requires `rustsync daemon --config ...`",
        );
    };
    let folder_cfg: FolderConfig = match read_json_body(request) {
        Ok(b) => b,
        Err(msg) => return json_error(400, "bad_request", &msg),
    };
    match mgr.add_folder(folder_cfg) {
        Ok(summary) => json_ok(&serde_json::json!({ "ok": true, "folder": summary })),
        Err(err) => json_error(400, "invalid_folder", &format!("{err:#}")),
    }
}

fn handle_folder_item_route(
    backend: &WebUiBackend,
    method: Method,
    rest: &str,
    request: &mut Request,
) -> Response<std::io::Cursor<Vec<u8>>> {
    let WebUiBackend::Daemon(mgr) = backend else {
        return json_error(
            400,
            "not_daemon_mode",
            "folder management requires `rustsync daemon --config ...`",
        );
    };
    let parts: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
    match (method, parts.as_slice()) {
        (Method::Get, [raw_id]) => {
            let id = percent_decode(raw_id);
            match mgr.get_folder_config_sanitized(&id) {
                Some(cfg) => json_ok(&serde_json::json!({ "ok": true, "folder": cfg })),
                None => json_error(404, "folder_not_found", &format!("folder '{id}' not found")),
            }
        }
        (Method::Put, [raw_id]) => {
            let id = percent_decode(raw_id);
            let patch: serde_json::Value = match read_json_body(request) {
                Ok(b) => b,
                Err(msg) => return json_error(400, "bad_request", &msg),
            };
            match mgr.update_folder_patch(&id, patch) {
                Ok((summary, hot_reloaded)) => json_ok(&serde_json::json!({
                    "ok": true,
                    "hot_reloaded": hot_reloaded,
                    "folder": summary
                })),
                Err(err) => json_error(400, "update_failed", &format!("{err:#}")),
            }
        }
        (Method::Delete, [raw_id]) => {
            let id = percent_decode(raw_id);
            match mgr.delete_folder(&id) {
                Ok(()) => json_ok(&serde_json::json!({
                    "ok": true,
                    "deleted": id,
                    "disk_data_preserved": true
                })),
                Err(err) => json_error(400, "delete_failed", &format!("{err:#}")),
            }
        }
        (Method::Post, [raw_id, "start"]) => {
            let id = percent_decode(raw_id);
            match mgr.start_folder(&id) {
                Ok(summary) => json_ok(&serde_json::json!({ "ok": true, "folder": summary })),
                Err(err) => json_error(400, "start_failed", &format!("{err:#}")),
            }
        }
        (Method::Post, [raw_id, "stop"]) => {
            let id = percent_decode(raw_id);
            match mgr.stop_folder(&id) {
                Ok(summary) => json_ok(&serde_json::json!({ "ok": true, "folder": summary })),
                Err(err) => json_error(400, "stop_failed", &format!("{err:#}")),
            }
        }
        _ => json_error(404, "not_found", "endpoint not found"),
    }
}

fn handle_generate_key(request: &mut Request) -> Response<std::io::Cursor<Vec<u8>>> {
    #[derive(Deserialize, Default)]
    struct GenReq {
        #[serde(default = "default_gen_rw")]
        read_write: bool,
        #[serde(default)]
        key_family: Option<String>,
        #[serde(default)]
        from: Option<String>,
        #[serde(default)]
        derive: Option<String>,
    }
    fn default_gen_rw() -> bool {
        true
    }
    let body: GenReq = match read_json_body(request) {
        Ok(b) => b,
        Err(_) => GenReq::default(),
    };
    let req = GenerateKeyRequest {
        read_write: body.read_write,
        key_family: body.key_family,
        from: body.from,
        derive: body.derive,
    };
    match generate_key(req) {
        Ok(resp) => {
            let share_id = crate::secret::ShareKey::parse(&resp.key)
                .map(|k| hex::encode(k.share_id()))
                .unwrap_or_default();
            json_ok(&serde_json::json!({
                "ok": true,
                "key": resp.key,
                "read_only_key": resp.derived_keys.read_only,
                "key_type": resp.key_type,
                "share_id": share_id,
            }))
        }
        Err(err) => json_error(400, "key_gen_failed", &format!("{err:#}")),
    }
}

fn build_auth_cookie(token: &str) -> String {
    format!(
        "{AUTH_COOKIE_NAME}={token}; Path=/; Max-Age={AUTH_COOKIE_MAX_AGE_SECS}; HttpOnly; SameSite=Lax"
    )
}

fn build_clear_cookie() -> String {
    format!("{AUTH_COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax")
}

fn extract_query_token(query: &HashMap<String, String>) -> Option<&str> {
    for key in ["key", "token", "auth_key"] {
        if let Some(val) = query.get(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

fn handle_auth_login(request: &mut Request, expected_token: Option<&str>) -> Response<std::io::Cursor<Vec<u8>>> {
    #[derive(Deserialize)]
    struct LoginReq {
        token: String,
    }
    let Some(expected) = expected_token else {
        return json_ok(&serde_json::json!({ "ok": true, "auth_required": false }));
    };
    let body: LoginReq = match read_json_body(request) {
        Ok(b) => b,
        Err(msg) => return json_error(400, "bad_request", &msg),
    };
    if constant_time_eq(body.token.as_bytes(), expected.as_bytes()) {
        let cookie = build_auth_cookie(expected);
        Response::from_string(r#"{"ok":true,"auth_required":true}"#)
            .with_status_code(StatusCode(200))
            .with_header(header("Content-Type", "application/json; charset=utf-8"))
            .with_header(header("Cache-Control", "no-store"))
            .with_header(header("Set-Cookie", &cookie))
    } else {
        json_error(401, "invalid_token", "invalid authentication token")
    }
}

fn request_has_valid_cookie(request: &Request, expected: &str) -> bool {
    for hdr in request.headers() {
        if hdr.field.as_str().as_str().eq_ignore_ascii_case("cookie") {
            for part in hdr.value.as_str().split(';') {
                if let Some((k, v)) = part.trim().split_once('=') {
                    if k.trim() == AUTH_COOKIE_NAME
                        && constant_time_eq(v.trim().as_bytes(), expected.as_bytes())
                    {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn request_is_authorized(
    request: &Request,
    query: &HashMap<String, String>,
    expected: &str,
) -> bool {
    if request_has_valid_cookie(request, expected) {
        return true;
    }
    for hdr in request.headers() {
        let field = hdr.field.as_str().as_str();
        if field.eq_ignore_ascii_case("authorization") {
            let val = hdr.value.as_str().trim();
            if val.len() > 7 && val[..7].eq_ignore_ascii_case("bearer ") {
                let tok = val[7..].trim();
                if constant_time_eq(tok.as_bytes(), expected.as_bytes()) {
                    return true;
                }
            }
        } else if field.eq_ignore_ascii_case("x-auth-token") {
            let tok = hdr.value.as_str().trim();
            if constant_time_eq(tok.as_bytes(), expected.as_bytes()) {
                return true;
            }
        }
    }
    if let Some(tok) = extract_query_token(query) {
        if constant_time_eq(tok.as_bytes(), expected.as_bytes()) {
            return true;
        }
    }
    false
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Clone, Debug, Default, Serialize)]
struct DirStatsRow {
    file_count: u64,
    dir_count: u64,
    total_size: u64,
    tombstone_count: u64,
    latest_mtime: i64,
    latest_updated_at: i64,
}

fn query_dir_stats(conn: &Connection, dir_path: &str) -> DirStatsRow {
    conn.query_row(
        "SELECT file_count, dir_count, total_size, tombstone_count, latest_mtime, latest_updated_at
         FROM dir_stats WHERE path = ?1",
        params![dir_path],
        |row| {
            Ok(DirStatsRow {
                file_count: row.get::<_, i64>(0)?.max(0) as u64,
                dir_count: row.get::<_, i64>(1)?.max(0) as u64,
                total_size: row.get::<_, i64>(2)?.max(0) as u64,
                tombstone_count: row.get::<_, i64>(3)?.max(0) as u64,
                latest_mtime: row.get(4)?,
                latest_updated_at: row.get(5)?,
            })
        },
    )
    .optional()
    .ok()
    .flatten()
    .unwrap_or_default()
}

fn db_disk_sizes(db_path: &Path) -> (u64, u64, u64) {
    let main = fs::metadata(db_path).map(|m| m.len()).unwrap_or(0);
    let wal_path = PathBuf::from(format!("{}-wal", db_path.display()));
    let shm_path = PathBuf::from(format!("{}-shm", db_path.display()));
    let wal = fs::metadata(wal_path).map(|m| m.len()).unwrap_or(0);
    let shm = fs::metadata(shm_path).map(|m| m.len()).unwrap_or(0);
    (main, wal, shm)
}

fn handle_status(
    runtime: &WebRuntimeState,
    folder_id: Option<&str>,
) -> Response<std::io::Cursor<Vec<u8>>> {
    let cfg = runtime.config.read().unwrap().clone();
    let phase = runtime.phase.read().unwrap().clone();
    let watch = runtime.watch.read().unwrap().clone();
    let scan = runtime.scan_snapshot();
    let totals = runtime.totals_snapshot();
    let local_root_hash = runtime.local_root_hash.read().unwrap().clone();
    let last_sync_raw = runtime.last_sync_at.load(Ordering::Relaxed);
    let last_sync_at = (last_sync_raw > 0).then_some(last_sync_raw);
    let snapshot_mode = runtime.snapshot_state();

    let db_path = if let Some(ref snap) = snapshot_mode {
        if snap.role == "publisher" {
            PathBuf::from(&snap.snapshot_dir).join(".rustsync-snapshots.db")
        } else {
            PathBuf::from(&snap.root).join(".rustsync-snapshots.db")
        }
    } else {
        runtime.db_path()
    };
    let (db_bytes, wal_bytes, shm_bytes) = db_disk_sizes(&db_path);
    let mut root_stats = open_readonly_connection(&db_path)
        .ok()
        .map(|conn| query_dir_stats(&conn, ""))
        .unwrap_or_default();
    if root_stats.file_count == 0 {
        if let Some(ref snap) = snapshot_mode {
            if let Some(latest) = snap.snapshots.first() {
                root_stats.file_count = latest.file_count;
                root_stats.dir_count = latest.dir_count;
                root_stats.total_size = latest.total_bytes;
            }
        }
    }

    let (peers_total, peers_connected) = runtime
        .peers
        .read()
        .map(|map| {
            let connected = map
                .values()
                .filter(|p| matches!(p.state.as_str(), "connected" | "syncing" | "idle"))
                .count();
            (map.len(), connected)
        })
        .unwrap_or((0, 0));
    let active_transfers = runtime
        .active_transfers
        .read()
        .map(|m| m.len())
        .unwrap_or(0);
    let sel_rules = runtime.web_selection_snapshot().rules.len();
    let stignore_rules = runtime.current_selection().ignore_rule_count();
    let now = now_unix();

    json_ok(&serde_json::json!({
        "folder_id": folder_id,
        "now": now,
        "uptime_secs": now.saturating_sub(cfg.started_at),
        "phase": phase,
        "config": cfg,
        "watch": watch,
        "scan": scan,
        "local_root_hash": local_root_hash,
        "last_sync_at": last_sync_at,
        "database": {
            "path": db_path.to_string_lossy(),
            "db_bytes": db_bytes,
            "wal_bytes": wal_bytes,
            "shm_bytes": shm_bytes,
            "total_bytes": db_bytes + wal_bytes + shm_bytes,
        },
        "stats": root_stats,
        "peers": {
            "total": peers_total,
            "connected": peers_connected,
            "active_transfers": active_transfers,
        },
        "totals": totals,
        "selection": {
            "ui_rule_count": sel_rules,
            "stignore_rule_count": stignore_rules,
            "generation": runtime.selection_generation(),
        },
        "snapshot_mode": snapshot_mode
    }))
}

fn handle_snapshots(runtime: &WebRuntimeState) -> Response<std::io::Cursor<Vec<u8>>> {
    let now_ms = crate::snapshot_node::now_unix_ms();
    match runtime.snapshot_state() {
        Some(snap) => json_ok(&serde_json::json!({
            "enabled": true,
            "now_ms": now_ms,
            "snapshot": snap,
        })),
        None => json_ok(&serde_json::json!({
            "enabled": false,
            "now_ms": now_ms,
            "snapshot": null,
        })),
    }
}

#[derive(Clone, Debug, Serialize)]
struct TreeItemJson {
    name: String,
    path: String,
    is_dir: bool,
    in_db: bool,
    on_disk: bool,
    state: String,
    size: u64,
    file_count: u64,
    dir_count: u64,
    tombstone_count: u64,
    mtime: i64,
    updated_at: i64,
    selection_state: CheckTriState,
    selection_reason: SelectionReason,
    selection_rule: Option<String>,
    sync_status: String,
    file_hash: String,
    metadata_hash: String,
}

fn sanitize_rel_dir(raw: &str) -> Result<String> {
    let cleaned = raw.trim().replace('\\', "/");
    let cleaned = cleaned.trim_matches('/').to_owned();
    if cleaned.split('/').any(|p| p == "..") {
        bail!("invalid relative path containing '..'");
    }
    Ok(cleaned)
}

fn compute_sync_status(
    state: &str,
    in_db: bool,
    selection_allowed: bool,
    path: &str,
    file_hash: &str,
    sync_file_hash: &str,
    active_paths: &HashSet<String>,
    remote_only: &HashSet<String>,
) -> String {
    if !selection_allowed {
        return "excluded".to_owned();
    }
    if active_paths.contains(path) {
        return "syncing".to_owned();
    }
    if state == "deleted" {
        return "deleted".to_owned();
    }
    if remote_only.contains(path) && !in_db {
        return "remote-only".to_owned();
    }
    if !in_db {
        return "unindexed".to_owned();
    }
    if !sync_file_hash.is_empty() && sync_file_hash == file_hash {
        "synced".to_owned()
    } else if !sync_file_hash.is_empty() {
        "pending".to_owned()
    } else {
        "indexed".to_owned()
    }
}

fn handle_tree(
    runtime: &WebRuntimeState,
    query: &HashMap<String, String>,
) -> Response<std::io::Cursor<Vec<u8>>> {
    let dir = match sanitize_rel_dir(query.get("dir").map(String::as_str).unwrap_or("")) {
        Ok(d) => d,
        Err(err) => return json_error(400, "invalid_path", &err.to_string()),
    };
    let offset = query
        .get("offset")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let limit = query
        .get("limit")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(DEFAULT_PAGE_LIMIT)
        .clamp(1, MAX_PAGE_LIMIT);
    let sort = query.get("sort").map(String::as_str).unwrap_or("name");
    let order = query.get("order").map(String::as_str).unwrap_or("asc");
    let filter = query.get("filter").map(String::as_str).unwrap_or("all");
    let search_q = query.get("q").map(|s| s.trim()).unwrap_or("");
    let show_disk = query
        .get("show_disk")
        .map(|v| v != "0" && v != "false")
        .unwrap_or(true);

    let selection = runtime.current_selection();
    let active_paths: HashSet<String> = runtime
        .active_transfers
        .read()
        .map(|m| m.values().map(|t| t.path.clone()).collect())
        .unwrap_or_default();
    let remote_only: HashSet<String> = runtime
        .remote_only_paths
        .read()
        .map(|s| s.clone())
        .unwrap_or_default();

    let db_path = runtime.db_path();
    let conn = open_readonly_connection(&db_path).ok();
    let dir_summary = conn
        .as_ref()
        .map(|c| query_dir_stats(c, &dir))
        .unwrap_or_default();

    // Search mode: query SQLite `tree_index` within subtree `dir`.
    if !search_q.is_empty() {
        let mut items = Vec::new();
        let mut total_matches = 0usize;
        if let Some(c) = conn.as_ref() {
            let escaped_q = escape_like(search_q);
            let like_pat = if dir.is_empty() {
                format!("%{escaped_q}%")
            } else {
                format!("{}/%{}%", escape_like(&dir), escaped_q)
            };
            let fetch_cap = (offset + limit + 200).min(5000) as i64;
            let sql = "SELECT t.path, t.name, t.entry_type, t.state, t.size, t.mtime, t.updated_at,
                              COALESCE(d.file_count, 0), COALESCE(d.dir_count, 0),
                              COALESCE(d.total_size, t.size), COALESCE(d.tombstone_count, 0),
                              COALESCE(d.latest_mtime, t.mtime), COALESCE(d.latest_updated_at, t.updated_at)
                       FROM tree_index t
                       LEFT JOIN dir_stats d ON d.path = t.path
                       WHERE t.path LIKE ?1 ESCAPE '\\'
                       ORDER BY t.entry_type DESC, t.path ASC
                       LIMIT ?2";
            if let Ok(mut stmt) = c.prepare(sql) {
                if let Ok(rows) = stmt.query_map(params![like_pat, fetch_cap], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)? as u8,
                        row.get::<_, i64>(3)? as u8,
                        row.get::<_, i64>(4)?.max(0) as u64,
                        row.get::<_, i64>(5)?,
                        row.get::<_, i64>(6)?,
                        row.get::<_, i64>(7)?.max(0) as u64,
                        row.get::<_, i64>(8)?.max(0) as u64,
                        row.get::<_, i64>(9)?.max(0) as u64,
                        row.get::<_, i64>(10)?.max(0) as u64,
                        row.get::<_, i64>(11)?,
                        row.get::<_, i64>(12)?,
                    ))
                }) {
                    for r in rows.flatten() {
                        let (
                            path,
                            name,
                            entry_type,
                            state_num,
                            size,
                            mtime,
                            updated_at,
                            fc,
                            dc,
                            ts,
                            tc,
                            lmtime,
                            lup,
                        ) = r;
                        let is_dir = entry_type == 2;
                        let state = if state_num == 2 { "deleted" } else { "active" };
                        let exp = selection.explain_path(&path);
                        let tri = selection.tri_state(&path, is_dir);
                        if !matches_filter(filter, is_dir, state, &exp) {
                            continue;
                        }
                        total_matches += 1;
                        if total_matches <= offset || items.len() >= limit {
                            continue;
                        }
                        let on_disk = runtime.root().join(&path).symlink_metadata().is_ok();
                        items.push(TreeItemJson {
                            name,
                            path: path.clone(),
                            is_dir,
                            in_db: true,
                            on_disk,
                            state: state.to_owned(),
                            size: if is_dir { ts } else { size },
                            file_count: fc,
                            dir_count: dc,
                            tombstone_count: tc,
                            mtime: if is_dir && lmtime > mtime { lmtime } else { mtime },
                            updated_at: if is_dir && lup > updated_at {
                                lup
                            } else {
                                updated_at
                            },
                            selection_state: tri,
                            selection_reason: exp.reason,
                            selection_rule: exp.matched_rule,
                            sync_status: String::new(),
                            file_hash: String::new(),
                            metadata_hash: String::new(),
                        });
                    }
                }
            }
            enrich_page_hashes(c, &mut items, &selection, &active_paths, &remote_only);
        }
        return json_ok(&serde_json::json!({
            "dir": dir,
            "search": search_q,
            "dir_summary": dir_summary,
            "total": total_matches,
            "offset": offset,
            "limit": limit,
            "items": items,
        }));
    }

    // Normal directory browse mode.
    // Fast-path check: count immediate indexed children in SQLite.
    let db_child_count: usize = conn
        .as_ref()
        .and_then(|c| {
            c.query_row(
                "SELECT COUNT(*) FROM tree_index WHERE parent_dir = ?1",
                params![&dir],
                |row| row.get::<_, i64>(0),
            )
            .ok()
        })
        .unwrap_or(0)
        .max(0) as usize;

    let mut merged: HashMap<String, TreeItemJson> =
        HashMap::with_capacity(db_child_count.min(MAX_DISK_MERGE_ENTRIES) + 64);

    // For huge flat directories (> 25k direct children) when viewing indexed entries,
    // use pure SQLite indexed LIMIT/OFFSET for guaranteed < 20ms latency.
    let huge_dir_fast_path = db_child_count > 25_000
        && !matches!(filter, "excluded" | "ignored");
    if huge_dir_fast_path {
        if let Some(c) = conn.as_ref() {
            let order_clause = match (sort, order) {
                ("size", "asc") => "COALESCE(d.total_size, t.size) ASC, t.name ASC",
                ("size", _) => "COALESCE(d.total_size, t.size) DESC, t.name ASC",
                ("files", "asc") => "COALESCE(d.file_count, 0) ASC, t.name ASC",
                ("files", _) => "COALESCE(d.file_count, 0) DESC, t.name ASC",
                ("mtime", "asc") => "t.mtime ASC, t.name ASC",
                ("mtime", _) => "t.mtime DESC, t.name ASC",
                ("updated_at", "asc") => "t.updated_at ASC, t.name ASC",
                ("updated_at", _) => "t.updated_at DESC, t.name ASC",
                (_, "desc") => "t.entry_type DESC, t.name DESC",
                _ => "t.entry_type DESC, t.name ASC",
            };
            let where_extra = match filter {
                "tombstone" => "AND t.state = 2",
                "dirs" => "AND t.entry_type = 2",
                "files" => "AND t.entry_type = 1",
                _ => "",
            };
            let sql = format!(
                "SELECT t.path, t.name, t.entry_type, t.state, t.size, t.mtime, t.updated_at,
                        COALESCE(d.file_count, 0), COALESCE(d.dir_count, 0),
                        COALESCE(d.total_size, t.size), COALESCE(d.tombstone_count, 0),
                        COALESCE(d.latest_mtime, t.mtime), COALESCE(d.latest_updated_at, t.updated_at)
                 FROM tree_index t
                 LEFT JOIN dir_stats d ON d.path = t.path
                 WHERE t.parent_dir = ?1 {where_extra}
                 ORDER BY {order_clause}
                 LIMIT ?2 OFFSET ?3"
            );
            let mut items = Vec::with_capacity(limit);
            if let Ok(mut stmt) = c.prepare(&sql) {
                if let Ok(rows) = stmt.query_map(params![&dir, limit as i64, offset as i64], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)? as u8,
                        row.get::<_, i64>(3)? as u8,
                        row.get::<_, i64>(4)?.max(0) as u64,
                        row.get::<_, i64>(5)?,
                        row.get::<_, i64>(6)?,
                        row.get::<_, i64>(7)?.max(0) as u64,
                        row.get::<_, i64>(8)?.max(0) as u64,
                        row.get::<_, i64>(9)?.max(0) as u64,
                        row.get::<_, i64>(10)?.max(0) as u64,
                        row.get::<_, i64>(11)?,
                        row.get::<_, i64>(12)?,
                    ))
                }) {
                    for r in rows.flatten() {
                        let (
                            path,
                            name,
                            entry_type,
                            state_num,
                            size,
                            mtime,
                            updated_at,
                            fc,
                            dc,
                            ts,
                            tc,
                            lmtime,
                            lup,
                        ) = r;
                        let is_dir = entry_type == 2;
                        let state = if state_num == 2 { "deleted" } else { "active" };
                        let exp = selection.explain_path(&path);
                        let tri = selection.tri_state(&path, is_dir);
                        items.push(TreeItemJson {
                            name,
                            path,
                            is_dir,
                            in_db: true,
                            on_disk: state_num == 1,
                            state: state.to_owned(),
                            size: if is_dir { ts } else { size },
                            file_count: fc,
                            dir_count: dc,
                            tombstone_count: tc,
                            mtime: if is_dir && lmtime > mtime { lmtime } else { mtime },
                            updated_at: if is_dir && lup > updated_at {
                                lup
                            } else {
                                updated_at
                            },
                            selection_state: tri,
                            selection_reason: exp.reason,
                            selection_rule: exp.matched_rule,
                            sync_status: String::new(),
                            file_hash: String::new(),
                            metadata_hash: String::new(),
                        });
                    }
                }
            }
            enrich_page_hashes(c, &mut items, &selection, &active_paths, &remote_only);
            return json_ok(&serde_json::json!({
                "dir": dir,
                "dir_summary": dir_summary,
                "total": db_child_count,
                "offset": offset,
                "limit": limit,
                "items": items,
            }));
        }
    }

    // Load indexed children from SQLite `tree_index LEFT JOIN dir_stats`.
    if let Some(c) = conn.as_ref() {
        let sql = "SELECT t.path, t.name, t.entry_type, t.state, t.size, t.mtime, t.updated_at,
                          COALESCE(d.file_count, 0), COALESCE(d.dir_count, 0),
                          COALESCE(d.total_size, t.size), COALESCE(d.tombstone_count, 0),
                          COALESCE(d.latest_mtime, t.mtime), COALESCE(d.latest_updated_at, t.updated_at)
                   FROM tree_index t
                   LEFT JOIN dir_stats d ON d.path = t.path
                   WHERE t.parent_dir = ?1
                   LIMIT ?2";
        if let Ok(mut stmt) = c.prepare(sql) {
            if let Ok(rows) =
                stmt.query_map(params![&dir, MAX_DISK_MERGE_ENTRIES as i64], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)? as u8,
                        row.get::<_, i64>(3)? as u8,
                        row.get::<_, i64>(4)?.max(0) as u64,
                        row.get::<_, i64>(5)?,
                        row.get::<_, i64>(6)?,
                        row.get::<_, i64>(7)?.max(0) as u64,
                        row.get::<_, i64>(8)?.max(0) as u64,
                        row.get::<_, i64>(9)?.max(0) as u64,
                        row.get::<_, i64>(10)?.max(0) as u64,
                        row.get::<_, i64>(11)?,
                        row.get::<_, i64>(12)?,
                    ))
                })
            {
                for r in rows.flatten() {
                    let (
                        path,
                        name,
                        entry_type,
                        state_num,
                        size,
                        mtime,
                        updated_at,
                        fc,
                        dc,
                        ts,
                        tc,
                        lmtime,
                        lup,
                    ) = r;
                    let is_dir = entry_type == 2;
                    let state = if state_num == 2 { "deleted" } else { "active" };
                    let exp = selection.explain_path(&path);
                    let tri = selection.tri_state(&path, is_dir);
                    merged.insert(
                        path.clone(),
                        TreeItemJson {
                            name,
                            path,
                            is_dir,
                            in_db: true,
                            on_disk: false,
                            state: state.to_owned(),
                            size: if is_dir { ts } else { size },
                            file_count: fc,
                            dir_count: dc,
                            tombstone_count: tc,
                            mtime: if is_dir && lmtime > mtime { lmtime } else { mtime },
                            updated_at: if is_dir && lup > updated_at {
                                lup
                            } else {
                                updated_at
                            },
                            selection_state: tri,
                            selection_reason: exp.reason,
                            selection_rule: exp.matched_rule,
                            sync_status: String::new(),
                            file_hash: String::new(),
                            metadata_hash: String::new(),
                        },
                    );
                }
            }
        }
    }

    // Merge immediate on-disk directory entries so excluded/ignored/not-yet-indexed
    // directories and files (as well as zero-DB Snapshot Streaming v3 trees)
    // can always be browsed live!
    let browse_root = runtime.browse_root();
    let is_snapshot_mode = runtime.snapshot_state().is_some();
    if show_disk {
        let abs_dir = if dir.is_empty() {
            browse_root.clone()
        } else {
            browse_root.join(&dir)
        };
        if let Ok(rd) = fs::read_dir(&abs_dir) {
            for entry in rd.flatten().take(MAX_DISK_MERGE_ENTRIES) {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.is_empty() {
                    continue;
                }
                let rel = if dir.is_empty() {
                    name.clone()
                } else {
                    format!("{dir}/{name}")
                };
                if let Some(existing) = merged.get_mut(&rel) {
                    existing.on_disk = true;
                    continue;
                }
                let Ok(meta) = fs::symlink_metadata(entry.path()) else {
                    continue;
                };
                let ft = meta.file_type();
                if ft.is_symlink() || (!ft.is_dir() && !ft.is_file()) {
                    continue;
                }
                let is_dir = ft.is_dir();
                let exp = selection.explain_path(&rel);
                // Hide internal `.sync` directory from normal browse unless user explicitly filters ignored.
                if exp.reason == SelectionReason::BuiltinIgnored && filter != "ignored" {
                    continue;
                }
                let tri = selection.tri_state(&rel, is_dir);
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                let size = if is_dir { 0 } else { meta.len() };
                merged.insert(
                    rel.clone(),
                    TreeItemJson {
                        name,
                        path: rel,
                        is_dir,
                        in_db: false,
                        on_disk: true,
                        state: if is_snapshot_mode {
                            "active".to_owned()
                        } else {
                            "unindexed".to_owned()
                        },
                        size,
                        file_count: 0,
                        dir_count: 0,
                        tombstone_count: 0,
                        mtime,
                        updated_at: 0,
                        selection_state: tri,
                        selection_reason: exp.reason,
                        selection_rule: exp.matched_rule,
                        sync_status: String::new(),
                        file_hash: String::new(),
                        metadata_hash: String::new(),
                    },
                );
            }
        }
    }

    let mut items: Vec<TreeItemJson> = merged
        .into_values()
        .filter(|item| {
            let exp = SelectionExplanation {
                path: item.path.clone(),
                allowed: matches!(
                    item.selection_reason,
                    SelectionReason::Included | SelectionReason::UiReIncluded
                ),
                reason: item.selection_reason,
                matched_rule: item.selection_rule.clone(),
                matched_line: None,
            };
            matches_filter(filter, item.is_dir, &item.state, &exp)
        })
        .collect();

    let desc = order.eq_ignore_ascii_case("desc");
    items.sort_by(|a, b| {
        let ord = match sort {
            "size" => a.size.cmp(&b.size).then_with(|| a.name.cmp(&b.name)),
            "files" => a
                .file_count
                .cmp(&b.file_count)
                .then_with(|| a.size.cmp(&b.size))
                .then_with(|| a.name.cmp(&b.name)),
            "mtime" => a.mtime.cmp(&b.mtime).then_with(|| a.name.cmp(&b.name)),
            "updated_at" => a
                .updated_at
                .cmp(&b.updated_at)
                .then_with(|| a.name.cmp(&b.name)),
            _ => {
                // Default name sort keeps directories grouped above files.
                b.is_dir
                    .cmp(&a.is_dir)
                    .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
            }
        };
        if desc && sort != "name" {
            ord.reverse()
        } else if desc && sort == "name" {
            b.is_dir
                .cmp(&a.is_dir)
                .then_with(|| b.name.to_ascii_lowercase().cmp(&a.name.to_ascii_lowercase()))
        } else {
            ord
        }
    });

    let total = items.len();
    let page: Vec<TreeItemJson> = items.into_iter().skip(offset).take(limit).collect();
    let mut page = page;
    if let Some(c) = conn.as_ref() {
        enrich_page_hashes(c, &mut page, &selection, &active_paths, &remote_only);
    } else {
        for item in &mut page {
            let allowed = matches!(
                item.selection_reason,
                SelectionReason::Included | SelectionReason::UiReIncluded
            );
            item.sync_status = compute_sync_status(
                &item.state,
                item.in_db,
                allowed,
                &item.path,
                "",
                "",
                &active_paths,
                &remote_only,
            );
        }
    }

    json_ok(&serde_json::json!({
        "dir": dir,
        "dir_summary": dir_summary,
        "total": total,
        "offset": offset,
        "limit": limit,
        "items": page,
    }))
}

fn matches_filter(filter: &str, is_dir: bool, state: &str, exp: &SelectionExplanation) -> bool {
    match filter {
        "selected" => exp.allowed && state != "deleted",
        "excluded" => exp.reason == SelectionReason::UiExcluded,
        "ignored" => matches!(
            exp.reason,
            SelectionReason::Stignore | SelectionReason::BuiltinIgnored
        ),
        "tombstone" => state == "deleted",
        "dirs" => is_dir,
        "files" => !is_dir,
        _ => true,
    }
}

fn enrich_page_hashes(
    conn: &Connection,
    page: &mut [TreeItemJson],
    selection: &SyncSelection,
    active_paths: &HashSet<String>,
    remote_only: &HashSet<String>,
) {
    let Ok(mut stmt) = conn.prepare(
        "SELECT file_hash, metadata_hash, sync_file_hash FROM entries WHERE path = ?1",
    ) else {
        return;
    };
    for item in page.iter_mut() {
        let mut sync_file_hash = String::new();
        if item.in_db {
            if let Ok(Some((fh, mh, sfh))) = stmt
                .query_row(params![&item.path], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                })
                .optional()
            {
                item.file_hash = fh;
                item.metadata_hash = mh;
                sync_file_hash = sfh;
            }
        }
        let allowed = selection.allows_path(&item.path);
        item.sync_status = compute_sync_status(
            &item.state,
            item.in_db,
            allowed,
            &item.path,
            &item.file_hash,
            &sync_file_hash,
            active_paths,
            remote_only,
        );
    }
}

fn handle_entry(
    runtime: &WebRuntimeState,
    query: &HashMap<String, String>,
) -> Response<std::io::Cursor<Vec<u8>>> {
    let raw_path = query.get("path").map(String::as_str).unwrap_or("");
    let path = match sanitize_rel_dir(raw_path) {
        Ok(p) if !p.is_empty() => p,
        _ => return json_error(400, "invalid_path", "valid relative path is required"),
    };

    let selection = runtime.current_selection();
    let explanation = selection.explain_path(&path);
    let abs = runtime.browse_root().join(&path);
    let disk_stx = bcachefs::statx_path(&abs).ok();
    let on_disk = disk_stx.is_some();
    let is_snapshot_mode = runtime.snapshot_state().is_some();

    let db_path = runtime.db_path();
    let conn = open_readonly_connection(&db_path).ok();

    let mut db_record: Option<serde_json::Value> = None;
    let mut is_dir = disk_stx.as_ref().is_some_and(|s| s.is_dir());
    let mut state_str = if on_disk {
        if is_snapshot_mode {
            "active"
        } else {
            "unindexed"
        }
    } else {
        "missing"
    }
    .to_owned();
    let mut file_hash_str = String::new();
    let mut sync_file_hash_str = String::new();

    if let Some(c) = conn.as_ref() {
        let row = c
            .query_row(
                "SELECT entry_type, state, metadata_hash, owner, otime, write_times,
                        perm, size, npieces, mtime, mtime_ns, ctime_ns, time, file_hash,
                        signature, local_fingerprint, sync_file_hash, sync_fingerprint,
                        sync_metadata_hash, inode, change_cookie, bversion_hi,
                        bversion_lo, updated_at
                 FROM entries WHERE path = ?1",
                params![&path],
                |row| {
                    let entry_type = row.get::<_, i64>(0)? as u8;
                    let state = row.get::<_, i64>(1)? as u8;
                    let perm = row.get::<_, i64>(6)? as u32;
                    let fh: String = row.get(13)?;
                    let sfh: String = row.get(16)?;
                    Ok((
                        entry_type,
                        state,
                        fh.clone(),
                        sfh.clone(),
                        serde_json::json!({
                            "path": path,
                            "entry_type": if entry_type == 2 { "directory" } else { "file" },
                            "state": if state == 2 { "deleted" } else { "active" },
                            "metadata_hash": row.get::<_, String>(2)?,
                            "owner": row.get::<_, String>(3)?,
                            "otime": row.get::<_, i64>(4)?,
                            "write_times": row.get::<_, i64>(5)?,
                            "perm": perm,
                            "perm_octal": format!("{:04o}", perm & 0o7777),
                            "size": row.get::<_, i64>(7)?.max(0) as u64,
                            "npieces": row.get::<_, i64>(8)?.max(0) as u64,
                            "mtime": row.get::<_, i64>(9)?,
                            "mtime_ns": row.get::<_, i64>(10)?,
                            "ctime_ns": row.get::<_, i64>(11)?,
                            "time": row.get::<_, i64>(12)?,
                            "file_hash": fh,
                            "signature": row.get::<_, String>(14)?,
                            "local_fingerprint": row.get::<_, String>(15)?,
                            "sync_file_hash": sfh,
                            "sync_fingerprint": row.get::<_, String>(17)?,
                            "sync_metadata_hash": row.get::<_, String>(18)?,
                            "inode": row.get::<_, i64>(19)? as u64,
                            "change_cookie": row.get::<_, i64>(20)? as u64,
                            "bversion_hi": row.get::<_, i64>(21)? as u32,
                            "bversion_lo": row.get::<_, i64>(22)? as u64,
                            "updated_at": row.get::<_, i64>(23)?,
                        }),
                    ))
                },
            )
            .optional()
            .ok()
            .flatten();

        if let Some((et, st, fh, sfh, val)) = row {
            is_dir = et == 2;
            state_str = if st == 2 { "deleted" } else { "active" }.to_owned();
            file_hash_str = fh;
            sync_file_hash_str = sfh;
            db_record = Some(val);
        }
    }

    let dir_stats = if is_dir {
        conn.as_ref().map(|c| query_dir_stats(c, &path))
    } else {
        None
    };

    let active_paths: HashSet<String> = runtime
        .active_transfers
        .read()
        .map(|m| m.values().map(|t| t.path.clone()).collect())
        .unwrap_or_default();
    let remote_only: HashSet<String> = runtime
        .remote_only_paths
        .read()
        .map(|s| s.clone())
        .unwrap_or_default();

    let sync_status = compute_sync_status(
        &state_str,
        db_record.is_some(),
        explanation.allowed,
        &path,
        &file_hash_str,
        &sync_file_hash_str,
        &active_paths,
        &remote_only,
    );
    let tri_state = selection.tri_state(&path, is_dir);

    // Inspect any archived historical versions in `.sync/Archive` for this file.
    let archived_versions = list_archived_versions(runtime.root(), &runtime.versioning_cfg, &path);

    let disk_json = disk_stx.map(|s| {
        serde_json::json!({
            "exists": true,
            "is_dir": s.is_dir(),
            "size": s.size,
            "inode": s.inode,
            "perm_octal": format!("{:04o}", s.permissions() & 0o7777),
            "mtime": s.mtime_sec,
            "mtime_ns": s.mtime_ns_combined(),
        })
    });

    json_ok(&serde_json::json!({
        "path": path,
        "is_dir": is_dir,
        "in_db": db_record.is_some(),
        "on_disk": on_disk,
        "sync_status": sync_status,
        "selection_state": tri_state,
        "selection": explanation,
        "metadata": db_record,
        "dir_stats": dir_stats,
        "disk": disk_json,
        "archived_versions": archived_versions,
    }))
}

fn list_archived_versions(
    root: &Path,
    cfg: &VersioningConfig,
    rel_path: &str,
) -> Vec<serde_json::Value> {
    if !cfg.is_enabled() {
        return Vec::new();
    }
    let archive_root = cfg.archive_root(root);
    let (parent, name) = sync_state::parent_and_name(rel_path);
    let search_dir = if parent.is_empty() {
        archive_root
    } else {
        archive_root.join(parent)
    };
    let Ok(rd) = fs::read_dir(&search_dir) else {
        return Vec::new();
    };
    let mut versions = Vec::new();
    for entry in rd.flatten() {
        let fname = entry.file_name().to_string_lossy().into_owned();
        if let Some((orig, ts)) = versioning::parse_archived_name(&fname) {
            if orig == name {
                let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                versions.push(serde_json::json!({
                    "name": fname,
                    "archived_at": ts,
                    "size": size,
                }));
            }
        }
    }
    versions.sort_by(|a, b| {
        b.get("archived_at")
            .and_then(|v| v.as_i64())
            .cmp(&a.get("archived_at").and_then(|v| v.as_i64()))
    });
    versions
}

fn handle_peers(runtime: &WebRuntimeState) -> Response<std::io::Cursor<Vec<u8>>> {
    let mut peers: Vec<PeerStatusSnapshot> = runtime
        .peers
        .read()
        .map(|m| m.values().cloned().collect())
        .unwrap_or_default();
    peers.sort_by(|a, b| {
        let a_conn = matches!(a.state.as_str(), "connected" | "syncing" | "idle");
        let b_conn = matches!(b.state.as_str(), "connected" | "syncing" | "idle");
        b_conn.cmp(&a_conn).then_with(|| a.address.cmp(&b.address))
    });
    let mut transfers: Vec<TransferProgress> = runtime
        .active_transfers
        .read()
        .map(|m| m.values().cloned().collect())
        .unwrap_or_default();
    transfers.sort_by(|a, b| a.started_at.cmp(&b.started_at));

    let events: Vec<SyncEvent> = runtime
        .events
        .read()
        .map(|q| q.iter().rev().cloned().collect())
        .unwrap_or_default();

    json_ok(&serde_json::json!({
        "now": now_unix(),
        "peers": peers,
        "active_transfers": transfers,
        "totals": runtime.totals_snapshot(),
        "events": events,
    }))
}

fn handle_get_selection(runtime: &WebRuntimeState) -> Response<std::io::Cursor<Vec<u8>>> {
    let web_sel = runtime.web_selection_snapshot();
    let sel = runtime.current_selection();
    let stignore_path = runtime.stignore_path();
    json_ok(&serde_json::json!({
        "generation": runtime.selection_generation(),
        "config": web_sel,
        "cli_include": sel.includes(),
        "cli_exclude": sel.excludes(),
        "stignore": {
            "path": stignore_path.to_string_lossy(),
            "exists": stignore_path.exists(),
            "rule_count": sel.ignore_rule_count(),
        },
        "non_destructive_notice": "取消勾选文件夹或文件仅停止同步该路径，绝不删除本地磁盘文件，也绝不向对端发送删除指令。"
    }))
}

fn handle_put_selection(
    runtime: &WebRuntimeState,
    request: &mut Request,
) -> Response<std::io::Cursor<Vec<u8>>> {
    #[derive(Deserialize)]
    struct SelectionUpdateReq {
        #[serde(default)]
        changes: Option<Vec<WebSelectionRule>>,
        #[serde(default)]
        rules: Option<Vec<WebSelectionRule>>,
    }
    let body: SelectionUpdateReq = match read_json_body(request) {
        Ok(b) => b,
        Err(msg) => return json_error(400, "bad_request", &msg),
    };
    let result = if let Some(changes) = body.changes {
        runtime.apply_web_selection_changes(&changes)
    } else if let Some(rules) = body.rules {
        runtime.replace_web_selection(rules)
    } else {
        return json_error(400, "bad_request", "either 'changes' or 'rules' must be provided");
    };
    match result {
        Ok(cfg) => json_ok(&serde_json::json!({
            "ok": true,
            "generation": runtime.selection_generation(),
            "config": cfg,
        })),
        Err(err) => json_error(400, "invalid_selection", &format!("{err:#}")),
    }
}

fn handle_selection_test(
    runtime: &WebRuntimeState,
    query: &HashMap<String, String>,
) -> Response<std::io::Cursor<Vec<u8>>> {
    let raw_path = query.get("path").map(String::as_str).unwrap_or("");
    let path = match sanitize_rel_dir(raw_path) {
        Ok(p) => p,
        Err(err) => return json_error(400, "invalid_path", &err.to_string()),
    };
    let is_dir = query
        .get("is_dir")
        .map(|v| v == "1" || v == "true")
        .unwrap_or_else(|| runtime.root().join(&path).is_dir());
    let sel = runtime.current_selection();
    let explanation = sel.explain_path(&path);
    let tri_state = sel.tri_state(&path, is_dir);
    let allows_traversal = sel.allows_traversal(&path, is_dir);
    json_ok(&serde_json::json!({
        "explanation": explanation,
        "tri_state": tri_state,
        "allows_traversal": allows_traversal,
    }))
}

fn handle_get_stignore(runtime: &WebRuntimeState) -> Response<std::io::Cursor<Vec<u8>>> {
    let path = runtime.stignore_path();
    let exists = path.exists();
    let content = if exists {
        fs::read_to_string(&path).unwrap_or_default()
    } else {
        String::new()
    };
    let line_count = content.lines().count();
    let rule_count = runtime.current_selection().ignore_rule_count();
    json_ok(&serde_json::json!({
        "path": path.to_string_lossy(),
        "exists": exists,
        "line_count": line_count,
        "rule_count": rule_count,
        "content": content,
    }))
}

fn handle_put_stignore(
    runtime: &WebRuntimeState,
    request: &mut Request,
) -> Response<std::io::Cursor<Vec<u8>>> {
    #[derive(Deserialize)]
    struct StignoreUpdateReq {
        content: String,
    }
    let body: StignoreUpdateReq = match read_json_body(request) {
        Ok(b) => b,
        Err(msg) => return json_error(400, "bad_request", &msg),
    };
    match runtime.update_stignore(&body.content) {
        Ok((path, backup, rule_count)) => json_ok(&serde_json::json!({
            "ok": true,
            "path": path.to_string_lossy(),
            "backup": backup.map(|p| p.to_string_lossy().into_owned()),
            "rule_count": rule_count,
            "generation": runtime.selection_generation(),
        })),
        Err(err) => json_error(400, "invalid_stignore", &format!("{err:#}")),
    }
}

fn read_json_body<T: for<'de> Deserialize<'de>>(request: &mut Request) -> std::result::Result<T, String> {
    let mut raw = Vec::new();
    request
        .as_reader()
        .take(MAX_WEB_REQUEST_BODY + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("read request body: {e}"))?;
    if raw.len() as u64 > MAX_WEB_REQUEST_BODY {
        return Err("request body too large".to_owned());
    }
    serde_json::from_slice(&raw).map_err(|e| format!("invalid JSON: {e}"))
}

fn json_ok<T: Serialize>(value: &T) -> Response<std::io::Cursor<Vec<u8>>> {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    Response::from_data(body)
        .with_status_code(StatusCode(200))
        .with_header(header("Content-Type", "application/json; charset=utf-8"))
        .with_header(header("Cache-Control", "no-store"))
}

fn json_error(
    status: u16,
    code: &str,
    message: &str,
) -> Response<std::io::Cursor<Vec<u8>>> {
    let body = serde_json::to_vec(&serde_json::json!({
        "error": code,
        "message": message,
    }))
    .unwrap_or_else(|_| b"{}".to_vec());
    Response::from_data(body)
        .with_status_code(StatusCode(status))
        .with_header(header("Content-Type", "application/json; charset=utf-8"))
        .with_header(header("Cache-Control", "no-store"))
}

fn header(name: &str, value: &str) -> Header {
    Header::from_bytes(name.as_bytes(), value.as_bytes()).expect("valid HTTP header")
}

fn parse_query(query: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    if query.is_empty() {
        return map;
    }
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (percent_decode(k), percent_decode(v)),
            None => (percent_decode(pair), String::new()),
        };
        map.insert(k, v);
    }
    map
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn escape_like(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            other => out.push(other),
        }
    }
    out
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs() as i64
}

fn format_utc_timestamp(unix_secs: i64) -> String {
    let secs = unix_secs.max(0);
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let hh = rem / 3_600;
    let mm = (rem % 3_600) / 60;
    let ss = rem % 60;
    // Civil date from days since 1970-01-01 (Howard Hinnant algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}{m:02}{d:02}-{hh:02}{mm:02}{ss:02}")
}
