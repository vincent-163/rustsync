//! Unified multi-folder daemon engine (`rustsync daemon --config <PATH>`).
//!
//! Hosts any mix of `sync-server`, `sync-client`, `snapshot-publisher`, and
//! `snapshot-subscriber` folders inside a single resident process with:
//! - TOML (or JSON) configuration with `${ENV_VAR}` secret placeholder
//!   expansion at runtime and placeholder preservation on atomic `0600` saves.
//! - A zero-disruption `SharedListener` multiplexing multiple listening folders
//!   (`snapshot-publisher` and `sync-server`) over one TCP port using TLS-PSK
//!   identity lookup and SRPEH `share_id` dispatch.
//! - Independent per-folder lifecycle (`start` / `stop` / hot `add` / `update`
//!   / `delete`) without interrupting sibling folders' active sessions.

use crate::bcachefs;
use crate::secret::ShareKey;
use crate::selective::SyncSelection;
use crate::snapshot_fs::{SnapshotFsBackend, SnapshotFsBackendChoice};
use crate::snapshot_manifest::{resolve_index_root, SeedVerifyMode, DEFAULT_SNAPSHOT_PIECE_SIZE};
use crate::snapshot_node::{
    now_unix_ms, ActiveTcpTracker, PublisherConfig, SnapshotPublisher, SnapshotPublisherDispatcher,
    SnapshotSubscriber, SnapshotSubscriberControl, SubscriberConfig,
    DEFAULT_PUBLISHER_IO_CONCURRENCY, DEFAULT_SUBSCRIBER_IO_CONCURRENCY,
};
use crate::snapshot_policy::{
    parse_duration_secs, SnapshotPickPolicy, SnapshotScheduleConfig, DEFAULT_EXP_FACTOR,
    DEFAULT_GC_GRACE_SECS, DEFAULT_MIN_RETAIN,
};
use crate::srpeh;
use crate::sync_session::{InitialConflictPolicy, SyncNode};
use crate::tls;
use crate::versioning::{
    VersioningConfig, VersioningMode, DEFAULT_ARCHIVE_DIR, DEFAULT_CLEANUP_INTERVAL_SECS,
    DEFAULT_MAX_AGE_SECS,
};
use crate::watcher::{WatchMode, DEFAULT_RESCAN_INTERVAL_SECS};
use crate::webui::{mask_share_key, SyncWebUiServer, WebNodeConfig, WebRuntimeState};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

// ============================================================================
// Configuration Model (TOML / JSON with `${ENV_VAR}` placeholder preservation)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FolderMode {
    SyncServer,
    SyncClient,
    SnapshotPublisher,
    SnapshotSubscriber,
}

impl FolderMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SyncServer => "sync-server",
            Self::SyncClient => "sync-client",
            Self::SnapshotPublisher => "snapshot-publisher",
            Self::SnapshotSubscriber => "snapshot-subscriber",
        }
    }

    pub fn is_listener(&self) -> bool {
        matches!(self, Self::SyncServer | Self::SnapshotPublisher)
    }

    pub fn is_snapshot(&self) -> bool {
        matches!(self, Self::SnapshotPublisher | Self::SnapshotSubscriber)
    }
}

fn default_device_name() -> String {
    "rustsync".to_owned()
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DaemonSection {
    #[serde(default = "default_device_name")]
    pub device_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_listen: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_token: Option<String>,
}

impl Default for DaemonSection {
    fn default() -> Self {
        Self {
            device_name: default_device_name(),
            listen: None,
            web_listen: None,
            web_token: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FolderConfig {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub mode: FolderMode,
    pub root: PathBuf,
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ignore_file: Option<PathBuf>,
    #[serde(default)]
    pub ignore_perms: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude: Option<String>,

    // Sync server / client fields
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep_alive: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watch_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rescan_interval_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub versioning: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub versioning_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub versioning_max_age_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub versioning_cleanup_interval_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_conflict_policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bcachefs_anchor_snapshot: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_discovery: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trackers: Vec<String>,

    // Snapshot publisher fields
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subpath: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fs_backend: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_interval: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exp_factor: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_min_retain: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_max_ttl: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_gc_grace_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub piece_size: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publish_immediately: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub io_concurrency: Option<usize>,

    // Snapshot subscriber fields
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pick_policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed_from: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed_verify: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconnect_secs: Option<u64>,
}

impl FolderConfig {
    pub fn display_label(&self) -> String {
        self.label
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.id)
            .to_owned()
    }

    /// Return a sanitized JSON view of the folder configuration that never
    /// reveals expanded secret values while preserving `${ENV_VAR}` placeholders.
    pub fn to_sanitized_json(&self) -> serde_json::Value {
        let mut val = serde_json::to_value(self).unwrap_or_else(|_| serde_json::json!({}));
        let key_is_placeholder = is_env_placeholder(&self.key);
        let key_masked = expand_env_placeholders(&self.key)
            .ok()
            .map(|k| mask_share_key(&k))
            .unwrap_or_else(|| "****".to_owned());
        if let Some(obj) = val.as_object_mut() {
            obj.insert(
                "key".to_owned(),
                serde_json::Value::String(if key_is_placeholder {
                    self.key.clone()
                } else {
                    String::new()
                }),
            );
            obj.insert(
                "key_is_placeholder".to_owned(),
                serde_json::Value::Bool(key_is_placeholder),
            );
            obj.insert(
                "key_masked".to_owned(),
                serde_json::Value::String(key_masked),
            );
        }
        val
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DaemonConfig {
    #[serde(default)]
    pub daemon: DaemonSection,
    #[serde(default)]
    pub folders: Vec<FolderConfig>,
}

impl DaemonConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("read daemon config {}", path.display()))?;
        Self::parse_str(&raw, path)
    }

    pub fn parse_str(raw: &str, path_hint: &Path) -> Result<Self> {
        let is_json = path_hint
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("json"))
            || raw.trim_start().starts_with('{');
        let cfg: DaemonConfig = if is_json {
            serde_json::from_str(raw)
                .with_context(|| format!("parse JSON daemon config {}", path_hint.display()))?
        } else {
            toml::from_str(raw)
                .with_context(|| format!("parse TOML daemon config {}", path_hint.display()))?
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn to_formatted_string(&self, path_hint: &Path) -> Result<String> {
        let is_json = path_hint
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("json"));
        if is_json {
            Ok(serde_json::to_string_pretty(self)?)
        } else {
            Ok(toml::to_string_pretty(self)?)
        }
    }

    /// Atomically persist the raw configuration (preserving `${ENV_VAR}`
    /// placeholders untouched) with `0600` permissions + `fsync` + `rename`.
    pub fn save_atomic(&self, path: &Path) -> Result<()> {
        self.validate()?;
        let body = self.to_formatted_string(path)?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)
            .with_context(|| format!("create config dir {}", parent.display()))?;
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("config.toml");
        let tmp = parent.join(format!(
            ".{file_name}.tmp.{}.{}",
            std::process::id(),
            now_unix_ms()
        ));
        {
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)
                .with_context(|| format!("create temp config {}", tmp.display()))?;
            f.write_all(body.as_bytes())?;
            f.sync_all()?;
        }
        fs::rename(&tmp, path).with_context(|| {
            format!(
                "atomically replace config {} from {}",
                path.display(),
                tmp.display()
            )
        })?;
        Ok(())
    }

    pub fn resolved_web_token(&self) -> Result<Option<String>> {
        if let Some(raw) = self
            .daemon
            .web_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let expanded = expand_env_placeholders(raw)
                .context("expand daemon.web_token environment placeholder")?;
            let trimmed = expanded.trim().to_owned();
            if !trimmed.is_empty() {
                return Ok(Some(trimmed));
            }
        }
        Ok(std::env::var("RUSTSYNC_WEB_TOKEN")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty()))
    }

    pub fn validate(&self) -> Result<()> {
        let mut ids = HashSet::new();
        // Track (effective_listen, tls_identity) and (effective_listen, share_id)
        // across enabled listening folders so two folders on the same port cannot
        // collide on routing identity.
        let mut listener_tls_ids: HashMap<(String, Vec<u8>), String> = HashMap::new();
        let mut listener_share_ids: HashMap<(String, [u8; 20]), String> = HashMap::new();

        for f in &self.folders {
            validate_folder_id(&f.id)?;
            if !ids.insert(f.id.clone()) {
                bail!("duplicate folder id '{}'", f.id);
            }
            let parsed_key = validate_folder_fields(f, &self.daemon)?;
            if f.enabled && f.mode.is_listener() {
                let effective_listen = effective_listen_addr(f, &self.daemon)?;
                let tls_id = parsed_key.tls_identity().into_bytes();
                if let Some(prev) =
                    listener_tls_ids.insert((effective_listen.clone(), tls_id), f.id.clone())
                {
                    bail!(
                        "folders '{}' and '{}' share the same listener '{}' and identical ShareKey TLS identity",
                        prev,
                        f.id,
                        effective_listen
                    );
                }
                let share_id = parsed_key.share_id();
                if let Some(prev) =
                    listener_share_ids.insert((effective_listen.clone(), share_id), f.id.clone())
                {
                    bail!(
                        "folders '{}' and '{}' share the same listener '{}' and identical share_id",
                        prev,
                        f.id,
                        effective_listen
                    );
                }
            }
        }
        Ok(())
    }
}

pub fn is_env_placeholder(raw: &str) -> bool {
    let t = raw.trim();
    t.starts_with("${") && t.ends_with('}') && t.len() > 3 && !t[2..t.len() - 1].contains('}')
}

/// Expand all `${ENV_VAR}` placeholders in `raw` using process environment variables.
pub fn expand_env_placeholders(raw: &str) -> Result<String> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find('}') else {
            bail!("unclosed '${{' placeholder in value");
        };
        let var_name = after[..end].trim();
        if var_name.is_empty()
            || !var_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            bail!("invalid environment variable name '${{{var_name}}}'");
        }
        let val = std::env::var(var_name)
            .with_context(|| format!("environment variable '{var_name}' is not set"))?;
        out.push_str(&val);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn validate_folder_id(id: &str) -> Result<()> {
    if id.is_empty() || id.len() > 64 {
        bail!("folder id must be 1..=64 characters");
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        bail!("folder id '{id}' may only contain ASCII letters, digits, '-' and '_'");
    }
    Ok(())
}

fn effective_listen_addr(f: &FolderConfig, daemon: &DaemonSection) -> Result<String> {
    let addr = f
        .listen
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            daemon
                .listen
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .ok_or_else(|| {
            anyhow::anyhow!(
                "folder '{}' ({}) requires either daemon.listen or folder.listen",
                f.id,
                f.mode.as_str()
            )
        })?;
    Ok(addr.to_owned())
}

fn validate_folder_fields(f: &FolderConfig, daemon: &DaemonSection) -> Result<ShareKey> {
    if f.root.as_os_str().is_empty() {
        bail!("folder '{}': root path cannot be empty", f.id);
    }
    let expanded_key = expand_env_placeholders(&f.key)
        .with_context(|| format!("folder '{}': expand key", f.id))?;
    let key = ShareKey::parse(expanded_key.trim())
        .with_context(|| format!("folder '{}': invalid share key", f.id))?;

    if let Some(pid) = f.peer_id.as_deref().filter(|s| !s.trim().is_empty()) {
        parse_peer_id_hex(pid).with_context(|| format!("folder '{}': invalid peer_id", f.id))?;
    }

    match f.mode {
        FolderMode::SyncServer => {
            let _ = effective_listen_addr(f, daemon)?;
            validate_sync_common(f)?;
        }
        FolderMode::SyncClient => {
            if f.peer
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_none()
            {
                bail!("folder '{}': sync-client requires 'peer' address", f.id);
            }
            validate_sync_common(f)?;
        }
        FolderMode::SnapshotPublisher => {
            let _ = effective_listen_addr(f, daemon)?;
            if let Some(iv) = f.snapshot_interval.as_deref() {
                let s = parse_duration_secs(iv)
                    .with_context(|| format!("folder '{}': invalid snapshot_interval", f.id))?;
                if s <= 0.0 {
                    bail!("folder '{}': snapshot_interval must be > 0", f.id);
                }
            }
            if let Some(ef) = f.exp_factor {
                if !ef.is_finite() || ef <= 1.0 {
                    bail!("folder '{}': exp_factor must be > 1.0", f.id);
                }
            }
            if let Some(mt) = f.snapshot_max_ttl.as_deref() {
                let _ = parse_duration_secs(mt)
                    .with_context(|| format!("folder '{}': invalid snapshot_max_ttl", f.id))?;
            }
            if let Some(fb) = f.fs_backend.as_deref() {
                let _ = SnapshotFsBackendChoice::parse(fb)
                    .with_context(|| format!("folder '{}': invalid fs_backend", f.id))?;
            }
            if let Some(ps) = f.piece_size {
                crate::snapshot_manifest::validate_piece_size(ps)
                    .with_context(|| format!("folder '{}': invalid piece_size", f.id))?;
            }
            if let Some(c) = f.io_concurrency {
                if c == 0 || c > 128 {
                    bail!("folder '{}': io_concurrency must be 1..=128 (got {c})", f.id);
                }
            }
        }
        FolderMode::SnapshotSubscriber => {
            if f.peer
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_none()
            {
                bail!(
                    "folder '{}': snapshot-subscriber requires 'peer' address",
                    f.id
                );
            }
            if let Some(pp) = f.pick_policy.as_deref() {
                let _ = SnapshotPickPolicy::parse(pp)
                    .with_context(|| format!("folder '{}': invalid pick_policy", f.id))?;
            }
            if let Some(fb) = f.fs_backend.as_deref() {
                let _ = SnapshotFsBackendChoice::parse(fb)
                    .with_context(|| format!("folder '{}': invalid fs_backend", f.id))?;
            }
            if let Some(sv) = f.seed_verify.as_deref() {
                let _ = SeedVerifyMode::parse(sv)
                    .with_context(|| format!("folder '{}': invalid seed_verify", f.id))?;
            }
            if let Some(c) = f.io_concurrency {
                if c == 0 || c > 128 {
                    bail!("folder '{}': io_concurrency must be 1..=128 (got {c})", f.id);
                }
            }
        }
    }
    Ok(key)
}

fn validate_sync_common(f: &FolderConfig) -> Result<()> {
    if let Some(wm) = f.watch_mode.as_deref() {
        let _ = WatchMode::parse(wm)
            .with_context(|| format!("folder '{}': invalid watch_mode", f.id))?;
    }
    if let Some(vm) = f.versioning.as_deref() {
        let _ = VersioningMode::parse(vm)
            .with_context(|| format!("folder '{}': invalid versioning", f.id))?;
    }
    if let Some(cp) = f.initial_conflict_policy.as_deref() {
        let _ = InitialConflictPolicy::parse(cp)
            .with_context(|| format!("folder '{}': invalid initial_conflict_policy", f.id))?;
    }
    Ok(())
}

fn parse_peer_id_hex(value: &str) -> Result<[u8; 20]> {
    let bytes = hex::decode(value.trim()).context("decode peer_id hex")?;
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("peer_id must be exactly 20 bytes (40 hex chars)"))
}

// ============================================================================
// Zero-Disruption Shared TCP Listener (Multi-Folder TLS-PSK + SRPEH Router)
// ============================================================================

#[derive(Clone)]
pub enum RouteTarget {
    SyncServer(SyncNode, Arc<ActiveTcpTracker>),
    SnapshotPublisher(SnapshotPublisherDispatcher),
}

#[derive(Clone)]
struct RouteEntry {
    folder_id: String,
    tls_identity: Vec<u8>,
    tls_psk: Vec<u8>,
    share_id: [u8; 20],
    target: RouteTarget,
}

pub struct SharedListener {
    configured_addr: String,
    local_addr: SocketAddr,
    routes: Arc<RwLock<HashMap<String, RouteEntry>>>,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl SharedListener {
    pub fn bind(listen_addr: &str) -> Result<Self> {
        let listener = TcpListener::bind(listen_addr)
            .with_context(|| format!("bind shared daemon listener on {listen_addr}"))?;
        let local_addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let routes: Arc<RwLock<HashMap<String, RouteEntry>>> =
            Arc::new(RwLock::new(HashMap::new()));
        let stop = Arc::new(AtomicBool::new(false));

        let routes_loop = Arc::clone(&routes);
        let stop_loop = Arc::clone(&stop);
        let join = thread::spawn(move || {
            run_shared_accept_loop(listener, routes_loop, stop_loop);
        });

        eprintln!("[rustsync-daemon] shared transport listener bound on {local_addr}");
        Ok(Self {
            configured_addr: listen_addr.to_owned(),
            local_addr,
            routes,
            stop,
            join: Some(join),
        })
    }

    pub fn configured_addr(&self) -> &str {
        &self.configured_addr
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn register_route(
        &self,
        folder_id: &str,
        key: &ShareKey,
        target: RouteTarget,
    ) -> Result<()> {
        let tls_identity = key.tls_identity().into_bytes();
        let tls_psk = key.tls_psk()?;
        let share_id = key.share_id();
        let mut map = self.routes.write().unwrap();
        for (existing_id, entry) in map.iter() {
            if existing_id != folder_id {
                if entry.tls_identity == tls_identity {
                    bail!(
                        "shared listener TLS identity conflict between '{}' and '{}'",
                        existing_id,
                        folder_id
                    );
                }
                if entry.share_id == share_id {
                    bail!(
                        "shared listener share_id conflict between '{}' and '{}'",
                        existing_id,
                        folder_id
                    );
                }
            }
        }
        map.insert(
            folder_id.to_owned(),
            RouteEntry {
                folder_id: folder_id.to_owned(),
                tls_identity,
                tls_psk,
                share_id,
                target,
            },
        );
        Ok(())
    }

    pub fn unregister_route(&self, folder_id: &str) {
        if let Ok(mut map) = self.routes.write() {
            map.remove(folder_id);
        }
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.local_addr);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

impl Drop for SharedListener {
    fn drop(&mut self) {
        self.stop();
    }
}

fn run_shared_accept_loop(
    listener: TcpListener,
    routes: Arc<RwLock<HashMap<String, RouteEntry>>>,
    stop: Arc<AtomicBool>,
) {
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, peer_addr)) => {
                let _ = stream.set_nonblocking(false);
                let routes_conn = Arc::clone(&routes);
                thread::spawn(move || {
                    if let Err(err) = dispatch_shared_connection(stream, peer_addr, routes_conn) {
                        eprintln!("[rustsync-daemon] connection from {peer_addr} ended: {err:#}");
                    }
                });
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(50));
            }
            Err(err) => {
                eprintln!("[rustsync-daemon] shared accept error: {err}");
                thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

fn dispatch_shared_connection(
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    routes: Arc<RwLock<HashMap<String, RouteEntry>>>,
) -> Result<()> {
    let _ = stream.set_nodelay(true);
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    stream.set_write_timeout(Some(Duration::from_secs(120)))?;

    let mut preface = [0_u8; 1];
    let peeked = match stream.peek(&mut preface) {
        Ok(n) => n,
        Err(err)
            if err.kind() == io::ErrorKind::WouldBlock
                || err.kind() == io::ErrorKind::TimedOut =>
        {
            return Ok(());
        }
        Err(err) => return Err(err.into()),
    };
    if peeked == 0 {
        return Ok(());
    }

    let peer_str = peer_addr.to_string();

    // 1. TLS-PSK ClientHello (`0x16`): route by negotiated PSK identity.
    if preface[0] == 0x16 {
        let lookup_routes = Arc::clone(&routes);
        let (tls_stream, matched_identity) = tls::accept_psk_multi(stream, move |identity| {
            let map = lookup_routes.read().ok()?;
            map.values()
                .find(|entry| entry.tls_identity.as_slice() == identity)
                .map(|entry| entry.tls_psk.clone())
        })
        .with_context(|| format!("shared TLS-PSK handshake from {peer_addr}"))?;

        let target = {
            let map = routes.read().unwrap();
            map.values()
                .find(|entry| entry.tls_identity == matched_identity)
                .map(|entry| (entry.folder_id.clone(), entry.target.clone()))
        };
        let Some((_folder_id, target)) = target else {
            bail!("no active route for matched TLS-PSK identity from {peer_addr}");
        };
        return match target {
            RouteTarget::SnapshotPublisher(disp) => disp.handle_tls_connection(tls_stream, peer_addr),
            RouteTarget::SyncServer(node, tracker) => {
                let Some(_tcp_guard) = tracker.register(tls_stream.get_ref()) else {
                    bail!("sync-server folder stopped before handling TLS connection from {peer_addr}");
                };
                let res = node.handle_prehandshaked_tls(tls_stream, &peer_str);
                if let Some(rt) = node.web_runtime() {
                    rt.peer_disconnected(
                        &peer_str,
                        res.as_ref().err().map(|e| format!("{e:#}")),
                        false,
                    );
                }
                res
            }
        };
    }

    // 2. SRPEH (`RESSN\0`): read plaintext initial request to inspect `share_id`.
    if preface[0] == srpeh::SRPEH_MAGIC[0] {
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        let initial = srpeh::read_initial_request(&mut stream)
            .with_context(|| format!("read SRPEH initial request from {peer_addr}"))?;
        let target = {
            let map = routes.read().unwrap();
            map.values().find_map(|entry| match &entry.target {
                RouteTarget::SyncServer(node, tracker)
                    if entry.share_id.as_slice() == initial.share_id.as_slice() =>
                {
                    Some((node.clone(), Arc::clone(tracker)))
                }
                _ => None,
            })
        };
        let Some((node, tracker)) = target else {
            bail!(
                "no sync-server folder matches SRPEH share_id {} from {peer_addr}",
                hex::encode(&initial.share_id)
            );
        };
        let Some(_tcp_guard) = tracker.register(&stream) else {
            bail!("sync-server folder stopped before handling SRPEH connection from {peer_addr}");
        };
        let res = node.handle_preparsed_srpeh(stream, &initial, &peer_str);
        if let Some(rt) = node.web_runtime() {
            rt.peer_disconnected(
                &peer_str,
                res.as_ref().err().map(|e| format!("{e:#}")),
                false,
            );
        }
        return res;
    }

    // 3. Fallback: legacy pre-SRPEH tunnel check preface (when a single sync-server is active).
    let sync_servers: Vec<(SyncNode, Arc<ActiveTcpTracker>)> = {
        let map = routes.read().unwrap();
        map.values()
            .filter_map(|e| match &e.target {
                RouteTarget::SyncServer(n, tracker) => Some((n.clone(), Arc::clone(tracker))),
                _ => None,
            })
            .collect()
    };
    if sync_servers.len() == 1 {
        let (node, tracker) = &sync_servers[0];
        let Some(_tcp_guard) = tracker.register(&stream) else {
            bail!("sync-server folder stopped before handling legacy connection from {peer_addr}");
        };
        let res = node.serve_stream_with_peer_pub(stream, &peer_str);
        if let Some(rt) = node.web_runtime() {
            rt.peer_disconnected(
                &peer_str,
                res.as_ref().err().map(|e| format!("{e:#}")),
                false,
            );
        }
        return res;
    }

    bail!(
        "unsupported preface 0x{:02x} from {peer_addr} (active sync-servers={})",
        preface[0],
        sync_servers.len()
    );
}

// ============================================================================
// Managed Folder Runtime & DaemonManager
// ============================================================================

enum FolderControl {
    None,
    SnapshotPublisher(SnapshotPublisherDispatcher),
    SnapshotSubscriber(SnapshotSubscriberControl),
    SyncServer(Arc<ActiveTcpTracker>),
}

impl FolderControl {
    fn shutdown_and_stop(&self) -> usize {
        match self {
            Self::None => 0,
            Self::SnapshotPublisher(disp) => disp.shutdown_and_stop(),
            Self::SnapshotSubscriber(ctrl) => ctrl.shutdown_and_stop(),
            Self::SyncServer(tracker) => tracker.shutdown_all(),
        }
    }

    fn active_connection_count(&self) -> usize {
        match self {
            Self::None => 0,
            Self::SnapshotPublisher(disp) => disp.active_connection_count(),
            Self::SnapshotSubscriber(ctrl) => ctrl.active_connection_count(),
            Self::SyncServer(tracker) => tracker.active_count(),
        }
    }

    fn active_lease_count(&self) -> usize {
        match self {
            Self::SnapshotPublisher(disp) => disp.active_lease_count(),
            _ => 0,
        }
    }
}

struct ManagedFolder {
    config: FolderConfig,
    running: bool,
    last_error: Option<String>,
    runtime: Arc<WebRuntimeState>,
    stop_flag: Option<Arc<AtomicBool>>,
    control: FolderControl,
    join: Option<JoinHandle<()>>,
    uses_shared_listener: bool,
    effective_endpoint: String,
    share_id_hex: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct FolderSummaryJson {
    pub id: String,
    pub label: String,
    pub mode: String,
    pub enabled: bool,
    pub running: bool,
    pub last_error: Option<String>,
    pub root: String,
    pub subpath: Option<String>,
    pub share_id: String,
    pub role: String,
    pub endpoint: String,
    pub phase: String,
    pub file_count: u64,
    pub dir_count: u64,
    pub total_size: u64,
    pub snapshot_count: usize,
    pub latest_snapshot: Option<String>,
    pub peers_connected: usize,
    pub scan_active: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct DaemonSummaryJson {
    pub daemon_mode: bool,
    pub device_name: String,
    pub listen: Option<String>,
    pub listen_actual: Option<String>,
    pub config_path: Option<String>,
    pub default_folder_id: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct FoldersListResponse {
    pub daemon: DaemonSummaryJson,
    pub folders: Vec<FolderSummaryJson>,
}

pub struct DaemonManager {
    config_path: PathBuf,
    config: RwLock<DaemonConfig>,
    shared_listener: Option<Arc<std::sync::Mutex<SharedListener>>>,
    shared_listen_addr: Option<SocketAddr>,
    shared_listen_cfg: Option<String>,
    folders: RwLock<HashMap<String, ManagedFolder>>,
    folder_order: RwLock<Vec<String>>,
    global_stop: Arc<AtomicBool>,
    test_fs_backend: Option<Arc<dyn SnapshotFsBackend>>,
}

impl DaemonManager {
    pub fn from_config_file(config_path: PathBuf) -> Result<Arc<Self>> {
        let cfg = DaemonConfig::load(&config_path)?;
        Self::new_inner(config_path, cfg, None)
    }

    #[doc(hidden)]
    pub fn from_config_with_test_backend(
        config_path: PathBuf,
        cfg: DaemonConfig,
        backend: Option<Arc<dyn SnapshotFsBackend>>,
    ) -> Result<Arc<Self>> {
        cfg.validate()?;
        Self::new_inner(config_path, cfg, backend)
    }

    fn new_inner(
        config_path: PathBuf,
        cfg: DaemonConfig,
        test_fs_backend: Option<Arc<dyn SnapshotFsBackend>>,
    ) -> Result<Arc<Self>> {
        let (shared_listener, shared_listen_addr, shared_listen_cfg) =
            if let Some(listen) = cfg
                .daemon
                .listen
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let sl = SharedListener::bind(listen)?;
                let actual = sl.local_addr();
                (
                    Some(Arc::new(std::sync::Mutex::new(sl))),
                    Some(actual),
                    Some(listen.to_owned()),
                )
            } else {
                (None, None, None)
            };

        let mut folders_map = HashMap::new();
        let mut order = Vec::new();
        for f in &cfg.folders {
            let placeholder = build_stopped_folder(f, &cfg.daemon, shared_listen_addr);
            order.push(f.id.clone());
            folders_map.insert(f.id.clone(), placeholder);
        }

        Ok(Arc::new(Self {
            config_path,
            config: RwLock::new(cfg),
            shared_listener,
            shared_listen_addr,
            shared_listen_cfg,
            folders: RwLock::new(folders_map),
            folder_order: RwLock::new(order),
            global_stop: Arc::new(AtomicBool::new(false)),
            test_fs_backend,
        }))
    }

    pub fn shared_listen_addr(&self) -> Option<SocketAddr> {
        self.shared_listen_addr
    }

    pub fn stop_handle(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.global_stop)
    }

    pub fn resolved_web_token(&self) -> Result<Option<String>> {
        self.config.read().unwrap().resolved_web_token()
    }

    pub fn web_listen(&self) -> Option<String> {
        self.config
            .read()
            .unwrap()
            .daemon
            .web_listen
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    }

    /// Start all enabled folders configured in `config.toml`.
    /// Individual folder startup errors are recorded in `last_error` so one
    /// broken folder never takes down sibling folders or the WebUI.
    pub fn start_all(&self) {
        let ids: Vec<String> = self.folder_order.read().unwrap().clone();
        for id in ids {
            let enabled = self
                .folders
                .read()
                .unwrap()
                .get(&id)
                .is_some_and(|m| m.config.enabled);
            if enabled {
                if let Err(err) = self.start_folder(&id) {
                    eprintln!("[rustsync-daemon] folder '{id}' failed to start: {err:#}");
                }
            }
        }
    }

    /// Gracefully stop every running folder and the shared transport listener.
    pub fn stop_all(&self) {
        self.global_stop.store(true, Ordering::SeqCst);
        let ids: Vec<String> = self.folder_order.read().unwrap().clone();
        for id in ids {
            let _ = self.stop_folder_internal(&id, false);
        }
        if let Some(sl) = &self.shared_listener {
            if let Ok(mut guard) = sl.lock() {
                guard.stop();
            }
        }
    }

    /// Spawn the shared embedded WebUI if `daemon.web_listen` is configured.
    pub fn spawn_webui(self: &Arc<Self>) -> Result<Option<SocketAddr>> {
        let Some(listen) = self.web_listen() else {
            return Ok(None);
        };
        let token = self.resolved_web_token()?;
        let server = SyncWebUiServer::bind_daemon(&listen, Arc::clone(self), token)?;
        let addr = server.local_addr()?;
        server.spawn();
        Ok(Some(addr))
    }

    pub fn resolve_runtime(&self, folder_id: Option<&str>) -> Option<(String, Arc<WebRuntimeState>)> {
        let map = self.folders.read().ok()?;
        if let Some(req) = folder_id.map(str::trim).filter(|s| !s.is_empty()) {
            let f = map.get(req)?;
            return Some((req.to_owned(), Arc::clone(&f.runtime)));
        }
        let order = self.folder_order.read().ok()?;
        let first_id = order.first()?;
        let f = map.get(first_id)?;
        Some((first_id.clone(), Arc::clone(&f.runtime)))
    }

    pub fn get_folder_config_sanitized(&self, id: &str) -> Option<serde_json::Value> {
        self.folders
            .read()
            .ok()?
            .get(id)
            .map(|m| m.config.to_sanitized_json())
    }

    #[doc(hidden)]
    pub fn folder_active_connection_count(&self, id: &str) -> usize {
        self.folders
            .read()
            .ok()
            .and_then(|map| map.get(id).map(|m| m.control.active_connection_count()))
            .unwrap_or(0)
    }

    #[doc(hidden)]
    pub fn folder_active_lease_count(&self, id: &str) -> usize {
        self.folders
            .read()
            .ok()
            .and_then(|map| map.get(id).map(|m| m.control.active_lease_count()))
            .unwrap_or(0)
    }

    pub fn list_folders(&self) -> FoldersListResponse {
        let cfg = self.config.read().unwrap();
        let order = self.folder_order.read().unwrap();
        let map = self.folders.read().unwrap();

        let mut list = Vec::with_capacity(order.len());
        for id in order.iter() {
            if let Some(m) = map.get(id) {
                list.push(summarize_managed_folder(m));
            }
        }

        FoldersListResponse {
            daemon: DaemonSummaryJson {
                daemon_mode: true,
                device_name: cfg.daemon.device_name.clone(),
                listen: self.shared_listen_cfg.clone(),
                listen_actual: self.shared_listen_addr.map(|a| a.to_string()),
                config_path: Some(self.config_path.to_string_lossy().into_owned()),
                default_folder_id: order.first().cloned(),
            },
            folders: list,
        }
    }

    pub fn add_folder(&self, new_cfg: FolderConfig) -> Result<FolderSummaryJson> {
        {
            let mut cfg = self.config.write().unwrap();
            let mut candidate = cfg.clone();
            candidate.folders.push(new_cfg.clone());
            candidate.validate()?;
            candidate.save_atomic(&self.config_path)?;
            *cfg = candidate;
        }

        let daemon_sec = self.config.read().unwrap().daemon.clone();
        let entry = build_stopped_folder(&new_cfg, &daemon_sec, self.shared_listen_addr);
        {
            let mut map = self.folders.write().unwrap();
            let mut order = self.folder_order.write().unwrap();
            map.insert(new_cfg.id.clone(), entry);
            order.push(new_cfg.id.clone());
        }

        if new_cfg.enabled {
            let _ = self.start_folder(&new_cfg.id);
        }
        self.folder_summary(&new_cfg.id)
            .ok_or_else(|| anyhow::anyhow!("folder '{}' disappeared after add", new_cfg.id))
    }

    /// Merge a JSON object patch onto an existing folder configuration, ensuring
    /// omitted/undisplayed optional fields are never silently cleared, while
    /// explicit `null` values still clear optional fields and blank/null `key`
    /// preserves the existing key (including `${ENV_VAR}` placeholders).
    ///
    /// Returns `(FolderSummaryJson, hot_reloaded)` where `hot_reloaded == true`
    /// indicates an in-place schedule/label update without stopping the folder
    /// or interrupting active TCP streams / `ConnLease`s.
    pub fn update_folder_patch(
        &self,
        id: &str,
        patch: serde_json::Value,
    ) -> Result<(FolderSummaryJson, bool)> {
        let Some(patch_map) = patch.as_object() else {
            bail!("folder update payload must be a JSON object");
        };
        let existing = self
            .folders
            .read()
            .unwrap()
            .get(id)
            .map(|m| m.config.clone())
            .ok_or_else(|| anyhow::anyhow!("folder '{id}' not found"))?;

        let mut merged_val = serde_json::to_value(&existing)?;
        let merged_obj = merged_val
            .as_object_mut()
            .ok_or_else(|| anyhow::anyhow!("internal error serializing folder config"))?;

        for (k, v) in patch_map {
            if k == "key_is_placeholder" || k == "key_masked" {
                continue;
            }
            if k == "id" {
                if let Some(s) = v.as_str() {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() && trimmed != id {
                        bail!("folder id cannot be renamed in place ('{id}' != '{trimmed}')");
                    }
                }
                continue;
            }
            if k == "key" {
                match v {
                    serde_json::Value::Null => continue,
                    serde_json::Value::String(s) if s.trim().is_empty() => continue,
                    _ => {}
                }
            }
            merged_obj.insert(k.clone(), v.clone());
        }
        merged_obj.insert("id".to_owned(), serde_json::Value::String(id.to_owned()));

        let updated: FolderConfig = serde_json::from_value(merged_val)
            .with_context(|| format!("deserialize merged folder config for '{id}'"))?;
        self.apply_folder_update(id, updated)
    }

    pub fn update_folder(&self, id: &str, mut updated: FolderConfig) -> Result<FolderSummaryJson> {
        if updated.id.trim().is_empty() {
            updated.id = id.to_owned();
        }
        if updated.id != id {
            bail!(
                "folder id cannot be renamed in place ('{id}' != '{}')",
                updated.id
            );
        }

        let existing = self
            .folders
            .read()
            .unwrap()
            .get(id)
            .map(|m| m.config.clone())
            .ok_or_else(|| anyhow::anyhow!("folder '{id}' not found"))?;

        preserve_omitted_fields(&existing, &mut updated);
        let (summary, _hot) = self.apply_folder_update(id, updated)?;
        Ok(summary)
    }

    fn apply_folder_update(
        &self,
        id: &str,
        mut updated: FolderConfig,
    ) -> Result<(FolderSummaryJson, bool)> {
        if updated.id.trim().is_empty() {
            updated.id = id.to_owned();
        }
        if updated.id != id {
            bail!(
                "folder id cannot be renamed in place ('{id}' != '{}')",
                updated.id
            );
        }

        let (existing_cfg, is_running) = {
            let map = self.folders.read().unwrap();
            let Some(m) = map.get(id) else {
                bail!("folder '{id}' not found");
            };
            (m.config.clone(), m.running)
        };
        if updated.key.trim().is_empty() {
            updated.key = existing_cfg.key.clone();
        }

        let hot_eligible = is_running
            && existing_cfg.enabled
            && updated.enabled
            && can_hot_update_folder(&existing_cfg, &updated);

        // Pre-validate hot schedule before touching config on disk.
        let hot_pub_schedule = if hot_eligible && updated.mode == FolderMode::SnapshotPublisher {
            Some(build_publisher_schedule(&updated)?)
        } else {
            None
        };

        {
            let mut cfg = self.config.write().unwrap();
            let mut candidate = cfg.clone();
            let Some(slot) = candidate.folders.iter_mut().find(|f| f.id == id) else {
                bail!("folder '{id}' not found");
            };
            *slot = updated.clone();
            candidate.validate()?;
            candidate.save_atomic(&self.config_path)?;
            *cfg = candidate;
        }

        if hot_eligible {
            let mut applied_hot = false;
            {
                let mut map = self.folders.write().unwrap();
                if let Some(m) = map.get_mut(id) {
                    if m.running {
                        match (&m.control, updated.mode) {
                            (
                                FolderControl::SnapshotPublisher(disp),
                                FolderMode::SnapshotPublisher,
                            ) => {
                                if let Some(sched) = hot_pub_schedule {
                                    disp.update_schedule(sched)?;
                                }
                                m.config = updated.clone();
                                applied_hot = true;
                            }
                            (
                                FolderControl::SnapshotSubscriber(ctrl),
                                FolderMode::SnapshotSubscriber,
                            ) => {
                                ctrl.update_min_retain(
                                    updated.snapshot_min_retain.unwrap_or(DEFAULT_MIN_RETAIN),
                                );
                                m.config = updated.clone();
                                applied_hot = true;
                            }
                            (_, FolderMode::SyncServer | FolderMode::SyncClient) => {
                                m.config = updated.clone();
                                applied_hot = true;
                            }
                            _ => {}
                        }
                    }
                }
            }
            if applied_hot {
                eprintln!(
                    "[rustsync-daemon] hot-updated folder '{}' in place without restart (mode={})",
                    id,
                    updated.mode.as_str()
                );
                let summary = self
                    .folder_summary(id)
                    .ok_or_else(|| anyhow::anyhow!("folder '{id}' disappeared after hot update"))?;
                return Ok((summary, true));
            }
        }

        // Structural change (or stopped/disabled folder): stop only this folder
        // (immediately closing active TCP streams), replace config, restart if enabled.
        self.stop_folder_internal(id, false)?;
        let daemon_sec = self.config.read().unwrap().daemon.clone();
        let fresh = build_stopped_folder(&updated, &daemon_sec, self.shared_listen_addr);
        {
            let mut map = self.folders.write().unwrap();
            map.insert(id.to_owned(), fresh);
        }
        if updated.enabled {
            let _ = self.start_folder(id);
        }
        let summary = self
            .folder_summary(id)
            .ok_or_else(|| anyhow::anyhow!("folder '{id}' disappeared after update"))?;
        Ok((summary, false))
    }

    pub fn start_folder(&self, id: &str) -> Result<FolderSummaryJson> {
        // Persist enabled=true if previously disabled.
        let (folder_cfg, daemon_sec) = {
            let mut cfg = self.config.write().unwrap();
            let Some(slot) = cfg.folders.iter_mut().find(|f| f.id == id) else {
                bail!("folder '{id}' not found");
            };
            if !slot.enabled {
                let mut candidate = cfg.clone();
                if let Some(c) = candidate.folders.iter_mut().find(|f| f.id == id) {
                    c.enabled = true;
                }
                candidate.validate()?;
                candidate.save_atomic(&self.config_path)?;
                *cfg = candidate;
            }
            let f = cfg
                .folders
                .iter()
                .find(|f| f.id == id)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("folder '{id}' not found"))?;
            (f, cfg.daemon.clone())
        };

        // Already running?
        if self
            .folders
            .read()
            .unwrap()
            .get(id)
            .is_some_and(|m| m.running)
        {
            return self
                .folder_summary(id)
                .ok_or_else(|| anyhow::anyhow!("folder '{id}' not found"));
        }

        let start_res = self.launch_folder_worker(&folder_cfg, &daemon_sec);
        match start_res {
            Ok(launched) => {
                let mut map = self.folders.write().unwrap();
                map.insert(id.to_owned(), launched);
                drop(map);
                eprintln!(
                    "[rustsync-daemon] started folder '{}' (mode={})",
                    id,
                    folder_cfg.mode.as_str()
                );
                self.folder_summary(id)
                    .ok_or_else(|| anyhow::anyhow!("folder '{id}' not found"))
            }
            Err(err) => {
                let msg = format!("{err:#}");
                if let Some(m) = self.folders.write().unwrap().get_mut(id) {
                    m.config.enabled = folder_cfg.enabled;
                    m.running = false;
                    m.last_error = Some(msg.clone());
                    m.runtime.set_phase("error");
                    m.runtime.push_event("error", None, None, &msg);
                }
                Err(err)
            }
        }
    }

    pub fn stop_folder(&self, id: &str) -> Result<FolderSummaryJson> {
        self.stop_folder_internal(id, true)?;
        self.folder_summary(id)
            .ok_or_else(|| anyhow::anyhow!("folder '{id}' not found"))
    }

    fn stop_folder_internal(&self, id: &str, persist_disabled: bool) -> Result<()> {
        if persist_disabled {
            let mut cfg = self.config.write().unwrap();
            let Some(slot) = cfg.folders.iter_mut().find(|f| f.id == id) else {
                bail!("folder '{id}' not found");
            };
            if slot.enabled {
                slot.enabled = false;
                cfg.save_atomic(&self.config_path)?;
            }
        }

        let (stop_flag, control, join, uses_shared) = {
            let mut map = self.folders.write().unwrap();
            let Some(m) = map.get_mut(id) else {
                bail!("folder '{id}' not found");
            };
            if persist_disabled {
                m.config.enabled = false;
            }
            m.running = false;
            m.runtime.set_phase("stopped");
            let ctrl = std::mem::replace(&mut m.control, FolderControl::None);
            (m.stop_flag.take(), ctrl, m.join.take(), m.uses_shared_listener)
        };

        if uses_shared {
            if let Some(sl) = &self.shared_listener {
                if let Ok(guard) = sl.lock() {
                    guard.unregister_route(id);
                }
            }
        }
        if let Some(flag) = stop_flag {
            flag.store(true, Ordering::SeqCst);
        }
        let closed_conns = control.shutdown_and_stop();
        if let Some(j) = join {
            let _ = j.join();
        }
        eprintln!(
            "[rustsync-daemon] stopped folder '{id}' (closed {closed_conns} active TCP connection(s))"
        );
        Ok(())
    }

    /// Stop and remove a folder from configuration. NEVER deletes any files or
    /// snapshots on disk!
    pub fn delete_folder(&self, id: &str) -> Result<()> {
        if !self.folders.read().unwrap().contains_key(id) {
            bail!("folder '{id}' not found");
        }
        self.stop_folder_internal(id, false)?;
        {
            let mut cfg = self.config.write().unwrap();
            cfg.folders.retain(|f| f.id != id);
            cfg.save_atomic(&self.config_path)?;
        }
        {
            let mut map = self.folders.write().unwrap();
            let mut order = self.folder_order.write().unwrap();
            map.remove(id);
            order.retain(|x| x != id);
        }
        eprintln!("[rustsync-daemon] removed folder '{id}' from config (disk files untouched)");
        Ok(())
    }

    fn folder_summary(&self, id: &str) -> Option<FolderSummaryJson> {
        self.folders
            .read()
            .ok()?
            .get(id)
            .map(summarize_managed_folder)
    }

    fn launch_folder_worker(
        &self,
        f: &FolderConfig,
        daemon: &DaemonSection,
    ) -> Result<ManagedFolder> {
        let key_str = expand_env_placeholders(&f.key)
            .with_context(|| format!("folder '{}': expand key", f.id))?;
        let key = ShareKey::parse(key_str.trim())?;
        let share_id_hex = hex::encode(key.share_id());
        let peer_id = match f.peer_id.as_deref().filter(|s| !s.trim().is_empty()) {
            Some(h) => parse_peer_id_hex(h)?,
            None => crate::sync_session::random_peer_id(),
        };
        let stop_flag = Arc::new(AtomicBool::new(false));

        match f.mode {
            FolderMode::SyncServer => {
                let effective_listen = effective_listen_addr(f, daemon)?;
                let uses_shared = self.should_use_shared_listener(f);
                let endpoint = if uses_shared {
                    self.shared_listen_addr
                        .map(|a| a.to_string())
                        .unwrap_or_else(|| effective_listen.clone())
                } else {
                    effective_listen.clone()
                };
                let mut node = build_sync_node(f, daemon, key.clone(), peer_id, Arc::clone(&stop_flag))?;
                let rt = node.build_web_runtime("server", &endpoint)?;
                rt.set_phase("scanning");
                node = node.with_web_runtime(Arc::clone(&rt));

                if uses_shared {
                    let tracker = ActiveTcpTracker::new();
                    let sl = self
                        .shared_listener
                        .as_ref()
                        .context("shared listener not initialized")?;
                    sl.lock().unwrap().register_route(
                        &f.id,
                        &key,
                        RouteTarget::SyncServer(node.clone(), Arc::clone(&tracker)),
                    )?;
                    let stop_bg = Arc::clone(&stop_flag);
                    let rt_bg = Arc::clone(&rt);
                    let fid = f.id.clone();
                    let join = thread::spawn(move || {
                        if let Err(err) = node.warm_scan() {
                            eprintln!("[rustsync-daemon] folder '{fid}' warm_scan error: {err:#}");
                            rt_bg.push_event("error", None, None, format!("warm_scan: {err:#}"));
                        }
                        rt_bg.set_phase("idle");
                        while !stop_bg.load(Ordering::Relaxed) {
                            thread::sleep(Duration::from_millis(100));
                        }
                    });
                    Ok(ManagedFolder {
                        config: f.clone(),
                        running: true,
                        last_error: None,
                        runtime: rt,
                        stop_flag: Some(stop_flag),
                        control: FolderControl::SyncServer(tracker),
                        join: Some(join),
                        uses_shared_listener: true,
                        effective_endpoint: endpoint,
                        share_id_hex,
                    })
                } else {
                    let no_disc = f.no_discovery.unwrap_or(true);
                    let listen_bind = effective_listen.clone();
                    let fid = f.id.clone();
                    let rt_bg = Arc::clone(&rt);
                    let join = thread::spawn(move || {
                        if let Err(err) = node.serve_with_discovery(&listen_bind, !no_disc) {
                            eprintln!("[rustsync-daemon] folder '{fid}' sync-server error: {err:#}");
                            rt_bg.set_phase("error");
                            rt_bg.push_event("error", None, None, format!("{err:#}"));
                        }
                    });
                    Ok(ManagedFolder {
                        config: f.clone(),
                        running: true,
                        last_error: None,
                        runtime: rt,
                        stop_flag: Some(stop_flag),
                        control: FolderControl::None,
                        join: Some(join),
                        uses_shared_listener: false,
                        effective_endpoint: endpoint,
                        share_id_hex,
                    })
                }
            }
            FolderMode::SyncClient => {
                let peer = f
                    .peer
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .context("sync-client requires peer")?
                    .to_owned();
                let mut node = build_sync_node(f, daemon, key, peer_id, Arc::clone(&stop_flag))?;
                let rt = node.build_web_runtime("client", &peer)?;
                node = node.with_web_runtime(Arc::clone(&rt));
                let fid = f.id.clone();
                let peer_bg = peer.clone();
                let rt_bg = Arc::clone(&rt);
                let join = thread::spawn(move || {
                    if let Err(err) = node.connect(&peer_bg) {
                        eprintln!("[rustsync-daemon] folder '{fid}' sync-client error: {err:#}");
                        rt_bg.set_phase("error");
                        rt_bg.push_event("error", None, None, format!("{err:#}"));
                    }
                });
                Ok(ManagedFolder {
                    config: f.clone(),
                    running: true,
                    last_error: None,
                    runtime: rt,
                    stop_flag: Some(stop_flag),
                    control: FolderControl::None,
                    join: Some(join),
                    uses_shared_listener: false,
                    effective_endpoint: peer,
                    share_id_hex,
                })
            }
            FolderMode::SnapshotPublisher => {
                let effective_listen = effective_listen_addr(f, daemon)?;
                let uses_shared = self.should_use_shared_listener(f);
                let endpoint = if uses_shared {
                    self.shared_listen_addr
                        .map(|a| a.to_string())
                        .unwrap_or_else(|| effective_listen.clone())
                } else {
                    effective_listen.clone()
                };
                let pub_cfg = build_publisher_config(f, daemon, key.clone(), peer_id, endpoint.clone())?;
                let publisher = if let Some(backend) = &self.test_fs_backend {
                    SnapshotPublisher::start_managed_with_backend(
                        pub_cfg,
                        Arc::clone(backend),
                        uses_shared,
                        true,
                        Arc::clone(&stop_flag),
                    )?
                } else {
                    SnapshotPublisher::start_managed(
                        pub_cfg,
                        uses_shared,
                        true,
                        Arc::clone(&stop_flag),
                    )?
                };
                let rt = publisher.web_runtime();
                let disp = publisher.dispatcher();
                let actual_endpoint = if uses_shared {
                    endpoint
                } else {
                    publisher.local_addr().to_string()
                };

                if uses_shared {
                    let sl = self
                        .shared_listener
                        .as_ref()
                        .context("shared listener not initialized")?;
                    sl.lock().unwrap().register_route(
                        &f.id,
                        &key,
                        RouteTarget::SnapshotPublisher(disp.clone()),
                    )?;
                }

                let fid = f.id.clone();
                let rt_bg = Arc::clone(&rt);
                let join = thread::spawn(move || {
                    if let Err(err) = publisher.serve_forever() {
                        eprintln!(
                            "[rustsync-daemon] folder '{fid}' snapshot-publisher error: {err:#}"
                        );
                        rt_bg.set_phase("error");
                        rt_bg.push_event("error", None, None, format!("{err:#}"));
                    }
                });
                Ok(ManagedFolder {
                    config: f.clone(),
                    running: true,
                    last_error: None,
                    runtime: rt,
                    stop_flag: Some(stop_flag),
                    control: FolderControl::SnapshotPublisher(disp),
                    join: Some(join),
                    uses_shared_listener: uses_shared,
                    effective_endpoint: actual_endpoint,
                    share_id_hex,
                })
            }
            FolderMode::SnapshotSubscriber => {
                let peer = f
                    .peer
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .context("snapshot-subscriber requires peer")?
                    .to_owned();
                let sub_cfg = build_subscriber_config(f, daemon, key, peer_id, peer.clone())?;
                let subscriber = if let Some(backend) = &self.test_fs_backend {
                    SnapshotSubscriber::new_managed_with_backend(
                        sub_cfg,
                        Arc::clone(backend),
                        true,
                        Arc::clone(&stop_flag),
                    )?
                } else {
                    SnapshotSubscriber::new_managed(sub_cfg, true, Arc::clone(&stop_flag))?
                };
                let rt = subscriber.web_runtime();
                let ctrl = subscriber.control();
                let fid = f.id.clone();
                let rt_bg = Arc::clone(&rt);
                let join = thread::spawn(move || {
                    if let Err(err) = subscriber.run_forever() {
                        eprintln!(
                            "[rustsync-daemon] folder '{fid}' snapshot-subscriber error: {err:#}"
                        );
                        rt_bg.set_phase("error");
                        rt_bg.push_event("error", None, None, format!("{err:#}"));
                    }
                });
                Ok(ManagedFolder {
                    config: f.clone(),
                    running: true,
                    last_error: None,
                    runtime: rt,
                    stop_flag: Some(stop_flag),
                    control: FolderControl::SnapshotSubscriber(ctrl),
                    join: Some(join),
                    uses_shared_listener: false,
                    effective_endpoint: peer,
                    share_id_hex,
                })
            }
        }
    }

    fn should_use_shared_listener(&self, f: &FolderConfig) -> bool {
        if self.shared_listener.is_none() {
            return false;
        }
        match f.listen.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            None => true,
            Some(fl) => self
                .shared_listen_cfg
                .as_deref()
                .is_some_and(|dl| dl == fl),
        }
    }
}

fn build_selection_for_folder(f: &FolderConfig) -> Result<SyncSelection> {
    let mut selection = SyncSelection::from_csv(f.include.as_deref(), f.exclude.as_deref())?;
    if let Some(ignore_path) = f.ignore_file.as_ref() {
        selection = selection.with_ignore_file(ignore_path)?;
    }
    Ok(selection)
}

fn build_sync_node(
    f: &FolderConfig,
    daemon: &DaemonSection,
    key: ShareKey,
    peer_id: [u8; 20],
    stop: Arc<AtomicBool>,
) -> Result<SyncNode> {
    let selection = build_selection_for_folder(f)?;
    let versioning_mode = match f.versioning.as_deref() {
        Some(v) => VersioningMode::parse(v)?,
        None => VersioningMode::Staggered,
    };
    let versioning = VersioningConfig {
        mode: versioning_mode,
        archive_dir: f
            .versioning_dir
            .clone()
            .unwrap_or_else(|| PathBuf::from(DEFAULT_ARCHIVE_DIR)),
        max_age_secs: f.versioning_max_age_secs.unwrap_or(DEFAULT_MAX_AGE_SECS),
        cleanup_interval_secs: f
            .versioning_cleanup_interval_secs
            .unwrap_or(DEFAULT_CLEANUP_INTERVAL_SECS),
    };
    let conflict_policy = match f.initial_conflict_policy.as_deref() {
        Some(cp) => InitialConflictPolicy::parse(cp)?,
        None => InitialConflictPolicy::Conflict,
    };
    let watch_mode = match f.watch_mode.as_deref() {
        Some(wm) => WatchMode::parse(wm)?,
        None => WatchMode::Auto,
    };
    let mut node = SyncNode::new_with_peer_id(&f.root, key, &daemon.device_name, peer_id)?
        .with_selection(selection)
        .with_ignore_file_path(f.ignore_file.clone())
        .with_versioning(versioning)
        .with_ignore_perms(f.ignore_perms)
        .with_keep_alive(f.keep_alive.unwrap_or(true))
        .with_initial_conflict_policy(conflict_policy)
        .with_watch_mode(watch_mode)
        .with_rescan_interval_secs(f.rescan_interval_secs.unwrap_or(DEFAULT_RESCAN_INTERVAL_SECS))
        .with_anchor_snapshot(f.bcachefs_anchor_snapshot.unwrap_or(false))
        .with_stop_flag(stop);
    if !f.trackers.is_empty() {
        node = node.with_trackers(f.trackers.clone());
    }
    Ok(node)
}

fn preserve_omitted_fields(existing: &FolderConfig, updated: &mut FolderConfig) {
    if updated.key.trim().is_empty() {
        updated.key = existing.key.clone();
    }
    if updated.mode != existing.mode {
        return;
    }
    macro_rules! keep_if_none {
        ($field:ident) => {
            if updated.$field.is_none() {
                updated.$field = existing.$field.clone();
            }
        };
    }
    keep_if_none!(peer_id);
    keep_if_none!(include);
    keep_if_none!(exclude);
    keep_if_none!(keep_alive);
    keep_if_none!(rescan_interval_secs);
    keep_if_none!(versioning_dir);
    keep_if_none!(versioning_max_age_secs);
    keep_if_none!(versioning_cleanup_interval_secs);
    keep_if_none!(initial_conflict_policy);
    keep_if_none!(bcachefs_anchor_snapshot);
    keep_if_none!(no_discovery);
    if updated.trackers.is_empty() && !existing.trackers.is_empty() {
        updated.trackers = existing.trackers.clone();
    }
    keep_if_none!(snapshot_dir);
    keep_if_none!(fs_backend);
    keep_if_none!(snapshot_max_ttl);
    keep_if_none!(snapshot_gc_grace_secs);
    keep_if_none!(piece_size);
    keep_if_none!(publish_immediately);
    keep_if_none!(io_concurrency);
    keep_if_none!(seed_verify);
    keep_if_none!(reconnect_secs);
}

fn can_hot_update_folder(old: &FolderConfig, new: &FolderConfig) -> bool {
    if old.mode != new.mode {
        return false;
    }
    let mut a = old.clone();
    let mut b = new.clone();
    strip_hot_updatable_fields(&mut a);
    strip_hot_updatable_fields(&mut b);
    a == b
}

fn strip_hot_updatable_fields(cfg: &mut FolderConfig) {
    cfg.label = None;
    match cfg.mode {
        FolderMode::SnapshotPublisher => {
            cfg.snapshot_interval = None;
            cfg.exp_factor = None;
            cfg.snapshot_min_retain = None;
            cfg.snapshot_max_ttl = None;
            cfg.snapshot_gc_grace_secs = None;
        }
        FolderMode::SnapshotSubscriber => {
            cfg.snapshot_min_retain = None;
        }
        FolderMode::SyncServer | FolderMode::SyncClient => {}
    }
}

fn build_publisher_schedule(f: &FolderConfig) -> Result<SnapshotScheduleConfig> {
    let interval_secs = match f.snapshot_interval.as_deref() {
        Some(s) => parse_duration_secs(s)?,
        None => 60.0,
    };
    let max_ttl_secs = match f.snapshot_max_ttl.as_deref() {
        Some(s) => {
            let v = parse_duration_secs(s)?;
            (v > 0.0).then_some(v)
        }
        None => None,
    };
    let schedule = SnapshotScheduleConfig {
        interval_secs,
        exp_factor: f.exp_factor.unwrap_or(DEFAULT_EXP_FACTOR),
        max_ttl_secs,
        min_retain: f.snapshot_min_retain.unwrap_or(DEFAULT_MIN_RETAIN),
        gc_grace_secs: f.snapshot_gc_grace_secs.unwrap_or(DEFAULT_GC_GRACE_SECS),
        publish_immediately: f.publish_immediately.unwrap_or(true),
    };
    schedule.validate()?;
    Ok(schedule)
}

fn build_publisher_config(
    f: &FolderConfig,
    daemon: &DaemonSection,
    key: ShareKey,
    peer_id: [u8; 20],
    listen: String,
) -> Result<PublisherConfig> {
    let selection = build_selection_for_folder(f)?;
    let schedule = build_publisher_schedule(f)?;
    let fs_backend_choice = match f.fs_backend.as_deref() {
        Some(b) => SnapshotFsBackendChoice::parse(b)?,
        None => SnapshotFsBackendChoice::Auto,
    };
    Ok(PublisherConfig {
        root: f.root.clone(),
        subpath: f.subpath.clone(),
        snapshot_dir: f.snapshot_dir.clone(),
        listen,
        key,
        device_name: daemon.device_name.clone(),
        peer_id,
        schedule,
        fs_backend_choice,
        piece_size: f.piece_size.unwrap_or(DEFAULT_SNAPSHOT_PIECE_SIZE),
        io_concurrency: f
            .io_concurrency
            .unwrap_or(DEFAULT_PUBLISHER_IO_CONCURRENCY),
        selection,
        ignore_file_path: f.ignore_file.clone(),
        ignore_perms: f.ignore_perms,
        web_listen: None,
        web_token: None,
    })
}

fn build_subscriber_config(
    f: &FolderConfig,
    daemon: &DaemonSection,
    key: ShareKey,
    peer_id: [u8; 20],
    address: String,
) -> Result<SubscriberConfig> {
    let pick_policy = match f.pick_policy.as_deref() {
        Some(p) => SnapshotPickPolicy::parse(p)?,
        None => SnapshotPickPolicy::NewerLongestTtl,
    };
    let fs_backend_choice = match f.fs_backend.as_deref() {
        Some(b) => SnapshotFsBackendChoice::parse(b)?,
        None => SnapshotFsBackendChoice::Auto,
    };
    let seed_verify = match f.seed_verify.as_deref() {
        Some(sv) => SeedVerifyMode::parse(sv)?,
        None => SeedVerifyMode::MtimeSize,
    };
    Ok(SubscriberConfig {
        target: f.root.clone(),
        address,
        key,
        device_name: daemon.device_name.clone(),
        peer_id,
        pick_policy,
        fs_backend_choice,
        min_retain: f.snapshot_min_retain.unwrap_or(DEFAULT_MIN_RETAIN),
        ignore_perms: f.ignore_perms,
        seed_from: f.seed_from.clone(),
        seed_verify,
        io_concurrency: f
            .io_concurrency
            .unwrap_or(DEFAULT_SUBSCRIBER_IO_CONCURRENCY),
        web_listen: None,
        web_token: None,
    })
}

fn build_stopped_folder(
    f: &FolderConfig,
    daemon: &DaemonSection,
    shared_listen_addr: Option<SocketAddr>,
) -> ManagedFolder {
    let parsed_key = expand_env_placeholders(&f.key)
        .ok()
        .and_then(|k| ShareKey::parse(k.trim()).ok());
    let share_id_hex = parsed_key
        .as_ref()
        .map(|k| hex::encode(k.share_id()))
        .unwrap_or_default();
    let key_type = parsed_key
        .as_ref()
        .map(|k| k.key_type.to_string())
        .unwrap_or_else(|| "?".to_owned());
    let key_masked = parsed_key
        .as_ref()
        .map(|k| mask_share_key(&format!("{}{}", k.key_type, hex::encode(&k.body))))
        .unwrap_or_else(|| "****".to_owned());
    let read_only = matches!(
        f.mode,
        FolderMode::SnapshotSubscriber
    ) || parsed_key
        .as_ref()
        .is_some_and(|k| matches!(k.key_type, 'B' | 'E' | 'F'));
    let display_root = if f.mode == FolderMode::SnapshotPublisher {
        resolve_index_root(&f.root, f.subpath.as_deref())
    } else {
        f.root.clone()
    };
    let endpoint = match f.mode {
        FolderMode::SyncClient | FolderMode::SnapshotSubscriber => {
            f.peer.clone().unwrap_or_default()
        }
        FolderMode::SyncServer | FolderMode::SnapshotPublisher => f
            .listen
            .clone()
            .or_else(|| shared_listen_addr.map(|a| a.to_string()))
            .or_else(|| daemon.listen.clone())
            .unwrap_or_default(),
    };
    let caps = if f.root.exists() {
        bcachefs::detect_fs_capabilities(&f.root)
    } else {
        bcachefs::FsCapabilities::default()
    };
    let node_cfg = WebNodeConfig {
        root: display_root.to_string_lossy().into_owned(),
        device_name: daemon.device_name.clone(),
        peer_id: f.peer_id.clone().unwrap_or_default(),
        share_id: share_id_hex.clone(),
        key_type,
        key_masked,
        read_only,
        role: f.mode.as_str().to_owned(),
        endpoint: endpoint.clone(),
        ignore_perms: f.ignore_perms,
        keep_alive: f.keep_alive.unwrap_or(true),
        initial_conflict_policy: f
            .initial_conflict_policy
            .clone()
            .unwrap_or_else(|| "conflict".to_owned()),
        rescan_interval_secs: f.rescan_interval_secs.unwrap_or(DEFAULT_RESCAN_INTERVAL_SECS),
        watch_mode_requested: f
            .watch_mode
            .clone()
            .unwrap_or_else(|| "auto".to_owned()),
        capabilities: caps.into(),
        versioning: (&VersioningConfig::disabled()).into(),
        ignore_file: f
            .ignore_file
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
        started_at: now_unix_ms() / 1000,
    };
    let selection = build_selection_for_folder(f).unwrap_or_else(|_| SyncSelection::all());
    let runtime = Arc::new(
        WebRuntimeState::new(
            display_root,
            node_cfg,
            selection,
            f.ignore_file.clone(),
            VersioningConfig::disabled(),
        )
        .expect("build stopped WebRuntimeState"),
    );
    runtime.set_phase("stopped");
    ManagedFolder {
        config: f.clone(),
        running: false,
        last_error: None,
        runtime,
        stop_flag: None,
        control: FolderControl::None,
        join: None,
        uses_shared_listener: false,
        effective_endpoint: endpoint,
        share_id_hex,
    }
}

fn summarize_managed_folder(m: &ManagedFolder) -> FolderSummaryJson {
    let (file_count, dir_count, total_size, snapshot_count, latest_snapshot) =
        if let Some(snap) = m.runtime.snapshot_state() {
            let latest = snap.snapshots.first();
            (
                latest.map_or(0, |s| s.file_count),
                latest.map_or(0, |s| s.dir_count),
                latest.map_or(0, |s| s.total_bytes),
                snap.snapshots.len(),
                snap.local_latest_id.clone(),
            )
        } else {
            let stats = m.runtime.quick_root_stats();
            (stats.0, stats.1, stats.2, 0, None)
        };
    FolderSummaryJson {
        id: m.config.id.clone(),
        label: m.config.display_label(),
        mode: m.config.mode.as_str().to_owned(),
        enabled: m.config.enabled,
        running: m.running,
        last_error: m.last_error.clone(),
        root: m.config.root.to_string_lossy().into_owned(),
        subpath: m
            .config
            .subpath
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
        share_id: m.share_id_hex.clone(),
        role: m.config.mode.as_str().to_owned(),
        endpoint: m.effective_endpoint.clone(),
        phase: m.runtime.phase_snapshot(),
        file_count,
        dir_count,
        total_size,
        snapshot_count,
        latest_snapshot,
        peers_connected: m.runtime.peers_connected_count(),
        scan_active: m.runtime.is_scan_active(),
    }
}

// ============================================================================
// POSIX Signal Handling for `rustsync daemon` (SIGINT / SIGTERM)
// ============================================================================

static SIGNAL_STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_termination_signal(_sig: libc::c_int) {
    SIGNAL_STOP_REQUESTED.store(true, Ordering::SeqCst);
}

fn install_signal_handlers() {
    SIGNAL_STOP_REQUESTED.store(false, Ordering::SeqCst);
    unsafe {
        libc::signal(
            libc::SIGINT,
            handle_termination_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGTERM,
            handle_termination_signal as *const () as libc::sighandler_t,
        );
    }
}

/// Foreground entry point for `rustsync daemon --config <PATH>`.
pub fn run_daemon_forever(config_path: PathBuf) -> Result<()> {
    install_signal_handlers();
    let manager = DaemonManager::from_config_file(config_path.clone())?;
    let web_addr = manager.spawn_webui()?;
    manager.start_all();
    eprintln!(
        "[rustsync-daemon] running with config {} (shared_listen={:?}, webui={:?})",
        config_path.display(),
        manager.shared_listen_addr(),
        web_addr
    );

    let stop = manager.stop_handle();
    while !stop.load(Ordering::Relaxed) && !SIGNAL_STOP_REQUESTED.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(100));
    }
    eprintln!("[rustsync-daemon] shutdown signal received; stopping all folders gracefully...");
    manager.stop_all();
    eprintln!("[rustsync-daemon] shutdown complete");
    Ok(())
}
