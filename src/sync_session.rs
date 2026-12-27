use crate::acl::{empty_hash, parse_entries, AclState};
use crate::bcachefs::{self, FsCapabilities, StagedFile};
use crate::bencode::{decode, decode_prefix_wire, encode, Value};
use crate::discovery::spawn_advertiser;
use crate::encrypted_folder;
use crate::protocol::{
    acl_entries_accepted_message, acl_entries_message, acl_nodes_message, build_file_tree,
    build_file_tree_with_mode, decode_direct_torrent, expected_torrent_info_size_for_shape,
    get_acl_entries_message, get_acl_nodes_message, parse_content, parse_file_with_key,
    parse_torrent_info, read_bencode_frame, read_tunnel_frame, read_wire_payload_bytes,
    write_bencode_frame, write_bencode_frame_uncompressed, write_tunnel_frame, EntryState,
    EntryType, FileMetadata, FileTree, PeerIdentity, TorrentMetadata, WirePayload,
    DIRECT_TORRENT_MAGIC_V2, DIRECT_TORRENT_MAGIC_V3, PIECE_LENGTH, TUNNEL_EOF_AT_FRAME_BOUNDARY,
    TUNNEL_PACKET_ACK, TUNNEL_PACKET_CLOSE, TUNNEL_PACKET_DATA, TUNNEL_PACKET_DATA_COMPRESSED,
    TUNNEL_PACKET_OPEN, TUNNEL_PACKET_PING,
};
use crate::secret::ShareKey;
use crate::selective::{SyncSelection, WebSelectionConfig};
use crate::srpeh;
use crate::sync_state::{
    is_unchanged_fast_opts, local_fingerprint, local_fingerprint_opts, DiskStatCache, StateRecord,
    SyncStateStore,
};
use crate::tls::{accept_psk, connect_psk};
use crate::tracker::{TrackerClient, TrackerPeer, TrackerRequest};
use crate::versioning::{self, VersioningConfig};
use crate::watcher::{ChangeWatcher, WatchConfig, WatchMode, DEFAULT_RESCAN_INTERVAL_SECS};
use crate::webui::{
    CapabilitiesJson, SyncWebUiServer, VersioningSummaryJson, WebNodeConfig, WebRuntimeState,
};
use anyhow::{bail, Context, Result};
use ed25519_dalek::SigningKey;
use sha1::{Digest, Sha1};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_IN_FLIGHT_BLOCKS: usize = 64;
const DOWNLOAD_BLOCK_SIZE: u32 = 16 * 1024;
const MAX_CONCURRENT_DOWNLOADS: usize = 16;
const FILES_BATCH_SIZE: usize = 2000;
const GET_FILES_BATCH_SIZE: usize = 2000;
const SCAN_PROGRESS_INTERVAL: usize = 50_000;
const SCAN_PROGRESS_TIME: Duration = Duration::from_secs(60);
const SCAN_PROGRESS_BYTES: u64 = 20 * 1024 * 1024 * 1024; // 20 GiB
const SCAN_CHECKPOINT_FILES: usize = 5_000;
const SCAN_CHECKPOINT_BYTES: u64 = 4 * 1024 * 1024 * 1024; // 4 GiB
const FADV_DONTNEED_MIN_SIZE: u64 = 1024 * 1024; // 1 MiB
const KEEP_ALIVE_PING_INTERVAL: Duration = Duration::from_secs(15);
const KEEP_ALIVE_DEAD_TIMEOUT: Duration = Duration::from_secs(300);
const TUNNEL_CHECK_TIMEOUT_SECS: u64 = 300;
const SOCKET_WRITE_TIMEOUT_SECS: u64 = 300;

/// Policy for resolving content differences when both peers already have a file
/// at the same path with NO shared baseline in SQLite (first-time alignment).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum InitialConflictPolicy {
    /// Conservative default: preserve the local copy as `<file>.Conflict` and
    /// download the remote copy so nothing can ever be overwritten.
    #[default]
    Conflict,
    /// Prefer the newer `mtime` (archiving the older copy via Staggered
    /// versioning before replacing it). Exact same-second ties still fall back
    /// to `Conflict`.
    Newer,
}

impl InitialConflictPolicy {
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "conflict" => Ok(Self::Conflict),
            "newer" => Ok(Self::Newer),
            other => bail!(
                "unsupported initial-conflict-policy '{other}' (expected 'conflict' or 'newer')"
            ),
        }
    }
}

#[derive(Debug)]
struct PendingDownload {
    path: String,
    metadata_hash: [u8; 20],
    conflict_target: Option<PathBuf>,
    preserve_target: bool,
}

/// Compact 73-byte copyable baseline summary stored per `LocalFile` instead of
/// cloning the full `StateRecord` (~1.6 KiB with heap Strings), saving ~4.5 GiB
/// RSS on 3M-file sync trees.
#[derive(Clone, Copy, Debug)]
struct BaselineSummary {
    state: u8,
    sync_file_hash: [u8; 20],
    sync_metadata_hash: [u8; 20],
    sync_fingerprint: [u8; 32],
}

impl BaselineSummary {
    fn from_record(record: &StateRecord) -> Self {
        let sync_fh_str = if record.sync_file_hash.is_empty() {
            &record.file_hash
        } else {
            &record.sync_file_hash
        };
        let sync_mh_str = if record.sync_metadata_hash.is_empty() {
            &record.metadata_hash
        } else {
            &record.sync_metadata_hash
        };
        let sync_fp_str = if record.sync_fingerprint.is_empty() {
            &record.local_fingerprint
        } else {
            &record.sync_fingerprint
        };
        Self {
            state: record.state,
            sync_file_hash: decode_fixed_20_opt(sync_fh_str),
            sync_metadata_hash: decode_fixed_20_opt(sync_mh_str),
            sync_fingerprint: decode_fixed_32_opt(sync_fp_str),
        }
    }
}

#[derive(Clone, Debug)]
struct LocalFile {
    metadata: FileMetadata,
    baseline: Option<BaselineSummary>,
    has_complete_data: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DownloadPhase {
    LoginSent,
    LoginAccepted,
    MetadataDownloading,
    PiecesDownloading,
}

#[derive(Debug)]
struct PieceAssembly {
    buf: Vec<u8>,
    received_bytes: usize,
    received_offsets: HashSet<u32>,
}

#[derive(Debug)]
struct DownloadSession {
    path: String,
    metadata_hash: [u8; 20],
    conflict_target: Option<PathBuf>,
    preserve_target: bool,
    phase: DownloadPhase,
    remote_metadata_id: Option<u8>,
    metadata_size: usize,
    metadata_parts: HashMap<usize, Vec<u8>>,
    torrent: Option<TorrentMetadata>,
    plaintext_piece_hashes: Option<Vec<[u8; 20]>>,
    staged: Option<StagedFile>,
    total_pieces: u32,
    completed_pieces: Vec<bool>,
    completed_piece_count: usize,
    next_request_piece: u32,
    next_request_begin: u32,
    in_flight_blocks: HashMap<(u32, u32), usize>,
    piece_buffers: HashMap<u32, PieceAssembly>,
}

#[derive(Debug)]
struct UploadSession {
    metadata: FileMetadata,
    file: File,
    encrypted_wire: bool,
    content_key: Option<[u8; 16]>,
    torrent_info_bytes: Vec<u8>,
    remote_metadata_id: Option<u8>,
}

impl DownloadSession {
    fn new(path: String, metadata_hash: [u8; 20]) -> Self {
        Self {
            path,
            metadata_hash,
            conflict_target: None,
            preserve_target: false,
            phase: DownloadPhase::LoginSent,
            remote_metadata_id: None,
            metadata_size: 0,
            metadata_parts: HashMap::new(),
            torrent: None,
            plaintext_piece_hashes: None,
            staged: None,
            total_pieces: 0,
            completed_pieces: Vec::new(),
            completed_piece_count: 0,
            next_request_piece: 0,
            next_request_begin: 0,
            in_flight_blocks: HashMap::new(),
            piece_buffers: HashMap::new(),
        }
    }

    fn with_conflict_target(
        path: String,
        metadata_hash: [u8; 20],
        conflict_target: Option<PathBuf>,
        preserve_target: bool,
    ) -> Self {
        Self {
            conflict_target,
            preserve_target,
            ..Self::new(path, metadata_hash)
        }
    }

    fn metadata_complete(&self) -> bool {
        self.metadata_size > 0
            && self.metadata_parts.values().map(Vec::len).sum::<usize>() >= self.metadata_size
    }
}

const METADATA_PIECE_SIZE: usize = 16 * 1024;
const LOCAL_UT_METADATA_ID: u8 = 3;
const SYNC_SETTLE_SECONDS: u64 = 5;
const PEER_IDLE_SECONDS: u64 = 30;
const MERGE_NEGOTIATION_DELAY: Duration = Duration::from_secs(2);
const MERGE_ROOT_RETRY: Duration = Duration::from_secs(2);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FileReconciliation {
    Equal,
    LocalWins,
    RemoteWins,
    Conflict,
}

#[derive(Debug)]
enum TunnelEvent {
    Opened,
    Ack(u32),
    Ping,
    Data(crate::protocol::TunnelPacket),
    Closed(u32),
}

struct TunnelMux<'a, S> {
    stream: &'a mut S,
    known: HashSet<u32>,
    queued: VecDeque<TunnelEvent>,
    awaiting_pong: bool,
}

impl<'a, S: Read + Write> TunnelMux<'a, S> {
    fn new(stream: &'a mut S) -> Self {
        Self {
            stream,
            known: HashSet::new(),
            queued: VecDeque::new(),
            awaiting_pong: false,
        }
    }

    fn send_ping(&mut self) -> Result<()> {
        self.awaiting_pong = true;
        write_tunnel_frame(self.stream, 0, TUNNEL_PACKET_PING, b"ping", false)
    }

    fn open_session(&mut self) -> Result<u32> {
        loop {
            let connection_id = random_connection_id();
            if self.known.insert(connection_id) {
                write_tunnel_frame(self.stream, connection_id, TUNNEL_PACKET_OPEN, &[], false)?;
                loop {
                    match self.read_event() {
                        Ok(TunnelEvent::Ack(ack_id)) if ack_id == connection_id => {
                            return Ok(connection_id)
                        }
                        Ok(TunnelEvent::Closed(closed_id)) if closed_id == connection_id => {
                            self.known.remove(&connection_id);
                            bail!("peer closed tunnel connection during open");
                        }
                        Ok(event) => self.queued.push_back(event),
                        Err(error) if is_timeout(&error) => continue,
                        Err(error) => return Err(error),
                    }
                }
            }
        }
    }

    fn next_event(&mut self) -> Result<TunnelEvent> {
        let event = if let Some(event) = self.queued.pop_front() {
            event
        } else {
            self.read_event()?
        };
        if matches!(event, TunnelEvent::Closed(_)) {
            if let TunnelEvent::Closed(connection_id) = &event {
                self.known.remove(connection_id);
            }
        }
        Ok(event)
    }

    fn read_event(&mut self) -> Result<TunnelEvent> {
        loop {
            let packet = read_tunnel_frame(self.stream)?;
            match packet.packet_type {
                TUNNEL_PACKET_OPEN => {
                    if packet.connection_id == 0 {
                        bail!("peer requested zero tunnel connection ID");
                    }
                    self.known.insert(packet.connection_id);
                    write_tunnel_frame(
                        self.stream,
                        packet.connection_id,
                        TUNNEL_PACKET_ACK,
                        &[],
                        false,
                    )?;
                    return Ok(TunnelEvent::Opened);
                }
                TUNNEL_PACKET_ACK => {
                    return Ok(TunnelEvent::Ack(packet.connection_id));
                }
                TUNNEL_PACKET_PING => {
                    if packet.payload == b"pong" {
                        self.awaiting_pong = false;
                    } else if packet.payload == b"ping" && self.awaiting_pong {
                        // Echoing upstream peer reflected our own ping back.
                        self.awaiting_pong = false;
                    } else {
                        let reply = if packet.payload == b"ping" {
                            b"pong".as_slice()
                        } else {
                            packet.payload.as_slice()
                        };
                        write_tunnel_frame(
                            self.stream,
                            packet.connection_id,
                            TUNNEL_PACKET_PING,
                            reply,
                            false,
                        )?;
                    }
                    return Ok(TunnelEvent::Ping);
                }
                TUNNEL_PACKET_CLOSE => {
                    return Ok(TunnelEvent::Closed(packet.connection_id));
                }
                TUNNEL_PACKET_DATA | TUNNEL_PACKET_DATA_COMPRESSED => {
                    if !self.known.contains(&packet.connection_id) {
                        continue;
                    }
                    return Ok(TunnelEvent::Data(packet));
                }
                other => eprintln!("ignoring tunnel packet type {other}"),
            }
        }
    }

    fn send_data(&mut self, connection_id: u32, payload: &[u8]) -> Result<()> {
        if !self.known.contains(&connection_id) {
            return Ok(());
        }
        write_tunnel_frame(
            self.stream,
            connection_id,
            TUNNEL_PACKET_DATA,
            payload,
            false,
        )
    }

    fn send_close(&mut self, connection_id: u32) -> Result<()> {
        if self.known.remove(&connection_id) {
            write_tunnel_frame(self.stream, connection_id, TUNNEL_PACKET_CLOSE, &[], false)?;
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct SyncNode {
    root: PathBuf,
    key: ShareKey,
    identity: PeerIdentity,
    metadata_public_key: Option<[u8; 32]>,
    signing_key: SigningKey,
    read_only: bool,
    selection: SyncSelection,
    trackers: Vec<String>,
    acl_hash: [u8; 20],
    acl: AclState,
    capabilities: FsCapabilities,
    versioning: VersioningConfig,
    ignore_perms: bool,
    keep_alive: bool,
    initial_conflict_policy: InitialConflictPolicy,
    watch_mode: WatchMode,
    rescan_interval_secs: u64,
    enable_anchor_snapshot: bool,
    ignore_file_path: Option<PathBuf>,
    web_listen: Option<String>,
    web_token: Option<String>,
    web_runtime: Option<Arc<WebRuntimeState>>,
    stop: Option<Arc<std::sync::atomic::AtomicBool>>,
}

impl SyncNode {
    pub fn new(
        root: impl Into<PathBuf>,
        key: ShareKey,
        device_name: impl Into<String>,
    ) -> Result<Self> {
        let device_name = device_name.into();
        let peer_id = stable_peer_id(&key, &device_name);
        Self::new_with_peer_id(root, key, device_name, peer_id)
    }

    pub fn new_with_peer_id(
        root: impl Into<PathBuf>,
        key: ShareKey,
        device_name: impl Into<String>,
        peer_id: [u8; 20],
    ) -> Result<Self> {
        let root = root.into();
        if !root.is_dir() {
            bail!("sync root is not a directory: {}", root.display());
        }
        let read_only = matches!(key.key_type, 'B' | 'E' | 'F');
        // A read-only share key carries no Ed25519 seed, but the official
        // read-only peer still advertises a real `pk` and signs the entries it
        // relays with it; the receiver verifies against that advertised key.
        // Advertising the zero key instead makes every relayed entry look like
        // `bad signature` to the receiving peer, so such a node keeps one
        // generated identity beside its sync state and reuses it across runs.
        let signing_key = key
            .ed25519_signing_key()
            .unwrap_or_else(|_| persistent_identity_key(&root));
        let public_key = key
            .ed25519_public_key()
            .unwrap_or_else(|_| signing_key.verifying_key().to_bytes());
        let identity = PeerIdentity::from_keys(device_name, key.share_id(), public_key, peer_id);
        let metadata_public_key = Some(public_key);
        let capabilities = bcachefs::detect_fs_capabilities(&root);
        let versioning = VersioningConfig::default();
        let mut selection = SyncSelection::all();
        if let Ok(web_sel) = WebSelectionConfig::load(&root) {
            if !web_sel.rules.is_empty() {
                selection = selection.with_web_rules(web_sel.rules);
            }
        }
        Ok(Self {
            root,
            key,
            identity,
            metadata_public_key,
            signing_key,
            read_only,
            selection,
            trackers: Vec::new(),
            acl_hash: empty_hash(),
            acl: AclState::default(),
            capabilities,
            versioning,
            ignore_perms: false,
            keep_alive: false,
            initial_conflict_policy: InitialConflictPolicy::Conflict,
            watch_mode: WatchMode::Auto,
            rescan_interval_secs: DEFAULT_RESCAN_INTERVAL_SECS,
            enable_anchor_snapshot: false,
            ignore_file_path: None,
            web_listen: None,
            web_token: None,
            web_runtime: None,
            stop: None,
        })
    }

    pub fn share_key(&self) -> &ShareKey {
        &self.key
    }

    pub fn with_stop_flag(mut self, stop: Arc<std::sync::atomic::AtomicBool>) -> Self {
        self.stop = Some(stop);
        self
    }

    pub fn is_stopped(&self) -> bool {
        self.stop
            .as_ref()
            .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed))
    }

    pub fn fs_capabilities(&self) -> FsCapabilities {
        self.capabilities
    }

    pub fn with_selection(mut self, mut selection: SyncSelection) -> Self {
        if let Some(prefix) = self.versioning.relative_archive_prefix(&self.root) {
            selection = selection.with_excluded_prefix(prefix);
        }
        if selection.web_rules().is_empty() {
            if let Ok(web_sel) = WebSelectionConfig::load(&self.root) {
                if !web_sel.rules.is_empty() {
                    selection = selection.with_web_rules(web_sel.rules);
                }
            }
        }
        self.selection = selection;
        self
    }

    pub fn with_ignore_file_path(mut self, path: Option<PathBuf>) -> Self {
        self.ignore_file_path = path;
        self
    }

    pub fn with_web_listen(mut self, listen: Option<String>, token: Option<String>) -> Self {
        self.web_listen = listen.filter(|s| !s.trim().is_empty());
        self.web_token = token.filter(|s| !s.trim().is_empty());
        self
    }

    pub fn with_web_runtime(mut self, runtime: Arc<WebRuntimeState>) -> Self {
        self.web_runtime = Some(runtime);
        self
    }

    pub fn web_runtime(&self) -> Option<&Arc<WebRuntimeState>> {
        self.web_runtime.as_ref()
    }

    /// Build a `WebRuntimeState` reflecting this node's configuration and
    /// persisted `.sync/webui-selection.json` rules.
    pub fn build_web_runtime(&self, role: &str, endpoint: &str) -> Result<Arc<WebRuntimeState>> {
        let share_id_hex = hex::encode(self.identity.share_id);
        let key_masked = format!("{}****…{}", self.key.key_type, &share_id_hex[..6]);
        let cfg = WebNodeConfig {
            root: self.root.to_string_lossy().into_owned(),
            device_name: self.identity.name.clone(),
            peer_id: hex::encode(self.identity.peer_id),
            share_id: share_id_hex,
            key_type: self.key.key_type.to_string(),
            key_masked,
            read_only: self.read_only,
            role: role.to_owned(),
            endpoint: endpoint.to_owned(),
            ignore_perms: self.ignore_perms,
            keep_alive: self.keep_alive,
            initial_conflict_policy: match self.initial_conflict_policy {
                InitialConflictPolicy::Conflict => "conflict".to_owned(),
                InitialConflictPolicy::Newer => "newer".to_owned(),
            },
            rescan_interval_secs: self.rescan_interval_secs,
            watch_mode_requested: format!("{:?}", self.watch_mode).to_ascii_lowercase(),
            capabilities: CapabilitiesJson::from(self.capabilities),
            versioning: VersioningSummaryJson::from(&self.versioning),
            ignore_file: self
                .ignore_file_path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            started_at: unix_time(),
        };
        Ok(Arc::new(WebRuntimeState::new(
            self.root.clone(),
            cfg,
            self.selection.clone(),
            self.ignore_file_path.clone(),
            self.versioning.clone(),
        )?))
    }

    fn ensure_web_ui(&self, role: &str, endpoint: &str) -> Result<Self> {
        if let Some(rt) = &self.web_runtime {
            rt.set_role_and_endpoint(role, endpoint);
            return Ok(self.clone());
        }
        let Some(listen) = self.web_listen.as_deref() else {
            return Ok(self.clone());
        };
        let rt = self.build_web_runtime(role, endpoint)?;
        let server = SyncWebUiServer::bind(listen, Arc::clone(&rt), self.web_token.clone())?;
        server.spawn();
        Ok(self.clone().with_web_runtime(rt))
    }

    fn active_selection(&self) -> SyncSelection {
        self.web_runtime
            .as_ref()
            .map(|rt| rt.current_selection())
            .unwrap_or_else(|| self.selection.clone())
    }

    pub fn with_versioning(mut self, versioning: VersioningConfig) -> Self {
        if let Some(prefix) = versioning.relative_archive_prefix(&self.root) {
            self.selection = self.selection.with_excluded_prefix(prefix);
        }
        self.versioning = versioning;
        self
    }

    pub fn versioning(&self) -> &VersioningConfig {
        &self.versioning
    }

    pub fn with_ignore_perms(mut self, ignore_perms: bool) -> Self {
        self.ignore_perms = ignore_perms;
        self
    }

    pub fn ignore_perms(&self) -> bool {
        self.ignore_perms
    }

    pub fn with_keep_alive(mut self, keep_alive: bool) -> Self {
        self.keep_alive = keep_alive;
        self
    }

    pub fn keep_alive(&self) -> bool {
        self.keep_alive
    }

    pub fn with_initial_conflict_policy(mut self, policy: InitialConflictPolicy) -> Self {
        self.initial_conflict_policy = policy;
        self
    }

    pub fn initial_conflict_policy(&self) -> InitialConflictPolicy {
        self.initial_conflict_policy
    }

    pub fn with_watch_mode(mut self, mode: WatchMode) -> Self {
        self.watch_mode = mode;
        self
    }

    pub fn watch_mode(&self) -> WatchMode {
        self.watch_mode
    }

    pub fn with_rescan_interval_secs(mut self, secs: u64) -> Self {
        self.rescan_interval_secs = secs;
        self
    }

    pub fn rescan_interval_secs(&self) -> u64 {
        self.rescan_interval_secs
    }

    pub fn with_anchor_snapshot(mut self, enable: bool) -> Self {
        self.enable_anchor_snapshot = enable;
        self
    }

    fn fingerprint_for(&self, metadata: &FileMetadata) -> String {
        local_fingerprint_opts(metadata, self.ignore_perms)
    }

    fn reconcile_file(&self, remote: &FileMetadata, local: &LocalFile) -> FileReconciliation {
        file_reconciliation_with_policy(
            remote,
            local,
            self.initial_conflict_policy,
            self.ignore_perms,
        )
    }

    pub fn selection(&self) -> &SyncSelection {
        &self.selection
    }

    pub fn with_trackers(mut self, trackers: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.trackers = trackers.into_iter().map(Into::into).collect();
        self
    }

    pub fn with_acl_state(mut self, acl: AclState) -> Self {
        self.acl_hash = acl.hash();
        self.acl = acl;
        self
    }

    pub fn acl_state(&self) -> &AclState {
        &self.acl
    }

    /// The bytes served to a peer for one file.
    ///
    /// Inside an encrypted folder the wire carries AES-transformed content
    /// while the torrent advertises the *plaintext* piece hashes; the receiver
    /// decrypts these bytes and compares them against those hashes. Serving the
    /// plaintext here is what made an encrypted-only peer reject the download
    /// (its piece hash check failed) even though the metadata verified.
    fn wire_content(
        &self,
        metadata: &FileMetadata,
        content: &[u8],
        encrypted_wire: bool,
    ) -> Result<Vec<u8>> {
        if !encrypted_wire || content.is_empty() || !self.key.can_encrypt() {
            return Ok(content.to_vec());
        }
        crate::encrypted_folder::encrypt_content(
            &self.key.encryption_key()?,
            &metadata.piece_hashes,
            PIECE_LENGTH as usize,
            content,
        )
    }

    fn sign_metadata(&self, metadata: &mut FileMetadata) -> Result<()> {
        let _ = self.sign_metadata_streaming(metadata, None)?;
        Ok(())
    }

    fn sign_metadata_streaming(
        &self,
        metadata: &mut FileMetadata,
        cached_cipher_hashes: Option<&[[u8; 20]]>,
    ) -> Result<Option<Vec<[u8; 20]>>> {
        // A read-only folder relays the writer's signed entries and announces
        // the writer's public key, so it must not overwrite that signature with
        // its own; only entries it originates itself need signing. Such a node
        // rebuilds its entries from the stored canonical form, which is what
        // makes the writer's signature still cover them.
        if self.read_only && !metadata.signature.is_empty() {
            return Ok(None);
        }
        let cipher_hashes = if self.key.can_encrypt()
            && metadata.entry_type == EntryType::RegularFile
            && metadata.state == EntryState::Active
            && metadata.size > 0
        {
            let path = self.root.join(metadata.wire_path_string());
            let hashes =
                metadata.prepare_encrypted_from_file(&self.key, &path, cached_cipher_hashes)?;
            Some(hashes)
        } else {
            metadata.prepare_encrypted(&self.key)?;
            None
        };
        metadata.sign(&self.signing_key)?;
        Ok(cipher_hashes)
    }

    /// Verify the `data` field of one file and return the bytes to store.
    ///
    /// Inside an encrypted folder the wire carries ciphertext, so upstream
    /// hashes those bytes into `pieces` and ships the AES-wrapped SHA-1 of the
    /// plaintext in `epieces`. Both layers are checked: the ciphertext against
    /// `pieces`, then the decrypted bytes against `epieces`. The decrypted
    /// plaintext is what gets written to disk for a `D`/`E` folder; an
    /// encrypted-only (`F`) session has no content key and stores the
    /// ciphertext verbatim.
    /// Verify the `data` field of one file and return the bytes to store.
    ///
    /// `pieces` always describes the ciphertext of an encrypted folder, but the
    /// `data` body depends on the receiver: official client 3.1.2 sends the
    /// plaintext to a peer holding a content key and the ciphertext only to an
    /// encrypted-only peer. Both bodies are therefore accepted here — the
    /// ciphertext is checked against `pieces`, the plaintext against the
    /// AES-wrapped hashes in `epieces` — and the plaintext is returned whenever
    /// this session can derive it, so a `D`/`E` folder keeps decrypting what an
    /// `E` peer published.
    fn verified_content(
        &self,
        metadata: &FileMetadata,
        torrent: &crate::protocol::TorrentMetadata,
        wire_content: &[u8],
    ) -> Result<Vec<u8>> {
        // A plain folder, and an encrypted-only session that holds no content
        // key, both receive exactly the bytes `pieces` describes and store them
        // unchanged (`F` keeps the ciphertext).
        if metadata.encrypted_epart.is_none()
            || torrent.epieces.is_empty()
            || !self.key.can_encrypt()
        {
            torrent.verify(wire_content).with_context(|| {
                format!(
                    "verify received content for {}",
                    metadata.protocol_path_string()
                )
            })?;
            return Ok(wire_content.to_vec());
        }
        let content_key = self.key.encryption_key()?;
        let plaintext_hashes = encrypted_folder::decrypt_epieces(&content_key, &torrent.epieces)
            .context("decrypt encrypted torrent piece hashes")?;
        if plaintext_hashes.len() != torrent.piece_hashes.len() {
            bail!("encrypted torrent piece hash count mismatch");
        }
        let mut plaintext_torrent = torrent.clone();
        plaintext_torrent.piece_hashes = plaintext_hashes.clone();
        if plaintext_torrent.verify(wire_content).is_ok() {
            return Ok(wire_content.to_vec());
        }
        torrent.verify(wire_content).with_context(|| {
            format!(
                "verify received encrypted content for {}",
                metadata.protocol_path_string()
            )
        })?;
        let mut decrypted = wire_content.to_vec();
        encrypted_folder::decrypt_content(
            &content_key,
            &plaintext_hashes,
            torrent.piece_length as usize,
            &mut decrypted,
        )
        .context("decrypt received encrypted content")?;
        plaintext_torrent.verify(&decrypted).with_context(|| {
            format!(
                "verify received plaintext content for {}",
                metadata.protocol_path_string()
            )
        })?;
        Ok(decrypted)
    }

    fn metadata_content_key(&self, metadata: &FileMetadata) -> Result<Option<[u8; 16]>> {
        if metadata.encrypted_epart.is_some() || metadata.has_encrypted_wire {
            Ok(Some(self.key.encryption_key()?))
        } else {
            Ok(None)
        }
    }

    fn direct_info_hash_matches(
        &self,
        metadata: &FileMetadata,
        expected: &[u8; 20],
        encrypted_wire: bool,
    ) -> Result<bool> {
        if metadata.info_hash_for_wire(&self.identity.share_id, encrypted_wire) == *expected {
            return Ok(true);
        }
        if encrypted_wire || !self.key.can_encrypt() {
            return Ok(false);
        }
        let mut encrypted_metadata = metadata.clone();
        encrypted_metadata.prepare_encrypted(&self.key)?;
        Ok(encrypted_metadata.info_hash_for_wire(&self.identity.share_id, true) == *expected)
    }

    fn direct_request_signature_matches(
        &self,
        signature: &[u8],
        info_hash: &[u8; 20],
        relative_path: &str,
        local_metadata: &FileMetadata,
        remote_files: &HashMap<String, FileMetadata>,
    ) -> Result<bool> {
        if signature == local_metadata.signature_for_wire(&self.signing_key)? {
            return Ok(true);
        }

        Ok(remote_files.values().any(|remote_metadata| {
            let encrypted_wire = remote_metadata.protocol_path_string() == relative_path;
            if !encrypted_wire && remote_metadata.wire_path_string() != relative_path {
                return false;
            }
            if remote_metadata.signature.is_empty() || remote_metadata.signature != signature {
                return false;
            }
            self.direct_info_hash_matches(remote_metadata, info_hash, encrypted_wire)
                .unwrap_or(false)
        }))
    }

    pub fn announce_to_trackers(&self, port: u16, event: Option<&str>) -> Result<Vec<TrackerPeer>> {
        let info_hash: [u8; 20] = Sha1::digest(self.identity.share_id).into();
        let mut peers = Vec::new();
        let mut failures = Vec::new();
        for endpoint in &self.trackers {
            match TrackerClient::new(endpoint).announce(&TrackerRequest {
                info_hash,
                peer_id: self.identity.peer_id,
                port,
                uploaded: 0,
                downloaded: 0,
                left: 0,
                event: event.map(str::to_owned),
            }) {
                Ok(response) => peers.extend(
                    response
                        .peers
                        .into_iter()
                        .filter(|peer| peer.peer_id != Some(self.identity.peer_id)),
                ),
                Err(error) => failures.push(format!("{endpoint}: {error:#}")),
            }
        }
        if peers.is_empty() && !failures.is_empty() {
            bail!("all trackers failed: {}", failures.join("; "));
        }
        Ok(peers)
    }

    /// Pre-populate the SQLite state cache before binding/connecting so massive
    /// multi-million-file trees do not stall initial peer handshakes.
    pub fn warm_scan(&self) -> Result<usize> {
        let t0 = Instant::now();
        eprintln!(
            "[rustsync] starting initial warm scan of {} (bcachefs={}, watch_mode={:?})",
            self.root.display(),
            self.capabilities.is_bcachefs,
            self.watch_mode
        );
        let mut sync_state = SyncStateStore::load(&self.root)?;
        if (self.capabilities.supports_journal_changes || self.capabilities.supports_subvol_diff)
            && sync_state.last_journal_seq() == 0
        {
            if let Ok(dir) = File::open(&self.root) {
                if let Ok(seq) = bcachefs::current_journal_seq(&dir) {
                    if seq > 0 {
                        sync_state.set_last_journal_seq(seq);
                    }
                }
            }
        }
        let sel = self.active_selection();
        let (_, indexed_count) = self.scan_files_with_selection_mode(
            &mut sync_state,
            &sel,
            &HashMap::new(),
            false,
        )?;
        eprintln!(
            "[rustsync] warm scan complete: {} entries indexed in {:.1}s",
            indexed_count,
            t0.elapsed().as_secs_f64()
        );
        Ok(indexed_count)
    }

    pub fn serve(&self, listen: &str) -> Result<()> {
        self.serve_with_discovery(listen, true)
    }

    pub fn serve_with_discovery(&self, listen: &str, discovery: bool) -> Result<()> {
        let active_node = self.ensure_web_ui("server", listen)?;
        active_node.warm_scan()?;
        let listener = TcpListener::bind(listen).context("bind upstream peer listener")?;
        let address = listener
            .local_addr()
            .context("read upstream listener address")?;
        if let Some(rt) = active_node.web_runtime() {
            rt.set_role_and_endpoint("server", &address.to_string());
        }
        eprintln!("[rustsync] listening on {address}");
        let _advertiser = discovery
            .then(|| {
                spawn_advertiser(
                    active_node.identity.peer_id,
                    address.port(),
                    vec![active_node.identity.share_id],
                )
            })
            .transpose()?;
        if !active_node.trackers.is_empty() {
            let sync = active_node.clone();
            let port = address.port();
            let seen = Arc::new(Mutex::new(HashSet::new()));
            thread::spawn(move || {
                let mut event = Some("started");
                loop {
                    match sync.announce_to_trackers(port, event) {
                        Ok(peers) => {
                            for peer in peers {
                                let identity = peer.peer_id.unwrap_or_else(|| {
                                    Sha1::digest(format!("tracker-peer:{}", peer.address)).into()
                                });
                                if !seen.lock().unwrap().insert(identity) {
                                    continue;
                                }
                                let candidate = sync.clone();
                                let address = peer.address;
                                thread::spawn(move || {
                                    if let Err(error) =
                                        candidate.connect_any_once(&address.to_string())
                                    {
                                        eprintln!("tracker peer {address} disconnected: {error:#}");
                                    }
                                });
                            }
                        }
                        Err(error) => eprintln!("tracker announce failed: {error:#}"),
                    }
                    event = None;
                    thread::sleep(Duration::from_secs(60));
                }
            });
        }
        let _ = listener.set_nonblocking(true);
        let mut handlers = Vec::new();
        while !active_node.is_stopped() {
            match listener.accept() {
                Ok((stream, peer)) => {
                    let _ = stream.set_nonblocking(false);
                    let sync = active_node.clone();
                    handlers.push(thread::spawn(move || {
                        let peer_str = peer.to_string();
                        if let Err(error) = sync.serve_stream_with_peer(stream, &peer_str) {
                            eprintln!("upstream peer {peer} disconnected: {error:#}");
                            if let Some(rt) = sync.web_runtime() {
                                rt.peer_disconnected(&peer_str, Some(format!("{error:#}")), false);
                            }
                        } else if let Some(rt) = sync.web_runtime() {
                            rt.peer_disconnected(&peer_str, None, false);
                        }
                    }));
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(50));
                }
                Err(error) => {
                    return Err(error).context("accept upstream peer");
                }
            }
        }
        for h in handlers {
            let _ = h.join();
        }
        Ok(())
    }

    /// Dispatch a raw TCP stream (for shared-listener fallback).
    pub fn serve_stream_with_peer_pub(&self, stream: TcpStream, peer_addr: &str) -> Result<()> {
        self.serve_stream_with_peer(stream, peer_addr)
    }

    /// Handle an already-handshaked TLS-PSK stream dispatched by a shared daemon listener.
    pub fn handle_prehandshaked_tls(
        &self,
        mut stream: openssl::ssl::SslStream<TcpStream>,
        peer_addr: &str,
    ) -> Result<()> {
        stream
            .get_ref()
            .set_write_timeout(Some(Duration::from_secs(SOCKET_WRITE_TIMEOUT_SECS)))?;
        stream
            .get_ref()
            .set_read_timeout(Some(Duration::from_millis(100)))?;
        self.run_connection_with_peer(&mut stream, false, false, peer_addr, "TLS-PSK")
    }

    /// Complete an SRPEH server handshake from an already-read initial request
    /// (used by a shared daemon listener multiplexing multiple `sync-server` folders).
    pub fn handle_preparsed_srpeh(
        &self,
        mut stream: TcpStream,
        initial: &srpeh::SrpehInitialRequest,
        peer_addr: &str,
    ) -> Result<()> {
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.set_write_timeout(Some(Duration::from_secs(SOCKET_WRITE_TIMEOUT_SECS)))?;
        let material = srpeh::server_handshake_material_with_request(&mut stream, &self.key, initial)?;
        let peer_encrypted_only = material.peer_is_encrypted_only();
        stream.set_read_timeout(Some(Duration::from_millis(100)))?;
        let mut stream = material.server_stream(stream);
        self.run_connection_with_peer(
            &mut stream,
            false,
            peer_encrypted_only,
            peer_addr,
            "SRPEH/v2",
        )
    }

    pub fn serve_once(&self, listen: &str) -> Result<()> {
        let listener = TcpListener::bind(listen).context("bind upstream peer listener")?;
        let (stream, peer) = listener.accept().context("accept upstream peer")?;
        eprintln!("accepted upstream peer {peer}");
        let peer_str = peer.to_string();
        self.serve_stream_with_peer(stream, &peer_str)
    }

    fn serve_stream_with_peer(&self, mut stream: TcpStream, peer_addr: &str) -> Result<()> {
        stream.set_read_timeout(Some(Duration::from_secs(30)))?;
        stream.set_write_timeout(Some(Duration::from_secs(SOCKET_WRITE_TIMEOUT_SECS)))?;
        let mut preface = [0_u8; 1];
        let peeked = match stream.peek(&mut preface) {
            Ok(peeked) => peeked,
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock
                    || error.kind() == std::io::ErrorKind::TimedOut =>
            {
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        };
        if peeked == 0 {
            return Ok(());
        }
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        if preface[0] == srpeh::SRPEH_MAGIC[0] {
            let material = srpeh::server_handshake_material(&mut stream, &self.key)?;
            let peer_encrypted_only = material.peer_is_encrypted_only();
            stream.set_read_timeout(Some(Duration::from_millis(100)))?;
            let mut stream = material.server_stream(stream);
            return self.run_connection_with_peer(
                &mut stream,
                false,
                peer_encrypted_only,
                peer_addr,
                "SRPEH/v2",
            );
        }
        if preface[0] != 0x16 {
            exchange_tunnel_check(&mut stream.try_clone()?, self.identity.peer_id, false)?;
            let mut preface = [0_u8; 1];
            let peeked = stream.peek(&mut preface)?;
            if peeked == 0 {
                return Ok(());
            }
            if preface[0] == srpeh::SRPEH_MAGIC[0] {
                let material = srpeh::server_handshake_material(&mut stream, &self.key)?;
                let peer_encrypted_only = material.peer_is_encrypted_only();
                stream.set_read_timeout(Some(Duration::from_millis(100)))?;
                let mut stream = material.server_stream(stream);
                return self.run_connection_with_peer(
                    &mut stream,
                    false,
                    peer_encrypted_only,
                    peer_addr,
                    "SRPEH/v2",
                );
            }
            if preface[0] != 0x16 {
                bail!("unknown encrypted tunnel preface 0x{:02x}", preface[0]);
            }
        }
        let mut stream = accept_psk(stream, &self.key)?;
        stream
            .get_ref()
            .set_read_timeout(Some(Duration::from_millis(100)))?;
        self.run_connection_with_peer(&mut stream, false, false, peer_addr, "TLS-PSK")
    }

    pub fn connect(&self, address: &str) -> Result<()> {
        let active_node = self.ensure_web_ui("client", address)?;
        active_node.warm_scan()?;
        let mut backoff = Duration::from_secs(1);
        while !active_node.is_stopped() {
            if let Some(rt) = active_node.web_runtime() {
                rt.peer_connecting(address, address, "SRPEH/v2");
            }
            match active_node.connect_any_once(address) {
                Ok(()) => {
                    backoff = Duration::from_secs(1);
                    if let Some(rt) = active_node.web_runtime() {
                        rt.peer_disconnected(address, None, !active_node.is_stopped());
                    }
                }
                Err(error) => {
                    if active_node.is_stopped() {
                        break;
                    }
                    eprintln!("upstream connection failed: {error:#}");
                    if let Some(rt) = active_node.web_runtime() {
                        rt.peer_disconnected(address, Some(format!("{error:#}")), true);
                    }
                    let deadline = Instant::now() + backoff;
                    while Instant::now() < deadline && !active_node.is_stopped() {
                        thread::sleep(Duration::from_millis(100));
                    }
                    backoff = (backoff * 2).min(Duration::from_secs(60));
                    continue;
                }
            }
            let deadline = Instant::now() + Duration::from_secs(1);
            while Instant::now() < deadline && !active_node.is_stopped() {
                thread::sleep(Duration::from_millis(100));
            }
        }
        Ok(())
    }

    pub fn connect_any_once(&self, address: &str) -> Result<()> {
        self.connect_srpeh_once(address).or_else(|srpeh_error| {
            self.connect_once(address).map_err(|tls_error| {
                anyhow::anyhow!("SRPEH: {srpeh_error:#}; TLS-PSK: {tls_error:#}")
            })
        })
    }

    pub fn connect_once(&self, address: &str) -> Result<()> {
        let stream = TcpStream::connect(address).context("connect upstream peer")?;
        stream.set_read_timeout(Some(Duration::from_secs(1)))?;
        stream.set_write_timeout(Some(Duration::from_secs(SOCKET_WRITE_TIMEOUT_SECS)))?;
        let mut stream = connect_psk(stream, &self.key)?;
        stream
            .get_ref()
            .set_read_timeout(Some(Duration::from_millis(100)))?;
        self.run_connection_with_peer(&mut stream, true, false, address, "TLS-PSK")
    }

    pub fn connect_srpeh_once(&self, address: &str) -> Result<()> {
        let mut stream = TcpStream::connect(address).context("connect upstream SRPEH peer")?;
        stream.set_read_timeout(Some(Duration::from_secs(1)))?;
        stream.set_write_timeout(Some(Duration::from_secs(SOCKET_WRITE_TIMEOUT_SECS)))?;
        let material = srpeh::client_handshake_material(&mut stream, &self.key)?;
        // The responder announces its own role in the SRPEH reply. An
        // encrypted-only responder has no content key, so it can only consume
        // the ciphertext body and must be addressed as encrypted-only even when
        // we ourselves hold the writable key.
        let peer_encrypted_only = material.peer_is_encrypted_only();
        stream.set_read_timeout(Some(Duration::from_millis(100)))?;
        let mut stream = material.client_stream(stream);
        self.run_connection_with_peer(&mut stream, true, peer_encrypted_only, address, "SRPEH/v2")
    }

    fn start_merge_session<S: Read + Write>(
        &self,
        mux: &mut TunnelMux<'_, S>,
        relay_identity: Option<[u8; 32]>,
    ) -> Result<u32> {
        let connection_id = mux.open_session()?;
        // While relaying, announce the writer's public key instead of this
        // node's own: the peer was handed the writer's signed entries and
        // verifies them against exactly that key.
        let identity = match relay_identity {
            Some(public_key) => self.identity.id_message_with_key(public_key),
            None => self.identity.id_message(),
        };
        write_peer_message_uncompressed(mux, connection_id, &identity)?;
        Ok(connection_id)
    }

    fn send_state_notify_on<S: Read + Write>(
        &self,
        mux: &mut TunnelMux<'_, S>,
        connection_id: u32,
        root_hash: [u8; 20],
        files: &[LocalFile],
    ) -> Result<()> {
        write_peer_message(
            mux,
            connection_id,
            &state_notify_message(root_hash, files, self.acl_hash),
        )
    }

    /// `peer_encrypted_only` marks a peer that declared the encrypted share
    /// type during the handshake. Such a peer holds no Ed25519 key and cannot
    /// decrypt, so every file published to it must use the encrypted wire form.
    pub fn run_connection<S: Read + Write>(
        &self,
        stream: &mut S,
        initiator: bool,
        peer_encrypted_only: bool,
    ) -> Result<()> {
        self.run_connection_with_peer(stream, initiator, peer_encrypted_only, "peer", "SRPEH/v2")
    }

    fn run_connection_with_peer<S: Read + Write>(
        &self,
        stream: &mut S,
        initiator: bool,
        peer_encrypted_only: bool,
        peer_addr: &str,
        protocol: &str,
    ) -> Result<()> {
        if let Some(rt) = &self.web_runtime {
            rt.peer_connected(peer_addr, peer_addr, protocol);
        }
        let mut active_selection = self.active_selection();
        let mut known_selection_gen = self
            .web_runtime
            .as_ref()
            .map(|rt| rt.selection_generation())
            .unwrap_or(0);
        let mut sync_state = SyncStateStore::load(&self.root)?;
        if !self.read_only {
            let _ = sync_state.gc_tombstones(
                crate::sync_state::DEFAULT_TOMBSTONE_MAX_AGE_SECS,
                unix_time(),
            );
            if self.versioning.is_enabled() {
                if let Ok(stats) = versioning::cleanup_archive(&self.root, &self.versioning) {
                    if stats.deleted_files > 0 || stats.removed_dirs > 0 {
                        eprintln!(
                            "[rustsync] archive cleanup: deleted {} file(s), pruned {} dir(s), reclaimed {} bytes",
                            stats.deleted_files, stats.removed_dirs, stats.reclaimed_bytes
                        );
                    }
                }
            }
        }
        // On bcachefs, capture the current journal_seq BEFORE the initial scan
        // if no watermark was persisted yet, so any mutations occurring during
        // the scan are picked up on the very first BCHFS_IOC_JOURNAL_CHANGES poll.
        if (self.capabilities.supports_journal_changes || self.capabilities.supports_subvol_diff)
            && sync_state.last_journal_seq() == 0
        {
            if let Ok(dir) = File::open(&self.root) {
                if let Ok(seq) = bcachefs::current_journal_seq(&dir) {
                    if seq > 0 {
                        sync_state.set_last_journal_seq(seq);
                    }
                }
            }
        }
        let mut local_files =
            self.scan_files_with_selection(&mut sync_state, &active_selection, &HashMap::new())?;
        let mut local_index = build_local_index(&local_files);
        // A read-only folder relays the writer's own signed entries to an
        // encrypted-only peer, which cannot write or decrypt and so can never
        // turn the relay into a divergent tree. That identity is learned from
        // the peer's `id` message and remembered in the sync state.
        let mut relay_identity = if self.read_only && peer_encrypted_only {
            sync_state.writer_public_key()
        } else {
            None
        };
        let mut relay_files_cache: Option<Vec<LocalFile>> =
            relay_identity.map(|_| relay_files(&self.root, &sync_state));
        let mut local_tree =
            build_tree(published_slice(self.read_only, &local_files, &relay_files_cache), false)?;
        let mut root_hash = local_tree.root_hash;
        if let Some(rt) = &self.web_runtime {
            rt.set_local_root_hash(root_hash);
        }
        let mut local_paths = top_level_paths(published_slice(
            self.read_only,
            &local_files,
            &relay_files_cache,
        ));
        let mut remote_paths = BTreeSet::new();
        let mut remote_files: HashMap<String, FileMetadata> = HashMap::new();
        let mut remote_roots: HashMap<u32, [u8; 20]> = HashMap::new();
        let mut pending_have_pieces: HashSet<u32> = HashSet::new();
        let mut remote_public_keys: HashMap<u32, [u8; 32]> = HashMap::new();
        let mut remote_public_key: Option<[u8; 32]> = None;
        let mut downloads: HashMap<u32, DownloadSession> = HashMap::new();
        let mut active_download_paths: HashMap<String, u32> = HashMap::new();
        let mut pending_downloads: VecDeque<PendingDownload> = VecDeque::new();
        let mut pending_download_paths: HashSet<String> = HashSet::new();
        let mut uploads: HashMap<u32, UploadSession> = HashMap::new();
        let mut wire_buffers: HashMap<u32, Vec<u8>> = HashMap::new();
        let mut reconciled_versions: HashMap<String, [u8; 20]> = HashMap::new();
        let mut merge_connections = HashSet::new();
        let mut sent_get_root = false;
        let mut sent_get_nodes = false;
        let mut requested_get_files: BTreeSet<String> = BTreeSet::new();
        let mut sent_file_manifest = false;
        let mut received_files = false;
        let mut merge_in_flight: Option<u32> = None;
        let mut acl_merge_pending = false;
        let mut merge_request_at = Some(
            Instant::now()
                + if initiator {
                    Duration::ZERO
                } else {
                    MERGE_NEGOTIATION_DELAY
                },
        );
        let mut merge_root_deadline = None;
        let mut merge_cooldown_until: Option<Instant> = None;
        let mut settle_deadline = None;
        let mut idle_deadline = Instant::now() + Duration::from_secs(PEER_IDLE_SECONDS);
        let mut last_rx_activity = Instant::now();
        let mut last_ping_sent = Instant::now();
        let mut last_versioning_cleanup = Instant::now();
        let mut watcher = ChangeWatcher::with_config(
            &self.root,
            &active_selection,
            self.capabilities,
            sync_state.last_journal_seq(),
            WatchConfig {
                mode: self.watch_mode,
                rescan_interval: Duration::from_secs(self.rescan_interval_secs),
                enable_anchor_snapshot: self.enable_anchor_snapshot,
            },
        );
        if let Some(rt) = &self.web_runtime {
            rt.set_watch_info(
                watcher.active_mode().label(),
                watcher.watch_count(),
                watcher.has_fanotify(),
                self.enable_anchor_snapshot,
            );
        }

        exchange_tunnel_check(stream, self.identity.peer_id, initiator)?;
        let mut mux = TunnelMux::new(stream);
        let own_merge_connection = establish_tunnel(&mut mux, initiator)?;
        let mut merge_connection = own_merge_connection;
        merge_connections.insert(merge_connection);
        // While relaying, this connection must also announce the writer's key:
        // the peer verifies the relayed entries against whatever `pk` arrived
        // last, so sending our own key here would undo the relay identity.
        let announced = match relay_identity {
            Some(public_key) => self.identity.id_message_with_key(public_key),
            None => self.identity.id_message(),
        };
        write_peer_message_uncompressed(&mut mux, merge_connection, &announced)?;

        loop {
            if !self.read_only
                && self.versioning.is_enabled()
                && self.versioning.cleanup_interval_secs > 0
                && last_versioning_cleanup.elapsed()
                    >= Duration::from_secs(self.versioning.cleanup_interval_secs)
            {
                last_versioning_cleanup = Instant::now();
                if let Ok(stats) = versioning::cleanup_archive(&self.root, &self.versioning) {
                    if stats.deleted_files > 0 || stats.removed_dirs > 0 {
                        eprintln!(
                            "[rustsync] periodic archive cleanup: deleted {} file(s), pruned {} dir(s), reclaimed {} bytes",
                            stats.deleted_files, stats.removed_dirs, stats.reclaimed_bytes
                        );
                    }
                }
            }
            if let Some(deadline) = merge_root_deadline {
                if Instant::now() >= deadline {
                    merge_root_deadline = None;
                    merge_in_flight = None;
                    sent_get_root = false;
                    merge_request_at = Some(Instant::now());
                }
            }
            if self.is_stopped() {
                break;
            }
            if merge_request_at.is_some_and(|deadline| Instant::now() >= deadline)
                && merge_in_flight.is_none()
                && !sent_get_root
                && !sent_get_nodes
                && merge_cooldown_until.is_none_or(|deadline| Instant::now() >= deadline)
            {
                merge_request_at = None;
                if !mux.known.contains(&merge_connection) {
                    merge_connection = self.start_merge_session(&mut mux, relay_identity)?;
                    merge_connections.insert(merge_connection);
                }
                sent_get_nodes = false;
                sent_file_manifest = false;
                requested_get_files.clear();
                reconciled_versions.clear();
                send_get_root(
                    &mut mux,
                    merge_connection,
                    root_hash,
                    self.acl_hash,
                    active_size(published_slice(
                        self.read_only,
                        &local_files,
                        &relay_files_cache,
                    )),
                )?;
                sent_get_root = true;
                merge_in_flight = Some(merge_connection);
                merge_root_deadline = Some(Instant::now() + MERGE_ROOT_RETRY);
            }
            self.pump_pending_downloads(
                &mut mux,
                &remote_files,
                &mut downloads,
                &mut active_download_paths,
                &mut pending_downloads,
                &mut pending_download_paths,
                peer_encrypted_only,
                peer_addr,
            )?;
            // Hot-reload selective sync rules updated via WebUI without
            // restarting the daemon or ever deleting local/remote files!
            if let Some(rt) = &self.web_runtime {
                let latest_gen = rt.selection_generation();
                if latest_gen != known_selection_gen {
                    known_selection_gen = latest_gen;
                    active_selection = rt.current_selection();
                    watcher.set_selection(active_selection.clone());
                    rt.set_watch_info(
                        watcher.active_mode().label(),
                        watcher.watch_count(),
                        watcher.has_fanotify(),
                        self.enable_anchor_snapshot,
                    );
                    // Abort active/pending transfers for newly excluded paths.
                    let excluded_dls: Vec<(String, u32)> = active_download_paths
                        .iter()
                        .filter(|(p, _)| !active_selection.allows_path(p))
                        .map(|(p, &cid)| (p.clone(), cid))
                        .collect();
                    for (path, cid) in excluded_dls {
                        active_download_paths.remove(&path);
                        downloads.remove(&cid);
                        rt.finish_transfer(&format!("dl:{cid}"), peer_addr, false, false);
                        mux.send_close(cid)?;
                    }
                    pending_downloads.retain(|item| {
                        let keep = active_selection.allows_path(&item.path);
                        if !keep {
                            pending_download_paths.remove(&item.path);
                        }
                        keep
                    });
                    let excluded_uls: Vec<u32> = uploads
                        .iter()
                        .filter(|(_, u)| {
                            !active_selection.allows_path(&u.metadata.wire_path_string())
                        })
                        .map(|(&cid, _)| cid)
                        .collect();
                    for cid in excluded_uls {
                        uploads.remove(&cid);
                        rt.finish_transfer(&format!("ul:{cid}"), peer_addr, true, false);
                        mux.send_close(cid)?;
                    }
                    remote_files.retain(|p, _| active_selection.allows_path(p));

                    // Re-scan under the updated selection: excluded paths are
                    // omitted cleanly WITHOUT creating tombstones or touching
                    // disk; newly re-included paths are indexed via O(1) SQLite
                    // cache hits and immediately pushed to peers.
                    let refreshed_files = self.scan_files_with_selection(
                        &mut sync_state,
                        &active_selection,
                        &HashMap::new(),
                    )?;
                    local_files = refreshed_files;
                    local_index = build_local_index(&local_files);
                    if relay_identity.is_some() {
                        relay_files_cache = Some(relay_files(&self.root, &sync_state));
                    }
                    let published =
                        published_slice(self.read_only, &local_files, &relay_files_cache);
                    let refreshed_tree = build_tree(published, false)?;
                    let refreshed_root = refreshed_tree.root_hash;
                    let refreshed_paths = top_level_paths(published);
                    if refreshed_root != root_hash {
                        merge_cooldown_until = None;
                        for connection_id in merge_connections.clone() {
                            if mux.known.contains(&connection_id) {
                                self.send_state_notify_on(
                                    &mut mux,
                                    connection_id,
                                    refreshed_root,
                                    published,
                                )?;
                            }
                        }
                        merge_request_at = Some(Instant::now());
                    }
                    local_tree = refreshed_tree;
                    root_hash = refreshed_root;
                    local_paths = refreshed_paths;
                    rt.set_local_root_hash(root_hash);
                }
            }
            if self.keep_alive {
                if last_rx_activity.elapsed() >= KEEP_ALIVE_DEAD_TIMEOUT && uploads.is_empty() {
                    bail!(
                        "keep-alive peer timeout after {}s without response",
                        KEEP_ALIVE_DEAD_TIMEOUT.as_secs()
                    );
                }
                if last_rx_activity.elapsed() >= KEEP_ALIVE_PING_INTERVAL
                    && last_ping_sent.elapsed() >= KEEP_ALIVE_PING_INTERVAL
                {
                    mux.send_ping()?;
                    last_ping_sent = Instant::now();
                }
            } else {
                if let Some(deadline) = settle_deadline {
                    if Instant::now() >= deadline
                        && downloads.is_empty()
                        && pending_downloads.is_empty()
                        && uploads.is_empty()
                    {
                        break;
                    }
                }
                if Instant::now() >= idle_deadline && uploads.is_empty() {
                    break;
                }
            }
            let watch_batch = watcher.poll_changes();
            if let Some(seq) = watch_batch.next_journal_seq {
                sync_state.set_last_journal_seq(seq);
            }
            if !watch_batch.is_empty() {
                let changed_paths = if watch_batch.needs_full_reconcile {
                    let refreshed_files = self.scan_files_with_selection(
                        &mut sync_state,
                        &active_selection,
                        &watch_batch.bcachefs_versions,
                    )?;
                    let changed = changed_local_paths(&local_files, &refreshed_files);
                    local_files = refreshed_files;
                    local_index = build_local_index(&local_files);
                    changed
                } else {
                    self.refresh_dirty_files_in_place(
                        &mut local_files,
                        &mut local_index,
                        &mut sync_state,
                        &active_selection,
                        &watch_batch.dirty_paths,
                        &watch_batch.attrib_only_paths,
                        &watch_batch.dirty_dirs,
                        &watch_batch.bcachefs_versions,
                    )?
                };
                if !changed_paths.is_empty() || relay_identity.is_some() {
                    if relay_identity.is_some() {
                        relay_files_cache = Some(relay_files(&self.root, &sync_state));
                    }
                    let published =
                        published_slice(self.read_only, &local_files, &relay_files_cache);
                    let refreshed_tree = build_tree(published, false)?;
                    let refreshed_root = refreshed_tree.root_hash;
                    let refreshed_paths = top_level_paths(published);
                    if refreshed_root != root_hash {
                        for path in &changed_paths {
                            if let Some(connection_id) = active_download_paths.remove(path) {
                                downloads.remove(&connection_id);
                                mux.send_close(connection_id)?;
                            }
                            if pending_download_paths.remove(path) {
                                pending_downloads.retain(|item| item.path != *path);
                            }
                        }
                        let stale_uploads = uploads
                            .iter()
                            .filter_map(|(connection_id, upload)| {
                                changed_paths
                                    .contains(&upload.metadata.wire_path_string())
                                    .then_some(*connection_id)
                            })
                            .collect::<Vec<_>>();
                        for connection_id in stale_uploads {
                            uploads.remove(&connection_id);
                            mux.send_close(connection_id)?;
                        }
                        if (merge_in_flight.is_some()
                            || sent_get_root
                            || sent_get_nodes
                            || sent_file_manifest)
                            && mux.known.contains(&merge_connection)
                        {
                            mux.send_close(merge_connection)?;
                        }
                        merge_cooldown_until = None;
                        let mut notified_any = false;
                        for connection_id in merge_connections.clone() {
                            if mux.known.contains(&connection_id) {
                                self.send_state_notify_on(
                                    &mut mux,
                                    connection_id,
                                    refreshed_root,
                                    published,
                                )?;
                                notified_any = true;
                            }
                        }
                        merge_request_at = Some(if self.keep_alive && !notified_any {
                            Instant::now()
                        } else {
                            Instant::now() + MERGE_NEGOTIATION_DELAY
                        });
                        settle_deadline =
                            Some(Instant::now() + Duration::from_secs(SYNC_SETTLE_SECONDS));
                    }
                    local_tree = refreshed_tree;
                    root_hash = refreshed_root;
                    local_paths = refreshed_paths;
                    if let Some(rt) = &self.web_runtime {
                        rt.set_local_root_hash(root_hash);
                    }
                }
            }
            let event = match mux.next_event() {
                Ok(event) => event,
                Err(error) if is_timeout(&error) => continue,
                Err(error) if is_clean_tunnel_eof(&error) => {
                    if (received_files || (!self.read_only && !local_files.is_empty()))
                        && downloads.is_empty()
                        && pending_downloads.is_empty()
                        && uploads.is_empty()
                    {
                        return Ok(());
                    }
                    if downloads.is_empty() && pending_downloads.is_empty() && uploads.is_empty() {
                        bail!("peer disconnected before synchronization completed");
                    }
                    bail!(
                        "peer disconnected with {} incomplete download(s) and {} upload(s)",
                        downloads.len() + pending_downloads.len(),
                        uploads.len()
                    );
                }
                Err(error) => return Err(error),
            };
            last_rx_activity = Instant::now();
            idle_deadline = Instant::now() + Duration::from_secs(PEER_IDLE_SECONDS);
            let packet = match event {
                TunnelEvent::Data(packet) => packet,
                TunnelEvent::Opened => continue,
                TunnelEvent::Ack(_) => continue,
                TunnelEvent::Ping => {
                    if let Some(rt) = &self.web_runtime {
                        rt.peer_heartbeat(peer_addr);
                    }
                    continue;
                }
                TunnelEvent::Closed(connection_id) => {
                    wire_buffers.remove(&connection_id);
                    if merge_in_flight == Some(connection_id) {
                        merge_in_flight = None;
                        sent_get_root = false;
                        sent_get_nodes = false;
                        sent_file_manifest = false;
                        requested_get_files.clear();
                        reconciled_versions.clear();
                        merge_cooldown_until = Some(Instant::now() + Duration::from_secs(2));
                    }
                    if let Some(download) = downloads.remove(&connection_id) {
                        active_download_paths.remove(&download.path);
                        if let Some(rt) = &self.web_runtime {
                            rt.finish_transfer(
                                &format!("dl:{connection_id}"),
                                peer_addr,
                                false,
                                false,
                            );
                        }
                        // Remote peer may legitimately abort an upload when the
                        // file changed concurrently (e.g. simultaneous conflict
                        // resolution). Reconcile again on the next merge round
                        // instead of tearing down the whole tunnel.
                        reconciled_versions.remove(&download.path);
                        merge_cooldown_until = None;
                        merge_request_at = Some(Instant::now() + Duration::from_millis(200));
                    }
                    if uploads.remove(&connection_id).is_some() {
                        if let Some(rt) = &self.web_runtime {
                            rt.finish_transfer(
                                &format!("ul:{connection_id}"),
                                peer_addr,
                                true,
                                true,
                            );
                        }
                    }
                    if received_files
                        && downloads.is_empty()
                        && pending_downloads.is_empty()
                        && uploads.is_empty()
                    {
                        settle_deadline =
                            Some(Instant::now() + Duration::from_secs(SYNC_SETTLE_SECONDS));
                    }
                    continue;
                }
            };
            if !mux.known.contains(&packet.connection_id) {
                wire_buffers.remove(&packet.connection_id);
                continue;
            }
            let wire_buffer = wire_buffers.entry(packet.connection_id).or_default();
            wire_buffer.extend_from_slice(&packet.payload);
            let payloads = take_complete_wire_payloads(wire_buffer)?;
            if payloads.is_empty() {
                continue;
            }
            for payload in payloads {
                match payload {
                    WirePayload::DirectHandshake(magic) => {
                        mux.send_data(packet.connection_id, &magic)?;
                    }
                    WirePayload::Direct(frame) => {
                        let direct_message = decode_direct_torrent(&frame)?;
                        if direct_message.as_dict()?.contains_key(&b"data"[..]) {
                            self.apply_content_response(
                                &mut mux,
                                packet.connection_id,
                                &direct_message,
                                &remote_files,
                                &mut downloads,
                                &mut active_download_paths,
                                &mut sync_state,
                                peer_addr,
                            )?;
                            if received_files
                                && downloads.is_empty()
                                && pending_downloads.is_empty()
                                && uploads.is_empty()
                            {
                                settle_deadline =
                                    Some(Instant::now() + Duration::from_secs(SYNC_SETTLE_SECONDS));
                            }
                        } else {
                            self.respond_direct_request(
                                &mut mux,
                                packet.connection_id,
                                &direct_message,
                                frame
                                    .get(..DIRECT_TORRENT_MAGIC_V2.len())
                                    .unwrap_or(DIRECT_TORRENT_MAGIC_V3),
                                &local_files,
                                &local_index,
                                &remote_files,
                                &mut downloads,
                                &mut uploads,
                                &sync_state,
                                peer_addr,
                            )?;
                        }
                    }
                    WirePayload::Peer(payload) => {
                        if !payload.starts_with(b"d") {
                            self.handle_bit_torrent_message(
                                &mut mux,
                                packet.connection_id,
                                &payload,
                                &mut downloads,
                                &mut active_download_paths,
                                &mut uploads,
                                &remote_files,
                                &mut sync_state,
                                peer_addr,
                            )?;
                            if received_files
                                && downloads.is_empty()
                                && pending_downloads.is_empty()
                                && uploads.is_empty()
                            {
                                settle_deadline =
                                    Some(Instant::now() + Duration::from_secs(SYNC_SETTLE_SECONDS));
                            }
                            continue;
                        }
                        let message = decode(&payload).context("decode PeerMessage")?;
                        if message.as_dict()?.contains_key(&b"data"[..]) {
                            self.apply_content_response(
                                &mut mux,
                                packet.connection_id,
                                &message,
                                &remote_files,
                                &mut downloads,
                                &mut active_download_paths,
                                &mut sync_state,
                                peer_addr,
                            )?;
                            if received_files
                                && downloads.is_empty()
                                && pending_downloads.is_empty()
                                && uploads.is_empty()
                            {
                                settle_deadline =
                                    Some(Instant::now() + Duration::from_secs(SYNC_SETTLE_SECONDS));
                            }
                            continue;
                        }
                        if !message.as_dict()?.contains_key(&b"m"[..])
                            && message.get(b"f").is_ok()
                            && message.get(b"i").is_ok()
                            && message.get(b"sig").is_ok()
                        {
                            self.respond_direct_request(
                                &mut mux,
                                packet.connection_id,
                                &message,
                                DIRECT_TORRENT_MAGIC_V3,
                                &local_files,
                                &local_index,
                                &remote_files,
                                &mut downloads,
                                &mut uploads,
                                &sync_state,
                                peer_addr,
                            )?;
                            continue;
                        }
                        let message_type = message
                            .get(b"m")?
                            .as_bytes()
                            .context("PeerMessage has no type")?;
                        match message_type {
                            b"id" => {
                                // A read-only peer holds no Ed25519 key, so the
                                // official client omits `pk` entirely. Keep the
                                // connection and record the same "cannot sign"
                                // sentinel the rest of the code already uses for
                                // a peer that has no metadata signing identity.
                                let public_key = crate::protocol::peer_identity_key(&message)?;
                                let remote_share_id: [u8; 20] =
                                    message.get(b"share")?.as_bytes()?.try_into().map_err(
                                        |_| anyhow::anyhow!("peer share ID is not 20 bytes"),
                                    )?;
                                if remote_share_id != self.identity.share_id {
                                    bail!("peer share ID does not match the configured share");
                                }
                                if let Some(rt) = &self.web_runtime {
                                    let remote_dev = message
                                        .get(b"device")
                                        .ok()
                                        .and_then(|v| v.as_bytes().ok())
                                        .map(|b| String::from_utf8_lossy(b).into_owned())
                                        .unwrap_or_default();
                                    let remote_pid = message
                                        .get(b"peer")
                                        .ok()
                                        .and_then(|v| v.as_bytes().ok())
                                        .map(hex::encode)
                                        .unwrap_or_default();
                                    rt.peer_identified(peer_addr, &remote_dev, &remote_pid);
                                }
                                remote_public_keys.insert(packet.connection_id, public_key);
                                // A signing-capable peer supersedes the sentinel;
                                // never overwrite a real key with a zero one.
                                if !crate::protocol::peer_key_cannot_sign(&public_key)
                                    || remote_public_key.is_none()
                                {
                                    remote_public_key = Some(public_key);
                                }
                                // A read-only folder answers a later
                                // encrypted-only peer with the writer's own
                                // identity, so remember it as soon as a signing
                                // peer announces one.
                                if self.read_only
                                    && !crate::protocol::peer_key_cannot_sign(&public_key)
                                    && sync_state.remember_writer_public_key(&public_key)
                                {
                                    sync_state.save()?;
                                    relay_identity = Some(public_key);
                                    relay_files_cache = Some(relay_files(&self.root, &sync_state));
                                    let published = published_slice(
                                        self.read_only,
                                        &local_files,
                                        &relay_files_cache,
                                    );
                                    local_tree = build_tree(published, false)?;
                                    root_hash = local_tree.root_hash;
                                    local_paths = top_level_paths(published);
                                    sent_file_manifest = false;
                                    requested_get_files.clear();
                                    if mux.known.contains(&merge_connection) {
                                        mux.send_close(merge_connection)?;
                                    }
                                    merge_in_flight = None;
                                    sent_get_root = false;
                                    sent_get_nodes = false;
                                    merge_root_deadline = None;
                                    merge_request_at = Some(Instant::now());
                                }
                                merge_connections.insert(packet.connection_id);
                            }
                            b"get_root" => {
                                merge_request_at = None;
                                merge_root_deadline = None;
                                if merge_in_flight.is_some_and(|connection_id| {
                                    connection_id != packet.connection_id
                                }) {
                                    if mux.known.contains(&merge_connection) {
                                        mux.send_close(merge_connection)?;
                                    }
                                    merge_in_flight = None;
                                    sent_get_root = false;
                                    sent_get_nodes = false;
                                    sent_file_manifest = false;
                                    requested_get_files.clear();
                                    reconciled_versions.clear();
                                }
                                let remote_time = message
                                    .get(b"time")
                                    .ok()
                                    .and_then(|value| value.as_int().ok());
                                write_peer_message(
                                    &mut mux,
                                    packet.connection_id,
                                    &root_message(
                                        root_hash,
                                        remote_time,
                                        self.acl_hash,
                                        active_size(published_slice(
                                            self.read_only,
                                            &local_files,
                                            &relay_files_cache,
                                        )),
                                    ),
                                )?;
                            }
                            b"root" => {
                                if packet.connection_id != merge_connection
                                    || !merge_connections.contains(&packet.connection_id)
                                {
                                    continue;
                                }
                                merge_root_deadline = None;
                                let remote_root = message
                                    .get(b"hash")
                                    .ok()
                                    .and_then(|value| value.as_bytes().ok())
                                    .and_then(|bytes| <[u8; 20]>::try_from(bytes).ok())
                                    .unwrap_or(root_hash);
                                remote_roots.insert(packet.connection_id, remote_root);
                                if let Some(rt) = &self.web_runtime {
                                    rt.peer_state(
                                        peer_addr,
                                        if remote_root != root_hash {
                                            "syncing"
                                        } else {
                                            "idle"
                                        },
                                        Some(remote_root),
                                    );
                                }
                                let remote_acl_hash = message
                                    .get(b"acl_hash")
                                    .ok()
                                    .and_then(|value| value.as_bytes().ok())
                                    .and_then(|bytes| <[u8; 20]>::try_from(bytes).ok())
                                    .unwrap_or_else(empty_hash);
                                if remote_acl_hash != self.acl_hash && !acl_merge_pending {
                                    write_peer_message(
                                        &mut mux,
                                        packet.connection_id,
                                        &get_acl_nodes_message(self.acl_hash),
                                    )?;
                                    acl_merge_pending = true;
                                } else if remote_root != root_hash && !sent_get_nodes {
                                    sent_file_manifest = false;
                                    requested_get_files.clear();
                                    reconciled_versions.clear();
                                    remote_files.clear();
                                    send_get_nodes(
                                        &mut mux,
                                        packet.connection_id,
                                        &BTreeSet::new(),
                                    )?;
                                    sent_get_nodes = true;
                                } else {
                                    write_peer_message(
                                        &mut mux,
                                        packet.connection_id,
                                        &get_have_pieces_message(),
                                    )?;
                                    sent_get_root = false;
                                }
                            }
                            b"get_nodes" => {
                                let mut response_nodes = BTreeMap::new();
                                for path in requested_paths_from_node_request(&message)? {
                                    let node = local_tree.node(&path).with_context(|| {
                                        format!("local node is unavailable: {path}")
                                    })?;
                                    response_nodes.insert(node_path_key(&path), node);
                                }
                                if !response_nodes.is_empty() {
                                    write_peer_message(
                                        &mut mux,
                                        packet.connection_id,
                                        &nodes_message_many(
                                            response_nodes,
                                            message
                                                .get(b"offset")
                                                .ok()
                                                .and_then(|value| value.as_int().ok())
                                                .unwrap_or(0),
                                        ),
                                    )?;
                                }
                            }
                            b"get_acl_nodes" => {
                                write_peer_message(
                                    &mut mux,
                                    packet.connection_id,
                                    &acl_nodes_message(self.acl_hash, Vec::new()),
                                )?;
                            }
                            b"acl_nodes" => {
                                write_peer_message(
                                    &mut mux,
                                    packet.connection_id,
                                    &get_acl_entries_message(self.acl_hash, 0),
                                )?;
                            }
                            b"get_acl_entries" => {
                                let offset = message
                                    .get(b"offset")
                                    .ok()
                                    .and_then(|value| value.as_int().ok())
                                    .unwrap_or(0);
                                let entries = self
                                    .acl
                                    .wire_entries()
                                    .into_iter()
                                    .skip(offset.max(0) as usize)
                                    .take(256)
                                    .collect::<Vec<_>>();
                                write_peer_message(
                                    &mut mux,
                                    packet.connection_id,
                                    &acl_entries_message(self.acl_hash, entries, offset),
                                )?;
                            }
                            b"acl_entries" => {
                                parse_entries(message.get(b"entries")?)?;
                                write_peer_message(
                                    &mut mux,
                                    packet.connection_id,
                                    &acl_entries_accepted_message(self.acl_hash),
                                )?;
                            }
                            b"acl_entries_accepted" => {
                                if acl_merge_pending {
                                    acl_merge_pending = false;
                                    if !sent_get_nodes {
                                        send_get_nodes(
                                            &mut mux,
                                            packet.connection_id,
                                            &BTreeSet::new(),
                                        )?;
                                        sent_get_nodes = true;
                                    }
                                }
                            }
                            b"nodes" => {
                                let discovered_paths = node_top_level_paths(&message)?;
                                if packet.connection_id != merge_connection
                                    || !merge_connections.contains(&packet.connection_id)
                                {
                                    continue;
                                }
                                if sent_file_manifest {
                                    continue;
                                }
                                remote_paths.extend(discovered_paths);
                                let desired_paths =
                                    local_paths.union(&remote_paths).cloned().collect();
                                if !sent_file_manifest {
                                    self.send_files(
                                        &mut mux,
                                        packet.connection_id,
                                        published_slice(
                                            self.read_only,
                                            &local_files,
                                            &relay_files_cache,
                                        ),
                                        &[],
                                        self.wire_is_encrypted(
                                            remote_public_keys.get(&packet.connection_id),
                                            peer_encrypted_only,
                                        ),
                                        &sync_state,
                                    )?;
                                    if requested_get_files != desired_paths {
                                        send_get_files(
                                            &mut mux,
                                            packet.connection_id,
                                            &desired_paths,
                                        )?;
                                        requested_get_files = desired_paths;
                                    }
                                    pending_have_pieces.insert(packet.connection_id);
                                    sent_file_manifest = true;
                                    sent_get_root = false;
                                }
                            }
                            b"get_files" | b"get_files_next" => {
                                let paths = requested_paths(&message)?;
                                self.send_files(
                                    &mut mux,
                                    packet.connection_id,
                                    &local_files,
                                    &paths,
                                    self.wire_is_encrypted(
                                        remote_public_keys.get(&packet.connection_id),
                                        peer_encrypted_only,
                                    ),
                                    &sync_state,
                                )?;
                            }
                            b"files" => {
                                if !merge_connections.contains(&packet.connection_id) {
                                    continue;
                                }
                                merge_connection = packet.connection_id;
                                let list = message.get(b"files")?.as_list()?;
                                let is_final_batch = list.len() < FILES_BATCH_SIZE;
                                let mut batch_paths = Vec::with_capacity(list.len());
                                // A read-only peer cannot sign, so fall back to
                                // our own key (the writer's) to verify metadata,
                                // exactly as the local-key path already does.
                                let metadata_public_key = remote_public_keys
                                    .get(&packet.connection_id)
                                    .copied()
                                    .filter(|public_key| {
                                        !crate::protocol::peer_key_cannot_sign(public_key)
                                    })
                                    .or(remote_public_key
                                        .filter(|key| !crate::protocol::peer_key_cannot_sign(key)))
                                    .or(self.metadata_public_key)
                                    .context("peer sent file metadata before its identity")?;
                                for value in list {
                                    let metadata = parse_file_with_key(
                                        value,
                                        &metadata_public_key,
                                        Some(&self.key),
                                    )?;
                                    let path = metadata.wire_path_string();
                                    if active_selection.allows_path(&path) {
                                        if let Some(rt) = &self.web_runtime {
                                            if !local_index.contains_key(&path)
                                                && metadata.state == EntryState::Active
                                            {
                                                rt.mark_remote_only(&path);
                                            }
                                        }
                                        batch_paths.push(path.clone());
                                        remote_files.insert(path, metadata);
                                    }
                                }
                                let published = published_slice(
                                    self.read_only,
                                    &local_files,
                                    &relay_files_cache,
                                );
                                if is_final_batch && pending_have_pieces.remove(&packet.connection_id)
                                {
                                    if let Some(remote_root) =
                                        remote_roots.get(&packet.connection_id).copied()
                                    {
                                        match peer_have_pieces_message(
                                            remote_root,
                                            &remote_files,
                                            published,
                                        ) {
                                            Ok(message) => write_peer_message(
                                                &mut mux,
                                                packet.connection_id,
                                                &message,
                                            )?,
                                            Err(_) => {
                                                pending_have_pieces.insert(packet.connection_id);
                                            }
                                        }
                                    } else {
                                        pending_have_pieces.insert(packet.connection_id);
                                    }
                                }
                                for path in &batch_paths {
                                    let Some(metadata) = remote_files.get(path) else {
                                        continue;
                                    };
                                    let metadata_hash = metadata.metadata_hash();
                                    if reconciled_versions.get(path) == Some(&metadata_hash) {
                                        continue;
                                    }
                                    if let Some(&existing_conn) = active_download_paths.get(path) {
                                        let hash_differs = downloads
                                            .get(&existing_conn)
                                            .is_some_and(|d| d.metadata_hash != metadata_hash);
                                        if hash_differs {
                                            active_download_paths.remove(path);
                                            downloads.remove(&existing_conn);
                                            mux.send_close(existing_conn)?;
                                        }
                                    }
                                    if pending_download_paths.contains(path) {
                                        pending_downloads.retain(|item| {
                                            item.path != *path
                                                || item.metadata_hash == metadata_hash
                                        });
                                        if !pending_downloads.iter().any(|item| item.path == *path)
                                        {
                                            pending_download_paths.remove(path);
                                        }
                                    }
                                    let mut local = local_index
                                        .get(path)
                                        .and_then(|&idx| local_files.get(idx))
                                        .cloned();
                                    if let Some(entry) = local.as_mut() {
                                        let target = safe_target(&self.root, path)?;
                                        if entry.metadata.state == EntryState::Active
                                            && !target.exists()
                                        {
                                            let mut tombstone =
                                                entry.metadata.tombstone(unix_time());
                                            self.sign_metadata(&mut tombstone)?;
                                            entry.metadata = tombstone;
                                            entry.has_complete_data = false;
                                        } else if entry.metadata.state == EntryState::Deleted
                                            && target.exists()
                                        {
                                            let metadata = if target.is_dir() {
                                                FileMetadata::from_directory(
                                                    &target,
                                                    path,
                                                    self.identity.peer_id,
                                                    unix_time(),
                                                )?
                                            } else {
                                                FileMetadata::from_path(
                                                    &target,
                                                    path,
                                                    self.identity.peer_id,
                                                )?
                                            };
                                            entry.metadata = metadata;
                                            entry.has_complete_data = true;
                                            self.sign_metadata(&mut entry.metadata)?;
                                        }
                                    }
                                    reconciled_versions.insert(path.clone(), metadata_hash);
                                    let reconciliation = local
                                        .as_ref()
                                        .map(|local| self.reconcile_file(metadata, local))
                                        .unwrap_or(FileReconciliation::RemoteWins);
                                    if metadata.state == EntryState::Active
                                        && local.as_ref().is_some_and(|local| {
                                            local.metadata.state == EntryState::Active
                                                && local.metadata.file_hash == metadata.file_hash
                                                && local.metadata.metadata_hash()
                                                    != metadata.metadata_hash()
                                        })
                                    {
                                        if let Some(local) = local.as_ref() {
                                            if metadata_wins(metadata, &local.metadata) {
                                                self.adopt_remote_metadata(
                                                    metadata,
                                                    local,
                                                    &mut sync_state,
                                                )?;
                                            }
                                        }
                                        continue;
                                    }
                                    match reconciliation {
                                        FileReconciliation::Equal => {
                                            if let Some(local) = local.as_ref() {
                                                self.adopt_remote_metadata(
                                                    metadata,
                                                    local,
                                                    &mut sync_state,
                                                )?;
                                            }
                                            continue;
                                        }
                                        FileReconciliation::LocalWins => {
                                            if let Some(conn_id) =
                                                active_download_paths.remove(path)
                                            {
                                                downloads.remove(&conn_id);
                                                mux.send_close(conn_id)?;
                                            }
                                            if pending_download_paths.remove(path) {
                                                pending_downloads
                                                    .retain(|item| item.path != *path);
                                            }
                                            continue;
                                        }
                                        FileReconciliation::RemoteWins
                                        | FileReconciliation::Conflict => {}
                                    }
                                    if metadata.state == EntryState::Deleted {
                                        self.apply_remote_deletion(
                                            metadata,
                                            local.as_ref(),
                                            &mut sync_state,
                                        )?;
                                        continue;
                                    }
                                    if metadata.entry_type == EntryType::Directory {
                                        self.apply_remote_directory(
                                            metadata,
                                            local.as_ref(),
                                            &mut sync_state,
                                        )?;
                                        continue;
                                    }
                                    if active_download_paths.contains_key(path)
                                        || pending_download_paths.contains(path)
                                    {
                                        continue;
                                    }
                                    let mut conflict_target = None;
                                    let target = safe_target(&self.root, path)?;
                                    let preserve_target = reconciliation
                                        == FileReconciliation::Conflict
                                        || local.as_ref().is_some_and(|entry| {
                                            entry.metadata.entry_type != metadata.entry_type
                                        });
                                    if reconciliation == FileReconciliation::Conflict
                                        && !target.exists()
                                        && local.as_ref().is_some_and(|entry| {
                                            entry.metadata.state == EntryState::Deleted
                                        })
                                    {
                                        conflict_target = Some(self.next_conflict_path(&target)?);
                                    }
                                    if metadata.entry_type == EntryType::RegularFile
                                        && metadata.size == 0
                                        && metadata.file_hash == [0; 20]
                                        && metadata.piece_count == 0
                                    {
                                        let torrent = parse_torrent_info(&metadata.torrent_info())?;
                                        self.apply_remote_to(
                                            metadata,
                                            &torrent,
                                            &[],
                                            conflict_target,
                                            preserve_target,
                                            &mut sync_state,
                                        )?;
                                        sync_state.save()?;
                                        if downloads.is_empty()
                                            && pending_downloads.is_empty()
                                            && uploads.is_empty()
                                        {
                                            settle_deadline = Some(
                                                Instant::now()
                                                    + Duration::from_secs(SYNC_SETTLE_SECONDS),
                                            );
                                        }
                                        continue;
                                    }
                                    pending_download_paths.insert(path.clone());
                                    pending_downloads.push_back(PendingDownload {
                                        path: path.clone(),
                                        metadata_hash,
                                        conflict_target,
                                        preserve_target,
                                    });
                                }
                                self.pump_pending_downloads(
                                    &mut mux,
                                    &remote_files,
                                    &mut downloads,
                                    &mut active_download_paths,
                                    &mut pending_downloads,
                                    &mut pending_download_paths,
                                    peer_encrypted_only,
                                    peer_addr,
                                )?;
                                sync_state.save()?;
                                received_files = true;
                                if downloads.is_empty()
                                    && pending_downloads.is_empty()
                                    && uploads.is_empty()
                                {
                                    settle_deadline = Some(
                                        Instant::now() + Duration::from_secs(SYNC_SETTLE_SECONDS),
                                    );
                                }
                            }
                            b"get_have_pieces" => {
                                let remote_root = remote_roots
                                    .get(&packet.connection_id)
                                    .copied()
                                    .unwrap_or(root_hash);
                                let published = published_slice(
                                    self.read_only,
                                    &local_files,
                                    &relay_files_cache,
                                );
                                if remote_root == root_hash {
                                    write_peer_message(
                                        &mut mux,
                                        packet.connection_id,
                                        &have_pieces_message(root_hash, published),
                                    )?;
                                } else if let Ok(message) = peer_have_pieces_message(
                                    remote_root,
                                    &remote_files,
                                    published,
                                ) {
                                    write_peer_message(&mut mux, packet.connection_id, &message)?;
                                } else {
                                    pending_have_pieces.insert(packet.connection_id);
                                }
                            }
                            b"state_notify" => {
                                merge_connections.insert(packet.connection_id);
                                if state_notify_requires_reconcile(
                                    &message,
                                    root_hash,
                                    self.acl_hash,
                                )? {
                                    if merge_in_flight.is_some()
                                        || sent_get_root
                                        || sent_get_nodes
                                        || sent_file_manifest
                                    {
                                        if mux.known.contains(&merge_connection) {
                                            mux.send_close(merge_connection)?;
                                        }
                                        sent_get_nodes = false;
                                        sent_file_manifest = false;
                                        requested_get_files.clear();
                                        reconciled_versions.clear();
                                        merge_cooldown_until = None;
                                    }
                                    merge_request_at =
                                        Some(Instant::now() + MERGE_NEGOTIATION_DELAY);
                                }
                            }
                            b"have_pieces" => {
                                if !merge_connections.contains(&packet.connection_id) {
                                    continue;
                                }
                                merge_connections.remove(&packet.connection_id);
                                if merge_in_flight == Some(packet.connection_id)
                                    || merge_connection == packet.connection_id
                                {
                                    merge_in_flight = None;
                                    sent_get_root = false;
                                    sent_get_nodes = false;
                                    sent_file_manifest = false;
                                    requested_get_files.clear();
                                    reconciled_versions.clear();
                                    merge_cooldown_until =
                                        Some(Instant::now() + Duration::from_secs(2));
                                }
                                if downloads.is_empty()
                                    && pending_downloads.is_empty()
                                    && uploads.is_empty()
                                {
                                    if let Some(rt) = &self.web_runtime {
                                        rt.peer_state(peer_addr, "idle", None);
                                    }
                                }
                                mux.send_close(packet.connection_id)?;
                            }
                            b"not_master" => {
                                merge_in_flight = None;
                                sent_get_root = false;
                                sent_get_nodes = false;
                                sent_file_manifest = false;
                                requested_get_files.clear();
                                reconciled_versions.clear();
                                merge_cooldown_until = None;
                                merge_request_at = Some(Instant::now() + MERGE_NEGOTIATION_DELAY);
                            }
                            other => {
                                eprintln!(
                                    "ignoring PeerMessage type {}",
                                    String::from_utf8_lossy(other)
                                );
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn pump_pending_downloads<S: Read + Write>(
        &self,
        mux: &mut TunnelMux<'_, S>,
        remote_files: &HashMap<String, FileMetadata>,
        downloads: &mut HashMap<u32, DownloadSession>,
        active_download_paths: &mut HashMap<String, u32>,
        pending_downloads: &mut VecDeque<PendingDownload>,
        pending_download_paths: &mut HashSet<String>,
        peer_encrypted_only: bool,
        peer_addr: &str,
    ) -> Result<()> {
        while downloads.len() < MAX_CONCURRENT_DOWNLOADS {
            let Some(pending) = pending_downloads.pop_front() else {
                break;
            };
            pending_download_paths.remove(&pending.path);
            if active_download_paths.contains_key(&pending.path) {
                continue;
            }
            let Some(metadata) = remote_files.get(&pending.path) else {
                continue;
            };
            if metadata.metadata_hash() != pending.metadata_hash {
                continue;
            }
            let connection_id = mux.open_session()?;
            // Request the name the responder can actually look up: only an
            // encrypted-only peer holds the encrypted tree, every other peer
            // publishes the plaintext one.
            let login = metadata.direct_login(
                &self.identity.share_id,
                &self.identity.peer_id,
                &self.signing_key,
                metadata.encrypted_epart.is_some() || self.key.is_encrypted_only(),
                peer_encrypted_only,
            )?;
            mux.send_data(connection_id, &login)?;
            if let Some(rt) = &self.web_runtime {
                rt.start_transfer(
                    &format!("dl:{connection_id}"),
                    "download",
                    peer_addr,
                    &pending.path,
                    metadata.size,
                    metadata.piece_count,
                );
            }
            active_download_paths.insert(pending.path.clone(), connection_id);
            downloads.insert(
                connection_id,
                DownloadSession::with_conflict_target(
                    pending.path,
                    pending.metadata_hash,
                    pending.conflict_target,
                    pending.preserve_target,
                ),
            );
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_content_response<S: Read + Write>(
        &self,
        mux: &mut TunnelMux<'_, S>,
        connection_id: u32,
        message: &Value,
        remote_files: &HashMap<String, FileMetadata>,
        downloads: &mut HashMap<u32, DownloadSession>,
        active_download_paths: &mut HashMap<String, u32>,
        sync_state: &mut SyncStateStore,
        peer_addr: &str,
    ) -> Result<()> {
        let (wire_content, torrent) = parse_content(message)?;
        let torrent_hash = torrent_file_hash(&torrent)?;
        let path = downloads
            .get(&connection_id)
            .map(|download| download.path.clone())
            .context("content on a connection with no download session")?;
        let metadata = remote_files
            .get(&path)
            .context("content for unknown remote file")?
            .clone();
        if metadata.file_hash != torrent_hash {
            bail!("remote metadata and torrent hash differ for {path}");
        }
        let content = self.verified_content(&metadata, &torrent, &wire_content)?;
        let conflict_target = downloads
            .get(&connection_id)
            .and_then(|download| download.conflict_target.clone());
        let preserve_target = downloads
            .get(&connection_id)
            .is_some_and(|download| download.preserve_target);
        self.apply_remote_to(
            &metadata,
            &torrent,
            &content,
            conflict_target,
            preserve_target,
            sync_state,
        )?;
        sync_state.save()?;
        downloads.remove(&connection_id);
        active_download_paths.remove(&path);
        if let Some(rt) = &self.web_runtime {
            let key = format!("dl:{connection_id}");
            rt.record_transfer_chunk(
                &key,
                peer_addr,
                false,
                content.len() as u64,
                Some(torrent.piece_hashes.len()),
            );
            rt.finish_transfer(&key, peer_addr, false, true);
        }
        mux.send_close(connection_id)?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn respond_direct_request<S: Read + Write>(
        &self,
        mux: &mut TunnelMux<'_, S>,
        connection_id: u32,
        direct_message: &Value,
        ident_magic: &[u8],
        local_files: &[LocalFile],
        local_index: &HashMap<String, usize>,
        remote_files: &HashMap<String, FileMetadata>,
        downloads: &mut HashMap<u32, DownloadSession>,
        uploads: &mut HashMap<u32, UploadSession>,
        sync_state: &SyncStateStore,
        peer_addr: &str,
    ) -> Result<()> {
        let relative_path = String::from_utf8(direct_message.get(b"f")?.as_bytes()?.to_vec())
            .context("DirectTorrent path is not UTF-8")?;
        let info_hash: [u8; 20] = direct_message
            .get(b"i")?
            .as_bytes()?
            .try_into()
            .map_err(|_| anyhow::anyhow!("DirectTorrent info hash is not 20 bytes"))?;
        let signature = direct_message.get(b"sig")?.as_bytes()?;
        if let Some(download) = downloads.get_mut(&connection_id) {
            let expected_path = &download.path;
            let metadata = remote_files
                .get(expected_path)
                .context("DirectTorrent response for unknown download")?;
            let encrypted_wire = metadata.protocol_path_string() == relative_path;
            if !encrypted_wire && metadata.wire_path_string() != relative_path {
                bail!("DirectTorrent response identity mismatch for {relative_path}");
            }
            if !self.direct_info_hash_matches(metadata, &info_hash, encrypted_wire)? {
                bail!("DirectTorrent response identity mismatch for {relative_path}");
            }
            if signature != metadata.signature {
                bail!("DirectTorrent response signature differs for {relative_path}");
            }
            download.phase = DownloadPhase::LoginAccepted;
            self.start_v2_metadata_download(mux, connection_id, download, metadata)?;
            return Ok(());
        }
        let (file, requested_encrypted_path) = if let Some(f) = local_index
            .get(&relative_path)
            .and_then(|&idx| local_files.get(idx))
        {
            (f, false)
        } else if self.key.can_encrypt() {
            let parts: Vec<String> = relative_path.split('/').map(str::to_owned).collect();
            let unwrapped = self
                .key
                .encryption_key()
                .ok()
                .and_then(|ck| crate::encrypted_folder::unwrap_path(&ck, &parts).ok())
                .map(|p| p.join("/"));
            if let Some(plain_rel) = unwrapped {
                let f = local_index
                    .get(&plain_rel)
                    .and_then(|&idx| local_files.get(idx))
                    .with_context(|| {
                        format!("DirectTorrent request for unknown file {relative_path}")
                    })?;
                (f, true)
            } else {
                let f = local_files
                    .iter()
                    .find(|file| {
                        file.metadata.encrypted_path.is_some()
                            && file.metadata.protocol_path_string() == relative_path
                    })
                    .with_context(|| {
                        format!("DirectTorrent request for unknown file {relative_path}")
                    })?;
                (f, true)
            }
        } else {
            let f = local_files
                .iter()
                .find(|file| {
                    file.metadata.encrypted_path.is_some()
                        && file.metadata.protocol_path_string() == relative_path
                })
                .with_context(|| {
                    format!("DirectTorrent request for unknown file {relative_path}")
                })?;
            (f, true)
        };
        let wire_path = file.metadata.wire_path_string();
        let mut upload_meta = file.metadata.clone();
        if upload_meta.has_encrypted_wire && upload_meta.encrypted_main.is_none() {
            let expected_mh = file.metadata.metadata_hash();
            let mut restored_matching = false;
            if let Ok(Some(encoded)) = sync_state.wire_main(&wire_path) {
                if let Ok(bytes) = hex::decode(&encoded) {
                    let wm_hash: [u8; 20] = Sha1::digest(&bytes).into();
                    if wm_hash == expected_mh {
                        if let Ok(main) = decode(&bytes) {
                            if upload_meta.restore_encrypted_main(main).is_ok() {
                                restored_matching = true;
                            }
                        }
                    }
                }
            }
            if !restored_matching && self.key.can_encrypt() {
                let saved_sig = upload_meta.signature.clone();
                let _ = upload_meta.prepare_encrypted(&self.key);
                upload_meta.signature = saved_sig;
            }
        }
        let encrypted_wire = requested_encrypted_path
            || (upload_meta.encrypted_path.is_some()
                && upload_meta.protocol_path_string() == relative_path);
        if !encrypted_wire && wire_path != relative_path {
            bail!("DirectTorrent request identity mismatch for {relative_path}");
        }
        // A read-only node relays only the ciphertext form; the plaintext body
        // stays something only the writable holder authorizes.
        if self.read_only && !encrypted_wire {
            bail!("read-only node only serves the encrypted wire form");
        }
        if !self.direct_info_hash_matches(&upload_meta, &info_hash, encrypted_wire)? {
            bail!("DirectTorrent info hash mismatch for {relative_path}");
        }
        if let Ok(peer_id) = direct_message.get(b"p") {
            if peer_id.as_bytes()?.len() != 20 {
                bail!("DirectTorrent peer ID is not 20 bytes");
            }
        }
        if let Ok(share_id) = direct_message.get(b"s") {
            if share_id.as_bytes()? != self.identity.share_id {
                bail!("DirectTorrent share ID mismatch for {relative_path}");
            }
        }
        if !self.direct_request_signature_matches(
            signature,
            &info_hash,
            &relative_path,
            &upload_meta,
            remote_files,
        )? {
            bail!("DirectTorrent request signature differs for {relative_path}");
        }
        let disk_path = safe_target(&self.root, &wire_path)?;
        let disk_file =
            File::open(&disk_path).with_context(|| format!("open {}", disk_path.display()))?;
        if upload_meta.piece_hashes.is_empty() && upload_meta.size > 0 {
            let cached = sync_state.piece_hashes(&wire_path)?;
            upload_meta.piece_hashes = if cached.len() == upload_meta.piece_count {
                cached
            } else {
                bcachefs::stream_hash_file_pieces(&disk_file, upload_meta.size)?
            };
        }
        let content_key = self.metadata_content_key(&upload_meta)?;
        let wire_piece_hashes = if let Some(ck) = content_key.as_ref() {
            let cached_cipher = sync_state.cipher_piece_hashes(&wire_path)?;
            if cached_cipher.len() == upload_meta.piece_hashes.len() {
                cached_cipher
            } else {
                compute_cipher_piece_hashes(
                    &disk_file,
                    upload_meta.size,
                    ck,
                    &upload_meta.piece_hashes,
                )?
            }
        } else {
            upload_meta.piece_hashes.clone()
        };
        let torrent_info =
            upload_meta.torrent_info_from_wire_hashes(&wire_piece_hashes, content_key.as_ref())?;
        let torrent_info_bytes = encode(&torrent_info);

        if ident_magic == DIRECT_TORRENT_MAGIC_V2 {
            let login = crate::protocol::encode_direct_torrent(direct_message)?;
            mux.send_data(connection_id, &login)?;
        } else {
            // Proto v3 inline response (only used for legacy small-file peers).
            let plaintext =
                fs::read(&disk_path).with_context(|| format!("read {}", disk_path.display()))?;
            let ciphertext = self.wire_content(&upload_meta, &plaintext, true)?;
            let served = if encrypted_wire {
                &ciphertext
            } else {
                &plaintext
            };
            let content = upload_meta.content_message_for_wire(
                served,
                &ciphertext,
                content_key.as_ref(),
            )?;
            let response = crate::protocol::encode_direct_torrent_body(&content)?;
            mux.send_data(connection_id, &response)?;
        }
        if let Some(rt) = &self.web_runtime {
            rt.start_transfer(
                &format!("ul:{connection_id}"),
                "upload",
                peer_addr,
                &wire_path,
                upload_meta.size,
                upload_meta.piece_count,
            );
            if ident_magic != DIRECT_TORRENT_MAGIC_V2 {
                rt.record_transfer_chunk(
                    &format!("ul:{connection_id}"),
                    peer_addr,
                    true,
                    upload_meta.size,
                    Some(upload_meta.piece_count),
                );
            }
        }
        uploads.insert(
            connection_id,
            UploadSession {
                metadata: upload_meta,
                file: disk_file,
                encrypted_wire,
                content_key,
                torrent_info_bytes,
                remote_metadata_id: None,
            },
        );
        Ok(())
    }

    fn start_v2_metadata_download<S: Read + Write>(
        &self,
        mux: &mut TunnelMux<'_, S>,
        connection_id: u32,
        download: &mut DownloadSession,
        metadata: &FileMetadata,
    ) -> Result<()> {
        if !matches!(
            download.phase,
            DownloadPhase::LoginSent | DownloadPhase::LoginAccepted
        ) {
            return Ok(());
        }
        let metadata_size = expected_torrent_info_size_for_shape(
            metadata.size,
            metadata.piece_count,
            metadata.encrypted_epart.is_some(),
        )?;
        download.phase = DownloadPhase::MetadataDownloading;
        download.metadata_size = metadata_size;
        let handshake = Value::dict([
            (
                b"m".to_vec(),
                Value::dict([(
                    b"ut_metadata".to_vec(),
                    Value::Int(LOCAL_UT_METADATA_ID as i64),
                )]),
            ),
            (b"metadata_size".to_vec(), Value::Int(metadata_size as i64)),
            (b"reqq".to_vec(), Value::Int(1024)),
            (b"max_req".to_vec(), Value::Int(134_217_728)),
        ]);
        let mut payload = vec![0x00];
        payload.extend_from_slice(&encode(&handshake));
        write_bit_torrent_message(mux, connection_id, 0x14, &payload)?;
        write_bit_torrent_message(mux, connection_id, 0x0f, &[])?;
        write_bit_torrent_message(mux, connection_id, 0x02, &[])?;
        Ok(())
    }

    fn request_v2_metadata<S: Read + Write>(
        &self,
        mux: &mut TunnelMux<'_, S>,
        connection_id: u32,
        download: &mut DownloadSession,
    ) -> Result<()> {
        let remote_id = download
            .remote_metadata_id
            .context("metadata extension was not negotiated")?;
        let count = download.metadata_size.div_ceil(METADATA_PIECE_SIZE);
        for piece in 0..count {
            let request = Value::dict([
                (b"msg_type".to_vec(), Value::Int(0)),
                (b"piece".to_vec(), Value::Int(piece as i64)),
            ]);
            let mut payload = vec![remote_id];
            payload.extend_from_slice(&encode(&request));
            write_bit_torrent_message(mux, connection_id, 0x14, &payload)?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_bit_torrent_message<S: Read + Write>(
        &self,
        mux: &mut TunnelMux<'_, S>,
        connection_id: u32,
        payload: &[u8],
        downloads: &mut HashMap<u32, DownloadSession>,
        active_download_paths: &mut HashMap<String, u32>,
        uploads: &mut HashMap<u32, UploadSession>,
        remote_files: &HashMap<String, FileMetadata>,
        sync_state: &mut SyncStateStore,
        peer_addr: &str,
    ) -> Result<()> {
        let opcode = *payload.first().context("empty BitTorrent message")?;
        if let Some(upload) = uploads.get_mut(&connection_id) {
            if matches!(opcode, 0x02 | 0x06 | 0x14) {
                return self.handle_upload_message(mux, connection_id, payload, upload, peer_addr);
            }
        }
        match opcode {
            0x0e | 0x0f | 0x01 | 0x02 | 0x03 | 0x04 | 0x05 | 0x06 | 0x08 | 0x09 | 0x0a | 0x0d
            | 0x11 => {}
            0x14 => {
                let extension_id = *payload.get(1).context("truncated extension message")?;
                if extension_id == 0 {
                    let (handshake, _) = decode_prefix_wire(&payload[2..])
                        .context("decode BitTorrent extension handshake")?;
                    let metadata_id = handshake.get(b"m")?.get(b"ut_metadata")?.as_int()?;
                    let metadata_id = u8::try_from(metadata_id)
                        .map_err(|_| anyhow::anyhow!("invalid ut_metadata extension ID"))?;
                    let metadata_size = handshake
                        .get(b"metadata_size")
                        .ok()
                        .and_then(|value| value.as_int().ok())
                        .unwrap_or(0);
                    let download = downloads
                        .get_mut(&connection_id)
                        .context("extension handshake on a connection with no download session")?;
                    download.remote_metadata_id = Some(metadata_id);
                    if metadata_size > 0 {
                        download.metadata_size = metadata_size as usize;
                    }
                    self.request_v2_metadata(mux, connection_id, download)?;
                } else {
                    let (header, consumed) =
                        decode_prefix_wire(&payload[2..]).context("decode ut_metadata header")?;
                    let message_type = header.get(b"msg_type")?.as_int()?;
                    if message_type != 1 {
                        return Ok(());
                    }
                    let piece = usize::try_from(header.get(b"piece")?.as_int()?)
                        .map_err(|_| anyhow::anyhow!("invalid metadata piece index"))?;
                    let download = downloads
                        .get_mut(&connection_id)
                        .context("metadata on a connection with no download session")?;
                    download
                        .metadata_parts
                        .insert(piece, payload[2 + consumed..].to_vec());
                    if download.metadata_complete() {
                        let mut metadata_bytes = Vec::with_capacity(download.metadata_size);
                        for index in 0..download.metadata_size.div_ceil(METADATA_PIECE_SIZE) {
                            let part = download
                                .metadata_parts
                                .get(&index)
                                .with_context(|| format!("missing metadata piece {index}"))?;
                            metadata_bytes.extend_from_slice(part);
                        }
                        metadata_bytes.truncate(download.metadata_size);
                        let info = decode(&metadata_bytes).context("decode torrent info")?;
                        let torrent = parse_torrent_info(&info)?;
                        let expected = remote_files
                            .get(&download.path)
                            .context("metadata for unknown remote file")?;
                        let torrent_hash = torrent_file_hash(&torrent)?;
                        if torrent_hash != expected.file_hash {
                            bail!(
                                "torrent identity mismatch for {}: torrent={} metadata={}",
                                download.path,
                                hex::encode(torrent_hash),
                                hex::encode(expected.file_hash)
                            );
                        }
                        let plaintext_hashes = if expected.encrypted_epart.is_some()
                            && !torrent.epieces.is_empty()
                            && self.key.can_encrypt()
                        {
                            let content_key = self.key.encryption_key()?;
                            let hashes =
                                encrypted_folder::decrypt_epieces(&content_key, &torrent.epieces)
                                    .context("decrypt encrypted torrent piece hashes")?;
                            if hashes.len() != torrent.piece_hashes.len() {
                                bail!("encrypted torrent piece hash count mismatch");
                            }
                            Some(hashes)
                        } else {
                            None
                        };
                        let staged = StagedFile::create(&self.root, torrent.size)?;
                        let total_pieces = torrent.piece_hashes.len() as u32;
                        let mut completed_pieces = vec![false; total_pieces as usize];
                        let mut completed_piece_count = 0_usize;

                        // Zero-copy FICLONERANGE reuse of unchanged 32 KiB pieces from
                        // any existing target file (no-op on ext4/tmpfs).
                        if !download.preserve_target && download.conflict_target.is_none() {
                            if let Ok(target) = safe_target(&self.root, &download.path) {
                                if target.is_file() {
                                    let existing_pieces =
                                        sync_state.piece_hashes(&download.path).unwrap_or_default();
                                    let desired_local = plaintext_hashes
                                        .as_deref()
                                        .unwrap_or(&torrent.piece_hashes);
                                    let cloned = bcachefs::try_reflink_matching_pieces(
                                        &target,
                                        &existing_pieces,
                                        desired_local,
                                        torrent.size,
                                        &staged,
                                    );
                                    for p in cloned {
                                        if let Some(slot) = completed_pieces.get_mut(p as usize) {
                                            if !*slot {
                                                *slot = true;
                                                completed_piece_count += 1;
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        download.plaintext_piece_hashes = plaintext_hashes;
                        download.staged = Some(staged);
                        download.total_pieces = total_pieces;
                        download.completed_pieces = completed_pieces;
                        download.completed_piece_count = completed_piece_count;
                        download.next_request_piece = 0;
                        download.next_request_begin = 0;
                        download.torrent = Some(torrent);
                        download.phase = DownloadPhase::PiecesDownloading;

                        if download.completed_piece_count == download.total_pieces as usize {
                            let path = download.path.clone();
                            let torrent = download.torrent.clone().unwrap();
                            let staged = download.staged.take().unwrap();
                            let plaintext_hashes = download.plaintext_piece_hashes.take();
                            let conflict_target = download.conflict_target.clone();
                            let preserve_target = download.preserve_target;
                            let metadata = remote_files
                                .get(&path)
                                .context("content for unknown remote file")?
                                .clone();
                            downloads.remove(&connection_id);
                            active_download_paths.remove(&path);
                            self.commit_staged_remote(
                                &metadata,
                                &torrent,
                                staged,
                                plaintext_hashes,
                                conflict_target,
                                preserve_target,
                                sync_state,
                            )?;
                            sync_state.save()?;
                            if let Some(rt) = &self.web_runtime {
                                rt.finish_transfer(
                                    &format!("dl:{connection_id}"),
                                    peer_addr,
                                    false,
                                    true,
                                );
                            }
                            mux.send_close(connection_id)?;
                        } else {
                            write_bit_torrent_message(mux, connection_id, 0x0f, &[])?;
                            write_bit_torrent_message(mux, connection_id, 0x02, &[])?;
                            self.request_v2_pieces(mux, connection_id, download)?;
                        }
                    }
                }
            }
            0x07 => {
                if payload.len() < 9 {
                    bail!("truncated BitTorrent piece message");
                }
                let index = u32::from_be_bytes(payload[1..5].try_into()?);
                let begin = u32::from_be_bytes(payload[5..9].try_into()?);
                let data = &payload[9..];
                let download = downloads
                    .get_mut(&connection_id)
                    .context("piece on a connection with no download session")?;
                let torrent = download
                    .torrent
                    .as_ref()
                    .context("piece before torrent metadata")?;
                if index >= download.total_pieces {
                    bail!("piece index {index} outside downloaded file");
                }
                let piece_offset = (index as u64)
                    .checked_mul(torrent.piece_length)
                    .context("piece offset overflow")?;
                let piece_len = torrent
                    .size
                    .saturating_sub(piece_offset)
                    .min(torrent.piece_length) as usize;
                let begin_usize = begin as usize;
                if begin_usize
                    .checked_add(data.len())
                    .context("piece block overflow")?
                    > piece_len
                {
                    bail!("piece outside downloaded file");
                }
                download.in_flight_blocks.remove(&(index, begin));

                if !download.completed_pieces[index as usize] {
                    let assembly =
                        download
                            .piece_buffers
                            .entry(index)
                            .or_insert_with(|| PieceAssembly {
                                buf: vec![0_u8; piece_len],
                                received_bytes: 0,
                                received_offsets: HashSet::new(),
                            });
                    if assembly.received_offsets.insert(begin) {
                        assembly.buf[begin_usize..begin_usize + data.len()].copy_from_slice(data);
                        assembly.received_bytes += data.len();
                        if let Some(rt) = &self.web_runtime {
                            rt.record_transfer_chunk(
                                &format!("dl:{connection_id}"),
                                peer_addr,
                                false,
                                data.len() as u64,
                                Some(download.completed_piece_count),
                            );
                        }
                    }
                    if assembly.received_bytes == piece_len {
                        let mut piece_bytes = download.piece_buffers.remove(&index).unwrap().buf;
                        let metadata = remote_files
                            .get(&download.path)
                            .context("content for unknown remote file")?;
                        self.verify_and_decrypt_piece(
                            metadata,
                            torrent,
                            download.plaintext_piece_hashes.as_deref(),
                            index as usize,
                            piece_offset,
                            &mut piece_bytes,
                        )?;
                        let staged = download
                            .staged
                            .as_ref()
                            .context("staged download file missing")?;
                        staged.write_all_at(piece_offset, &piece_bytes)?;
                        download.completed_pieces[index as usize] = true;
                        download.completed_piece_count += 1;
                        if let Some(rt) = &self.web_runtime {
                            rt.record_transfer_chunk(
                                &format!("dl:{connection_id}"),
                                peer_addr,
                                false,
                                0,
                                Some(download.completed_piece_count),
                            );
                        }
                    }
                }

                if download.completed_piece_count == download.total_pieces as usize {
                    let path = download.path.clone();
                    let torrent = download.torrent.clone().unwrap();
                    let staged = download.staged.take().unwrap();
                    let plaintext_hashes = download.plaintext_piece_hashes.take();
                    let conflict_target = download.conflict_target.clone();
                    let preserve_target = download.preserve_target;
                    let metadata = remote_files
                        .get(&path)
                        .context("content for unknown remote file")?
                        .clone();
                    downloads.remove(&connection_id);
                    active_download_paths.remove(&path);
                    self.commit_staged_remote(
                        &metadata,
                        &torrent,
                        staged,
                        plaintext_hashes,
                        conflict_target,
                        preserve_target,
                        sync_state,
                    )?;
                    sync_state.save()?;
                    if let Some(rt) = &self.web_runtime {
                        rt.finish_transfer(
                            &format!("dl:{connection_id}"),
                            peer_addr,
                            false,
                            true,
                        );
                    }
                    mux.send_close(connection_id)?;
                } else {
                    self.request_v2_pieces(mux, connection_id, download)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn handle_upload_message<S: Read + Write>(
        &self,
        mux: &mut TunnelMux<'_, S>,
        connection_id: u32,
        payload: &[u8],
        upload: &mut UploadSession,
        peer_addr: &str,
    ) -> Result<()> {
        let opcode = *payload.first().context("empty BitTorrent message")?;
        match opcode {
            0x02 => write_bit_torrent_message(mux, connection_id, 0x0f, &[]),
            0x06 => {
                let body = payload.get(1..13).context("truncated piece request")?;
                let index = u32::from_be_bytes(body[0..4].try_into()?);
                let begin = u32::from_be_bytes(body[4..8].try_into()?);
                let length = u32::from_be_bytes(body[8..12].try_into()?);
                if length == 0 || length > 64 * 1024 {
                    bail!("invalid requested piece block length {length}");
                }
                let piece_offset = u64::from(index)
                    .checked_mul(PIECE_LENGTH)
                    .context("piece offset overflow")?;
                let start = piece_offset
                    .checked_add(u64::from(begin))
                    .context("piece offset overflow")?;
                let end = start
                    .checked_add(u64::from(length))
                    .context("piece block overflow")?;
                if end > upload.metadata.size {
                    bail!("piece request outside upload content");
                }
                let mut block = vec![0_u8; length as usize];
                let mut filled = 0_usize;
                while filled < block.len() {
                    let n = upload
                        .file
                        .read_at(&mut block[filled..], start + filled as u64)
                        .context("pread upload piece block")?;
                    if n == 0 {
                        bail!("unexpected EOF during streaming upload at offset {start}");
                    }
                    filled += n;
                }
                if upload.encrypted_wire {
                    if let Some(content_key) = upload.content_key.as_ref() {
                        let piece_hash = upload
                            .metadata
                            .piece_hashes
                            .get(index as usize)
                            .context("upload piece hash missing")?;
                        encrypted_folder::transform_piece_slice(
                            content_key,
                            piece_hash,
                            piece_offset,
                            begin as usize,
                            &mut block,
                        )?;
                    }
                }
                let mut response = Vec::with_capacity(8 + block.len());
                response.extend_from_slice(&index.to_be_bytes());
                response.extend_from_slice(&begin.to_be_bytes());
                response.extend_from_slice(&block);
                write_bit_torrent_message(mux, connection_id, 0x07, &response)?;
                if let Some(rt) = &self.web_runtime {
                    rt.record_transfer_chunk(
                        &format!("ul:{connection_id}"),
                        peer_addr,
                        true,
                        block.len() as u64,
                        Some((index as usize) + 1),
                    );
                }
                Ok(())
            }
            0x14 => {
                let extension_id = *payload.get(1).context("truncated extension message")?;
                if extension_id == 0 {
                    let (handshake, _) = decode_prefix_wire(&payload[2..])
                        .context("decode upload extension handshake")?;
                    let remote_metadata_id = handshake.get(b"m")?.get(b"ut_metadata")?.as_int()?;
                    upload.remote_metadata_id =
                        Some(u8::try_from(remote_metadata_id).map_err(|_| {
                            anyhow::anyhow!("invalid remote metadata extension ID")
                        })?);
                    let metadata_len = upload.torrent_info_bytes.len();
                    let response = Value::dict([
                        (
                            b"m".to_vec(),
                            Value::dict([(
                                b"ut_metadata".to_vec(),
                                Value::Int(LOCAL_UT_METADATA_ID as i64),
                            )]),
                        ),
                        (b"metadata_size".to_vec(), Value::Int(metadata_len as i64)),
                        (b"reqq".to_vec(), Value::Int(1024)),
                        (b"max_req".to_vec(), Value::Int(134_217_728)),
                    ]);
                    let mut response_payload = vec![0_u8];
                    response_payload.extend_from_slice(&encode(&response));
                    write_bit_torrent_message(mux, connection_id, 0x14, &response_payload)?;
                    write_bit_torrent_message(
                        mux,
                        connection_id,
                        0x05,
                        &piece_bitfield(upload.metadata.piece_hashes.len()),
                    )?;
                    write_bit_torrent_message(mux, connection_id, 0x0f, &[])?;
                    return Ok(());
                }
                let (header, _consumed) =
                    decode_prefix_wire(&payload[2..]).context("decode upload metadata header")?;
                let message_type = header.get(b"msg_type")?.as_int()?;
                let piece = usize::try_from(header.get(b"piece")?.as_int()?)
                    .map_err(|_| anyhow::anyhow!("invalid metadata piece index"))?;
                if message_type != 0 {
                    return Ok(());
                }
                let metadata = &upload.torrent_info_bytes;
                let start = piece
                    .checked_mul(METADATA_PIECE_SIZE)
                    .context("metadata piece offset overflow")?;
                if start >= metadata.len() {
                    bail!("metadata piece {piece} is out of range");
                }
                let end = (start + METADATA_PIECE_SIZE).min(metadata.len());
                let remote_metadata_id = upload
                    .remote_metadata_id
                    .context("metadata request before extension handshake")?;
                let response = Value::dict([
                    (b"msg_type".to_vec(), Value::Int(1)),
                    (b"piece".to_vec(), Value::Int(piece as i64)),
                    (b"total_size".to_vec(), Value::Int(metadata.len() as i64)),
                ]);
                let mut response_payload = vec![remote_metadata_id];
                response_payload.extend_from_slice(&encode(&response));
                response_payload.extend_from_slice(&metadata[start..end]);
                write_bit_torrent_message(mux, connection_id, 0x14, &response_payload)?;
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn verify_and_decrypt_piece(
        &self,
        metadata: &FileMetadata,
        torrent: &TorrentMetadata,
        plaintext_piece_hashes: Option<&[[u8; 20]]>,
        piece_index: usize,
        piece_offset: u64,
        piece_bytes: &mut [u8],
    ) -> Result<()> {
        let actual: [u8; 20] = Sha1::digest(&*piece_bytes).into();
        let expected_wire = torrent
            .piece_hashes
            .get(piece_index)
            .context("piece index out of range")?;
        if let Some(plaintext_hashes) = plaintext_piece_hashes {
            let expected_plain = plaintext_hashes
                .get(piece_index)
                .context("plaintext piece hash out of range")?;
            if actual == *expected_plain {
                return Ok(());
            }
            if actual != *expected_wire {
                bail!(
                    "encrypted piece {piece_index} hash mismatch for {}",
                    metadata.protocol_path_string()
                );
            }
            let content_key = self.key.encryption_key()?;
            encrypted_folder::transform_piece(
                &content_key,
                expected_plain,
                piece_offset,
                piece_bytes,
            )?;
            let decrypted_hash: [u8; 20] = Sha1::digest(&*piece_bytes).into();
            if decrypted_hash != *expected_plain {
                bail!(
                    "decrypted piece {piece_index} hash mismatch for {}",
                    metadata.protocol_path_string()
                );
            }
            return Ok(());
        }
        if actual != *expected_wire {
            bail!(
                "piece {piece_index} hash mismatch for {}",
                metadata.protocol_path_string()
            );
        }
        Ok(())
    }

    fn request_v2_pieces<S: Read + Write>(
        &self,
        mux: &mut TunnelMux<'_, S>,
        connection_id: u32,
        download: &mut DownloadSession,
    ) -> Result<()> {
        let torrent = download
            .torrent
            .as_ref()
            .context("piece requests before torrent metadata")?;
        let piece_length = u32::try_from(torrent.piece_length)?;
        let total_pieces = download.total_pieces;

        while download.in_flight_blocks.len() < MAX_IN_FLIGHT_BLOCKS
            && download.next_request_piece < total_pieces
        {
            let index = download.next_request_piece;
            if download.completed_pieces[index as usize] {
                download.next_request_piece += 1;
                download.next_request_begin = 0;
                continue;
            }
            let begin = download.next_request_begin;
            let remaining = torrent
                .size
                .saturating_sub(u64::from(index) * u64::from(piece_length) + u64::from(begin));
            if remaining == 0 || begin >= piece_length {
                download.next_request_piece += 1;
                download.next_request_begin = 0;
                continue;
            }
            let length = DOWNLOAD_BLOCK_SIZE.min(remaining as u32);
            let key = (index, begin);
            if download
                .in_flight_blocks
                .insert(key, length as usize)
                .is_none()
            {
                let mut body = Vec::with_capacity(13);
                body.extend_from_slice(&index.to_be_bytes());
                body.extend_from_slice(&begin.to_be_bytes());
                body.extend_from_slice(&length.to_be_bytes());
                write_bit_torrent_message(mux, connection_id, 0x06, &body)?;
            }
            let next_begin = begin + length;
            if next_begin >= piece_length || remaining <= u64::from(length) {
                download.next_request_piece += 1;
                download.next_request_begin = 0;
            } else {
                download.next_request_begin = next_begin;
            }
        }
        Ok(())
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn scan_files(&self, sync_state: &mut SyncStateStore) -> Result<Vec<LocalFile>> {
        let sel = self.active_selection();
        self.scan_files_with_selection(sync_state, &sel, &HashMap::new())
    }

    #[allow(dead_code)]
    fn scan_files_with_versions(
        &self,
        sync_state: &mut SyncStateStore,
        bcachefs_versions: &HashMap<String, u64>,
    ) -> Result<Vec<LocalFile>> {
        let sel = self.active_selection();
        self.scan_files_with_selection(sync_state, &sel, bcachefs_versions)
    }

    fn scan_files_with_selection(
        &self,
        sync_state: &mut SyncStateStore,
        selection: &SyncSelection,
        bcachefs_versions: &HashMap<String, u64>,
    ) -> Result<Vec<LocalFile>> {
        Ok(self
            .scan_files_with_selection_mode(sync_state, selection, bcachefs_versions, true)?
            .0)
    }

    /// Scan `self.root` under `selection`.
    /// When `collect_entries == false` (used by `warm_scan()`), skips building
    /// the multi-million-element `Vec<LocalFile>` in RAM so warm scans stay
    /// bounded to ~2 GiB RSS even on 3M+ file trees.
    fn scan_files_with_selection_mode(
        &self,
        sync_state: &mut SyncStateStore,
        selection: &SyncSelection,
        bcachefs_versions: &HashMap<String, u64>,
        collect_entries: bool,
    ) -> Result<(Vec<LocalFile>, usize)> {
        let scan_started = Instant::now();
        let mut paths = Vec::new();
        let mut skip_stats = ScanSkipStats::default();
        collect_files(
            &self.root,
            &self.root,
            selection,
            &mut paths,
            &mut skip_stats,
        )?;
        if skip_stats.total() > 0 {
            eprintln!(
                "[rustsync] scan skipped {} symlink(s), {} special file(s), {} unreadable/transient entries",
                skip_stats.symlinks, skip_stats.special_files, skip_stats.io_skipped
            );
        }
        paths.sort();
        let total = paths.len();
        if let Some(rt) = &self.web_runtime {
            rt.start_scan(total, skip_stats.symlinks, skip_stats.special_files);
        }
        let mut files = if collect_entries {
            Vec::with_capacity(total)
        } else {
            Vec::new()
        };
        let mut indexed_total = 0usize;
        let mut present = HashSet::with_capacity(total);
        let now = unix_time();
        let mut cached_hits = 0usize;
        let mut rehashed_files = 0usize;
        let mut dir_count = 0usize;
        let mut total_hashed_bytes = 0u64;
        let mut rehashed_since_save = 0usize;
        let mut bytes_since_save = 0u64;
        let mut bytes_since_log = 0u64;
        let mut checkpoint_flushes = 0usize;
        let mut last_progress_log = Instant::now();
        let mut last_web_progress = Instant::now();

        for (idx, relative) in paths.into_iter().enumerate() {
            let bch_ver = bcachefs_versions.get(&relative).copied();
            if let Some((entry_opt, size_bytes, outcome)) = self.scan_single_path_mode(
                &relative,
                sync_state,
                bch_ver,
                false,
                now,
                collect_entries,
            )? {
                present.insert(relative.clone());
                indexed_total += 1;
                match outcome {
                    ScanOutcome::Directory => dir_count += 1,
                    ScanOutcome::CachedHit => cached_hits += 1,
                    ScanOutcome::Rehashed => {
                        rehashed_files += 1;
                        rehashed_since_save += 1;
                        total_hashed_bytes = total_hashed_bytes.saturating_add(size_bytes);
                        bytes_since_save = bytes_since_save.saturating_add(size_bytes);
                        bytes_since_log = bytes_since_log.saturating_add(size_bytes);
                    }
                }
                if let Some(entry) = entry_opt {
                    files.push(entry);
                }
            }

            // Incremental SQLite checkpoint every 5,000 newly hashed files OR
            // every 4 GiB hashed so multi-TiB initial scans are 100% resumable
            // on restart and never accumulate pending piece_hashes in RAM.
            if rehashed_since_save >= SCAN_CHECKPOINT_FILES
                || bytes_since_save >= SCAN_CHECKPOINT_BYTES
            {
                sync_state.save()?;
                rehashed_since_save = 0;
                bytes_since_save = 0;
                checkpoint_flushes += 1;
            }

            let processed = idx + 1;
            if let Some(rt) = &self.web_runtime {
                if processed == total
                    || processed % 2000 == 0
                    || last_web_progress.elapsed() >= Duration::from_millis(500)
                {
                    rt.update_scan(
                        processed,
                        cached_hits,
                        rehashed_files,
                        dir_count,
                        checkpoint_flushes,
                        scan_started.elapsed().as_secs_f64(),
                        &relative,
                    );
                    last_web_progress = Instant::now();
                }
            }
            let hit_count_mark = total >= SCAN_PROGRESS_INTERVAL
                && (processed % SCAN_PROGRESS_INTERVAL == 0 || processed == total);
            let hit_time_or_bytes_mark = (last_progress_log.elapsed() >= SCAN_PROGRESS_TIME
                || bytes_since_log >= SCAN_PROGRESS_BYTES)
                && (rehashed_files > 0 || total >= SCAN_PROGRESS_INTERVAL);
            if hit_count_mark || hit_time_or_bytes_mark {
                let elapsed_s = scan_started.elapsed().as_secs_f64().max(1e-6);
                let gib = total_hashed_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
                let mib_s = (total_hashed_bytes as f64 / (1024.0 * 1024.0)) / elapsed_s;
                eprintln!(
                    "[rustsync] scan progress: {processed}/{total} entries ({cached_hits} cached, {rehashed_files} hashed, {dir_count} dirs), {gib:.2} GiB hashed ({mib_s:.1} MiB/s), checkpoints={checkpoint_flushes}, elapsed={elapsed_s:.1}s"
                );
                last_progress_log = Instant::now();
                bytes_since_log = 0;
                if rehashed_since_save > 0 || bytes_since_save > 0 {
                    sync_state.save()?;
                    rehashed_since_save = 0;
                    bytes_since_save = 0;
                    checkpoint_flushes += 1;
                }
            }
        }

        let missing: Vec<(String, StateRecord)> = if self.read_only {
            Vec::new()
        } else {
            sync_state
                .entries()
                .filter(|(path, record)| {
                    selection.allows_path(path)
                        && !present.contains(*path)
                        && record.state == 1
                })
                .map(|(path, record)| ((*path).clone(), record.clone()))
                .collect()
        };
        for (path, previous) in missing {
            let mut metadata = self.restore_record_metadata(sync_state, &previous, &path)?;
            let fingerprint = self.fingerprint_for(&metadata);
            metadata = metadata.tombstone(unix_time());
            self.sign_metadata(&mut metadata)?;
            sync_state.insert_local(&metadata, &fingerprint);
            indexed_total += 1;
            if collect_entries {
                if !self.read_only {
                    compact_metadata_for_ram(&mut metadata);
                }
                files.push(LocalFile {
                    metadata,
                    baseline: Some(BaselineSummary::from_record(&previous)),
                    has_complete_data: false,
                });
            }
        }
        if collect_entries && !self.read_only {
            let mut included: HashSet<String> = files
                .iter()
                .map(|file| file.metadata.wire_path_string())
                .collect();
            let retained_tombstones: Vec<(String, StateRecord)> = sync_state
                .entries()
                .filter(|(path, record)| {
                    selection.allows_path(path)
                        && record.state == EntryState::Deleted.wire_value() as u8
                        && included.insert((*path).clone())
                })
                .map(|(path, record)| ((*path).clone(), record.clone()))
                .collect();
            for (path, previous) in retained_tombstones {
                let metadata = self.restore_record_metadata(sync_state, &previous, &path)?;
                indexed_total += 1;
                files.push(LocalFile {
                    metadata,
                    baseline: Some(BaselineSummary::from_record(&previous)),
                    has_complete_data: false,
                });
            }
        }
        if collect_entries {
            files.sort_by(|left, right| left.metadata.relative_path.cmp(&right.metadata.relative_path));
        }
        sync_state.save()?;
        if let Some(rt) = &self.web_runtime {
            rt.finish_scan(indexed_total, scan_started.elapsed().as_secs_f64());
        }
        Ok((files, indexed_total))
    }

    /// Incrementally refresh only the paths reported dirty by `inotify`,
    /// `fanotify`, `BCHFS_IOC_JOURNAL_CHANGES`, or `BCHFS_IOC_SUBVOL_DIFF`
    /// **in place** (`O(K)` instead of cloning all `N` entries on every edit).
    #[allow(clippy::too_many_arguments)]
    fn refresh_dirty_files_in_place(
        &self,
        local_files: &mut Vec<LocalFile>,
        local_index: &mut HashMap<String, usize>,
        sync_state: &mut SyncStateStore,
        selection: &SyncSelection,
        dirty_paths: &BTreeSet<String>,
        attrib_only_paths: &BTreeSet<String>,
        dirty_dirs: &BTreeSet<String>,
        bcachefs_versions: &HashMap<String, u64>,
    ) -> Result<BTreeSet<String>> {
        let now = unix_time();
        let mut changed_paths = BTreeSet::new();
        let mut needs_reindex = false;
        let mut expanded_dirty = dirty_paths.clone();

        // Expand any `SUBVOL_DIFF_CHANGE_DIR_HINT` directory into its immediate
        // on-disk children + previously tracked immediate children in O(dir_entries).
        for dir_rel in dirty_dirs {
            let abs_dir = if dir_rel.is_empty() {
                self.root.clone()
            } else {
                match safe_target(&self.root, dir_rel) {
                    Ok(p) => p,
                    Err(_) => continue,
                }
            };
            if let Ok(entries) = fs::read_dir(&abs_dir) {
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    let name_str = name.to_string_lossy();
                    let child_rel = if dir_rel.is_empty() {
                        name_str.into_owned()
                    } else {
                        format!("{dir_rel}/{name_str}")
                    };
                    if !crate::selective::is_builtin_ignored(&child_rel)
                        && selection.allows_path(&child_rel)
                    {
                        expanded_dirty.insert(child_rel);
                    }
                }
            }
            let prefix = if dir_rel.is_empty() {
                String::new()
            } else {
                format!("{dir_rel}/")
            };
            for (tracked, record) in sync_state.entries() {
                if record.state != EntryState::Active.wire_value() as u8 {
                    continue;
                }
                let matches_immediate = if prefix.is_empty() {
                    !tracked.contains('/')
                } else {
                    tracked
                        .strip_prefix(&prefix)
                        .is_some_and(|rest| !rest.is_empty() && !rest.contains('/'))
                };
                if matches_immediate && selection.allows_path(tracked) {
                    expanded_dirty.insert(tracked.clone());
                }
            }
        }

        for (relative, force_recheck) in expanded_dirty
            .iter()
            .map(|p| (p, true))
            .chain(attrib_only_paths.iter().map(|p| (p, false)))
        {
            if !selection.allows_path(relative) {
                continue;
            }
            let Ok(absolute) = safe_target(&self.root, relative) else {
                continue;
            };
            let prev_hash = local_index
                .get(relative)
                .and_then(|&idx| local_files.get(idx))
                .map(|f| f.metadata.metadata_hash());

            if absolute.symlink_metadata().is_ok() {
                let bch_ver = bcachefs_versions.get(relative).copied();
                if let Some((updated, _)) =
                    self.scan_single_path_opt(relative, sync_state, bch_ver, force_recheck, now)?
                {
                    let new_hash = updated.metadata.metadata_hash();
                    if prev_hash != Some(new_hash) {
                        changed_paths.insert(relative.clone());
                    }
                    if let Some(&idx) = local_index.get(relative) {
                        local_files[idx] = updated;
                    } else {
                        local_files.push(updated);
                        needs_reindex = true;
                    }
                }
            } else if !self.read_only {
                if let Some(previous) = sync_state.get(relative).cloned() {
                    if previous.state == EntryState::Active.wire_value() as u8 {
                        let mut metadata =
                            self.restore_record_metadata(sync_state, &previous, relative)?;
                        let fingerprint = self.fingerprint_for(&metadata);
                        metadata = metadata.tombstone(unix_time());
                        self.sign_metadata(&mut metadata)?;
                        sync_state.insert_local(&metadata, &fingerprint);
                        if !self.read_only {
                            compact_metadata_for_ram(&mut metadata);
                        }
                        let tombstone_entry = LocalFile {
                            metadata,
                            baseline: Some(BaselineSummary::from_record(&previous)),
                            has_complete_data: false,
                        };
                        let new_hash = tombstone_entry.metadata.metadata_hash();
                        if prev_hash != Some(new_hash) {
                            changed_paths.insert(relative.clone());
                        }
                        if let Some(&idx) = local_index.get(relative) {
                            local_files[idx] = tombstone_entry;
                        } else {
                            local_files.push(tombstone_entry);
                            needs_reindex = true;
                        }
                    }
                } else if local_index.remove(relative).is_some() {
                    changed_paths.insert(relative.clone());
                    local_files.retain(|f| f.metadata.wire_path_string() != *relative);
                    needs_reindex = true;
                }
            } else if local_index.remove(relative).is_some() {
                changed_paths.insert(relative.clone());
                local_files.retain(|f| f.metadata.wire_path_string() != *relative);
                needs_reindex = true;
            }
        }

        if needs_reindex {
            local_files
                .sort_by(|left, right| left.metadata.relative_path.cmp(&right.metadata.relative_path));
            *local_index = build_local_index(local_files);
        }
        sync_state.save()?;
        Ok(changed_paths)
    }

    fn restore_record_metadata(
        &self,
        sync_state: &SyncStateStore,
        record: &StateRecord,
        path: &str,
    ) -> Result<FileMetadata> {
        if self.read_only {
            state_record_metadata_full(sync_state, record, path)
        } else {
            state_record_metadata_compact(record, path)
        }
    }

    fn scan_single_path_opt(
        &self,
        relative: &str,
        sync_state: &mut SyncStateStore,
        bcachefs_version: Option<u64>,
        force_recheck: bool,
        now: i64,
    ) -> Result<Option<(LocalFile, ScanOutcome)>> {
        let Some((entry_opt, _sz, outcome)) =
            self.scan_single_path_mode(relative, sync_state, bcachefs_version, force_recheck, now, true)?
        else {
            return Ok(None);
        };
        Ok(entry_opt.map(|e| (e, outcome)))
    }

    fn scan_single_path_mode(
        &self,
        relative: &str,
        sync_state: &mut SyncStateStore,
        bcachefs_version: Option<u64>,
        force_recheck: bool,
        now: i64,
        build_entry: bool,
    ) -> Result<Option<(Option<LocalFile>, u64, ScanOutcome)>> {
        let absolute = self.root.join(relative);
        let previous = sync_state.get(relative).cloned();
        let stx = match bcachefs::statx_path_with_cookie(
            &absolute,
            self.capabilities.supports_change_cookie,
        ) {
            Ok(stx) => stx,
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
                ) =>
            {
                return Ok(None);
            }
            Err(err) => {
                return Err(err).with_context(|| format!("statx {}", absolute.display()));
            }
        };

        // Safely skip symlinks and special files (FIFO, sockets, device nodes).
        if stx.is_symlink() || (!stx.is_dir() && !stx.is_file()) {
            return Ok(None);
        }

        if stx.is_dir() {
            // Fast O(1) skip for unchanged directories (avoids re-signing 400k+
            // directories with Ed25519 on every cached scan!).
            if let Some(prev) = previous.as_ref() {
                let dir_unchanged = prev.state == EntryState::Active.wire_value() as u8
                    && prev.entry_type == EntryType::Directory.wire_value() as u8
                    && prev.inode != 0
                    && prev.inode == stx.inode
                    && prev.mtime == stx.mtime_sec
                    && (self.ignore_perms || prev.perm == stx.permissions())
                    && !prev.signature.is_empty();
                if dir_unchanged {
                    if !build_entry {
                        return Ok(Some((None, 0, ScanOutcome::Directory)));
                    }
                    if let Ok(restored) = self.restore_record_metadata(sync_state, prev, relative) {
                        return Ok(Some((
                            Some(LocalFile {
                                metadata: restored,
                                baseline: Some(BaselineSummary::from_record(prev)),
                                has_complete_data: true,
                            }),
                            0,
                            ScanOutcome::Directory,
                        )));
                    }
                }
            }
            let mut metadata = FileMetadata::from_directory(
                &absolute,
                relative,
                self.identity.peer_id,
                unix_time(),
            )?;
            let fingerprint = self.fingerprint_for(&metadata);
            if self.read_only {
                if let Some(authored) = previous
                    .as_ref()
                    .filter(|record| record.has_wire_main || record.wire_main.is_some())
                {
                    if let Ok(restored) = state_record_metadata_full(sync_state, authored, relative)
                    {
                        let fp = self.fingerprint_for(&restored);
                        sync_state.insert_local(&restored, &fp);
                        let entry = build_entry.then_some(LocalFile {
                            metadata: restored,
                            baseline: previous.as_ref().map(BaselineSummary::from_record),
                            has_complete_data: true,
                        });
                        return Ok(Some((entry, 0, ScanOutcome::Directory)));
                    }
                }
            }
            if let Some(previous) = &previous {
                if previous.state == EntryState::Deleted.wire_value() as u8 {
                    metadata.otime = next_local_otime(previous.otime);
                    metadata.write_times = previous.write_times + 1;
                } else if fingerprint == previous.local_fingerprint {
                    metadata.owner = decode_owner(&previous.owner);
                    metadata.otime = previous.otime;
                    metadata.write_times = previous.write_times;
                    if self.ignore_perms {
                        metadata.mode = previous.perm;
                    }
                } else {
                    metadata.otime = next_local_otime(previous.otime);
                    metadata.write_times = previous.write_times + 1;
                }
            }
            self.sign_metadata(&mut metadata)?;
            sync_state.insert_with_stat(
                &metadata,
                &fingerprint,
                false,
                Some(DiskStatCache::from_statx(&stx, bcachefs_version, (0, 0))),
            );
            let entry = if build_entry {
                if !self.read_only {
                    compact_metadata_for_ram(&mut metadata);
                }
                Some(LocalFile {
                    metadata,
                    baseline: previous.as_ref().map(BaselineSummary::from_record),
                    has_complete_data: true,
                })
            } else {
                None
            };
            return Ok(Some((entry, 0, ScanOutcome::Directory)));
        }

        // Fast O(1) unchanged skip for regular files (piece_hashes stay lazy in SQLite!).
        let has_monotonic_cookie = bcachefs_version.is_some_and(|v| v > 0) || stx.has_change_cookie;
        let matches_cached_stat = previous.as_ref().is_some_and(|prev| {
            is_unchanged_fast_opts(prev, &stx, bcachefs_version, self.ignore_perms)
        });
        let is_self_commit =
            matches_cached_stat && sync_state.take_just_committed_if_matches(relative, &stx);
        let can_fast_skip = matches_cached_stat
            && (is_self_commit
                || has_monotonic_cookie
                || (!force_recheck && stx.mtime_sec < now - 1));
        if can_fast_skip {
            if let Some(prev) = previous.as_ref() {
                if !build_entry {
                    return Ok(Some((None, prev.size, ScanOutcome::CachedHit)));
                }
                if let Ok(restored) = self.restore_record_metadata(sync_state, prev, relative) {
                    return Ok(Some((
                        Some(LocalFile {
                            metadata: restored,
                            baseline: Some(BaselineSummary::from_record(prev)),
                            has_complete_data: true,
                        }),
                        prev.size,
                        ScanOutcome::CachedHit,
                    )));
                }
            }
        }

        // File is new or potentially modified: stream-hash from disk (or use
        // bcachefs EXTENT_DIFF to rehash only modified 32 KiB pieces).
        let disk_file = match File::open(&absolute) {
            Ok(f) => f,
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
                ) =>
            {
                return Ok(None);
            }
            Err(err) => return Err(err).with_context(|| format!("open {}", absolute.display())),
        };
        let old_pieces = previous
            .as_ref()
            .filter(|p| p.size > 0 && p.inode == stx.inode)
            .and_then(|_| sync_state.piece_hashes(relative).ok())
            .filter(|v| !v.is_empty());
        let old_cipher_pieces = if old_pieces.is_some() && self.key.can_encrypt() {
            sync_state
                .cipher_piece_hashes(relative)
                .ok()
                .filter(|v| !v.is_empty())
        } else {
            None
        };
        let old_size = previous.as_ref().map(|p| p.size).unwrap_or(0);
        let since_bv = previous
            .as_ref()
            .filter(|p| p.inode == stx.inode)
            .map(|p| (p.bversion_hi, p.bversion_lo));
        let content_key = if self.key.can_encrypt() && !self.read_only {
            self.key.encryption_key().ok()
        } else {
            None
        };
        if stx.size >= FADV_DONTNEED_MIN_SIZE {
            if let Some(rt) = &self.web_runtime {
                rt.set_scan_current_file(relative);
            }
        }
        let mut progress_cb = |delta: u64| {
            if let Some(rt) = &self.web_runtime {
                rt.add_scan_hashed_bytes(delta);
            }
        };
        let (piece_hashes, precomputed_cipher_hashes, cur_bv, _rehashed) =
            bcachefs::hash_file_incremental_with_cipher_progress(
                &disk_file,
                stx.size,
                old_size,
                old_pieces.as_deref(),
                old_cipher_pieces.as_deref(),
                since_bv,
                self.capabilities.supports_extent_diff,
                content_key.as_ref(),
                self.web_runtime
                    .is_some()
                    .then_some(&mut progress_cb as &mut dyn FnMut(u64)),
            )?;
        let disk_stat = DiskStatCache::from_statx(&stx, bcachefs_version, cur_bv);

        // Read-only relay preserves the writer's signed canonical `main` and
        // signature, updating only the piece hashes verified from disk.
        if self.read_only {
            if let Some(authored) = previous
                .as_ref()
                .filter(|record| record.has_wire_main || record.wire_main.is_some())
            {
                if let Ok(mut restored) = state_record_metadata_full(sync_state, authored, relative)
                {
                    if restored.entry_type == EntryType::RegularFile {
                        restored.piece_hashes = piece_hashes;
                    }
                    let fingerprint = self.fingerprint_for(&restored);
                    sync_state.insert_with_stat(&restored, &fingerprint, false, Some(disk_stat));
                    restored.piece_hashes.clear();
                    restored.piece_hashes.shrink_to_fit();
                    restored.random_prefix.clear();
                    restored.random_prefix.shrink_to_fit();
                    let entry = build_entry.then_some(LocalFile {
                        metadata: restored,
                        baseline: previous.as_ref().map(BaselineSummary::from_record),
                        has_complete_data: true,
                    });
                    return Ok(Some((entry, stx.size, ScanOutcome::Rehashed)));
                }
            }
        }

        let mut metadata = FileMetadata::from_pieces(
            relative,
            stx.size,
            stx.permissions(),
            stx.mtime_sec,
            piece_hashes,
            self.identity.peer_id,
        )?;
        let fingerprint = self.fingerprint_for(&metadata);
        if let Some(previous) = &previous {
            if previous.state == EntryState::Deleted.wire_value() as u8 {
                metadata.otime = next_local_otime(previous.otime);
                metadata.write_times = previous.write_times + 1;
            } else if fingerprint == previous.local_fingerprint {
                metadata.owner = decode_owner(&previous.owner);
                metadata.otime = previous.otime;
                metadata.write_times = previous.write_times;
                if self.ignore_perms {
                    metadata.mode = previous.perm;
                }
            } else {
                metadata.otime = next_local_otime(previous.otime);
                metadata.write_times = previous.write_times + 1;
            }
        }
        let cipher_hashes =
            self.sign_metadata_streaming(&mut metadata, precomputed_cipher_hashes.as_deref())?;
        if stx.size > FADV_DONTNEED_MIN_SIZE {
            bcachefs::advise_dontneed(&disk_file);
        }
        sync_state.insert_with_details(
            &metadata,
            &fingerprint,
            false,
            Some(disk_stat),
            cipher_hashes.as_deref(),
        );
        // Release per-piece hash vectors and encrypted_main AST from RAM now
        // that SQLite owns them.
        metadata.piece_hashes.clear();
        metadata.piece_hashes.shrink_to_fit();
        metadata.random_prefix.clear();
        metadata.random_prefix.shrink_to_fit();
        let entry = if build_entry {
            if !self.read_only {
                compact_metadata_for_ram(&mut metadata);
            }
            Some(LocalFile {
                metadata,
                baseline: previous.as_ref().map(BaselineSummary::from_record),
                has_complete_data: true,
            })
        } else {
            None
        };
        Ok(Some((entry, stx.size, ScanOutcome::Rehashed)))
    }

    /// Whether file content must travel encrypted to this peer.
    ///
    /// Official client 3.1.2 keeps the folder's ciphertext form on the wire for
    /// *every* peer of an encrypt-capable share: it sends the same encrypted
    /// bytes to a read-only `E` peer (which decrypts them locally) as to an
    /// encrypted-only `F` peer (which stores them verbatim). Sending plaintext
    /// instead made the peer reject the download, because `pieces` inside the
    /// torrent advertises the SHA-1 of the ciphertext. A peer that cannot
    /// advertise a signing key is treated as encrypted-only for the same
    /// reason.
    /// Whether the `data` body sent to this peer carries ciphertext.
    ///
    /// Official client 3.1.2 sends the *plaintext* body to a peer that holds a
    /// content key (a `D`/`E` reader decrypts locally and stores plaintext) and
    /// the *ciphertext* body only to an encrypted-only peer that cannot decrypt
    /// (an `F` reader stores the ciphertext verbatim). Either way `pieces`
    /// describes the ciphertext; see `content_message_for_wire`.
    fn wire_is_encrypted(
        &self,
        remote_public_key: Option<&[u8; 32]>,
        peer_encrypted_only: bool,
    ) -> bool {
        peer_encrypted_only || remote_public_key.is_none_or(crate::protocol::peer_key_cannot_sign)
    }

    fn send_files<S: Read + Write>(
        &self,
        mux: &mut TunnelMux<'_, S>,
        connection_id: u32,
        files: &[LocalFile],
        paths: &[String],
        encrypted_wire: bool,
        sync_state: &SyncStateStore,
    ) -> Result<()> {
        // A read-only node only ever publishes the ciphertext relay form, so a
        // plaintext request stays unanswered.
        if self.read_only && !encrypted_wire {
            return Ok(());
        }
        let match_all = paths.is_empty() || paths.iter().any(|p| p.is_empty());
        let requested_set: HashSet<&str> = if match_all {
            HashSet::new()
        } else {
            paths.iter().map(String::as_str).collect()
        };
        let selected: Vec<&LocalFile> = if match_all {
            files.iter().collect()
        } else {
            files
                .iter()
                .filter(|file| {
                    let wire_path = if encrypted_wire {
                        file.metadata.protocol_path_string()
                    } else {
                        file.metadata.wire_path_string()
                    };
                    if path_matches_any_prefix(&wire_path, &requested_set) {
                        return true;
                    }
                    if encrypted_wire {
                        let plain_path = file.metadata.wire_path_string();
                        return path_matches_any_prefix(&plain_path, &requested_set);
                    }
                    false
                })
                .collect()
        };

        let encode_batch = |batch: &[&LocalFile]| -> Result<Vec<Value>> {
            if self.read_only && encrypted_wire {
                batch
                    .iter()
                    .map(|file| {
                        let main = if let Ok(m) = file.metadata.main_for_wire(true) {
                            m
                        } else {
                            let wm = sync_state
                                .wire_main(&file.metadata.wire_path_string())?
                                .context("relayed entry has no stored wire form")?;
                            decode(&hex::decode(&wm)?)?
                        };
                        let mut fields = BTreeMap::new();
                        if file.metadata.entry_type == EntryType::RegularFile
                            && file.metadata.state == EntryState::Active
                        {
                            fields.insert(
                                b"have".to_vec(),
                                Value::Int(file.metadata.piece_count as i64),
                            );
                        }
                        fields.insert(b"main".to_vec(), main);
                        fields.insert(
                            b"sig".to_vec(),
                            Value::bytes(file.metadata.signature.clone()),
                        );
                        Ok(Value::Dict(fields))
                    })
                    .collect()
            } else {
                batch
                    .iter()
                    .map(|file| {
                        if encrypted_wire && file.metadata.encrypted_main.is_none() {
                            let mut full = file.metadata.clone();
                            let expected_mh = file.metadata.metadata_hash();
                            let mut restored_matching = false;
                            if let Ok(Some(wm)) = sync_state.wire_main(&full.wire_path_string()) {
                                if let Ok(bytes) = hex::decode(&wm) {
                                    let wm_hash: [u8; 20] = Sha1::digest(&bytes).into();
                                    if wm_hash == expected_mh {
                                        if let Ok(main) = decode(&bytes) {
                                            if full.restore_encrypted_main(main).is_ok() {
                                                restored_matching = true;
                                            }
                                        }
                                    }
                                }
                            }
                            if !restored_matching {
                                full.prepare_encrypted(&self.key)?;
                                full.sign(&self.signing_key)?;
                            }
                            full.signed_file_for_wire(
                                true,
                                &self.signing_key,
                                full.piece_count as i64,
                            )
                        } else {
                            file.metadata.signed_file_for_wire(
                                encrypted_wire,
                                &self.signing_key,
                                file.metadata.piece_count as i64,
                            )
                        }
                    })
                    .collect()
            }
        };

        if selected.is_empty() {
            return write_peer_message(
                mux,
                connection_id,
                &Value::dict([
                    (b"files".to_vec(), Value::List(Vec::new())),
                    (b"m".to_vec(), Value::bytes(b"files")),
                ]),
            );
        }

        let mut sent_total = 0usize;
        for chunk in selected.chunks(FILES_BATCH_SIZE) {
            let encoded = encode_batch(chunk)?;
            write_peer_message(
                mux,
                connection_id,
                &Value::dict([
                    (b"files".to_vec(), Value::List(encoded)),
                    (b"m".to_vec(), Value::bytes(b"files")),
                ]),
            )?;
            sent_total += chunk.len();
            if selected.len() >= SCAN_PROGRESS_INTERVAL
                && (sent_total % SCAN_PROGRESS_INTERVAL < FILES_BATCH_SIZE
                    || sent_total == selected.len())
            {
                eprintln!(
                    "[rustsync] sent manifest batch: {sent_total}/{} entries",
                    selected.len()
                );
            }
        }
        // If `selected.len()` is an exact multiple of `FILES_BATCH_SIZE`, emit
        // a trailing empty batch so the receiver knows the multi-batch manifest
        // is complete.
        if selected.len() % FILES_BATCH_SIZE == 0 {
            write_peer_message(
                mux,
                connection_id,
                &Value::dict([
                    (b"files".to_vec(), Value::List(Vec::new())),
                    (b"m".to_vec(), Value::bytes(b"files")),
                ]),
            )?;
        }
        Ok(())
    }

    fn apply_remote_to(
        &self,
        metadata: &FileMetadata,
        torrent: &TorrentMetadata,
        content: &[u8],
        conflict_target: Option<PathBuf>,
        preserve_target: bool,
        sync_state: &mut SyncStateStore,
    ) -> Result<()> {
        let staged = StagedFile::create(&self.root, content.len() as u64)?;
        if !content.is_empty() {
            staged.write_all_at(0, content)?;
        }
        let plaintext_hashes = if metadata.encrypted_epart.is_some()
            && !torrent.epieces.is_empty()
            && self.key.can_encrypt()
        {
            Some(sha1_pieces(content))
        } else {
            None
        };
        self.commit_staged_remote(
            metadata,
            torrent,
            staged,
            plaintext_hashes,
            conflict_target,
            preserve_target,
            sync_state,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_staged_remote(
        &self,
        metadata: &FileMetadata,
        torrent: &TorrentMetadata,
        staged: StagedFile,
        plaintext_hashes: Option<Vec<[u8; 20]>>,
        conflict_target: Option<PathBuf>,
        preserve_target: bool,
        sync_state: &mut SyncStateStore,
    ) -> Result<()> {
        let torrent_hash = torrent_file_hash(torrent)?;
        if torrent_hash != metadata.file_hash {
            bail!(
                "torrent identity mismatch for {}: torrent={} metadata={}",
                metadata.wire_path_string(),
                hex::encode(torrent_hash),
                hex::encode(metadata.file_hash)
            );
        }
        let relative = metadata.wire_path_string();
        let canonical_target = safe_target(&self.root, &relative)?;
        let target = match conflict_target {
            Some(target) => target,
            None => canonical_target.clone(),
        };
        let mut archived_rollback: Option<PathBuf> = None;
        if target.exists() {
            let unchanged = files_have_identical_bytes(&target, staged.file(), torrent.size);
            if !unchanged {
                if preserve_target {
                    self.preserve_conflict_sibling(&target, sync_state)?;
                    if let Some(rt) = &self.web_runtime {
                        rt.push_event(
                            "conflict",
                            Some(&relative),
                            None,
                            format!("preserved local conflict sibling before updating {relative}"),
                        );
                    }
                } else if self.versioning.is_enabled() {
                    // Move the existing file into Staggered Archive via O(1) rename
                    // AFTER FICLONERANGE has already cloned unchanged 32 KiB pieces
                    // into `staged`, so archive + new file share extents zero-copy!
                    archived_rollback =
                        versioning::archive_path(&self.root, &self.versioning, &target, &relative)?;
                    if let (Some(rt), Some(dest)) = (&self.web_runtime, &archived_rollback) {
                        rt.push_event(
                            "archive",
                            Some(&relative),
                            None,
                            format!("archived overwritten version to {}", dest.display()),
                        );
                    }
                }
            }
        }
        if let Err(err) = staged.commit_with_options(
            &target,
            metadata.mode,
            metadata.mtime_seconds,
            self.capabilities.is_bcachefs,
            self.ignore_perms,
        ) {
            if let Some(archived_dest) = archived_rollback {
                let _ = fs::rename(&archived_dest, &target);
            }
            return Err(err);
        }
        let stx = bcachefs::statx_path_with_cookie(&target, self.capabilities.supports_change_cookie).ok();
        let cur_bv = if self.capabilities.supports_extent_diff {
            File::open(&target)
                .ok()
                .and_then(|f| {
                    bcachefs::extent_diff(&f, (u32::MAX, u64::MAX), 0, bcachefs::EXTENT_DIFF_FLAG_SYNC)
                        .ok()
                })
                .map(|d| (d.cur_bversion_hi, d.cur_bversion_lo))
                .unwrap_or((0, 0))
        } else {
            (0, 0)
        };
        let disk_stat = stx
            .as_ref()
            .map(|s| DiskStatCache::from_statx(s, None, cur_bv));
        if target == canonical_target {
            if let Some(rt) = &self.web_runtime {
                rt.clear_remote_only(&relative);
            }
            let mut stored_meta = metadata.clone();
            let local_pieces = plaintext_hashes.unwrap_or_else(|| torrent.piece_hashes.clone());
            stored_meta.piece_hashes = local_pieces;
            let cipher_pieces = metadata
                .encrypted_epart
                .is_some()
                .then_some(torrent.piece_hashes.as_slice());
            sync_state.insert_with_details(
                &stored_meta,
                &self.fingerprint_for(&stored_meta),
                true,
                disk_stat,
                cipher_pieces,
            );
        } else {
            let conflict_relative = target
                .strip_prefix(&self.root)
                .context("conflict target escaped sync root")?
                .to_string_lossy()
                .replace('\\', "/");
            let mut conflict_metadata =
                FileMetadata::from_path(&target, &conflict_relative, self.identity.peer_id)?;
            conflict_metadata.otime = unix_time();
            conflict_metadata.write_times = 2;
            let cipher = self.sign_metadata_streaming(&mut conflict_metadata, None)?;
            sync_state.insert_with_details(
                &conflict_metadata,
                &self.fingerprint_for(&conflict_metadata),
                false,
                disk_stat,
                cipher.as_deref(),
            );
        }
        Ok(())
    }

    fn apply_remote_deletion(
        &self,
        metadata: &FileMetadata,
        local: Option<&LocalFile>,
        sync_state: &mut SyncStateStore,
    ) -> Result<()> {
        let path = metadata.wire_path_string();
        let target = safe_target(&self.root, &path)?;
        let reconciliation = local
            .map(|local| self.reconcile_file(metadata, local))
            .unwrap_or(FileReconciliation::RemoteWins);
        match reconciliation {
            FileReconciliation::LocalWins => return Ok(()),
            FileReconciliation::Equal | FileReconciliation::RemoteWins => {
                if self.versioning.is_enabled() {
                    versioning::archive_path(&self.root, &self.versioning, &target, &path)?;
                } else {
                    remove_path(&target)?;
                }
            }
            FileReconciliation::Conflict => {
                // Always archive local conflicting data before deleting even if
                // general versioning was turned off.
                let cfg = if self.versioning.is_enabled() {
                    self.versioning.clone()
                } else {
                    VersioningConfig::default()
                };
                versioning::archive_path(&self.root, &cfg, &target, &path)?;
            }
        }
        if target.exists() {
            remove_path(&target)?;
        }
        if let Some(rt) = &self.web_runtime {
            rt.clear_remote_only(&path);
            rt.push_event(
                "delete",
                Some(&path),
                None,
                format!(
                    "applied remote deletion for {path} (archived={})",
                    self.versioning.is_enabled()
                ),
            );
        }
        sync_state.insert(metadata, &self.fingerprint_for(metadata));
        Ok(())
    }

    fn apply_remote_directory(
        &self,
        metadata: &FileMetadata,
        local: Option<&LocalFile>,
        sync_state: &mut SyncStateStore,
    ) -> Result<()> {
        let path = metadata.wire_path_string();
        let target = safe_target(&self.root, &path)?;
        let reconciliation = local
            .map(|entry| self.reconcile_file(metadata, entry))
            .unwrap_or(FileReconciliation::RemoteWins);
        if reconciliation == FileReconciliation::LocalWins {
            return Ok(());
        }
        if target.exists() && !target.is_dir() {
            self.preserve_conflict_sibling(&target, sync_state)?;
        }
        fs::create_dir_all(&target).with_context(|| format!("create {}", target.display()))?;
        if !self.ignore_perms {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&target, fs::Permissions::from_mode(metadata.mode))?;
        }
        sync_state.insert(metadata, &self.fingerprint_for(metadata));
        Ok(())
    }

    fn adopt_remote_metadata(
        &self,
        metadata: &FileMetadata,
        local: &LocalFile,
        sync_state: &mut SyncStateStore,
    ) -> Result<()> {
        if !metadata_wins(metadata, &local.metadata)
            && metadata.metadata_hash() != local.metadata.metadata_hash()
        {
            return Ok(());
        }
        let target = safe_target(&self.root, &metadata.wire_path_string())?;
        let mut updated_stat = None;
        if target.exists() {
            use std::os::unix::fs::PermissionsExt;
            let current = bcachefs::statx_path_with_cookie(
                &target,
                self.capabilities.supports_change_cookie,
            )
            .ok();
            let mode_differs = !self.ignore_perms
                && current
                    .as_ref()
                    .is_none_or(|stx| stx.permissions() != metadata.mode);
            let mtime_differs = current
                .as_ref()
                .is_none_or(|stx| stx.mtime_sec != metadata.mtime_seconds);
            if mode_differs {
                fs::set_permissions(&target, fs::Permissions::from_mode(metadata.mode))?;
            }
            if mtime_differs {
                filetime::set_file_mtime(
                    &target,
                    filetime::FileTime::from_unix_time(metadata.mtime_seconds, 0),
                )?;
            }
            let fresh = if mode_differs || mtime_differs {
                bcachefs::statx_path_with_cookie(&target, self.capabilities.supports_change_cookie)
                    .ok()
            } else {
                current
            };
            if let Some(stx) = fresh {
                let prev_bv = sync_state
                    .get(&metadata.wire_path_string())
                    .map(|r| (r.bversion_hi, r.bversion_lo))
                    .unwrap_or((0, 0));
                updated_stat = Some(DiskStatCache::from_statx(&stx, None, prev_bv));
            }
        }
        sync_state.insert_with_stat(
            metadata,
            &self.fingerprint_for(metadata),
            true,
            updated_stat,
        );
        Ok(())
    }

    fn preserve_conflict_sibling(
        &self,
        target: &Path,
        sync_state: &mut SyncStateStore,
    ) -> Result<()> {
        if !target.exists() {
            return Ok(());
        }
        let destination = self.next_conflict_path(target)?;
        fs::rename(target, &destination).with_context(|| {
            format!(
                "preserve conflict {} as {}",
                target.display(),
                destination.display()
            )
        })?;
        let relative = destination
            .strip_prefix(&self.root)
            .context("conflict target escaped sync root")?
            .to_string_lossy()
            .replace('\\', "/");
        let mut metadata = if destination.is_dir() {
            FileMetadata::from_directory(
                &destination,
                &relative,
                self.identity.peer_id,
                unix_time(),
            )?
        } else {
            FileMetadata::from_path(&destination, &relative, self.identity.peer_id)?
        };
        metadata.otime = unix_time();
        metadata.write_times = sync_state
            .get(&relative)
            .map(|record| record.write_times + 1)
            .unwrap_or(2);
        self.sign_metadata(&mut metadata)?;
        sync_state.insert_local(&metadata, &local_fingerprint(&metadata));
        sync_state.save()?;
        Ok(())
    }

    fn next_conflict_path(&self, target: &Path) -> Result<PathBuf> {
        let original_name = target
            .file_name()
            .and_then(|name| name.to_str())
            .context("conflict target has no UTF-8 file name")?;
        let parent = target.parent().context("conflict target has no parent")?;
        let mut destination = parent.join(format!("{original_name}.Conflict"));
        let mut suffix = 2;
        while destination.exists() {
            destination = parent.join(format!("{original_name}.Conflict{suffix}"));
            suffix += 1;
        }
        Ok(destination)
    }
}

pub fn random_peer_id() -> [u8; 20] {
    use rand::RngCore;
    let mut value = [0_u8; 20];
    rand::thread_rng().fill_bytes(&mut value);
    value
}

fn random_connection_id() -> u32 {
    use rand::RngCore;
    loop {
        let value = rand::thread_rng().next_u32();
        if value != 0 {
            return value;
        }
    }
}

fn tunnel_check_message(method: &[u8], peer_id: [u8; 20]) -> Value {
    Value::dict([
        (b"encryption_required".to_vec(), Value::Int(1)),
        (b"ifp".to_vec(), Value::Int(100)),
        (b"m".to_vec(), Value::bytes(method)),
        (b"p".to_vec(), Value::bytes(peer_id)),
        (b"v".to_vec(), Value::bytes(b"3.1.2")),
    ])
}

fn exchange_tunnel_check<S: Read + Write>(
    stream: &mut S,
    peer_id: [u8; 20],
    initiator: bool,
) -> Result<()> {
    if initiator {
        write_bencode_frame_uncompressed(
            stream,
            &tunnel_check_message(b"tunnel_connect", peer_id),
        )?;
    }
    let deadline = Instant::now() + Duration::from_secs(TUNNEL_CHECK_TIMEOUT_SECS);
    let remote = loop {
        match read_bencode_frame(stream) {
            Ok(value) => break value,
            Err(error) if is_timeout(&error) && Instant::now() < deadline => continue,
            Err(error) => return Err(error),
        }
    };
    let expected_method = if initiator {
        b"tunnel_accept".as_slice()
    } else {
        b"tunnel_connect".as_slice()
    };
    let remote_method = remote
        .get(b"m")?
        .as_bytes()
        .context("tunnel check has no method")?;
    if remote_method != expected_method {
        bail!(
            "unexpected tunnel check method {}",
            String::from_utf8_lossy(remote_method)
        );
    }
    validate_tunnel_check(&remote)?;
    if !initiator {
        write_bencode_frame_uncompressed(stream, &tunnel_check_message(b"tunnel_accept", peer_id))?;
    }
    Ok(())
}

fn validate_tunnel_check(message: &Value) -> Result<()> {
    if message.get(b"encryption_required")?.as_int()? != 1 {
        bail!("peer does not require tunnel encryption");
    }
    if message.get(b"ifp")?.as_int()? != 100 {
        bail!("unsupported tunnel interface priority");
    }
    if message.get(b"p")?.as_bytes()?.len() != 20 {
        bail!("tunnel check peer ID is not 20 bytes");
    }
    if message.get(b"v")?.as_bytes()? != b"3.1.2" {
        bail!("unsupported upstream peer protocol version");
    }
    Ok(())
}

fn establish_tunnel<S: Read + Write>(mux: &mut TunnelMux<'_, S>, _initiator: bool) -> Result<u32> {
    mux.open_session()
}

fn write_peer_message<S: Read + Write>(
    mux: &mut TunnelMux<'_, S>,
    connection_id: u32,
    value: &Value,
) -> Result<()> {
    let mut frame = Vec::new();
    write_bencode_frame(&mut frame, value)?;
    mux.send_data(connection_id, &frame)
}

fn write_bit_torrent_message<S: Read + Write>(
    mux: &mut TunnelMux<'_, S>,
    connection_id: u32,
    opcode: u8,
    payload: &[u8],
) -> Result<()> {
    let mut body = Vec::with_capacity(1 + payload.len());
    body.push(opcode);
    body.extend_from_slice(payload);
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(&body);
    mux.send_data(connection_id, &frame)
}

fn wire_frame_length(payload: &[u8]) -> Option<usize> {
    if payload.len() >= DIRECT_TORRENT_MAGIC_V2.len()
        && (payload.starts_with(DIRECT_TORRENT_MAGIC_V2)
            || payload.starts_with(DIRECT_TORRENT_MAGIC_V3))
    {
        if payload.len() == DIRECT_TORRENT_MAGIC_V2.len() {
            return Some(payload.len());
        }
        if payload.len() < DIRECT_TORRENT_MAGIC_V2.len() + 4 {
            return None;
        }
        if payload[DIRECT_TORRENT_MAGIC_V2.len()..DIRECT_TORRENT_MAGIC_V2.len() + 4]
            == DIRECT_TORRENT_MAGIC_V2[..4]
            || payload[DIRECT_TORRENT_MAGIC_V3.len()..DIRECT_TORRENT_MAGIC_V3.len() + 4]
                == DIRECT_TORRENT_MAGIC_V3[..4]
        {
            return Some(DIRECT_TORRENT_MAGIC_V2.len());
        }
    }
    if payload.starts_with(DIRECT_TORRENT_MAGIC_V2) || payload.starts_with(DIRECT_TORRENT_MAGIC_V3)
    {
        if payload.len() < 24 {
            return None;
        }
        let length = u32::from_be_bytes(payload[20..24].try_into().ok()?) as usize;
        return 24usize.checked_add(length);
    }
    if payload.len() < 4 {
        return None;
    }
    let length = u32::from_be_bytes(payload[..4].try_into().ok()?) as usize;
    4usize.checked_add(length)
}

fn take_complete_wire_payloads(buffer: &mut Vec<u8>) -> Result<Vec<WirePayload>> {
    let mut payloads = Vec::new();
    while let Some(length) = wire_frame_length(buffer) {
        if buffer.len() < length {
            break;
        }
        let bytes: Vec<u8> = buffer.drain(..length).collect();
        payloads.push(read_wire_payload_bytes(&bytes)?);
    }
    Ok(payloads)
}

fn write_peer_message_uncompressed<S: Read + Write>(
    mux: &mut TunnelMux<'_, S>,
    connection_id: u32,
    value: &Value,
) -> Result<()> {
    let mut frame = Vec::new();
    write_bencode_frame_uncompressed(&mut frame, value)?;
    mux.send_data(connection_id, &frame)
}

fn send_get_root<S: Read + Write>(
    mux: &mut TunnelMux<'_, S>,
    connection_id: u32,
    root_hash: [u8; 20],
    acl_hash: [u8; 20],
    active_size: u64,
) -> Result<()> {
    write_peer_message(
        mux,
        connection_id,
        &Value::dict([
            (b"acl_hash".to_vec(), Value::bytes(acl_hash)),
            (b"active_size".to_vec(), Value::Int(active_size as i64)),
            (b"exclusive_merge_connection".to_vec(), Value::Int(0)),
            (b"extra".to_vec(), Value::Dict(BTreeMap::new())),
            (b"force_full_merge".to_vec(), Value::Int(0)),
            (b"hash".to_vec(), Value::bytes(root_hash)),
            (b"m".to_vec(), Value::bytes(b"get_root")),
            (b"time".to_vec(), Value::Int(unix_time())),
        ]),
    )
}

fn send_get_files<S: Read + Write>(
    mux: &mut TunnelMux<'_, S>,
    connection_id: u32,
    paths: &BTreeSet<String>,
) -> Result<()> {
    if paths.is_empty() {
        return write_peer_message(
            mux,
            connection_id,
            &Value::dict([
                (b"m".to_vec(), Value::bytes(b"get_files")),
                (b"paths".to_vec(), Value::List(Vec::new())),
            ]),
        );
    }
    let all_paths: Vec<&String> = paths.iter().collect();
    for chunk in all_paths.chunks(GET_FILES_BATCH_SIZE) {
        let mut requested = Vec::with_capacity(chunk.len());
        for path in chunk {
            requested.push(Value::bytes(format!("/{path}//")));
        }
        write_peer_message(
            mux,
            connection_id,
            &Value::dict([
                (b"m".to_vec(), Value::bytes(b"get_files")),
                (b"paths".to_vec(), Value::List(requested)),
            ]),
        )?;
    }
    Ok(())
}

fn root_message(
    root_hash: [u8; 20],
    remote_time: Option<i64>,
    acl_hash: [u8; 20],
    active_size: u64,
) -> Value {
    Value::dict([
        (b"acl_hash".to_vec(), Value::bytes(acl_hash)),
        (b"active_size".to_vec(), Value::Int(active_size as i64)),
        (b"exclusive_merge_connection".to_vec(), Value::Int(0)),
        (b"extra".to_vec(), Value::Dict(BTreeMap::new())),
        (b"force_full_merge".to_vec(), Value::Int(0)),
        (b"hash".to_vec(), Value::bytes(root_hash)),
        (b"m".to_vec(), Value::bytes(b"root")),
        (b"time".to_vec(), Value::Int(unix_time())),
        (
            b"your_time".to_vec(),
            Value::Int(remote_time.unwrap_or_else(unix_time)),
        ),
    ])
}

fn send_get_nodes<S: Read + Write>(
    mux: &mut TunnelMux<'_, S>,
    connection_id: u32,
    paths: &BTreeSet<String>,
) -> Result<()> {
    let mut requested = vec![Value::dict([(b"path".to_vec(), Value::bytes(b"/"))])];
    requested.extend(
        paths
            .iter()
            .map(|path| Value::dict([(b"path".to_vec(), Value::bytes(format!("/{path}")))])),
    );
    write_peer_message(
        mux,
        connection_id,
        &Value::dict([
            (b"m".to_vec(), Value::bytes(b"get_nodes")),
            (b"paths".to_vec(), Value::List(requested)),
        ]),
    )
}

fn nodes_message_many(nodes: BTreeMap<Vec<u8>, Value>, offset: i64) -> Value {
    Value::dict([
        (b"m".to_vec(), Value::bytes(b"nodes")),
        (b"nodes".to_vec(), Value::Dict(nodes)),
        (b"offset".to_vec(), Value::Int(offset)),
    ])
}

fn node_path_key(path: &str) -> Vec<u8> {
    if path.is_empty() || path == "/" {
        b"/".to_vec()
    } else {
        format!("/{path}").into_bytes()
    }
}

fn have_pieces_message(root_hash: [u8; 20], files: &[LocalFile]) -> Value {
    let bitlist = have_pieces_bitlist(files);
    let hash = have_pieces_hash(root_hash, &bitlist);
    Value::dict([
        (b"bitlist".to_vec(), Value::bytes(bitlist)),
        (b"hash".to_vec(), Value::bytes(hash)),
        (b"m".to_vec(), Value::bytes(b"have_pieces")),
        (b"prev_hash".to_vec(), Value::bytes([0_u8; 20])),
    ])
}

fn peer_have_pieces_message(
    root_hash: [u8; 20],
    remote_files: &HashMap<String, FileMetadata>,
    local_files: &[LocalFile],
) -> Result<Value> {
    let mut remote_entries = remote_files.values().cloned().collect::<Vec<_>>();
    remote_entries.sort_by(|left, right| left.relative_path.iter().cmp(right.relative_path.iter()));
    let remote_tree = build_file_tree(&remote_entries)?;
    if remote_tree.root_hash != root_hash {
        bail!(
            "remote tree root mismatch: expected {}, got {}",
            hex::encode(root_hash),
            hex::encode(remote_tree.root_hash)
        );
    }

    let ordered_entries = tree_metadata_entries(&remote_entries)?;
    let bitlist = have_pieces_bitlist_for_tree(&ordered_entries, local_files);
    let hash = have_pieces_hash(root_hash, &bitlist);
    Ok(Value::dict([
        (b"bitlist".to_vec(), Value::bytes(bitlist)),
        (b"hash".to_vec(), Value::bytes(hash)),
        (b"m".to_vec(), Value::bytes(b"have_pieces")),
        (b"prev_hash".to_vec(), Value::bytes([0_u8; 20])),
    ]))
}

fn get_have_pieces_message() -> Value {
    Value::dict([
        (b"m".to_vec(), Value::bytes(b"get_have_pieces")),
        (b"prev_hash".to_vec(), Value::bytes([0_u8; 20])),
    ])
}

fn have_pieces_bitlist(files: &[LocalFile]) -> Vec<u8> {
    files
        .iter()
        .map(|file| {
            let complete = file.metadata.state == EntryState::Active
                && (file.metadata.entry_type == EntryType::Directory || file.has_complete_data);
            if complete {
                1
            } else {
                2
            }
        })
        .collect()
}

fn tree_metadata_entries(entries: &[FileMetadata]) -> Result<Vec<FileMetadata>> {
    #[derive(Default)]
    struct TreeNode {
        metadata: Option<FileMetadata>,
        children: BTreeMap<String, TreeNode>,
    }

    fn insert(root: &mut TreeNode, metadata: &FileMetadata) -> Result<()> {
        let mut current = root;
        for (index, component) in metadata.relative_path.iter().enumerate() {
            current = current.children.entry(component.clone()).or_default();
            if index + 1 == metadata.relative_path.len() {
                if current.metadata.is_some() {
                    bail!("duplicate tree path {}", metadata.wire_path_string());
                }
                current.metadata = Some(metadata.clone());
            }
        }
        Ok(())
    }

    fn metadata_for_node(node: &TreeNode) -> Option<&FileMetadata> {
        node.metadata.as_ref().or_else(|| {
            node.children
                .values()
                .find_map(|child| child.metadata.as_ref())
        })
    }

    fn collect(node: &TreeNode, output: &mut Vec<FileMetadata>) {
        if let Some(metadata) = metadata_for_node(node) {
            output.push(metadata.clone());
        }
        for child in node.children.values() {
            collect(child, output);
        }
    }

    let mut root = TreeNode::default();
    for metadata in entries {
        insert(&mut root, metadata)?;
    }
    let mut output = Vec::new();
    for child in root.children.values() {
        collect(child, &mut output);
    }
    Ok(output)
}

fn have_pieces_bitlist_for_tree(entries: &[FileMetadata], local_files: &[LocalFile]) -> Vec<u8> {
    let local_by_path = local_files
        .iter()
        .map(|file| (file.metadata.wire_path_string(), file))
        .collect::<HashMap<_, _>>();
    entries
        .iter()
        .map(|metadata| {
            let complete = local_by_path
                .get(&metadata.wire_path_string())
                .is_some_and(|file| {
                    file.metadata.state == EntryState::Active
                        && file.metadata.entry_type == metadata.entry_type
                        && (metadata.entry_type == EntryType::Directory || file.has_complete_data)
                });
            if complete {
                1
            } else {
                2
            }
        })
        .collect()
}

fn have_pieces_hash(root_hash: [u8; 20], bitlist: &[u8]) -> [u8; 20] {
    if bitlist.is_empty() {
        Sha1::digest([]).into()
    } else {
        let mut input = Vec::with_capacity(root_hash.len() + bitlist.len());
        input.extend_from_slice(&root_hash);
        input.extend_from_slice(bitlist);
        Sha1::digest(input).into()
    }
}

fn piece_bitfield(piece_count: usize) -> Vec<u8> {
    let mut bitfield = vec![0_u8; piece_count.div_ceil(8)];
    for index in 0..piece_count {
        bitfield[index / 8] |= 1_u8 << (7 - index % 8);
    }
    bitfield
}

fn state_notify_message(root_hash: [u8; 20], files: &[LocalFile], acl_hash: [u8; 20]) -> Value {
    let bitlist = have_pieces_bitlist(files);
    Value::dict([
        (b"acl_hash".to_vec(), Value::bytes(acl_hash)),
        (
            b"active_size".to_vec(),
            Value::Int(active_size(files) as i64),
        ),
        (
            b"have_pieces_hash".to_vec(),
            Value::bytes(have_pieces_hash(root_hash, &bitlist)),
        ),
        (b"m".to_vec(), Value::bytes(b"state_notify")),
        (b"tree_hash".to_vec(), Value::bytes(root_hash)),
    ])
}

fn active_size(files: &[LocalFile]) -> u64 {
    files
        .iter()
        .filter(|file| file.metadata.state == EntryState::Active)
        .map(|file| file.metadata.size)
        .sum()
}

fn state_notify_requires_reconcile(
    message: &Value,
    local_root: [u8; 20],
    local_acl_hash: [u8; 20],
) -> Result<bool> {
    let remote_root: [u8; 20] = message
        .get(b"tree_hash")?
        .as_bytes()?
        .try_into()
        .map_err(|_| anyhow::anyhow!("state_notify tree hash is not 20 bytes"))?;
    let remote_acl_hash = message
        .get(b"acl_hash")
        .ok()
        .and_then(|value| value.as_bytes().ok())
        .and_then(|bytes| <[u8; 20]>::try_from(bytes).ok());
    Ok(remote_root != local_root || remote_acl_hash.unwrap_or_else(empty_hash) != local_acl_hash)
}

/// SHA-1 of every 32 KiB piece of `content`.
fn sha1_pieces(content: &[u8]) -> Vec<[u8; 20]> {
    content
        .chunks(PIECE_LENGTH as usize)
        .map(|chunk| Sha1::digest(chunk).into())
        .collect()
}

/// The entries a read-only folder relays, rebuilt from its own stored state.
///
/// Verified against official client 3.1.2: a read-only `E` folder answers an
/// encrypted-only `F` peer with the *writer's* identity and the writer's
/// signed entry forwarded verbatim (its `owner` stays the writer's peer ID and
/// the signature still verifies against the writer's public key, which is
/// public material derived from the writable key). The entries are therefore
/// taken straight from the stored records rather than from a fresh scan, which
/// would re-sign them under this node's own key and be rejected.
fn compute_cipher_piece_hashes(
    file: &File,
    size: u64,
    content_key: &[u8; 16],
    plaintext_pieces: &[[u8; 20]],
) -> Result<Vec<[u8; 20]>> {
    let mut transformer = encrypted_folder::PieceTransformer::new(content_key)?;
    let mut hashes = Vec::with_capacity(plaintext_pieces.len());
    let mut buf = vec![0_u8; PIECE_LENGTH as usize];
    for (index, plain_hash) in plaintext_pieces.iter().enumerate() {
        let offset = (index as u64) * PIECE_LENGTH;
        let want = size.saturating_sub(offset).min(PIECE_LENGTH) as usize;
        let mut filled = 0;
        while filled < want {
            let n = file.read_at(&mut buf[filled..want], offset + filled as u64)?;
            if n == 0 {
                bail!("unexpected EOF computing ciphertext piece hash at offset {offset}");
            }
            filled += n;
        }
        transformer.transform_piece(plain_hash, offset, &mut buf[..want])?;
        hashes.push(Sha1::digest(&buf[..want]).into());
    }
    Ok(hashes)
}

fn files_have_identical_bytes(existing_path: &Path, staged: &File, expected_size: u64) -> bool {
    let Ok(existing) = File::open(existing_path) else {
        return false;
    };
    let Ok(meta) = existing.metadata() else {
        return false;
    };
    if !meta.is_file() || meta.len() != expected_size {
        return false;
    }
    let mut a = vec![0_u8; 64 * 1024];
    let mut b = vec![0_u8; 64 * 1024];
    let mut offset = 0_u64;
    while offset < expected_size {
        let want = (expected_size - offset).min(a.len() as u64) as usize;
        let mut fa = 0;
        while fa < want {
            match existing.read_at(&mut a[fa..want], offset + fa as u64) {
                Ok(0) | Err(_) => return false,
                Ok(n) => fa += n,
            }
        }
        let mut fb = 0;
        while fb < want {
            match staged.read_at(&mut b[fb..want], offset + fb as u64) {
                Ok(0) | Err(_) => return false,
                Ok(n) => fb += n,
            }
        }
        if a[..want] != b[..want] {
            return false;
        }
        offset += want as u64;
    }
    true
}

fn relay_files(root: &Path, sync_state: &SyncStateStore) -> Vec<LocalFile> {
    let mut files = Vec::new();
    for (path, record) in sync_state.entries() {
        if record.state != EntryState::Active.wire_value() as u8
            || (!record.has_wire_main && record.wire_main.is_none())
        {
            continue;
        }
        let Ok(mut metadata) = state_record_metadata_full(sync_state, record, path) else {
            continue;
        };
        let Ok(target) = safe_target(root, path) else {
            continue;
        };
        let Ok(fs_meta) = fs::metadata(&target) else {
            continue;
        };
        if metadata.entry_type == EntryType::RegularFile {
            if !fs_meta.is_file() || fs_meta.len() != metadata.size {
                continue;
            }
            let cached = sync_state.piece_hashes(path).unwrap_or_default();
            if cached.len() == metadata.piece_count {
                metadata.piece_hashes = cached;
            } else if metadata.size > 0 {
                let Ok(file) = File::open(&target) else {
                    continue;
                };
                let Ok(hashes) = bcachefs::stream_hash_file_pieces(&file, metadata.size) else {
                    continue;
                };
                metadata.piece_hashes = hashes;
            }
        }
        files.push(LocalFile {
            metadata,
            baseline: Some(BaselineSummary::from_record(record)),
            has_complete_data: true,
        });
    }
    files.sort_by_key(|file| file.metadata.relative_path.clone());
    files
}

fn published_slice<'a>(
    read_only: bool,
    local_files: &'a [LocalFile],
    relay_cache: &'a Option<Vec<LocalFile>>,
) -> &'a [LocalFile] {
    if let Some(relayed) = relay_cache.as_deref() {
        relayed
    } else if read_only {
        &[]
    } else {
        local_files
    }
}

fn build_local_index(files: &[LocalFile]) -> HashMap<String, usize> {
    let mut index = HashMap::with_capacity(files.len());
    for (idx, file) in files.iter().enumerate() {
        index.insert(file.metadata.wire_path_string(), idx);
    }
    index
}

fn path_matches_any_prefix(file_path: &str, requested: &HashSet<&str>) -> bool {
    if requested.contains(file_path) {
        return true;
    }
    for (idx, byte) in file_path.bytes().enumerate() {
        if byte == b'/' && requested.contains(&file_path[..idx]) {
            return true;
        }
    }
    false
}

fn build_tree(files: &[LocalFile], encrypted: bool) -> Result<FileTree> {
    build_file_tree_with_mode(files.iter().map(|f| &f.metadata), encrypted)
}

fn top_level_paths(files: &[LocalFile]) -> BTreeSet<String> {
    files
        .iter()
        .filter_map(|file| file.metadata.relative_path.first().cloned())
        .collect()
}

fn changed_local_paths(previous: &[LocalFile], current: &[LocalFile]) -> BTreeSet<String> {
    let previous = previous
        .iter()
        .map(|file| {
            (
                file.metadata.wire_path_string(),
                file.metadata.metadata_hash(),
            )
        })
        .collect::<HashMap<_, _>>();
    let current = current
        .iter()
        .map(|file| {
            (
                file.metadata.wire_path_string(),
                file.metadata.metadata_hash(),
            )
        })
        .collect::<HashMap<_, _>>();
    previous
        .keys()
        .chain(current.keys())
        .filter(|path| previous.get(*path) != current.get(*path))
        .cloned()
        .collect()
}

fn node_top_level_paths(message: &Value) -> Result<BTreeSet<String>> {
    let mut paths = BTreeSet::new();
    for node in message.get(b"nodes")?.as_dict()?.values() {
        let children = node.get(b"children").ok();
        let Some(children) = children else {
            continue;
        };
        for name in children.as_dict()?.keys() {
            let name = String::from_utf8(name.clone()).context("node path is not UTF-8")?;
            if name.is_empty() || name == "." || name == ".." || name == ".sync" {
                bail!("unsafe top-level node path {name}");
            }
            paths.insert(name);
        }
    }
    Ok(paths)
}

#[cfg(test)]
fn path_matches_request(file_path: &str, requested_path: &str) -> bool {
    if requested_path.is_empty() {
        return true;
    }
    let set = HashSet::from([requested_path]);
    path_matches_any_prefix(file_path, &set)
}

fn requested_paths(message: &Value) -> Result<Vec<String>> {
    message
        .get(b"paths")?
        .as_list()?
        .iter()
        .map(|value| {
            let raw = value.as_bytes()?;
            let text = String::from_utf8(raw.to_vec())?;
            Ok(text.trim_matches('/').to_owned())
        })
        .collect()
}

fn requested_paths_from_node_request(message: &Value) -> Result<Vec<String>> {
    message
        .get(b"paths")?
        .as_list()?
        .iter()
        .map(|value| {
            let path = value.get(b"path")?.as_bytes()?;
            let text = String::from_utf8(path.to_vec()).context("node path is not UTF-8")?;
            Ok(text.trim_matches('/').to_owned())
        })
        .collect()
}

fn metadata_wins(remote: &FileMetadata, local: &FileMetadata) -> bool {
    write_version_wins(remote, local)
}

fn normalized_write_times(metadata: &FileMetadata) -> i64 {
    metadata.write_times & 0x3
}

fn write_version_wins(remote: &FileMetadata, local: &FileMetadata) -> bool {
    let remote_wire = normalized_write_times(remote);
    let local_wire = normalized_write_times(local);
    // `write_times` only travels as a two-bit wire version, and upstream omits
    // it entirely for entries it did not version. A zero counter therefore
    // means "unknown", not "oldest", so the timestamps have to decide. When
    // both sides do carry a counter, equal wire versions are indistinguishable
    // on the wire and only a differing pair is a real ordering.
    if remote.write_times != local.write_times
        && remote.write_times != 0
        && local.write_times != 0
        && remote_wire != local_wire
        && remote.owner == local.owner
    {
        return remote.write_times > local.write_times;
    }
    (remote.time_seconds, remote.otime, &remote.owner)
        > (local.time_seconds, local.otime, &local.owner)
}

#[cfg_attr(not(test), allow(dead_code))]
fn file_reconciliation(remote: &FileMetadata, local: &LocalFile) -> FileReconciliation {
    file_reconciliation_with_policy(remote, local, InitialConflictPolicy::Conflict, false)
}

fn file_reconciliation_with_policy(
    remote: &FileMetadata,
    local: &LocalFile,
    initial_policy: InitialConflictPolicy,
    ignore_perms: bool,
) -> FileReconciliation {
    if remote.entry_type != local.metadata.entry_type {
        return FileReconciliation::Conflict;
    }
    if remote.state == EntryState::Deleted
        && local.metadata.state == EntryState::Deleted
        && remote.file_hash == local.metadata.file_hash
    {
        return FileReconciliation::Equal;
    }
    if local.metadata.state == EntryState::Deleted
        && remote.state == EntryState::Active
        && remote.file_hash == local.metadata.file_hash
    {
        if metadata_wins(remote, &local.metadata) {
            return FileReconciliation::RemoteWins;
        }
        return FileReconciliation::LocalWins;
    }
    if remote.state == EntryState::Deleted
        && local.metadata.state == EntryState::Active
        && remote.file_hash == local.metadata.file_hash
    {
        return if metadata_wins(remote, &local.metadata) {
            FileReconciliation::RemoteWins
        } else {
            FileReconciliation::LocalWins
        };
    }
    if remote.metadata_hash() == local.metadata.metadata_hash() {
        return FileReconciliation::Equal;
    }
    if remote.state == EntryState::Active
        && local.metadata.state == EntryState::Active
        && remote.owner == local.metadata.owner
        && remote.write_times != local.metadata.write_times
    {
        return if write_version_wins(remote, &local.metadata) {
            FileReconciliation::RemoteWins
        } else {
            FileReconciliation::LocalWins
        };
    }
    let current_fingerprint = local_fingerprint_opts(&local.metadata, ignore_perms);
    let Some(record) = local.baseline.as_ref() else {
        // First-time alignment without a shared SQLite baseline.
        if initial_policy == InitialConflictPolicy::Newer
            && remote.state == EntryState::Active
            && local.metadata.state == EntryState::Active
        {
            if remote.mtime_seconds > local.metadata.mtime_seconds {
                return FileReconciliation::RemoteWins;
            }
            if local.metadata.mtime_seconds > remote.mtime_seconds {
                return FileReconciliation::LocalWins;
            }
        }
        return FileReconciliation::Conflict;
    };
    let local_recreated = record.state == EntryState::Deleted.wire_value() as u8
        && local.metadata.state == EntryState::Active;
    let remote_recreated = record.state == EntryState::Deleted.wire_value() as u8
        && local.metadata.state == EntryState::Deleted
        && remote.state == EntryState::Active;
    if remote_recreated {
        return FileReconciliation::RemoteWins;
    }
    if local_recreated {
        return if metadata_wins(remote, &local.metadata) {
            FileReconciliation::RemoteWins
        } else if metadata_wins(&local.metadata, remote) {
            FileReconciliation::LocalWins
        } else {
            FileReconciliation::Conflict
        };
    }
    let current_fp_bytes = decode_fixed_32_opt(&current_fingerprint);
    let local_unchanged = record.sync_fingerprint == current_fp_bytes
        && record.sync_file_hash == local.metadata.file_hash
        && record.sync_metadata_hash == local.metadata.metadata_hash();
    let remote_unchanged = record.sync_file_hash == remote.file_hash
        && record.sync_metadata_hash == remote.metadata_hash();
    if local_unchanged {
        FileReconciliation::RemoteWins
    } else if remote_unchanged {
        FileReconciliation::LocalWins
    } else {
        FileReconciliation::Conflict
    }
}

fn remove_path(path: &Path) -> Result<()> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).with_context(|| format!("stat {}", path.display())),
    };
    if metadata.is_dir() {
        fs::remove_dir_all(path).with_context(|| format!("remove {}", path.display()))
    } else {
        fs::remove_file(path).with_context(|| format!("remove {}", path.display()))
    }
}

fn torrent_file_hash(torrent: &TorrentMetadata) -> Result<[u8; 20]> {
    torrent.file_hash()
}

fn safe_target(root: &Path, relative: &str) -> Result<PathBuf> {
    if relative.is_empty()
        || relative.starts_with('/')
        || relative
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == ".." || part == ".sync")
    {
        bail!("unsafe remote file path {relative}");
    }
    Ok(root.join(relative))
}

#[derive(Clone, Copy, Debug)]
enum ScanOutcome {
    Directory,
    CachedHit,
    Rehashed,
}

#[derive(Clone, Copy, Debug, Default)]
struct ScanSkipStats {
    symlinks: usize,
    special_files: usize,
    io_skipped: usize,
}

impl ScanSkipStats {
    fn total(&self) -> usize {
        self.symlinks + self.special_files + self.io_skipped
    }
}

fn collect_files(
    root: &Path,
    current: &Path,
    selection: &SyncSelection,
    output: &mut Vec<String>,
    stats: &mut ScanSkipStats,
) -> Result<()> {
    let entries = match fs::read_dir(current) {
        Ok(entries) => entries,
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
            ) =>
        {
            stats.io_skipped += 1;
            return Ok(());
        }
        Err(err) => return Err(err).with_context(|| format!("read {}", current.display())),
    };
    for item in entries {
        let item = match item {
            Ok(item) => item,
            Err(_) => {
                stats.io_skipped += 1;
                continue;
            }
        };
        let path = item.path();
        let Ok(rel_path) = path.strip_prefix(root) else {
            continue;
        };
        let relative = rel_path.to_string_lossy().replace('\\', "/");
        if crate::selective::is_builtin_ignored(&relative) {
            continue;
        }
        let ft = match item.file_type() {
            Ok(ft) => ft,
            Err(_) => {
                stats.io_skipped += 1;
                continue;
            }
        };
        if ft.is_symlink() {
            stats.symlinks += 1;
            continue;
        }
        if ft.is_dir() {
            if !selection.allows_traversal(&relative, true) {
                continue;
            }
            if selection.allows_path(&relative) {
                output.push(relative);
            }
            collect_files(root, &path, selection, output, stats)?;
        } else if ft.is_file() {
            if selection.allows_path(&relative) {
                output.push(relative);
            }
        } else {
            stats.special_files += 1;
        }
    }
    Ok(())
}

fn decode_owner(value: &str) -> [u8; 20] {
    hex::decode(value)
        .ok()
        .and_then(|value| value.try_into().ok())
        .unwrap_or([0_u8; 20])
}

fn decode_fixed_20_opt(value: &str) -> [u8; 20] {
    hex::decode(value)
        .ok()
        .and_then(|v| v.try_into().ok())
        .unwrap_or([0_u8; 20])
}

fn decode_fixed_32_opt(value: &str) -> [u8; 32] {
    hex::decode(value)
        .ok()
        .and_then(|v| v.try_into().ok())
        .unwrap_or([0_u8; 32])
}

fn compact_metadata_for_ram(metadata: &mut FileMetadata) {
    if metadata.encrypted_main.is_some() {
        metadata.cached_metadata_hash = Some(metadata.metadata_hash());
        metadata.has_encrypted_wire = true;
        metadata.encrypted_main = None;
        metadata.encrypted_path = None;
        metadata.encrypted_epart = None;
    }
}

fn state_record_metadata_compact(record: &StateRecord, path: &str) -> Result<FileMetadata> {
    let entry_type = match record.entry_type {
        1 => EntryType::RegularFile,
        2 => EntryType::Directory,
        value => bail!("unsupported stored entry type {value}"),
    };
    let state = match record.state {
        1 => EntryState::Active,
        2 => EntryState::Deleted,
        value => bail!("unsupported stored entry state {value}"),
    };
    let file_hash: [u8; 20] = hex::decode(&record.file_hash)
        .context("decode stored file hash")?
        .try_into()
        .map_err(|_| anyhow::anyhow!("stored file hash is not 20 bytes"))?;
    let cached_mh = hex::decode(&record.metadata_hash)
        .ok()
        .and_then(|v| v.try_into().ok());
    Ok(FileMetadata {
        relative_path: path.split('/').map(str::to_owned).collect(),
        entry_type,
        size: record.size,
        mode: record.perm,
        mtime_seconds: record.mtime,
        time_seconds: record.time,
        state,
        file_hash,
        piece_count: record.npieces,
        piece_hashes: Vec::new(),
        random_prefix: Vec::new(),
        owner: decode_owner(&record.owner),
        otime: record.otime,
        write_times: record.write_times,
        signature: hex::decode(&record.signature).unwrap_or_default(),
        encrypted_path: None,
        encrypted_epart: None,
        encrypted_main: None,
        cached_metadata_hash: cached_mh,
        has_encrypted_wire: record.has_wire_main || record.wire_main.is_some(),
    })
}

fn state_record_metadata_full(
    sync_state: &SyncStateStore,
    record: &StateRecord,
    path: &str,
) -> Result<FileMetadata> {
    let mut metadata = state_record_metadata_compact(record, path)?;
    if let Some(encoded) = sync_state.wire_main(path)? {
        let main = decode(&hex::decode(&encoded).context("decode stored encrypted main")?)
            .context("parse stored encrypted main")?;
        metadata
            .restore_encrypted_main(main)
            .context("restore stored encrypted main")?;
    }
    Ok(metadata)
}

/// The Ed25519 identity of a peer whose share key carries no seed.
///
/// Stored next to the sync state so the same `pk` is advertised on every run:
/// a rotating identity would invalidate the metadata this peer published
/// earlier. The file holds a raw 32-byte seed and is created on first use.
fn persistent_identity_key(root: &Path) -> SigningKey {
    let path = root.join(".sync").join("rustsync-identity.key");
    if let Ok(bytes) = fs::read(&path) {
        if let Ok(seed) = <[u8; 32]>::try_from(bytes.as_slice()) {
            return SigningKey::from_bytes(&seed);
        }
    }
    let mut seed = [0_u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut seed);
    let key = SigningKey::from_bytes(&seed);
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(&path, seed);
    key
}

fn unix_time() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn next_local_otime(previous_otime: i64) -> i64 {
    unix_time().max(previous_otime.saturating_add(1))
}

fn is_timeout(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause.downcast_ref::<std::io::Error>().is_some_and(|error| {
            error.kind() == std::io::ErrorKind::WouldBlock
                || error.kind() == std::io::ErrorKind::TimedOut
        })
    })
}

fn is_clean_tunnel_eof(error: &anyhow::Error) -> bool {
    error.downcast_ref::<std::io::Error>().is_some_and(|error| {
        error.kind() == std::io::ErrorKind::UnexpectedEof
            && error.to_string() == TUNNEL_EOF_AT_FRAME_BOUNDARY
    })
}

fn stable_peer_id(key: &ShareKey, device_name: &str) -> [u8; 20] {
    let mut hasher = Sha1::new();
    hasher.update(b"rustsync peer id\0");
    hasher.update(key.share_id());
    hasher.update(device_name.as_bytes());
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{parse_torrent_info, verify_file_signature, EntryState, TorrentMetadata};
    use tempfile::tempdir;

    fn test_sync(root: &Path) -> SyncNode {
        let key =
            ShareKey::parse(&format!("A{}", crate::secret::encode_base32(&[7_u8; 20]))).unwrap();
        SyncNode::new(root, key, "compat-test").unwrap()
    }

    #[test]
    fn read_only_share_key_constructs_a_non_signing_sync_node() {
        let root = tempdir().unwrap();
        let key = ShareKey::generate_read_write()
            .read_only_link_key()
            .unwrap();
        // The share key itself carries no Ed25519 seed, so it can never sign.
        assert!(key.ed25519_signing_key().is_err());
        let sync = SyncNode::new(root.path(), key, "read-only-test").unwrap();
        assert!(sync.read_only);
        // The node still advertises a real, non-zero `pk`: the official
        // read-only peer does the same, and a relayed entry is verified against
        // exactly that advertised key. Advertising the zero key instead made
        // every relay look like `bad signature` to the receiving peer.
        let advertised = sync
            .metadata_public_key
            .expect("read-only node advertises a pk");
        assert_ne!(advertised, [0_u8; 32]);
        assert_eq!(advertised, sync.identity.identity_key);
    }

    #[test]
    fn read_only_identity_is_stable_across_nodes() {
        // A rotating identity would invalidate metadata this peer published
        // earlier, so the same root must reuse the same `pk` across restarts.
        let root = tempdir().unwrap();
        let key = ShareKey::generate_read_write()
            .read_only_link_key()
            .unwrap();
        let first = SyncNode::new(root.path(), key.clone(), "stable-test").unwrap();
        let second = SyncNode::new(root.path(), key, "stable-test").unwrap();
        assert_eq!(
            first.metadata_public_key, second.metadata_public_key,
            "the read-only identity must persist across runs"
        );
    }

    #[test]
    fn incremental_checkpoint_resumes_without_rehashing_already_indexed_files() {
        let root = tempdir().unwrap();
        let old_mtime = filetime::FileTime::from_unix_time(1_700_000_000, 0);

        // Phase 1: create 20 files (including a >1 MiB file to exercise fadvise)
        // and persist via warm_scan / SQLite checkpoint.
        for i in 0..20usize {
            let p = root.path().join(format!("batch1_{i:02}.bin"));
            let body = if i == 0 {
                vec![0x5a_u8; 1_500_000]
            } else {
                vec![i as u8; 4096]
            };
            fs::write(&p, &body).unwrap();
            filetime::set_file_mtime(&p, old_mtime).unwrap();
        }
        let key = ShareKey::generate_read_write();
        let node1 = SyncNode::new(root.path(), key.clone(), "resume-test")
            .unwrap()
            .with_ignore_perms(true);
        let indexed1 = node1.warm_scan().unwrap();
        assert_eq!(indexed1, 20);
        drop(node1);

        // Verify SQLite DB persisted on disk and simulate hard kill + restart
        // with 10 newly added files, while making batch1_00.bin unreadable (0o000)
        // to mathematically prove resume NEVER opens or re-hashes already-indexed files!
        assert!(root.path().join(".sync/rustsync-state.db").exists());
        use std::os::unix::fs::PermissionsExt;
        let locked_file = root.path().join("batch1_00.bin");
        fs::set_permissions(&locked_file, fs::Permissions::from_mode(0o000)).unwrap();

        for i in 0..10usize {
            let p = root.path().join(format!("batch2_{i:02}.bin"));
            fs::write(&p, vec![(i + 100) as u8; 4096]).unwrap();
            filetime::set_file_mtime(&p, old_mtime).unwrap();
        }

        let node2 = SyncNode::new(root.path(), key, "resume-test")
            .unwrap()
            .with_ignore_perms(true);
        let mut state = SyncStateStore::load(root.path()).unwrap();
        let files = node2.scan_files(&mut state).unwrap();
        // Restore permissions before tempdir drops.
        let _ = fs::set_permissions(&locked_file, fs::Permissions::from_mode(0o644));

        assert_eq!(files.len(), 30);
        // batch1_00.bin is still present with its original 1.5 MB size & cached hash,
        // proving it took the O(1) SQLite fast-skip path without ever opening the file!
        let big = files
            .iter()
            .find(|f| f.metadata.wire_path_string() == "batch1_00.bin")
            .expect("batch1_00.bin must be retained via cached skip");
        assert_eq!(big.metadata.size, 1_500_000);
        assert!(big.metadata.piece_hashes.is_empty(), "piece_hashes must stay out of RAM");
        assert_eq!(
            state.piece_hashes("batch1_00.bin").unwrap().len(),
            1_500_000_usize.div_ceil(PIECE_LENGTH as usize)
        );
    }

    fn remote_metadata(relative: &str, content: &[u8]) -> (FileMetadata, TorrentMetadata) {
        let source = tempfile::NamedTempFile::new().unwrap();
        fs::write(source.path(), content).unwrap();
        let mut metadata = FileMetadata::from_path(source.path(), relative, [4_u8; 20]).unwrap();
        metadata.otime = 700;
        metadata.write_times = 3;
        metadata.sign(&SigningKey::from_bytes(&[9_u8; 32])).unwrap();
        let torrent = parse_torrent_info(&metadata.torrent_info()).unwrap();
        (metadata, torrent)
    }

    fn remote_directory_metadata(relative: &str) -> FileMetadata {
        let source = tempdir().unwrap();
        FileMetadata::from_directory(source.path(), relative, [4_u8; 20], 700).unwrap()
    }

    fn establish_base(
        sync: &SyncNode,
        state: &mut SyncStateStore,
        name: &str,
        content: &[u8],
    ) -> FileMetadata {
        fs::write(sync.root.join(name), content).unwrap();
        let metadata = sync
            .scan_files(state)
            .unwrap()
            .into_iter()
            .find(|file| file.metadata.wire_path_string() == name)
            .unwrap()
            .metadata;
        state.insert(&metadata, &local_fingerprint(&metadata));
        state.save().unwrap();
        metadata
    }

    fn local_file_from_bytes(
        root: &Path,
        name: &str,
        content: &[u8],
        baseline: Option<StateRecord>,
    ) -> LocalFile {
        let path = root.join(name);
        fs::write(&path, content).unwrap();
        let metadata = FileMetadata::from_path(&path, name, [3_u8; 20]).unwrap();
        LocalFile {
            metadata,
            baseline: baseline.as_ref().map(BaselineSummary::from_record),
            has_complete_data: true,
        }
    }

    fn local_file_from_metadata(metadata: FileMetadata, content: Vec<u8>) -> LocalFile {
        let has_complete_data = metadata.entry_type == EntryType::Directory
            || (metadata.state == EntryState::Active && metadata.size == content.len() as u64);
        LocalFile {
            metadata,
            baseline: None,
            has_complete_data,
        }
    }

    fn hash_from_hex(value: &str) -> [u8; 20] {
        hex::decode(value).unwrap().try_into().unwrap()
    }

    #[test]
    fn direct_request_accepts_signature_from_advertised_remote_metadata() {
        let root = tempdir().unwrap();
        let sync = test_sync(root.path());
        let mut local = local_file_from_bytes(root.path(), "conflict.bin", b"same", None).metadata;
        local.sign(&sync.signing_key).unwrap();

        let mut remote = local.clone();
        remote.otime += 1;
        remote.write_times += 1;
        remote.sign(&sync.signing_key).unwrap();
        assert_ne!(local.signature, remote.signature);

        let remote_files = HashMap::from([(remote.wire_path_string(), remote.clone())]);
        let info_hash = local.info_hash_for_wire(&sync.identity.share_id, false);

        assert!(sync
            .direct_request_signature_matches(
                &remote.signature,
                &info_hash,
                "conflict.bin",
                &local,
                &remote_files,
            )
            .unwrap());
        assert!(sync
            .direct_request_signature_matches(
                &local.signature,
                &info_hash,
                "conflict.bin",
                &local,
                &remote_files,
            )
            .unwrap());
        assert!(!sync
            .direct_request_signature_matches(
                &[0_u8; 64],
                &info_hash,
                "conflict.bin",
                &local,
                &remote_files,
            )
            .unwrap());
        assert!(!sync
            .direct_request_signature_matches(
                &remote.signature,
                &[0_u8; 20],
                "conflict.bin",
                &local,
                &remote_files,
            )
            .unwrap());
    }

    #[test]
    fn concatenated_direct_handshake_and_login_are_both_consumed() {
        let login = crate::protocol::encode_direct_torrent(&Value::dict([
            (b"f".to_vec(), Value::bytes("file")),
            (b"i".to_vec(), Value::bytes([1_u8; 20])),
            (b"sig".to_vec(), Value::bytes([2_u8; 64])),
        ]))
        .unwrap();
        let mut wire = DIRECT_TORRENT_MAGIC_V2.to_vec();
        wire.extend_from_slice(&login);
        let payloads = take_complete_wire_payloads(&mut wire).unwrap();
        assert!(wire.is_empty());
        assert_eq!(
            payloads,
            vec![
                WirePayload::DirectHandshake(DIRECT_TORRENT_MAGIC_V2.try_into().unwrap()),
                WirePayload::Direct(login),
            ]
        );
    }

    #[test]
    fn have_pieces_uses_per_file_status_and_tree_root() {
        let root = tempdir().unwrap();
        fs::write(root.path().join("present"), b"x").unwrap();
        let present =
            FileMetadata::from_path(&root.path().join("present"), "present", [3; 20]).unwrap();
        let missing =
            FileMetadata::from_path(&root.path().join("present"), "missing", [3; 20]).unwrap();
        let deleted = missing.tombstone(10);
        let directory =
            FileMetadata::from_directory(root.path(), "directory", [3; 20], 10).unwrap();
        let files = vec![
            local_file_from_metadata(directory, Vec::new()),
            local_file_from_metadata(present, b"x".to_vec()),
            local_file_from_metadata(missing, Vec::new()),
            local_file_from_metadata(deleted, Vec::new()),
        ];
        assert_eq!(have_pieces_bitlist(&files), vec![1, 1, 2, 2]);

        let root_hash = hash_from_hex("2ac82ab802e3c38591e965910354a54f1f2f1cca");
        assert_eq!(
            have_pieces_hash(root_hash, &[1, 2, 2]),
            hash_from_hex("99bceb78a48ea461656fb87756aeb1cf7be70111")
        );
    }

    #[test]
    fn have_pieces_includes_directories_and_empty_files() {
        let root = tempdir().unwrap();
        fs::create_dir(root.path().join("nested")).unwrap();
        fs::write(root.path().join("nested/empty.bin"), b"").unwrap();
        let directory =
            FileMetadata::from_directory(&root.path().join("nested"), "nested", [3; 20], 10)
                .unwrap();
        let empty = FileMetadata::from_path(
            &root.path().join("nested/empty.bin"),
            "nested/empty.bin",
            [3; 20],
        )
        .unwrap();
        let missing = FileMetadata::from_path(
            &root.path().join("nested/empty.bin"),
            "nested/missing.bin",
            [3; 20],
        )
        .unwrap();
        let deleted = missing.tombstone(20);
        let files = vec![
            local_file_from_metadata(directory, Vec::new()),
            local_file_from_metadata(empty, Vec::new()),
            local_file_from_metadata(missing, b"x".to_vec()),
            local_file_from_metadata(deleted, Vec::new()),
        ];
        assert_eq!(have_pieces_bitlist(&files), vec![1, 1, 2, 2]);
    }

    #[test]
    fn scan_files_orders_nodes_like_component_wise_tree_walk() {
        let root = tempdir().unwrap();
        fs::create_dir(root.path().join("a")).unwrap();
        fs::write(root.path().join("a/b"), b"nested").unwrap();
        fs::write(root.path().join("a.txt"), b"top").unwrap();

        let files = test_sync(root.path())
            .scan_files(&mut SyncStateStore::load(root.path()).unwrap())
            .unwrap();

        assert_eq!(
            files
                .iter()
                .map(|file| file.metadata.wire_path_string())
                .collect::<Vec<_>>(),
            vec!["a", "a/b", "a.txt"]
        );
    }

    #[test]
    fn selection_does_not_tombstone_unselected_tracked_paths() {
        let root = tempdir().unwrap();
        let included = root.path().join("included.txt");
        let ignored = root.path().join("ignored.txt");
        fs::write(&included, b"included").unwrap();
        fs::write(&ignored, b"ignored").unwrap();
        let selection = SyncSelection::new(Vec::<String>::new(), ["ignored.txt"]).unwrap();
        let sync = test_sync(root.path()).with_selection(selection);
        let mut state = SyncStateStore::load(root.path()).unwrap();
        for (path, absolute) in [
            ("included.txt", included.as_path()),
            ("ignored.txt", ignored.as_path()),
        ] {
            let mut metadata =
                FileMetadata::from_path(absolute, path, sync.identity.peer_id).unwrap();
            metadata.sign(&sync.signing_key).unwrap();
            let fingerprint = local_fingerprint(&metadata);
            state.insert_local(&metadata, &fingerprint);
        }
        state.save().unwrap();
        drop(state);
        fs::remove_file(included).unwrap();
        fs::remove_file(ignored).unwrap();

        let files = sync
            .scan_files(&mut SyncStateStore::load(root.path()).unwrap())
            .unwrap();
        let paths = files
            .iter()
            .map(|file| file.metadata.wire_path_string())
            .collect::<Vec<_>>();
        assert!(paths.contains(&"included.txt".to_owned()));
        assert!(!paths.contains(&"ignored.txt".to_owned()));
    }

    #[test]
    fn have_pieces_hash_matches_empty_and_single_file_vectors() {
        assert_eq!(
            have_pieces_hash([0; 20], &[]),
            hash_from_hex("da39a3ee5e6b4b0d3255bfef95601890afd80709")
        );
        let root_hash = hash_from_hex("83fc92028111bd27121027558ed5d1b79e06ab6c");
        assert_eq!(
            have_pieces_hash(root_hash, &[1]),
            hash_from_hex("b4123ce099bbefee3dd7317bb9233e1df02ed849")
        );
    }

    #[test]
    fn changed_local_paths_tracks_content_and_type_changes() {
        let (old_metadata, _) = remote_metadata("changed.bin", b"old");
        let (new_metadata, _) = remote_metadata("changed.bin", b"new");
        let directory_metadata = remote_directory_metadata("type-change");
        let (removed_metadata, _) = remote_metadata("removed.bin", b"removed");
        let previous = vec![
            local_file_from_metadata(old_metadata, b"old".to_vec()),
            local_file_from_metadata(removed_metadata, b"removed".to_vec()),
        ];
        let current = vec![
            local_file_from_metadata(new_metadata, b"new".to_vec()),
            local_file_from_metadata(directory_metadata, Vec::new()),
        ];

        assert_eq!(
            changed_local_paths(&previous, &current),
            BTreeSet::from([
                "changed.bin".to_owned(),
                "removed.bin".to_owned(),
                "type-change".to_owned(),
            ])
        );
    }

    #[test]
    fn get_have_pieces_uses_zero_previous_hash() {
        let message = get_have_pieces_message();
        assert_eq!(
            message.get(b"m").unwrap().as_bytes().unwrap(),
            b"get_have_pieces"
        );
        assert_eq!(
            message.get(b"prev_hash").unwrap().as_bytes().unwrap(),
            [0_u8; 20]
        );
    }

    #[test]
    fn changed_state_notify_reconciles_even_during_pending_requests() {
        let local_root = [1_u8; 20];
        let remote_root = [2_u8; 20];
        let unchanged = state_notify_message(local_root, &[], empty_hash());
        let changed = state_notify_message(remote_root, &[], empty_hash());
        let acl_changed = state_notify_message(local_root, &[], [3_u8; 20]);

        assert!(!state_notify_requires_reconcile(&unchanged, local_root, empty_hash()).unwrap());
        assert!(state_notify_requires_reconcile(&changed, local_root, empty_hash()).unwrap());
        assert!(state_notify_requires_reconcile(&acl_changed, local_root, empty_hash()).unwrap());
    }

    #[test]
    fn acl_state_hash_is_carried_by_sync_node() {
        let root = tempdir().unwrap();
        let mut acl = AclState::default();
        acl.insert(crate::acl::AclEntry::new(
            1, 10, 1, [1_u8; 20], 11, [2_u8; 20],
        ));
        let expected = acl.hash();
        let sync = test_sync(root.path()).with_acl_state(acl.clone());

        assert_eq!(sync.acl_state(), &acl);
        assert_eq!(sync.acl_hash, expected);
    }

    #[test]
    fn upstream_merge_messages_include_acl_and_merge_fields() {
        let message = root_message([4_u8; 20], Some(99), [5_u8; 20], 123);
        assert_eq!(message.get(b"m").unwrap().as_bytes().unwrap(), b"root");
        assert_eq!(
            message.get(b"acl_hash").unwrap().as_bytes().unwrap(),
            [5_u8; 20]
        );
        assert_eq!(message.get(b"active_size").unwrap().as_int().unwrap(), 123);
        assert_eq!(
            message
                .get(b"exclusive_merge_connection")
                .unwrap()
                .as_int()
                .unwrap(),
            0
        );

        let notify = state_notify_message([4_u8; 20], &[], [5_u8; 20]);
        assert_eq!(
            notify.get(b"acl_hash").unwrap().as_bytes().unwrap(),
            [5_u8; 20]
        );
        assert_eq!(notify.get(b"active_size").unwrap().as_int().unwrap(), 0);
    }

    fn baseline_record(metadata: &FileMetadata) -> BaselineSummary {
        let rec = StateRecord {
            entry_type: metadata.entry_type.wire_value() as u8,
            state: metadata.state.wire_value() as u8,
            metadata_hash: hex::encode(metadata.metadata_hash()),
            owner: hex::encode(metadata.owner),
            otime: metadata.otime,
            write_times: metadata.write_times,
            perm: metadata.mode,
            size: metadata.size,
            npieces: metadata.piece_count,
            mtime: metadata.mtime_seconds,
            time: metadata.time_seconds,
            file_hash: hex::encode(metadata.file_hash),
            signature: hex::encode(&metadata.signature),
            local_fingerprint: local_fingerprint(metadata),
            sync_file_hash: hex::encode(metadata.file_hash),
            sync_fingerprint: local_fingerprint(metadata),
            sync_metadata_hash: hex::encode(metadata.metadata_hash()),
            wire_main: metadata
                .encrypted_main
                .as_ref()
                .map(|main| hex::encode(encode(main))),
            has_wire_main: metadata.encrypted_main.is_some() || metadata.has_encrypted_wire,
            inode: 0,
            mtime_ns: 0,
            ctime_ns: 0,
            change_cookie: 0,
            bversion_hi: 0,
            bversion_lo: 0,
            updated_at: 0,
        };
        BaselineSummary::from_record(&rec)
    }

    #[test]
    fn read_only_node_relays_the_writers_signed_entry() {
        // A read-only `E` folder holds no Ed25519 seed, so it cannot sign the
        // entries it relays. Verified against official client 3.1.2: it answers
        // an encrypted-only `F` peer with the *writer's* signed entry forwarded
        // verbatim. This test pins that behaviour at the unit level.
        let root = tempdir().unwrap();
        let writer_key = ShareKey::generate_encrypt_capable_read_write();
        let writer_signing = writer_key.ed25519_signing_key().unwrap();
        let writer_public = writer_key.ed25519_public_key().unwrap();
        let content = b"relay-payload".repeat(40);
        fs::write(root.path().join("relay.bin"), &content).unwrap();

        let mut metadata =
            FileMetadata::from_path(&root.path().join("relay.bin"), "relay.bin", [0x21; 20])
                .unwrap();
        metadata
            .prepare_encrypted_with_content(&writer_key, &content)
            .unwrap();
        metadata.sign(&writer_signing).unwrap();
        let writer_signature = metadata.signature.clone();
        let writer_main = metadata.main();
        assert!(metadata.encrypted_main.is_some());
        assert!(!writer_signature.is_empty());

        let mut state = SyncStateStore::load(root.path()).unwrap();
        state.insert_local(&metadata, &local_fingerprint(&metadata));
        state.save().unwrap();
        // The store holds an exclusive lock while open, so it must be released
        // before the node reopens the same state file.
        drop(state);

        let read_only = SyncNode::new(
            root.path(),
            writer_key.read_only_link_key().unwrap(),
            "relay-test",
        )
        .unwrap();
        assert!(read_only.read_only);

        // A rescan must keep the writer's canonical form and signature instead
        // of re-signing the entry under this node's own identity.
        let mut state = SyncStateStore::load(root.path()).unwrap();
        let files = read_only.scan_files(&mut state).unwrap();
        let scanned = files
            .iter()
            .find(|file| file.metadata.wire_path_string() == "relay.bin")
            .expect("relay file is scanned");
        assert_eq!(scanned.metadata.signature, writer_signature);
        assert_eq!(scanned.metadata.encrypted_main.as_ref(), Some(&writer_main));
        verify_file_signature(
            &writer_public,
            &scanned.metadata.main(),
            &scanned.metadata.signature,
        )
        .unwrap();

        // The relayed entry handed to the peer carries the same signature and
        // still verifies against the writer's public key.
        let relayed = relay_files(root.path(), &state);
        let entry = relayed
            .iter()
            .find(|file| file.metadata.wire_path_string() == "relay.bin")
            .expect("relay entry is rebuilt from stored state");
        assert_eq!(entry.metadata.signature, writer_signature);
        assert_eq!(entry.metadata.encrypted_main.as_ref(), Some(&writer_main));
        verify_file_signature(
            &writer_public,
            &entry.metadata.main(),
            &entry.metadata.signature,
        )
        .unwrap();
    }

    #[test]
    fn read_only_node_without_a_stored_writer_form_signs_itself() {
        // Without a stored canonical form there is nothing to relay, so the
        // node signs the entry under its own persistent identity rather than
        // publishing an unsigned object.
        let root = tempdir().unwrap();
        let writer_key = ShareKey::generate_encrypt_capable_read_write();
        let content = b"fresh-read-only-content";
        fs::write(root.path().join("fresh.bin"), content).unwrap();

        let read_only = SyncNode::new(
            root.path(),
            writer_key.read_only_link_key().unwrap(),
            "relay-fresh",
        )
        .unwrap();
        let mut state = SyncStateStore::load(root.path()).unwrap();
        let files = read_only.scan_files(&mut state).unwrap();
        let scanned = files
            .iter()
            .find(|file| file.metadata.wire_path_string() == "fresh.bin")
            .expect("fresh file is scanned");
        assert!(!scanned.metadata.signature.is_empty());
        assert!(scanned.metadata.encrypted_main.is_some());
        verify_file_signature(
            &read_only.identity.identity_key,
            &scanned.metadata.main(),
            &scanned.metadata.signature,
        )
        .unwrap();
    }

    #[test]
    fn local_create_update_delete_and_recreation_are_tracked() {
        let root = tempdir().unwrap();
        let sync = test_sync(root.path());
        let mut state = SyncStateStore::load(root.path()).unwrap();
        assert!(sync.scan_files(&mut state).unwrap().is_empty());

        fs::write(root.path().join("file.txt"), b"created").unwrap();
        let created = sync
            .scan_files(&mut state)
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        assert_eq!(created.metadata.state, EntryState::Active);
        assert_eq!(created.metadata.wire_path_string(), "file.txt");
        let base = created.metadata.clone();
        state.insert(&base, &local_fingerprint(&base));
        state.save().unwrap();

        fs::write(root.path().join("file.txt"), b"updated").unwrap();
        let updated = sync
            .scan_files(&mut state)
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        assert_ne!(updated.metadata.file_hash, base.file_hash);
        assert_eq!(
            file_reconciliation(&base, &updated),
            FileReconciliation::LocalWins
        );

        fs::remove_file(root.path().join("file.txt")).unwrap();
        let deleted = sync
            .scan_files(&mut state)
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        assert_eq!(deleted.metadata.state, EntryState::Deleted);
        assert_eq!(
            deleted.metadata.write_times,
            updated.metadata.write_times + 1
        );
        assert_eq!(
            file_reconciliation(&updated.metadata, &deleted),
            FileReconciliation::LocalWins
        );
        let retained = sync.scan_files(&mut state).unwrap();
        assert_eq!(retained.len(), 1);
        assert_eq!(retained[0].metadata.state, EntryState::Deleted);

        fs::write(root.path().join("file.txt"), b"recreated").unwrap();
        let recreated = sync
            .scan_files(&mut state)
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        assert_eq!(recreated.metadata.state, EntryState::Active);
        assert_eq!(
            recreated.metadata.write_times,
            deleted.metadata.write_times + 1
        );
        assert_ne!(recreated.metadata.file_hash, deleted.metadata.file_hash);
        assert_eq!(
            file_reconciliation(&base, &recreated),
            FileReconciliation::LocalWins
        );
    }

    #[test]
    fn local_metadata_updates_keep_otime_monotonic_after_future_mtime() {
        let root = tempdir().unwrap();
        let sync = test_sync(root.path());
        let mut state = SyncStateStore::load(root.path()).unwrap();
        let target = root.path().join("metadata.txt");
        let future_mtime = 2_000_000_000_i64;
        fs::write(&target, b"first").unwrap();
        filetime::set_file_mtime(&target, filetime::FileTime::from_unix_time(future_mtime, 0))
            .unwrap();

        let first = sync
            .scan_files(&mut state)
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        assert_eq!(first.metadata.mtime_seconds, future_mtime);

        fs::write(&target, b"second").unwrap();
        filetime::set_file_mtime(
            &target,
            filetime::FileTime::from_unix_time(future_mtime - 100, 0),
        )
        .unwrap();
        let second = sync
            .scan_files(&mut state)
            .unwrap()
            .into_iter()
            .next()
            .unwrap();

        assert!(second.metadata.otime > first.metadata.otime);
        assert!(metadata_wins(&second.metadata, &first.metadata));
        assert_eq!(
            file_reconciliation(&first.metadata, &second),
            FileReconciliation::LocalWins
        );
    }

    #[test]
    fn same_content_metadata_update_is_applied_without_replacing_content() {
        let root = tempdir().unwrap();
        let sync = test_sync(root.path());
        let mut state = SyncStateStore::load(root.path()).unwrap();
        let base = establish_base(&sync, &mut state, "metadata.txt", b"unchanged");
        let local = sync
            .scan_files(&mut state)
            .unwrap()
            .into_iter()
            .find(|file| file.metadata.wire_path_string() == "metadata.txt")
            .unwrap();
        let mut remote = base;
        remote.mode = 0o640;
        remote.mtime_seconds = 1_900_000_000;
        remote.time_seconds = 1_900_000_001;
        remote.write_times += 1;
        remote.sign(&SigningKey::from_bytes(&[9_u8; 32])).unwrap();

        assert_eq!(remote.file_hash, local.metadata.file_hash);
        assert_ne!(remote.metadata_hash(), local.metadata.metadata_hash());
        sync.adopt_remote_metadata(&remote, &local, &mut state)
            .unwrap();

        let target = root.path().join("metadata.txt");
        assert_eq!(fs::read(&target).unwrap(), b"unchanged");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o7777,
            remote.mode
        );
        assert_eq!(
            filetime::FileTime::from_last_modification_time(&fs::metadata(&target).unwrap())
                .unix_seconds(),
            remote.mtime_seconds
        );
        let record = state.get("metadata.txt").unwrap();
        assert_eq!(
            record.sync_metadata_hash,
            hex::encode(remote.metadata_hash())
        );
        assert_eq!(record.sync_file_hash, hex::encode(remote.file_hash));
    }

    #[test]
    fn same_content_directory_metadata_update_is_applied_without_replacing_children() {
        let root = tempdir().unwrap();
        let sync = test_sync(root.path());
        let mut state = SyncStateStore::load(root.path()).unwrap();
        let directory = root.path().join("metadata-dir");
        fs::create_dir(&directory).unwrap();
        fs::write(directory.join("child.txt"), b"unchanged-child").unwrap();
        let local = sync
            .scan_files(&mut state)
            .unwrap()
            .into_iter()
            .find(|file| file.metadata.wire_path_string() == "metadata-dir")
            .unwrap();
        let mut remote = local.metadata.clone();
        remote.mode = 0o700;
        remote.mtime_seconds = 1_900_000_010;
        remote.time_seconds = 1_900_000_011;
        remote.write_times += 1;
        remote.sign(&SigningKey::from_bytes(&[9_u8; 32])).unwrap();

        assert_eq!(remote.file_hash, local.metadata.file_hash);
        assert_ne!(remote.metadata_hash(), local.metadata.metadata_hash());
        sync.adopt_remote_metadata(&remote, &local, &mut state)
            .unwrap();

        assert_eq!(
            fs::read(directory.join("child.txt")).unwrap(),
            b"unchanged-child"
        );
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&directory).unwrap().permissions().mode() & 0o7777,
            remote.mode
        );
        assert_eq!(
            filetime::FileTime::from_last_modification_time(&fs::metadata(&directory).unwrap())
                .unix_seconds(),
            remote.mtime_seconds
        );
    }

    #[test]
    fn synchronized_deletion_allows_remote_recreation_from_tombstone() {
        let root = tempdir().unwrap();
        let sync = test_sync(root.path());
        let mut state = SyncStateStore::load(root.path()).unwrap();
        let base = establish_base(&sync, &mut state, "file.txt", b"base");
        let deleted = base.tombstone(1234);
        fs::remove_file(root.path().join("file.txt")).unwrap();
        state.insert(&deleted, &local_fingerprint(&deleted));
        state.save().unwrap();

        let local = sync
            .scan_files(&mut state)
            .unwrap()
            .into_iter()
            .find(|file| file.metadata.wire_path_string() == "file.txt")
            .unwrap();
        assert_eq!(local.metadata.state, EntryState::Deleted);
        assert_eq!(
            file_reconciliation(&base, &local),
            FileReconciliation::LocalWins
        );

        let recreated = FileMetadata {
            state: EntryState::Active,
            file_hash: [7_u8; 20],
            owner: [0_u8; 20],
            write_times: deleted.write_times,
            ..base
        };
        assert_eq!(
            file_reconciliation(&recreated, &local),
            FileReconciliation::RemoteWins
        );
    }

    #[test]
    fn remote_create_update_delete_apply_to_local_tree() {
        let root = tempdir().unwrap();
        let sync = test_sync(root.path());
        let mut state = SyncStateStore::load(root.path()).unwrap();
        sync.scan_files(&mut state).unwrap();

        let (created, created_torrent) = remote_metadata("remote.txt", b"remote-created");
        sync.apply_remote_to(
            &created,
            &created_torrent,
            b"remote-created",
            None,
            false,
            &mut state,
        )
        .unwrap();
        assert_eq!(
            fs::read(root.path().join("remote.txt")).unwrap(),
            b"remote-created"
        );

        let (updated, updated_torrent) = remote_metadata("remote.txt", b"remote-updated");
        sync.apply_remote_to(
            &updated,
            &updated_torrent,
            b"remote-updated",
            None,
            false,
            &mut state,
        )
        .unwrap();
        assert_eq!(
            fs::read(root.path().join("remote.txt")).unwrap(),
            b"remote-updated"
        );
        assert!(!root.path().join("remote.txt.Conflict").exists());

        let deleted = updated.tombstone(1234);
        let local = sync
            .scan_files(&mut state)
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        sync.apply_remote_deletion(&deleted, Some(&local), &mut state)
            .unwrap();
        assert!(!root.path().join("remote.txt").exists());
        assert_eq!(
            state.get("remote.txt").unwrap().state,
            EntryState::Deleted.wire_value() as u8
        );

        let local_tombstone = sync
            .scan_files(&mut state)
            .unwrap()
            .into_iter()
            .find(|file| file.metadata.wire_path_string() == "remote.txt")
            .unwrap();
        assert_eq!(local_tombstone.metadata.state, EntryState::Deleted);
        let (recreated, recreated_torrent) = remote_metadata("remote.txt", b"remote-recreated");
        assert_eq!(
            file_reconciliation(&recreated, &local_tombstone),
            FileReconciliation::RemoteWins
        );
        sync.apply_remote_to(
            &recreated,
            &recreated_torrent,
            b"remote-recreated",
            None,
            false,
            &mut state,
        )
        .unwrap();
        assert_eq!(
            fs::read(root.path().join("remote.txt")).unwrap(),
            b"remote-recreated"
        );
        assert!(!root.path().join("remote.txt.Conflict").exists());
    }

    #[test]
    fn remote_delete_conflicts_with_local_edit_and_archives_data() {
        let root = tempdir().unwrap();
        let sync = test_sync(root.path());
        let mut state = SyncStateStore::load(root.path()).unwrap();
        let base = establish_base(&sync, &mut state, "file.txt", b"base");
        fs::write(root.path().join("file.txt"), b"local-edit").unwrap();
        let local = sync
            .scan_files(&mut state)
            .unwrap()
            .into_iter()
            .find(|file| file.metadata.wire_path_string() == "file.txt")
            .unwrap();
        let deleted = base.tombstone(1234);
        sync.apply_remote_deletion(&deleted, Some(&local), &mut state)
            .unwrap();
        assert!(!root.path().join("file.txt").exists());
        assert_eq!(
            state.get("file.txt").unwrap().state,
            EntryState::Deleted.wire_value() as u8
        );
        let archived = fs::read_dir(root.path().join(".sync").join("Archive"))
            .unwrap()
            .filter_map(|entry| entry.ok())
            .any(|entry| fs::read(entry.path()).unwrap() == b"local-edit");
        assert!(archived);
    }

    #[test]
    fn remote_delete_missing_target_is_idempotent() {
        let root = tempdir().unwrap();
        let sync = test_sync(root.path());
        let mut state = SyncStateStore::load(root.path()).unwrap();
        let base = establish_base(&sync, &mut state, "gone.txt", b"base");
        fs::remove_file(root.path().join("gone.txt")).unwrap();
        let deleted = base.tombstone(1234);
        sync.apply_remote_deletion(&deleted, None, &mut state)
            .unwrap();
        assert_eq!(
            state.get("gone.txt").unwrap().state,
            EntryState::Deleted.wire_value() as u8
        );
    }

    #[test]
    fn adopting_equal_tombstone_with_missing_target_is_idempotent() {
        let root = tempdir().unwrap();
        let sync = test_sync(root.path());
        let mut state = SyncStateStore::load(root.path()).unwrap();
        let source = root.path().join("gone.txt");
        fs::write(&source, b"gone").unwrap();
        let active = FileMetadata::from_path(&source, "gone.txt", [3_u8; 20]).unwrap();
        fs::remove_file(source).unwrap();
        let tombstone = active.tombstone(1234);
        let local = local_file_from_metadata(tombstone.clone(), Vec::new());
        sync.adopt_remote_metadata(&tombstone, &local, &mut state)
            .unwrap();
        assert_eq!(
            state.get("gone.txt").unwrap().state,
            EntryState::Deleted.wire_value() as u8
        );
    }

    #[test]
    fn simultaneous_deletions_do_not_resurrect_stale_active_metadata() {
        let root = tempdir().unwrap();
        let path = root.path().join("gone.txt");
        fs::write(&path, b"base").unwrap();
        let active = FileMetadata::from_path(&path, "gone.txt", [3_u8; 20]).unwrap();
        let mut local_tombstone = active.tombstone(2000);
        local_tombstone
            .sign(&SigningKey::from_bytes(&[4_u8; 32]))
            .unwrap();
        let local = LocalFile {
            metadata: local_tombstone.clone(),
            baseline: Some(baseline_record(&active)),
            has_complete_data: false,
        };
        let mut stale_remote = active.clone();
        stale_remote.time_seconds = 1000;
        assert_eq!(
            file_reconciliation(&stale_remote, &local),
            FileReconciliation::LocalWins
        );

        let mut remote_tombstone = active.tombstone(1500);
        remote_tombstone.time_seconds = 1500;
        assert_eq!(
            file_reconciliation(&remote_tombstone, &local),
            FileReconciliation::Equal
        );

        let mut recreated = stale_remote;
        recreated.write_times = local_tombstone.write_times + 1;
        assert_eq!(
            file_reconciliation(&recreated, &local),
            FileReconciliation::RemoteWins
        );
    }

    #[test]
    fn wire_version_wrap_uses_time_to_accept_remote_tombstone() {
        let root = tempdir().unwrap();
        let path = root.path().join("wrapped.txt");
        fs::write(&path, b"base").unwrap();
        let active = FileMetadata::from_path(&path, "wrapped.txt", [3_u8; 20]).unwrap();
        let mut local_metadata = active.clone();
        local_metadata.write_times = 4;
        local_metadata.time_seconds = 1_000;
        let local = LocalFile {
            metadata: local_metadata,
            baseline: Some(baseline_record(&active)),
            has_complete_data: true,
        };
        let mut remote = active.tombstone(2_000);
        remote.write_times = 4;

        assert_eq!(
            normalized_write_times(&remote),
            normalized_write_times(&local.metadata)
        );
        assert_eq!(
            file_reconciliation(&remote, &local),
            FileReconciliation::RemoteWins
        );
    }

    #[test]
    fn omitted_upstream_write_times_use_time_to_accept_remote_tombstone() {
        let root = tempdir().unwrap();
        let path = root.path().join("upstream-delete.txt");
        fs::write(&path, b"base").unwrap();
        let active = FileMetadata::from_path(&path, "upstream-delete.txt", [3_u8; 20]).unwrap();
        let local_metadata = FileMetadata {
            write_times: 3,
            time_seconds: 1_000,
            ..active.clone()
        };
        let local = LocalFile {
            metadata: local_metadata,
            baseline: Some(baseline_record(&active)),
            has_complete_data: true,
        };
        let mut remote = active.tombstone(2_000);
        remote.write_times = 0;

        assert_eq!(normalized_write_times(&remote), 0);
        assert_eq!(
            file_reconciliation(&remote, &local),
            FileReconciliation::RemoteWins
        );
    }

    #[test]
    fn write_times_from_other_owner_do_not_block_remote_tombstone() {
        let root = tempdir().unwrap();
        let path = root.path().join("other-owner-delete.txt");
        fs::write(&path, b"base").unwrap();
        let active = FileMetadata::from_path(&path, "other-owner-delete.txt", [3_u8; 20]).unwrap();
        let local_metadata = FileMetadata {
            write_times: 3,
            time_seconds: 1_000,
            ..active.clone()
        };
        let local = LocalFile {
            metadata: local_metadata,
            baseline: Some(baseline_record(&active)),
            has_complete_data: true,
        };
        let mut remote = active.tombstone(2_000);
        remote.owner = [9_u8; 20];
        remote.write_times = 2;

        assert_ne!(remote.owner, local.metadata.owner);
        assert_eq!(
            file_reconciliation(&remote, &local),
            FileReconciliation::RemoteWins
        );
    }

    #[test]
    fn remote_update_conflicts_with_local_edit_and_keeps_both_values() {
        let root = tempdir().unwrap();
        let sync = test_sync(root.path());
        let mut state = SyncStateStore::load(root.path()).unwrap();
        establish_base(&sync, &mut state, "file.txt", b"base");
        fs::write(root.path().join("file.txt"), b"local-edit").unwrap();
        sync.scan_files(&mut state).unwrap();
        let (remote, torrent) = remote_metadata("file.txt", b"remote-edit");
        sync.apply_remote_to(&remote, &torrent, b"remote-edit", None, true, &mut state)
            .unwrap();
        assert_eq!(
            fs::read(root.path().join("file.txt")).unwrap(),
            b"remote-edit"
        );
        assert_eq!(
            fs::read(root.path().join("file.txt.Conflict")).unwrap(),
            b"local-edit"
        );
    }

    #[test]
    fn remote_update_replaces_unchanged_local_without_false_conflict() {
        let root = tempdir().unwrap();
        let sync = test_sync(root.path());
        let mut state = SyncStateStore::load(root.path()).unwrap();
        establish_base(&sync, &mut state, "file.txt", b"base");
        sync.scan_files(&mut state).unwrap();
        let (remote, torrent) = remote_metadata("file.txt", b"remote-edit");
        sync.apply_remote_to(&remote, &torrent, b"remote-edit", None, false, &mut state)
            .unwrap();
        assert_eq!(
            fs::read(root.path().join("file.txt")).unwrap(),
            b"remote-edit"
        );
        assert!(!root.path().join("file.txt.Conflict").exists());
    }

    #[test]
    fn directory_and_file_type_changes_preserve_the_other_value() {
        let root = tempdir().unwrap();
        let sync = test_sync(root.path());
        let mut state = SyncStateStore::load(root.path()).unwrap();
        establish_base(&sync, &mut state, "entry", b"local-file");
        let local = sync
            .scan_files(&mut state)
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        let directory = remote_directory_metadata("entry");
        assert_eq!(
            file_reconciliation(&directory, &local),
            FileReconciliation::Conflict
        );
        sync.apply_remote_directory(&directory, Some(&local), &mut state)
            .unwrap();
        assert!(root.path().join("entry").is_dir());
        assert_eq!(
            fs::read(root.path().join("entry.Conflict")).unwrap(),
            b"local-file"
        );

        let root = tempdir().unwrap();
        let sync = test_sync(root.path());
        let mut state = SyncStateStore::load(root.path()).unwrap();
        fs::create_dir(root.path().join("entry")).unwrap();
        fs::write(root.path().join("entry").join("nested"), b"nested").unwrap();
        let local = sync
            .scan_files(&mut state)
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        let (remote, torrent) = remote_metadata("entry", b"remote-file");
        assert_eq!(
            file_reconciliation(&remote, &local),
            FileReconciliation::Conflict
        );
        sync.apply_remote_to(&remote, &torrent, b"remote-file", None, true, &mut state)
            .unwrap();
        assert_eq!(fs::read(root.path().join("entry")).unwrap(), b"remote-file");
        assert_eq!(
            fs::read(root.path().join("entry.Conflict").join("nested")).unwrap(),
            b"nested"
        );
    }

    #[test]
    fn node_paths_are_discovered_from_top_level_children() {
        let root = Value::dict([
            (
                b"children".to_vec(),
                Value::dict([
                    (b"alpha".to_vec(), Value::bytes([1_u8; 20])),
                    (b"beta".to_vec(), Value::bytes([2_u8; 20])),
                ]),
            ),
            (b"file".to_vec(), Value::bytes([0_u8; 20])),
            (b"offset".to_vec(), Value::Int(0)),
        ]);
        let message = Value::dict([
            (b"m".to_vec(), Value::bytes(b"nodes")),
            (b"nodes".to_vec(), Value::dict([(b"/".to_vec(), root)])),
        ]);
        assert_eq!(
            node_top_level_paths(&message).unwrap(),
            ["alpha".to_owned(), "beta".to_owned()]
                .into_iter()
                .collect()
        );
    }

    #[test]
    fn file_requests_match_exact_and_descendant_paths() {
        assert!(path_matches_request("origin/file.bin", "origin"));
        assert!(path_matches_request("origin/file.bin", "origin/file.bin"));
        assert!(!path_matches_request("origin-other/file.bin", "origin"));
        assert!(path_matches_request("any/file.bin", ""));
    }

    #[test]
    fn reconciliation_tracks_remote_local_and_concurrent_changes() {
        let root = tempdir().unwrap();
        let unchanged = local_file_from_bytes(root.path(), "file", b"base", None);
        let baseline = baseline_record(&unchanged.metadata);

        let remote = FileMetadata {
            file_hash: [9_u8; 20],
            ..unchanged.metadata.clone()
        };
        let remote_wins = LocalFile {
            baseline: Some(baseline.clone()),
            ..local_file_from_bytes(root.path(), "file", b"base", None)
        };
        assert_eq!(
            file_reconciliation(&remote, &remote_wins),
            FileReconciliation::RemoteWins
        );

        let local_wins = LocalFile {
            metadata: FileMetadata {
                file_hash: [8_u8; 20],
                ..unchanged.metadata.clone()
            },
            baseline: Some(baseline.clone()),
            has_complete_data: true,
        };
        assert_eq!(
            file_reconciliation(&unchanged.metadata, &local_wins),
            FileReconciliation::LocalWins
        );

        let conflict = LocalFile {
            metadata: FileMetadata {
                file_hash: [8_u8; 20],
                ..unchanged.metadata.clone()
            },
            baseline: Some(baseline),
            has_complete_data: true,
        };
        assert_eq!(
            file_reconciliation(&remote, &conflict),
            FileReconciliation::Conflict
        );
    }

    #[test]
    fn wire_frames_reassemble_across_tunnel_payloads() {
        let mut peer_frame = Vec::new();
        peer_frame.extend_from_slice(&[0, 0, 0, 6]);
        peer_frame.extend_from_slice(b"abcdef");
        assert_eq!(wire_frame_length(&peer_frame[..3]), None);
        assert_eq!(wire_frame_length(&peer_frame), Some(peer_frame.len()));

        let value = Value::dict([(b"m".to_vec(), Value::bytes(b"id"))]);
        let body = encode(&value);
        let mut direct = DIRECT_TORRENT_MAGIC_V2.to_vec();
        direct.extend_from_slice(&(body.len() as u32).to_be_bytes());
        direct.extend_from_slice(&body);
        assert_eq!(wire_frame_length(&direct[..23]), None);
        assert_eq!(wire_frame_length(&direct), Some(direct.len()));
    }

    #[test]
    fn tunnel_close_drops_late_inbound_and_outbound_frames() {
        let mut output = Vec::new();
        {
            let mut stream = std::io::Cursor::new(&mut output);
            let mut mux = TunnelMux::new(&mut stream);
            mux.known.insert(77);
            mux.send_close(77).unwrap();
            mux.send_data(77, b"late").unwrap();
        }
        assert_eq!(
            output,
            write_tunnel_frame_bytes(77, TUNNEL_PACKET_CLOSE, &[], false)
        );

        let mut input = write_tunnel_frame_bytes(88, TUNNEL_PACKET_DATA, b"stale", false);
        input.extend(write_tunnel_frame_bytes(
            99,
            TUNNEL_PACKET_DATA,
            b"current",
            false,
        ));
        let mut stream = std::io::Cursor::new(input);
        let mut mux = TunnelMux::new(&mut stream);
        mux.known.insert(99);
        let TunnelEvent::Data(packet) = mux.next_event().unwrap() else {
            panic!("expected current tunnel data");
        };
        assert_eq!(packet.connection_id, 99);
        assert_eq!(packet.payload, b"current");
    }

    fn write_tunnel_frame_bytes(
        connection_id: u32,
        packet_type: u8,
        payload: &[u8],
        compressed: bool,
    ) -> Vec<u8> {
        let mut frame = Vec::new();
        write_tunnel_frame(&mut frame, connection_id, packet_type, payload, compressed).unwrap();
        frame
    }

    #[test]
    fn conflict_siblings_use_incrementing_upstream_names() {
        let root = tempdir().unwrap();
        let key =
            ShareKey::parse(&format!("A{}", crate::secret::encode_base32(&[7_u8; 20]))).unwrap();
        let sync = SyncNode::new(root.path(), key, "conflict-test").unwrap();
        let mut state = SyncStateStore::load(root.path()).unwrap();

        fs::write(root.path().join("file.txt"), b"first").unwrap();
        sync.preserve_conflict_sibling(&root.path().join("file.txt"), &mut state)
            .unwrap();
        assert_eq!(
            fs::read(root.path().join("file.txt.Conflict")).unwrap(),
            b"first"
        );

        fs::write(root.path().join("file.txt"), b"second").unwrap();
        sync.preserve_conflict_sibling(&root.path().join("file.txt"), &mut state)
            .unwrap();
        assert_eq!(
            fs::read(root.path().join("file.txt.Conflict2")).unwrap(),
            b"second"
        );
    }
}
