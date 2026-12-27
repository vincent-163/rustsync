use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use rustsync::apply::{apply_manifest_with_policy, ApplyPolicy, ConflictPolicy};
use rustsync::client::RemoteClient;
use rustsync::discovery::LanPing;
use rustsync::encrypted::{decrypt_tree, encrypt_tree};
use rustsync::operations::{
    ApplyRequest, DecryptTreeRequest, EncodePingRequest, EncryptTreeRequest, GenerateKeyRequest,
    InspectKeyRequest, PullRequest, ScanRequest, TrackerAnnounceRequest,
};
use rustsync::peer::{pull, random_peer_id, serve_once};
use rustsync::permissions::PermissionPolicy;
use rustsync::scan::{manifest_path, scan_root_with_selection};
use rustsync::secret::ShareKey;
use rustsync::selective::SyncSelection;
use rustsync::server::{ServerOptions, WebServer};
use rustsync::snapshot_fs::SnapshotFsBackendChoice;
use rustsync::snapshot_manifest::{SeedVerifyMode, DEFAULT_SNAPSHOT_PIECE_SIZE};
use rustsync::snapshot_node::{
    PublisherConfig, SnapshotPublisher, SnapshotSubscriber, SubscriberConfig,
    DEFAULT_PUBLISHER_IO_CONCURRENCY, DEFAULT_SUBSCRIBER_IO_CONCURRENCY,
};
use rustsync::snapshot_policy::{
    parse_duration_secs, SnapshotPickPolicy, SnapshotScheduleConfig, DEFAULT_EXP_FACTOR,
    DEFAULT_GC_GRACE_SECS, DEFAULT_MIN_RETAIN,
};
use rustsync::sync_session::{InitialConflictPolicy, SyncNode};
use rustsync::tracker::{TrackerClient, TrackerRequest, TrackerServer};
use rustsync::versioning::{
    VersioningConfig, VersioningMode, DEFAULT_ARCHIVE_DIR, DEFAULT_CLEANUP_INTERVAL_SECS,
    DEFAULT_MAX_AGE_SECS,
};
use rustsync::watcher::{WatchMode, DEFAULT_RESCAN_INTERVAL_SECS};
use std::fs;
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(version, about)]
struct Cli {
    /// Send one-shot CLI operations to a rustsync REST server.
    #[arg(long)]
    server: Option<String>,
    /// Bearer token for the REST server.
    #[arg(long)]
    server_token: Option<String>,
    /// Password used to log in to the REST server.
    #[arg(long)]
    server_password: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Serve the embedded REST API and web interface.
    ServeUi {
        #[arg(long, default_value = "127.0.0.1:8787")]
        listen: String,
        #[arg(long, default_value = ".rustsync-server/state.json")]
        state: PathBuf,
    },
    /// Scan a directory and write a deterministic JSON manifest.
    Scan {
        root: PathBuf,
        #[arg(short, long)]
        output: Option<PathBuf>,
        #[arg(long)]
        include: Option<String>,
        #[arg(long)]
        exclude: Option<String>,
        /// Path to a Syncthing `.stignore` or `.sync/IgnoreList` rule file.
        #[arg(long)]
        ignore_file: Option<PathBuf>,
    },
    /// Verify a manifest and atomically copy its entries from source to target.
    Apply {
        source: PathBuf,
        target: PathBuf,
        #[arg(short, long)]
        manifest: Option<PathBuf>,
        #[arg(long, default_value = "overwrite")]
        conflict: String,
        #[arg(long, default_value = "preserve")]
        permissions: String,
    },
    /// Generate an upstream-compatible Standard or encrypt-capable share key.
    GenerateKey {
        /// Generate a writable key instead of a read-only B key.
        #[arg(long)]
        read_write: bool,
        /// Select `standard` or `encrypt-capable`; writable defaults to D.
        #[arg(long)]
        key_family: Option<String>,
        /// Derive a linked role from this existing key instead of generating one.
        #[arg(long)]
        from: Option<String>,
        /// Role to derive from `--from`: `read-write`, `read-only`, or `encrypted`.
        #[arg(long)]
        derive: Option<String>,
    },
    /// Validate an upstream key and print non-secret compatibility metadata.
    InspectKey { key: String },
    /// Encode an upstream LAN discovery ping packet as hexadecimal.
    EncodePing {
        #[arg(long)]
        peer_id: String,
        #[arg(long)]
        port: u16,
        #[arg(long = "share-id", required = true)]
        share_ids: Vec<String>,
    },
    /// Serve the native rustsync manifest/piece protocol once.
    Serve {
        root: PathBuf,
        #[arg(long, default_value = "127.0.0.1:0")]
        listen: String,
        #[arg(long)]
        key: String,
    },
    /// Pull a tree through the native rustsync protocol.
    Pull {
        address: String,
        target: PathBuf,
        #[arg(long)]
        key: String,
    },
    /// Serve upstream client 3.1.2 SRPEH/Bencode with legacy TLS-PSK fallback.
    ServeUpstream {
        root: PathBuf,
        #[arg(long, default_value = "127.0.0.1:0")]
        listen: String,
        #[arg(long)]
        key: String,
        #[arg(long, default_value = "rustsync")]
        device_name: String,
        #[arg(long)]
        peer_id: Option<String>,
        #[arg(long)]
        no_discovery: bool,
        #[arg(long)]
        include: Option<String>,
        #[arg(long)]
        exclude: Option<String>,
        /// Path to a Syncthing `.stignore` or `.sync/IgnoreList` rule file.
        #[arg(long)]
        ignore_file: Option<PathBuf>,
        /// Ignore POSIX permission bits (skip chmod and mode-only diffs).
        #[arg(long)]
        ignore_perms: bool,
        /// Keep peer connections alive with TUNNEL_PACKET_PING heartbeats instead
        /// of disconnecting after settle/idle windows.
        #[arg(long)]
        keep_alive: bool,
        /// Historical file versioning policy: `staggered` or `none`.
        #[arg(long, default_value = "staggered")]
        versioning: String,
        /// Archive directory for Staggered versioning (relative to root or absolute).
        #[arg(long, default_value = DEFAULT_ARCHIVE_DIR)]
        versioning_dir: PathBuf,
        /// Maximum retention age in seconds for Staggered archive (default: 365 days; 0 = unlimited).
        #[arg(long, default_value_t = DEFAULT_MAX_AGE_SECS)]
        versioning_max_age: u64,
        /// Interval in seconds between Staggered archive cleanup sweeps.
        #[arg(long, default_value_t = DEFAULT_CLEANUP_INTERVAL_SECS)]
        versioning_cleanup_interval: u64,
        /// Conflict resolution policy when both peers already have differing files
        /// with no shared baseline: `conflict` (default) or `newer`.
        #[arg(long, default_value = "conflict")]
        initial_conflict_policy: String,
        /// Filesystem change watch backend: `auto`, `bcachefs`, `fanotify`, or `inotify`.
        #[arg(long, default_value = "auto")]
        watch_mode: String,
        /// Periodic full safety rescan interval in seconds (default: 3600; 0 = disabled).
        #[arg(long, default_value_t = DEFAULT_RESCAN_INTERVAL_SECS)]
        rescan_interval: u64,
        /// Opt-in: automatically maintain a read-only bcachefs anchor snapshot
        /// at `.sync/anchor-snap` for ESTALE snapshot-diff recovery.
        #[arg(long)]
        bcachefs_anchor_snapshot: bool,
        /// HTTP tracker URLs used for peer discovery.
        #[arg(long)]
        tracker: Vec<String>,
        /// Optional embedded WebUI listen address (e.g. 127.0.0.1:8888; disabled when omitted).
        #[arg(long)]
        web_listen: Option<String>,
        /// Optional Bearer/Cookie authentication token for the embedded WebUI (also reads RUSTSYNC_WEB_TOKEN).
        #[arg(long)]
        web_token: Option<String>,
    },
    /// Continuously connect to an upstream peer and resynchronize.
    ConnectUpstream {
        root: PathBuf,
        address: String,
        #[arg(long)]
        key: String,
        #[arg(long, default_value = "rustsync")]
        device_name: String,
        #[arg(long)]
        peer_id: Option<String>,
        #[arg(long)]
        include: Option<String>,
        #[arg(long)]
        exclude: Option<String>,
        /// Path to a Syncthing `.stignore` or `.sync/IgnoreList` rule file.
        #[arg(long)]
        ignore_file: Option<PathBuf>,
        /// Ignore POSIX permission bits (skip chmod and mode-only diffs).
        #[arg(long)]
        ignore_perms: bool,
        /// Keep peer connections alive with TUNNEL_PACKET_PING heartbeats instead
        /// of disconnecting after settle/idle windows.
        #[arg(long)]
        keep_alive: bool,
        /// Historical file versioning policy: `staggered` or `none`.
        #[arg(long, default_value = "staggered")]
        versioning: String,
        /// Archive directory for Staggered versioning (relative to root or absolute).
        #[arg(long, default_value = DEFAULT_ARCHIVE_DIR)]
        versioning_dir: PathBuf,
        /// Maximum retention age in seconds for Staggered archive (default: 365 days; 0 = unlimited).
        #[arg(long, default_value_t = DEFAULT_MAX_AGE_SECS)]
        versioning_max_age: u64,
        /// Interval in seconds between Staggered archive cleanup sweeps.
        #[arg(long, default_value_t = DEFAULT_CLEANUP_INTERVAL_SECS)]
        versioning_cleanup_interval: u64,
        /// Conflict resolution policy when both peers already have differing files
        /// with no shared baseline: `conflict` (default) or `newer`.
        #[arg(long, default_value = "conflict")]
        initial_conflict_policy: String,
        /// Filesystem change watch backend: `auto`, `bcachefs`, `fanotify`, or `inotify`.
        #[arg(long, default_value = "auto")]
        watch_mode: String,
        /// Periodic full safety rescan interval in seconds (default: 3600; 0 = disabled).
        #[arg(long, default_value_t = DEFAULT_RESCAN_INTERVAL_SECS)]
        rescan_interval: u64,
        /// Opt-in: automatically maintain a read-only bcachefs anchor snapshot
        /// at `.sync/anchor-snap` for ESTALE snapshot-diff recovery.
        #[arg(long)]
        bcachefs_anchor_snapshot: bool,
        /// HTTP tracker URLs used for peer discovery.
        #[arg(long)]
        tracker: Vec<String>,
        /// Optional embedded WebUI listen address (e.g. 127.0.0.1:8888; disabled when omitted).
        #[arg(long)]
        web_listen: Option<String>,
        /// Optional Bearer/Cookie authentication token for the embedded WebUI (also reads RUSTSYNC_WEB_TOKEN).
        #[arg(long)]
        web_token: Option<String>,
    },
    /// Encrypt a directory into a self-contained authenticated vault.
    EncryptTree {
        source: PathBuf,
        destination: PathBuf,
        #[arg(long)]
        passphrase: String,
    },
    /// Decrypt an authenticated encrypted vault into a directory.
    DecryptTree {
        source: PathBuf,
        destination: PathBuf,
        #[arg(long)]
        passphrase: String,
    },
    /// Announce to an HTTP tracker and print returned peers as JSON.
    TrackerAnnounce {
        #[arg(long)]
        url: String,
        #[arg(long)]
        info_hash: String,
        #[arg(long)]
        peer_id: String,
        #[arg(long)]
        port: u16,
    },
    /// Serve a minimal independent HTTP tracker.
    TrackerServe {
        #[arg(long, default_value = "127.0.0.1:0")]
        listen: String,
    },
    /// Publish periodic atomic CoW filesystem snapshots with memoryless Poisson triggering
    /// and heavy-tailed logarithmic TTL retention (`rustsync-snapshot/2` over TLS-PSK).
    PublishSnapshots {
        /// Source subvolume / ZFS dataset root directory to snapshot.
        root: PathBuf,
        /// Optional relative subdirectory inside `root` (e.g. `Sync/all`) to index and serve.
        #[arg(long)]
        subpath: Option<PathBuf>,
        #[arg(long, default_value = "127.0.0.1:22090")]
        listen: String,
        /// Share key (also reads `RUSTSYNC_KEY`).
        #[arg(long)]
        key: Option<String>,
        #[arg(long, default_value = "rustsync-publisher")]
        device_name: String,
        #[arg(long)]
        peer_id: Option<String>,
        /// Mean inter-snapshot interval Δ > 0 (supports seconds or suffixes like 60s, 1m).
        #[arg(long, default_value = "60")]
        snapshot_interval: String,
        /// Exponential retention base b > 1.0 (default: e ≈ 2.718281828459045).
        #[arg(long, default_value_t = DEFAULT_EXP_FACTOR)]
        exp_factor: f64,
        /// Optional maximum TTL upper bound (0 = unlimited; supports suffixes like 365d).
        #[arg(long, default_value = "0")]
        snapshot_max_ttl: String,
        /// Directory storing read-only snapshots and SQLite WAL state (default: sibling hidden dir).
        #[arg(long)]
        snapshot_dir: Option<PathBuf>,
        /// CoW snapshot filesystem backend: `auto`, `bcachefs`, `btrfs`, or `zfs`.
        #[arg(long, default_value = "auto")]
        snapshot_fs_backend: String,
        /// Minimum number of newest snapshots always retained regardless of TTL.
        #[arg(long, default_value_t = DEFAULT_MIN_RETAIN)]
        snapshot_min_retain: usize,
        /// Grace window in seconds protecting snapshots with active subscriber leases.
        #[arg(long, default_value_t = DEFAULT_GC_GRACE_SECS)]
        snapshot_gc_grace: u64,
        /// Piece size in bytes (4 KiB multiple, default 262144 = 256 KiB).
        #[arg(long, default_value_t = DEFAULT_SNAPSHOT_PIECE_SIZE)]
        snapshot_piece_size: u32,
        /// Concurrent I/O worker threads for cold streaming scan & file reads (default 16).
        #[arg(long, default_value_t = DEFAULT_PUBLISHER_IO_CONCURRENCY)]
        io_concurrency: usize,
        /// Whether to publish an initial snapshot immediately on startup.
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        publish_immediately: bool,
        #[arg(long)]
        include: Option<String>,
        #[arg(long)]
        exclude: Option<String>,
        #[arg(long)]
        ignore_file: Option<PathBuf>,
        #[arg(long)]
        ignore_perms: bool,
        /// Optional embedded WebUI listen address (disabled when omitted).
        #[arg(long)]
        web_listen: Option<String>,
        /// Optional WebUI Auth Key (also reads `RUSTSYNC_WEB_TOKEN`).
        #[arg(long)]
        web_token: Option<String>,
    },
    /// Subscribe to a `publish-snapshots` peer and materialize CoW delta read-only snapshots.
    SubscribeSnapshots {
        /// Local target directory on a CoW snapshot filesystem (`bcachefs`, `btrfs`, or `zfs`).
        target: PathBuf,
        /// Publisher `IP:PORT` address.
        address: String,
        /// Share key (also reads `RUSTSYNC_KEY`).
        #[arg(long)]
        key: Option<String>,
        #[arg(long, default_value = "rustsync-subscriber")]
        device_name: String,
        #[arg(long)]
        peer_id: Option<String>,
        /// Snapshot pick policy: `newer-longest-ttl` (default), `longest-ttl-all`, or `newest-first`.
        #[arg(long, default_value = "newer-longest-ttl")]
        snapshot_pick_policy: String,
        /// CoW snapshot filesystem backend: `auto`, `bcachefs`, `btrfs`, or `zfs`.
        #[arg(long, default_value = "auto")]
        snapshot_fs_backend: String,
        /// Minimum number of newest local RO snapshots protected from GC (default 1).
        #[arg(long, default_value_t = DEFAULT_MIN_RETAIN)]
        snapshot_min_retain: usize,
        #[arg(long)]
        ignore_perms: bool,
        /// Optional local directory on the same CoW filesystem to zero-copy seed from (`FICLONERANGE`).
        #[arg(long)]
        seed_from: Option<PathBuf>,
        /// Seed verification mode for `--seed-from`: `mtime-size` (default) or `blake3`.
        #[arg(long, default_value = "mtime-size")]
        seed_verify: String,
        /// Concurrent I/O worker threads for seeding and batch processing (default 8).
        #[arg(long, default_value_t = DEFAULT_SUBSCRIBER_IO_CONCURRENCY)]
        io_concurrency: usize,
        /// Optional embedded WebUI listen address (disabled when omitted).
        #[arg(long)]
        web_listen: Option<String>,
        /// Optional WebUI Auth Key (also reads `RUSTSYNC_WEB_TOKEN`).
        #[arg(long)]
        web_token: Option<String>,
    },
    /// Run unified multi-folder daemon hosting sync-server, sync-client,
    /// snapshot-publisher, and snapshot-subscriber folders in a single process.
    Daemon {
        /// Path to TOML (or JSON) daemon configuration file.
        #[arg(long)]
        config: PathBuf,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let server = cli
        .server
        .or_else(|| std::env::var("RUSTSYNC_SERVER").ok())
        .filter(|value| !value.trim().is_empty());
    let server_token = cli
        .server_token
        .or_else(|| std::env::var("RUSTSYNC_SERVER_TOKEN").ok())
        .filter(|value| !value.trim().is_empty());
    let server_password = cli
        .server_password
        .or_else(|| std::env::var("RUSTSYNC_SERVER_PASSWORD").ok())
        .filter(|value| !value.trim().is_empty());
    if let Some(server) = server {
        let mut client = RemoteClient::new(&server, server_token, server_password)?;
        return run_remote(&mut client, cli.command);
    }
    match cli.command {
        Command::ServeUi { listen, state } => {
            let server = WebServer::bind(ServerOptions::new(listen, state))?;
            eprintln!(
                "rustsync server listening on http://{}",
                server.local_addr()?
            );
            server.serve_forever()?;
        }
        Command::Scan {
            root,
            output,
            include,
            exclude,
            ignore_file,
        } => {
            let mut selection = SyncSelection::from_csv(include.as_deref(), exclude.as_deref())?;
            if let Some(ignore_path) = ignore_file {
                selection = selection.with_ignore_file(&ignore_path)?;
            }
            let manifest = scan_root_with_selection(&root, &selection)?;
            let destination = output.unwrap_or_else(|| manifest_path(&root));
            let json = serde_json::to_vec_pretty(&manifest)?;
            fs::write(&destination, json)
                .with_context(|| format!("write {}", destination.display()))?;
            println!("{} {}", manifest.root_hash, destination.display());
        }
        Command::Apply {
            source,
            target,
            manifest,
            conflict,
            permissions,
        } => {
            let conflict = match conflict.as_str() {
                "overwrite" => ConflictPolicy::Overwrite,
                "preserve" => ConflictPolicy::Preserve,
                value => bail!("conflict policy must be overwrite or preserve, got {value}"),
            };
            let permissions = match permissions.as_str() {
                "preserve" => PermissionPolicy::Preserve,
                "ignore" => PermissionPolicy::Ignore,
                "check" => PermissionPolicy::CheckOnly,
                value => bail!("permissions must be preserve, ignore, or check, got {value}"),
            };
            let path = manifest.unwrap_or_else(|| manifest_path(&source));
            let manifest: rustsync::Manifest = serde_json::from_slice(
                &fs::read(&path).with_context(|| format!("read {}", path.display()))?,
            )?;
            apply_manifest_with_policy(
                &source,
                &target,
                &manifest,
                ApplyPolicy {
                    conflict,
                    permissions,
                },
            )?;
            println!("{} {}", manifest.root_hash, target.display());
        }
        Command::GenerateKey {
            read_write,
            key_family,
            from,
            derive,
        } => {
            let response =
                rustsync::operations::generate_key(rustsync::operations::GenerateKeyRequest {
                    read_write,
                    key_family,
                    from,
                    derive,
                })?;
            println!("{}", response.key);
        }
        Command::InspectKey { key } => {
            let parsed = ShareKey::parse(&key)?;
            println!("type={}", parsed.key_type);
            println!("share_id={}", hex::encode(parsed.share_id()));
            println!("tls_identity={}", parsed.tls_identity());
            println!("tls_psk_available={}", parsed.tls_psk().is_ok());
        }
        Command::EncodePing {
            peer_id,
            port,
            share_ids,
        } => {
            let peer_id = parse_fixed_20(&peer_id, "peer ID")?;
            let shares = share_ids
                .iter()
                .map(|value| parse_fixed_20(value, "share ID"))
                .collect::<Result<Vec<_>>>()?;
            let ping = LanPing {
                peer_id,
                port,
                shares,
            };
            println!("{}", hex::encode(ping.encode()));
        }
        Command::Serve { root, listen, key } => {
            let key = ShareKey::parse(&key)?;
            let listener = TcpListener::bind(&listen).with_context(|| format!("bind {listen}"))?;
            let address = listener.local_addr()?;
            eprintln!("listening on {address}");
            let peer = serve_once(&listener, &root, &key, random_peer_id())?;
            println!("served {peer}");
        }
        Command::Pull {
            address,
            target,
            key,
        } => {
            let key = ShareKey::parse(&key)?;
            let stream =
                TcpStream::connect(&address).with_context(|| format!("connect {address}"))?;
            let manifest = pull(stream, &target, &key, random_peer_id())?;
            println!("{} {}", manifest.root_hash, target.display());
        }
        Command::ServeUpstream {
            root,
            listen,
            key,
            device_name,
            peer_id,
            no_discovery,
            include,
            exclude,
            ignore_file,
            ignore_perms,
            keep_alive,
            versioning,
            versioning_dir,
            versioning_max_age,
            versioning_cleanup_interval,
            initial_conflict_policy,
            watch_mode,
            rescan_interval,
            bcachefs_anchor_snapshot,
            tracker,
            web_listen,
            web_token,
        } => {
            let peer_id = peer_id
                .map(|value| parse_fixed_20(&value, "peer ID"))
                .transpose()?
                .unwrap_or_else(rustsync::sync_session::random_peer_id);
            let mut selection = SyncSelection::from_csv(include.as_deref(), exclude.as_deref())?;
            if let Some(ignore_path) = ignore_file.as_ref() {
                selection = selection.with_ignore_file(ignore_path)?;
            }
            let versioning_cfg = VersioningConfig {
                mode: VersioningMode::parse(&versioning)?,
                archive_dir: versioning_dir,
                max_age_secs: versioning_max_age,
                cleanup_interval_secs: versioning_cleanup_interval,
            };
            let conflict_policy = InitialConflictPolicy::parse(&initial_conflict_policy)?;
            let watch_mode = WatchMode::parse(&watch_mode)?;
            let sync =
                SyncNode::new_with_peer_id(root, ShareKey::parse(&key)?, device_name, peer_id)?;
            sync.with_selection(selection)
                .with_ignore_file_path(ignore_file)
                .with_versioning(versioning_cfg)
                .with_ignore_perms(ignore_perms)
                .with_keep_alive(keep_alive)
                .with_initial_conflict_policy(conflict_policy)
                .with_watch_mode(watch_mode)
                .with_rescan_interval_secs(rescan_interval)
                .with_anchor_snapshot(bcachefs_anchor_snapshot)
                .with_trackers(tracker)
                .with_web_listen(
                    web_listen,
                    web_token
                        .filter(|v| !v.trim().is_empty())
                        .or_else(|| std::env::var("RUSTSYNC_WEB_TOKEN").ok())
                        .map(|v| v.trim().to_owned())
                        .filter(|v| !v.is_empty()),
                )
                .serve_with_discovery(&listen, !no_discovery)?;
        }
        Command::ConnectUpstream {
            root,
            address,
            key,
            device_name,
            peer_id,
            include,
            exclude,
            ignore_file,
            ignore_perms,
            keep_alive,
            versioning,
            versioning_dir,
            versioning_max_age,
            versioning_cleanup_interval,
            initial_conflict_policy,
            watch_mode,
            rescan_interval,
            bcachefs_anchor_snapshot,
            tracker,
            web_listen,
            web_token,
        } => {
            let peer_id = peer_id
                .map(|value| parse_fixed_20(&value, "peer ID"))
                .transpose()?
                .unwrap_or_else(rustsync::sync_session::random_peer_id);
            let mut selection = SyncSelection::from_csv(include.as_deref(), exclude.as_deref())?;
            if let Some(ignore_path) = ignore_file.as_ref() {
                selection = selection.with_ignore_file(ignore_path)?;
            }
            let versioning_cfg = VersioningConfig {
                mode: VersioningMode::parse(&versioning)?,
                archive_dir: versioning_dir,
                max_age_secs: versioning_max_age,
                cleanup_interval_secs: versioning_cleanup_interval,
            };
            let conflict_policy = InitialConflictPolicy::parse(&initial_conflict_policy)?;
            let watch_mode = WatchMode::parse(&watch_mode)?;
            let sync =
                SyncNode::new_with_peer_id(root, ShareKey::parse(&key)?, device_name, peer_id)?;
            sync.with_selection(selection)
                .with_ignore_file_path(ignore_file)
                .with_versioning(versioning_cfg)
                .with_ignore_perms(ignore_perms)
                .with_keep_alive(keep_alive)
                .with_initial_conflict_policy(conflict_policy)
                .with_watch_mode(watch_mode)
                .with_rescan_interval_secs(rescan_interval)
                .with_anchor_snapshot(bcachefs_anchor_snapshot)
                .with_trackers(tracker)
                .with_web_listen(
                    web_listen,
                    web_token
                        .filter(|v| !v.trim().is_empty())
                        .or_else(|| std::env::var("RUSTSYNC_WEB_TOKEN").ok())
                        .map(|v| v.trim().to_owned())
                        .filter(|v| !v.is_empty()),
                )
                .connect(&address)?;
        }
        Command::EncryptTree {
            source,
            destination,
            passphrase,
        } => {
            let manifest = encrypt_tree(&source, &destination, passphrase.as_bytes())?;
            println!("{} {}", manifest.files.len(), destination.display());
        }
        Command::DecryptTree {
            source,
            destination,
            passphrase,
        } => {
            let manifest = decrypt_tree(&source, &destination, passphrase.as_bytes())?;
            println!("{} {}", manifest.files.len(), destination.display());
        }
        Command::TrackerAnnounce {
            url,
            info_hash,
            peer_id,
            port,
        } => {
            let response = TrackerClient::new(url).announce(&TrackerRequest {
                info_hash: parse_fixed_20(&info_hash, "info hash")?,
                peer_id: parse_fixed_20(&peer_id, "peer ID")?,
                port,
                uploaded: 0,
                downloaded: 0,
                left: 0,
                event: Some("started".into()),
            })?;
            let peers = response
                .peers
                .iter()
                .map(|peer| {
                    serde_json::json!({
                        "address": peer.address.to_string(),
                        "peer_id": peer.peer_id.map(hex::encode),
                    })
                })
                .collect::<Vec<_>>();
            println!(
                "{}",
                serde_json::json!({
                    "interval": response.interval,
                    "warning": response.warning,
                    "peers": peers,
                })
            );
        }
        Command::TrackerServe { listen } => {
            let server = TrackerServer::bind(&listen)?;
            eprintln!("tracker listening on {}", server.local_addr()?);
            server.serve_forever()?;
        }
        Command::PublishSnapshots {
            root,
            subpath,
            listen,
            key,
            device_name,
            peer_id,
            snapshot_interval,
            exp_factor,
            snapshot_max_ttl,
            snapshot_dir,
            snapshot_fs_backend,
            snapshot_min_retain,
            snapshot_gc_grace,
            snapshot_piece_size,
            io_concurrency,
            publish_immediately,
            include,
            exclude,
            ignore_file,
            ignore_perms,
            web_listen,
            web_token,
        } => {
            let raw_key = key
                .filter(|v| !v.trim().is_empty())
                .or_else(|| std::env::var("RUSTSYNC_KEY").ok())
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
                .context("missing share key: provide --key or RUSTSYNC_KEY")?;
            let peer_id = peer_id
                .map(|value| parse_fixed_20(&value, "peer ID"))
                .transpose()?
                .unwrap_or_else(rustsync::sync_session::random_peer_id);
            let interval_secs = parse_duration_secs(&snapshot_interval)?;
            let max_ttl_raw = parse_duration_secs(&snapshot_max_ttl)?;
            let max_ttl_secs = (max_ttl_raw > 0.0).then_some(max_ttl_raw);
            let mut selection = SyncSelection::from_csv(include.as_deref(), exclude.as_deref())?;
            if let Some(ignore_path) = ignore_file.as_ref() {
                selection = selection.with_ignore_file(ignore_path)?;
            }
            let cfg = PublisherConfig {
                root,
                subpath,
                snapshot_dir,
                listen,
                key: ShareKey::parse(&raw_key)?,
                device_name,
                peer_id,
                schedule: SnapshotScheduleConfig {
                    interval_secs,
                    exp_factor,
                    max_ttl_secs,
                    min_retain: snapshot_min_retain,
                    gc_grace_secs: snapshot_gc_grace,
                    publish_immediately,
                },
                fs_backend_choice: SnapshotFsBackendChoice::parse(&snapshot_fs_backend)?,
                piece_size: snapshot_piece_size,
                io_concurrency,
                selection,
                ignore_file_path: ignore_file,
                ignore_perms,
                web_listen,
                web_token: web_token
                    .filter(|v| !v.trim().is_empty())
                    .or_else(|| std::env::var("RUSTSYNC_WEB_TOKEN").ok())
                    .map(|v| v.trim().to_owned())
                    .filter(|v| !v.is_empty()),
            };
            let publisher = SnapshotPublisher::start(cfg)?;
            publisher.serve_forever()?;
        }
        Command::SubscribeSnapshots {
            target,
            address,
            key,
            device_name,
            peer_id,
            snapshot_pick_policy,
            snapshot_fs_backend,
            snapshot_min_retain,
            ignore_perms,
            seed_from,
            seed_verify,
            io_concurrency,
            web_listen,
            web_token,
        } => {
            let raw_key = key
                .filter(|v| !v.trim().is_empty())
                .or_else(|| std::env::var("RUSTSYNC_KEY").ok())
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
                .context("missing share key: provide --key or RUSTSYNC_KEY")?;
            let peer_id = peer_id
                .map(|value| parse_fixed_20(&value, "peer ID"))
                .transpose()?
                .unwrap_or_else(rustsync::sync_session::random_peer_id);
            let cfg = SubscriberConfig {
                target,
                address,
                key: ShareKey::parse(&raw_key)?,
                device_name,
                peer_id,
                pick_policy: SnapshotPickPolicy::parse(&snapshot_pick_policy)?,
                fs_backend_choice: SnapshotFsBackendChoice::parse(&snapshot_fs_backend)?,
                min_retain: snapshot_min_retain,
                ignore_perms,
                seed_from,
                seed_verify: SeedVerifyMode::parse(&seed_verify)?,
                io_concurrency,
                web_listen,
                web_token: web_token
                    .filter(|v| !v.trim().is_empty())
                    .or_else(|| std::env::var("RUSTSYNC_WEB_TOKEN").ok())
                    .map(|v| v.trim().to_owned())
                    .filter(|v| !v.is_empty()),
            };
            let subscriber = SnapshotSubscriber::new(cfg)?;
            subscriber.run_forever()?;
        }
        Command::Daemon { config } => {
            rustsync::daemon::run_daemon_forever(config)?;
        }
    }
    Ok(())
}

fn run_remote(client: &mut RemoteClient, command: Command) -> Result<()> {
    match command {
        Command::ServeUi { .. } => bail!("serve-ui always runs on the local host"),
        Command::Scan {
            root,
            output,
            include,
            exclude,
            ignore_file: _,
        } => {
            let response: rustsync::operations::ScanResponse = client.call(
                "POST",
                "/api/v1/operations/scan",
                Some(&ScanRequest {
                    root,
                    output,
                    include,
                    exclude,
                }),
            )?;
            println!(
                "{} {}",
                response.summary.root_hash,
                response.summary.output.unwrap_or_default().display()
            );
        }
        Command::Apply {
            source,
            target,
            manifest,
            conflict,
            permissions,
        } => {
            let response: rustsync::operations::ApplyResponse = client.call(
                "POST",
                "/api/v1/operations/apply",
                Some(&ApplyRequest {
                    source,
                    target,
                    manifest,
                    conflict: Some(conflict),
                    permissions: Some(permissions),
                }),
            )?;
            println!("{} {}", response.root_hash, response.target.display());
        }
        Command::Pull {
            address,
            target,
            key,
        } => {
            let response: rustsync::operations::PullResponse = client.call(
                "POST",
                "/api/v1/operations/pull",
                Some(&PullRequest {
                    address,
                    target,
                    key,
                }),
            )?;
            println!("{} {}", response.root_hash, response.target.display());
        }
        Command::GenerateKey {
            read_write,
            key_family,
            from,
            derive,
        } => {
            let response: rustsync::operations::GenerateKeyResponse = client.call(
                "POST",
                "/api/v1/operations/keys/generate",
                Some(&GenerateKeyRequest {
                    read_write,
                    key_family,
                    from,
                    derive,
                }),
            )?;
            println!("{}", response.key);
        }
        Command::InspectKey { key } => {
            let response: serde_json::Value = client.call(
                "POST",
                "/api/v1/operations/keys/inspect",
                Some(&InspectKeyRequest { key }),
            )?;
            println!("{}", serde_json::to_string_pretty(&response)?);
        }
        Command::EncodePing {
            peer_id,
            port,
            share_ids,
        } => {
            let response: rustsync::operations::EncodePingResponse = client.call(
                "POST",
                "/api/v1/operations/ping/encode",
                Some(&EncodePingRequest {
                    peer_id,
                    port,
                    share_ids,
                }),
            )?;
            println!("{}", response.packet_hex);
        }
        Command::EncryptTree {
            source,
            destination,
            passphrase,
        } => {
            let response: rustsync::operations::VaultResponse = client.call(
                "POST",
                "/api/v1/operations/vault/encrypt",
                Some(&EncryptTreeRequest {
                    source,
                    destination,
                    passphrase,
                }),
            )?;
            println!("{} {}", response.file_count, response.destination.display());
        }
        Command::DecryptTree {
            source,
            destination,
            passphrase,
        } => {
            let response: rustsync::operations::VaultResponse = client.call(
                "POST",
                "/api/v1/operations/vault/decrypt",
                Some(&DecryptTreeRequest {
                    source,
                    destination,
                    passphrase,
                }),
            )?;
            println!("{} {}", response.file_count, response.destination.display());
        }
        Command::TrackerAnnounce {
            url,
            info_hash,
            peer_id,
            port,
        } => {
            let response: serde_json::Value = client.call(
                "POST",
                "/api/v1/operations/tracker/announce",
                Some(&TrackerAnnounceRequest {
                    url,
                    info_hash,
                    peer_id,
                    port,
                    uploaded: 0,
                    downloaded: 0,
                    left: 0,
                    event: Some("started".into()),
                }),
            )?;
            println!("{}", serde_json::to_string_pretty(&response)?);
        }
        Command::Serve { .. }
        | Command::ServeUpstream { .. }
        | Command::ConnectUpstream { .. }
        | Command::TrackerServe { .. }
        | Command::PublishSnapshots { .. }
        | Command::SubscribeSnapshots { .. }
        | Command::Daemon { .. } => {
            bail!("long-running listeners are managed locally; run this command without --server")
        }
    }
    Ok(())
}

fn parse_fixed_20(value: &str, label: &str) -> Result<[u8; 20]> {
    let bytes = hex::decode(value).with_context(|| format!("decode {label}"))?;
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("{label} must be exactly 20 bytes"))
}
