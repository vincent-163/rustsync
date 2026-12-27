use rustsync::daemon::{
    expand_env_placeholders, DaemonConfig, DaemonManager, DaemonSection, FolderConfig, FolderMode,
};
use rustsync::secret::ShareKey;
use rustsync::snapshot_fs::{MockSnapshotFsBackend, SnapshotFsBackend, SnapshotFsBackendChoice};
use rustsync::snapshot_manifest::SeedVerifyMode;
use rustsync::snapshot_node::{
    SnapshotSubscriber, SubscriberConfig, DEFAULT_SUBSCRIBER_IO_CONCURRENCY,
};
use rustsync::snapshot_policy::SnapshotPickPolicy;
use rustsync::snapshot_protocol::{
    read_frame_blocking, write_frame, SnapshotControlMsg, SnapshotFrame, SNAPSHOT_PROTOCOL_VERSION,
};
use rustsync::sync_session::{random_peer_id, SyncNode};
use rustsync::tls::connect_psk;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use tempfile::tempdir;

fn gen_key_string() -> String {
    let k = ShareKey::generate_standard_read_write();
    format!("{}{}", k.key_type, rustsync::secret::encode_base32(&k.body))
}

fn default_folder(id: &str, mode: FolderMode, root: PathBuf, key: String) -> FolderConfig {
    FolderConfig {
        id: id.to_owned(),
        label: Some(format!("Label {id}")),
        enabled: true,
        mode,
        root,
        key,
        ignore_file: None,
        ignore_perms: true,
        peer_id: None,
        include: None,
        exclude: None,
        peer: None,
        listen: None,
        keep_alive: Some(false),
        watch_mode: Some("inotify".to_owned()),
        rescan_interval_secs: Some(3600),
        versioning: Some("none".to_owned()),
        versioning_dir: None,
        versioning_max_age_secs: None,
        versioning_cleanup_interval_secs: None,
        initial_conflict_policy: Some("conflict".to_owned()),
        bcachefs_anchor_snapshot: None,
        no_discovery: Some(true),
        trackers: Vec::new(),
        subpath: None,
        snapshot_dir: None,
        fs_backend: Some("auto".to_owned()),
        snapshot_interval: Some("3600s".to_owned()),
        exp_factor: Some(std::f64::consts::E),
        snapshot_min_retain: Some(1),
        snapshot_max_ttl: None,
        snapshot_gc_grace_secs: Some(60),
        piece_size: Some(65536),
        publish_immediately: Some(true),
        io_concurrency: None,
        pick_policy: None,
        seed_from: None,
        seed_verify: None,
        reconnect_secs: None,
    }
}

fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect webui");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let payload = body.unwrap_or("");
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(tok) = token {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    if body.is_some() {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
    }
    req.push_str("\r\n");
    req.push_str(payload);
    stream.write_all(req.as_bytes()).unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let (head, resp_body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, resp_body.to_owned())
}

#[test]
fn toml_config_env_placeholder_preservation_and_conflict_validation() {
    let dir = tempdir().unwrap();
    let cfg_path = dir.path().join("daemon.toml");
    let root_a = dir.path().join("root-a");
    let root_b = dir.path().join("root-b");
    fs::create_dir_all(&root_a).unwrap();
    fs::create_dir_all(&root_b).unwrap();

    let key_a = gen_key_string();
    let key_b = gen_key_string();
    let web_tok = "super-secret-daemon-token-999";

    // SAFETY: unique test env var names used only in this test.
    unsafe {
        std::env::set_var("RUSTSYNC_TEST_KEY_A", &key_a);
        std::env::set_var("RUSTSYNC_TEST_KEY_B", &key_b);
        std::env::set_var("RUSTSYNC_TEST_WEB_TOK", web_tok);
    }

    let raw_toml = format!(
        r#"
[daemon]
device_name = "test-node"
listen = "127.0.0.1:22080"
web_listen = "127.0.0.1:8888"
web_token = "${{RUSTSYNC_TEST_WEB_TOK}}"

[[folders]]
id = "snap-a"
label = "Snapshot A"
enabled = true
mode = "snapshot-publisher"
root = "{}"
key = "${{RUSTSYNC_TEST_KEY_A}}"
snapshot_interval = "60s"
exp_factor = 2.718281828459045
snapshot_min_retain = 1

[[folders]]
id = "sync-b"
label = "Sync B"
enabled = true
mode = "sync-server"
root = "{}"
key = "${{RUSTSYNC_TEST_KEY_B}}"
ignore_perms = true
"#,
        root_a.display(),
        root_b.display()
    );
    fs::write(&cfg_path, raw_toml).unwrap();

    let cfg = DaemonConfig::load(&cfg_path).expect("load TOML config");
    assert_eq!(cfg.daemon.device_name, "test-node");
    assert_eq!(cfg.resolved_web_token().unwrap().as_deref(), Some(web_tok));
    assert_eq!(
        expand_env_placeholders(&cfg.folders[0].key).unwrap(),
        key_a
    );

    // Save atomically and verify 0600 permissions + placeholders preserved (no secret leak!).
    let saved_path = dir.path().join("saved.toml");
    cfg.save_atomic(&saved_path).unwrap();
    let perms = fs::metadata(&saved_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(perms, 0o600, "config file must be saved with 0600");
    let saved_txt = fs::read_to_string(&saved_path).unwrap();
    assert!(saved_txt.contains("${RUSTSYNC_TEST_KEY_A}"));
    assert!(saved_txt.contains("${RUSTSYNC_TEST_WEB_TOK}"));
    assert!(!saved_txt.contains(&key_a), "raw key_a must not leak to disk");
    assert!(
        !saved_txt.contains(web_tok),
        "raw web_token must not leak to disk"
    );

    // Duplicate ShareKey identity on same shared listener must fail validation.
    let mut bad = cfg.clone();
    bad.folders[1].key = "${RUSTSYNC_TEST_KEY_A}".to_owned();
    assert!(
        bad.validate().is_err(),
        "two enabled folders sharing same port and ShareKey must be rejected"
    );
}

#[test]
fn single_port_multiplexes_sync_server_srpeh_tls_and_snapshot_publisher() {
    let dir = tempdir().unwrap();
    let cfg_path = dir.path().join("config.toml");

    let sync_a_srv = dir.path().join("sync-a-srv");
    let sync_a_cli = dir.path().join("sync-a-cli");
    let sync_c_srv = dir.path().join("sync-c-srv");
    let sync_c_cli = dir.path().join("sync-c-cli");
    let snap_b_src = dir.path().join("snap-b-src");
    let snap_b_dir = dir.path().join("snap-b-snaps");
    let snap_b_sub = dir.path().join("snap-b-sub");

    for p in [
        &sync_a_srv,
        &sync_a_cli,
        &sync_c_srv,
        &sync_c_cli,
        &snap_b_src,
        &snap_b_dir,
        &snap_b_sub,
    ] {
        fs::create_dir_all(p).unwrap();
    }
    fs::write(sync_a_srv.join("hello_srpeh.txt"), b"from-sync-server-a").unwrap();
    fs::write(sync_c_srv.join("hello_tls.txt"), b"from-sync-server-c").unwrap();
    fs::write(snap_b_src.join("snap_data.txt"), b"snapshot-payload-b").unwrap();

    let key_a_str = gen_key_string();
    let key_b_str = gen_key_string();
    let key_c_str = gen_key_string();

    let f_sync_a = default_folder("sync-a", FolderMode::SyncServer, sync_a_srv, key_a_str.clone());
    let f_sync_c = default_folder("sync-c", FolderMode::SyncServer, sync_c_srv, key_c_str.clone());
    let mut f_snap_b = default_folder(
        "snap-b",
        FolderMode::SnapshotPublisher,
        snap_b_src,
        key_b_str.clone(),
    );
    f_snap_b.snapshot_dir = Some(snap_b_dir);

    let cfg = DaemonConfig {
        daemon: DaemonSection {
            device_name: "mux-daemon".to_owned(),
            listen: Some("127.0.0.1:0".to_owned()),
            web_listen: None,
            web_token: None,
        },
        folders: vec![f_sync_a, f_snap_b, f_sync_c],
    };
    cfg.save_atomic(&cfg_path).unwrap();

    let backend: Arc<dyn SnapshotFsBackend> = MockSnapshotFsBackend::new();
    let mgr = DaemonManager::from_config_with_test_backend(cfg_path, cfg, Some(Arc::clone(&backend)))
        .expect("start DaemonManager");
    mgr.start_all();
    let shared_addr = mgr.shared_listen_addr().expect("shared listener bound");

    // Wait briefly for initial snapshot of snap-b to publish.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let list = mgr.list_folders();
        let snap_entry = list.folders.iter().find(|f| f.id == "snap-b").unwrap();
        if snap_entry.snapshot_count >= 1 {
            break;
        }
        assert!(Instant::now() < deadline, "timed out waiting for snap-b publish");
        thread::sleep(Duration::from_millis(50));
    }

    // 1. Connect sync-a client via SRPEH to the shared port.
    let node_a = SyncNode::new(&sync_a_cli, ShareKey::parse(&key_a_str).unwrap(), "cli-a")
        .unwrap()
        .with_ignore_perms(true);
    node_a
        .connect_srpeh_once(&shared_addr.to_string())
        .expect("SRPEH sync-a over shared port");
    assert_eq!(
        fs::read(sync_a_cli.join("hello_srpeh.txt")).unwrap(),
        b"from-sync-server-a"
    );

    // 2. Connect sync-c client via legacy TLS-PSK to the exact same shared port.
    let node_c = SyncNode::new(&sync_c_cli, ShareKey::parse(&key_c_str).unwrap(), "cli-c")
        .unwrap()
        .with_ignore_perms(true);
    node_c
        .connect_once(&shared_addr.to_string())
        .expect("TLS-PSK sync-c over shared port");
    assert_eq!(
        fs::read(sync_c_cli.join("hello_tls.txt")).unwrap(),
        b"from-sync-server-c"
    );

    // 3. Connect snapshot subscriber for snap-b via TLS-PSK (`rustsync-snapshot/2`)
    //    to the EXACT SAME shared port!
    let sub = SnapshotSubscriber::new_with_backend(
        SubscriberConfig {
            target: snap_b_sub.clone(),
            address: shared_addr.to_string(),
            key: ShareKey::parse(&key_b_str).unwrap(),
            device_name: "sub-b".to_owned(),
            peer_id: random_peer_id(),
            pick_policy: SnapshotPickPolicy::NewerLongestTtl,
            fs_backend_choice: SnapshotFsBackendChoice::Auto,
            min_retain: 1,
            ignore_perms: true,
            seed_from: None,
            seed_verify: SeedVerifyMode::MtimeSize,
            io_concurrency: DEFAULT_SUBSCRIBER_IO_CONCURRENCY,
            web_listen: None,
            web_token: None,
        },
        backend,
    )
    .unwrap();
    let committed = sub
        .sync_until_caught_up()
        .expect("snapshot subscribe over shared port");
    assert_eq!(committed.len(), 1);
    assert_eq!(
        fs::read(snap_b_sub.join("latest").join("snap_data.txt")).unwrap(),
        b"snapshot-payload-b"
    );

    mgr.stop_all();
}

#[test]
fn webui_multifolder_auth_isolation_and_hot_lifecycle_without_disrupting_siblings() {
    let dir = tempdir().unwrap();
    let cfg_path = dir.path().join("daemon.toml");

    let snap_a_src = dir.path().join("snap-a-src");
    let snap_a_dir = dir.path().join("snap-a-snaps");
    let snap_a_sub = dir.path().join("snap-a-sub");
    let sync_b_dir = dir.path().join("sync-b-dir");
    let sync_b_cli = dir.path().join("sync-b-cli");
    for p in [&snap_a_src, &snap_a_dir, &snap_a_sub, &sync_b_dir, &sync_b_cli] {
        fs::create_dir_all(p).unwrap();
    }
    fs::write(snap_a_src.join("v1.txt"), b"snap-a-v1").unwrap();
    fs::write(sync_b_dir.join("precious.txt"), b"must-never-be-deleted").unwrap();

    let key_a_str = gen_key_string();
    let key_b_str = gen_key_string();
    let token = "daemon-webui-secret-key-42";

    unsafe {
        std::env::set_var("RUSTSYNC_TEST_DYN_KEY_B", &key_b_str);
    }

    let mut f_snap_a = default_folder(
        "folder-a",
        FolderMode::SnapshotPublisher,
        snap_a_src.clone(),
        key_a_str.clone(),
    );
    f_snap_a.snapshot_dir = Some(snap_a_dir);
    f_snap_a.snapshot_interval = Some("0.5s".to_owned());

    let cfg = DaemonConfig {
        daemon: DaemonSection {
            device_name: "webui-daemon".to_owned(),
            listen: Some("127.0.0.1:0".to_owned()),
            web_listen: Some("127.0.0.1:0".to_owned()),
            web_token: Some(token.to_owned()),
        },
        folders: vec![f_snap_a],
    };
    cfg.save_atomic(&cfg_path).unwrap();

    let backend: Arc<dyn SnapshotFsBackend> = MockSnapshotFsBackend::new();
    let mgr = DaemonManager::from_config_with_test_backend(
        cfg_path.clone(),
        cfg,
        Some(Arc::clone(&backend)),
    )
    .unwrap();
    let web_addr = mgr.spawn_webui().unwrap().expect("webui bound");
    mgr.start_all();
    let shared_addr = mgr.shared_listen_addr().unwrap();

    // 1. Auth enforcement: unauthenticated 401, wrong token 401, valid token 200.
    assert_eq!(http_request(web_addr, "GET", "/api/v1/folders", None, None).0, 401);
    assert_eq!(
        http_request(web_addr, "GET", "/api/v1/folders", Some("wrong"), None).0,
        401
    );
    let (st, body) = http_request(web_addr, "GET", "/api/v1/folders", Some(token), None);
    assert_eq!(st, 200);
    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["daemon"]["daemon_mode"], true);
    assert_eq!(parsed["folders"].as_array().unwrap().len(), 1);
    assert_eq!(parsed["folders"][0]["id"], "folder-a");

    // 2. Test key generator endpoint.
    let (st_gen, body_gen) = http_request(
        web_addr,
        "POST",
        "/api/v1/keys/generate",
        Some(token),
        Some(r#"{"read_write":true}"#),
    );
    assert_eq!(st_gen, 200);
    let gen_json: serde_json::Value = serde_json::from_str(&body_gen).unwrap();
    assert!(ShareKey::parse(gen_json["key"].as_str().unwrap()).is_ok());

    // 3. Hot-add folder-b (`sync-server`) with `${RUSTSYNC_TEST_DYN_KEY_B}` placeholder!
    let add_payload = serde_json::json!({
        "id": "folder-b",
        "label": "Dynamic Sync B",
        "enabled": true,
        "mode": "sync-server",
        "root": sync_b_dir,
        "key": "${RUSTSYNC_TEST_DYN_KEY_B}",
        "ignore_perms": true,
        "keep_alive": false,
        "versioning": "none",
        "watch_mode": "inotify",
        "no_discovery": true
    })
    .to_string();
    let (st_add, body_add) = http_request(
        web_addr,
        "POST",
        "/api/v1/folders",
        Some(token),
        Some(&add_payload),
    );
    assert_eq!(st_add, 200, "POST /api/v1/folders failed: {body_add}");

    // Verify placeholder preserved in persisted config.toml (no raw key leak!).
    let disk_toml = fs::read_to_string(&cfg_path).unwrap();
    assert!(disk_toml.contains("${RUSTSYNC_TEST_DYN_KEY_B}"));
    assert!(!disk_toml.contains(&key_b_str));

    // Verify folder-b actually serves on the shared port immediately!
    let cli_b = SyncNode::new(&sync_b_cli, ShareKey::parse(&key_b_str).unwrap(), "cli-b")
        .unwrap()
        .with_ignore_perms(true);
    cli_b
        .connect_srpeh_once(&shared_addr.to_string())
        .expect("hot-added folder-b serves immediately on shared port");
    assert_eq!(
        fs::read(sync_b_cli.join("precious.txt")).unwrap(),
        b"must-never-be-deleted"
    );

    // 4. Verify `?folder=<id>` isolation on `/api/v1/status`.
    let (st_a, body_a) = http_request(
        web_addr,
        "GET",
        "/api/v1/status?folder=folder-a",
        Some(token),
        None,
    );
    let (st_b, body_b) = http_request(
        web_addr,
        "GET",
        "/api/v1/status?folder=folder-b",
        Some(token),
        None,
    );
    assert_eq!(st_a, 200);
    assert_eq!(st_b, 200);
    let ja: serde_json::Value = serde_json::from_str(&body_a).unwrap();
    let jb: serde_json::Value = serde_json::from_str(&body_b).unwrap();
    assert_eq!(ja["config"]["role"], "snapshot-publisher");
    assert_eq!(jb["config"]["role"], "server");
    assert_ne!(ja["config"]["share_id"], jb["config"]["share_id"]);

    // 5. Stop folder-b, edit label (blank key preserves placeholder), restart folder-b.
    let (st_stop, _) = http_request(
        web_addr,
        "POST",
        "/api/v1/folders/folder-b/stop",
        Some(token),
        None,
    );
    assert_eq!(st_stop, 200);
    let (_, body_after_stop) = http_request(web_addr, "GET", "/api/v1/folders", Some(token), None);
    let j_stop: serde_json::Value = serde_json::from_str(&body_after_stop).unwrap();
    let fb_stop = j_stop["folders"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["id"] == "folder-b")
        .unwrap();
    assert_eq!(fb_stop["running"], false);

    let edit_payload = serde_json::json!({
        "id": "folder-b",
        "label": "Renamed Sync B",
        "enabled": true,
        "mode": "sync-server",
        "root": sync_b_dir,
        "key": "",
        "ignore_perms": true,
        "keep_alive": false,
        "versioning": "none",
        "watch_mode": "inotify",
        "no_discovery": true
    })
    .to_string();
    let (st_put, body_put) = http_request(
        web_addr,
        "PUT",
        "/api/v1/folders/folder-b",
        Some(token),
        Some(&edit_payload),
    );
    assert_eq!(st_put, 200, "PUT /api/v1/folders/folder-b failed: {body_put}");
    let disk_toml2 = fs::read_to_string(&cfg_path).unwrap();
    assert!(disk_toml2.contains("${RUSTSYNC_TEST_DYN_KEY_B}"));
    assert!(disk_toml2.contains("Renamed Sync B"));

    // 6. Delete folder-b via API: disk files MUST remain intact, and sibling
    //    folder-a must continue publishing & serving snapshots with zero disruption!
    let (st_del, _) = http_request(
        web_addr,
        "DELETE",
        "/api/v1/folders/folder-b",
        Some(token),
        None,
    );
    assert_eq!(st_del, 200);
    assert_eq!(
        fs::read(sync_b_dir.join("precious.txt")).unwrap(),
        b"must-never-be-deleted",
        "DELETE /api/v1/folders/<id> must NEVER delete disk files"
    );

    // Mutate folder-a source and verify subscriber pulls latest snapshot over shared port.
    fs::write(snap_a_src.join("v2.txt"), b"snap-a-v2-after-b-deleted").unwrap();
    let sub_a = SnapshotSubscriber::new_with_backend(
        SubscriberConfig {
            target: snap_a_sub.clone(),
            address: shared_addr.to_string(),
            key: ShareKey::parse(&key_a_str).unwrap(),
            device_name: "sub-a".to_owned(),
            peer_id: random_peer_id(),
            pick_policy: SnapshotPickPolicy::NewerLongestTtl,
            fs_backend_choice: SnapshotFsBackendChoice::Auto,
            min_retain: 1,
            ignore_perms: true,
            seed_from: None,
            seed_verify: SeedVerifyMode::MtimeSize,
            io_concurrency: DEFAULT_SUBSCRIBER_IO_CONCURRENCY,
            web_listen: None,
            web_token: None,
        },
        backend,
    )
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let _ = sub_a.sync_until_caught_up();
        if snap_a_sub.join("latest").join("v2.txt").exists() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "sibling folder-a failed to deliver new snapshot after folder-b deletion"
        );
        thread::sleep(Duration::from_millis(200));
    }
    assert_eq!(
        fs::read(snap_a_sub.join("latest").join("v2.txt")).unwrap(),
        b"snap-a-v2-after-b-deleted"
    );

    mgr.stop_all();
}

#[test]
fn webui_put_preserves_omitted_v3_fields_and_html_exposes_v3_inputs() {
    let dir = tempdir().unwrap();
    let cfg_path = dir.path().join("daemon.toml");

    let pub_root = dir.path().join("pub-root");
    let pub_sub = pub_root.join("Sync").join("all");
    let pub_snaps = dir.path().join("pub-snaps");
    let sub_root = dir.path().join("sub-root");
    let seed_dir = dir.path().join("seed-dir");
    for p in [&pub_sub, &pub_snaps, &sub_root, &seed_dir] {
        fs::create_dir_all(p).unwrap();
    }
    fs::write(pub_sub.join("a.txt"), b"hello-v3").unwrap();

    let key_pub = gen_key_string();
    let key_sub = gen_key_string();
    let token = "test-v3-preserve-token";

    unsafe {
        std::env::set_var("RUSTSYNC_TEST_PRESERVE_PUB_KEY", &key_pub);
        std::env::set_var("RUSTSYNC_TEST_PRESERVE_SUB_KEY", &key_sub);
    }

    let mut f_pub = default_folder(
        "all",
        FolderMode::SnapshotPublisher,
        pub_root.clone(),
        "${RUSTSYNC_TEST_PRESERVE_PUB_KEY}".to_owned(),
    );
    f_pub.subpath = Some(PathBuf::from("Sync/all"));
    f_pub.snapshot_dir = Some(pub_snaps.clone());
    f_pub.fs_backend = Some("auto".to_owned());
    f_pub.snapshot_interval = Some("60s".to_owned());
    f_pub.snapshot_max_ttl = Some("30d".to_owned());
    f_pub.snapshot_gc_grace_secs = Some(600);
    f_pub.io_concurrency = Some(16);
    f_pub.piece_size = Some(131072);

    let mut f_sub = default_folder(
        "sub-all",
        FolderMode::SnapshotSubscriber,
        sub_root.clone(),
        "${RUSTSYNC_TEST_PRESERVE_SUB_KEY}".to_owned(),
    );
    f_sub.enabled = false;
    f_sub.peer = Some("127.0.0.1:22080".to_owned());
    f_sub.pick_policy = Some("newer-longest-ttl".to_owned());
    f_sub.seed_from = Some(seed_dir.clone());
    f_sub.seed_verify = Some("mtime-size".to_owned());
    f_sub.io_concurrency = Some(8);
    f_sub.reconnect_secs = Some(15);

    let cfg = DaemonConfig {
        daemon: DaemonSection {
            device_name: "preserve-node".to_owned(),
            listen: Some("127.0.0.1:0".to_owned()),
            web_listen: Some("127.0.0.1:0".to_owned()),
            web_token: Some(token.to_owned()),
        },
        folders: vec![f_pub, f_sub],
    };
    cfg.save_atomic(&cfg_path).unwrap();

    let backend: Arc<dyn SnapshotFsBackend> = MockSnapshotFsBackend::new();
    let mgr = DaemonManager::from_config_with_test_backend(cfg_path.clone(), cfg, Some(backend))
        .unwrap();
    let web_addr = mgr.spawn_webui().unwrap().unwrap();
    mgr.start_all();

    // 1. Verify embedded WebUI HTML contains all v3 edit modal inputs and merge base.
    let (st_html, html) = http_request(web_addr, "GET", "/", None, None);
    assert_eq!(st_html, 200);
    for needle in [
        "fIoConcurrency",
        "fSeedVerify",
        "fSnapMaxTtl",
        "fSnapGcGrace",
        "fFsBackend",
        "fSnapshotDir",
        "editingFolderRaw",
    ] {
        assert!(
            html.contains(needle),
            "WebUI HTML missing expected v3 field/helper '{needle}'"
        );
    }

    // 2. Partial PUT changing only snapshot_interval must preserve every omitted field!
    let partial_pub = serde_json::json!({
        "id": "all",
        "mode": "snapshot-publisher",
        "root": pub_root,
        "key": "",
        "snapshot_interval": "15m"
    })
    .to_string();
    let (st_put, body_put) = http_request(
        web_addr,
        "PUT",
        "/api/v1/folders/all",
        Some(token),
        Some(&partial_pub),
    );
    assert_eq!(st_put, 200, "partial PUT failed: {body_put}");
    let put_json: serde_json::Value = serde_json::from_str(&body_put).unwrap();
    assert_eq!(put_json["hot_reloaded"], true);

    let (st_get, body_get) = http_request(web_addr, "GET", "/api/v1/folders/all", Some(token), None);
    assert_eq!(st_get, 200);
    let fj = &serde_json::from_str::<serde_json::Value>(&body_get).unwrap()["folder"];
    assert_eq!(fj["snapshot_interval"], "15m");
    assert_eq!(fj["io_concurrency"], 16);
    assert_eq!(fj["subpath"], "Sync/all");
    assert_eq!(fj["snapshot_max_ttl"], "30d");
    assert_eq!(fj["snapshot_gc_grace_secs"], 600);
    assert_eq!(fj["piece_size"], 131072);
    assert_eq!(fj["key"], "${RUSTSYNC_TEST_PRESERVE_PUB_KEY}");

    // 3. Partial PUT on subscriber must preserve seed_verify='mtime-size', io_concurrency=8, seed_from, reconnect_secs!
    let partial_sub = serde_json::json!({
        "label": "Updated Subscriber"
    })
    .to_string();
    let (st_sub, body_sub) = http_request(
        web_addr,
        "PUT",
        "/api/v1/folders/sub-all",
        Some(token),
        Some(&partial_sub),
    );
    assert_eq!(st_sub, 200, "partial subscriber PUT failed: {body_sub}");
    let (_, body_sub_get) =
        http_request(web_addr, "GET", "/api/v1/folders/sub-all", Some(token), None);
    let sj = &serde_json::from_str::<serde_json::Value>(&body_sub_get).unwrap()["folder"];
    assert_eq!(sj["label"], "Updated Subscriber");
    assert_eq!(sj["seed_verify"], "mtime-size");
    assert_eq!(sj["io_concurrency"], 8);
    assert_eq!(sj["reconnect_secs"], 15);
    assert_eq!(sj["seed_from"], seed_dir.to_string_lossy().as_ref());
    assert_eq!(sj["key"], "${RUSTSYNC_TEST_PRESERVE_SUB_KEY}");

    // 4. Direct Rust `DaemonManager::update_folder` with None advanced fields also preserves them.
    let mut struct_update = default_folder(
        "sub-all",
        FolderMode::SnapshotSubscriber,
        sub_root,
        String::new(),
    );
    struct_update.enabled = false;
    struct_update.peer = Some("127.0.0.1:22080".to_owned());
    struct_update.seed_from = Some(seed_dir);
    struct_update.seed_verify = None;
    struct_update.io_concurrency = None;
    struct_update.reconnect_secs = None;
    mgr.update_folder("sub-all", struct_update).unwrap();
    let after_struct = mgr.get_folder_config_sanitized("sub-all").unwrap();
    assert_eq!(after_struct["seed_verify"], "mtime-size");
    assert_eq!(after_struct["io_concurrency"], 8);
    assert_eq!(after_struct["reconnect_secs"], 15);

    mgr.stop_all();
}

#[test]
fn hot_schedule_update_preserves_active_stream_and_lease_and_stop_closes_tcp_immediately() {
    let dir = tempdir().unwrap();
    let cfg_path = dir.path().join("daemon.toml");

    let pub_root = dir.path().join("pub-root");
    let pub_snaps = dir.path().join("pub-snaps");
    fs::create_dir_all(&pub_root).unwrap();
    fs::create_dir_all(&pub_snaps).unwrap();
    fs::write(pub_root.join("data.txt"), b"initial-payload").unwrap();

    let key_str = gen_key_string();
    let share_key = ShareKey::parse(&key_str).unwrap();
    let token = "hot-reload-secret-token";

    let mut f_pub = default_folder(
        "pub",
        FolderMode::SnapshotPublisher,
        pub_root.clone(),
        key_str.clone(),
    );
    f_pub.snapshot_dir = Some(pub_snaps);
    f_pub.snapshot_interval = Some("3600s".to_owned());
    f_pub.exp_factor = Some(std::f64::consts::E);
    f_pub.snapshot_min_retain = Some(1);
    f_pub.snapshot_gc_grace_secs = Some(300);
    f_pub.io_concurrency = Some(4);

    let cfg = DaemonConfig {
        daemon: DaemonSection {
            device_name: "hot-node".to_owned(),
            listen: Some("127.0.0.1:0".to_owned()),
            web_listen: Some("127.0.0.1:0".to_owned()),
            web_token: Some(token.to_owned()),
        },
        folders: vec![f_pub],
    };
    cfg.save_atomic(&cfg_path).unwrap();

    let backend: Arc<dyn SnapshotFsBackend> = MockSnapshotFsBackend::new();
    let mgr = DaemonManager::from_config_with_test_backend(cfg_path, cfg, Some(backend)).unwrap();
    let web_addr = mgr.spawn_webui().unwrap().unwrap();
    mgr.start_all();
    let shared_addr = mgr.shared_listen_addr().unwrap();

    // Wait for initial snapshot to publish.
    let initial_snap_id = {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let list = mgr.list_folders();
            if let Some(id) = list.folders[0].latest_snapshot.clone() {
                break id;
            }
            assert!(Instant::now() < deadline, "timed out waiting for initial publish");
            thread::sleep(Duration::from_millis(30));
        }
    };

    // Open a real TLS-PSK client connection and acquire a live ConnLease on the initial snapshot.
    let stream = TcpStream::connect(shared_addr).expect("connect shared listener");
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    stream.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut tls = connect_psk(stream, &share_key).expect("TLS-PSK connect");
    write_frame(
        &mut tls,
        &SnapshotFrame::Control(SnapshotControlMsg::Hello {
            protocol: SNAPSHOT_PROTOCOL_VERSION.to_owned(),
            share_id_hex: hex::encode(share_key.share_id()),
            device_name: "test-peer".to_owned(),
            peer_id_hex: hex::encode(random_peer_id()),
        }),
    )
    .unwrap();
    match read_frame_blocking(&mut tls).unwrap() {
        SnapshotFrame::Control(SnapshotControlMsg::HelloAck { .. }) => {}
        other => panic!("expected HelloAck, got {other:?}"),
    }

    // Hold a ConnLease via Ping.
    write_frame(
        &mut tls,
        &SnapshotFrame::Control(SnapshotControlMsg::Ping {
            seq: 1,
            lease_snapshot_id: Some(initial_snap_id.clone()),
            base_lease_snapshot_id: None,
        }),
    )
    .unwrap();
    match read_frame_blocking(&mut tls).unwrap() {
        SnapshotFrame::Control(SnapshotControlMsg::Pong { seq: 1, .. }) => {}
        other => panic!("expected Pong(1), got {other:?}"),
    }
    assert_eq!(mgr.folder_active_connection_count("pub"), 1);
    assert_eq!(mgr.folder_active_lease_count("pub"), 1);

    // 1. Hot-update schedule from 3600s -> 0.08s (plus exp_factor, min_retain, max_ttl, gc_grace, label).
    let hot_patch = serde_json::json!({
        "label": "Hot Fast Pub",
        "snapshot_interval": "80ms",
        "exp_factor": 2.0,
        "snapshot_min_retain": 3,
        "snapshot_max_ttl": "10m",
        "snapshot_gc_grace_secs": 120
    })
    .to_string();
    let (st_hot, body_hot) = http_request(
        web_addr,
        "PUT",
        "/api/v1/folders/pub",
        Some(token),
        Some(&hot_patch),
    );
    assert_eq!(st_hot, 200, "hot PUT failed: {body_hot}");
    let hot_json: serde_json::Value = serde_json::from_str(&body_hot).unwrap();
    assert_eq!(hot_json["hot_reloaded"], true);
    assert_eq!(hot_json["folder"]["label"], "Hot Fast Pub");

    // Active connection AND ConnLease MUST remain completely intact!
    assert_eq!(mgr.folder_active_connection_count("pub"), 1);
    assert_eq!(mgr.folder_active_lease_count("pub"), 1);

    // Confirm WebUI `/api/v1/snapshots` immediately reflects updated schedule parameters.
    let (st_snap, body_snap) =
        http_request(web_addr, "GET", "/api/v1/snapshots?folder=pub", Some(token), None);
    assert_eq!(st_snap, 200);
    let snap_json: serde_json::Value = serde_json::from_str(&body_snap).unwrap();
    assert!((snap_json["snapshot"]["interval_secs"].as_f64().unwrap() - 0.08).abs() < 1e-6);
    assert!((snap_json["snapshot"]["exp_factor"].as_f64().unwrap() - 2.0).abs() < 1e-6);
    assert_eq!(snap_json["snapshot"]["min_retain"], 3);
    assert_eq!(snap_json["snapshot"]["gc_grace_secs"], 120);

    // Confirm the Poisson thread woke immediately (was sleeping ~3600s!) and pushes a new
    // SnapshotListUpdate over the EXACT SAME unbroken TLS connection!
    let mut saw_new_snapshot = false;
    let mut saw_pong2 = false;
    write_frame(
        &mut tls,
        &SnapshotFrame::Control(SnapshotControlMsg::Ping {
            seq: 2,
            lease_snapshot_id: Some(initial_snap_id.clone()),
            base_lease_snapshot_id: None,
        }),
    )
    .unwrap();
    let wake_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < wake_deadline && (!saw_new_snapshot || !saw_pong2) {
        match read_frame_blocking(&mut tls).expect("same TLS connection must stay alive") {
            SnapshotFrame::Control(SnapshotControlMsg::Pong { seq: 2, .. }) => {
                saw_pong2 = true;
            }
            SnapshotFrame::Control(SnapshotControlMsg::SnapshotListUpdate { snapshots, .. }) => {
                if snapshots.len() >= 2 {
                    saw_new_snapshot = true;
                }
            }
            _ => {}
        }
    }
    assert!(saw_pong2, "Pong(2) must succeed on uninterrupted TLS connection");
    assert!(
        saw_new_snapshot,
        "Condvar must wake Poisson thread immediately after hot interval update (3600s -> 80ms)"
    );
    assert_eq!(mgr.folder_active_lease_count("pub"), 1);

    // Slow interval back down so no burst frames interfere with the EOF shutdown timing check.
    let slow_patch = serde_json::json!({ "snapshot_interval": "3600s" }).to_string();
    let (st_slow, _) = http_request(
        web_addr,
        "PUT",
        "/api/v1/folders/pub",
        Some(token),
        Some(&slow_patch),
    );
    assert_eq!(st_slow, 200);

    // 2. Structural change OR explicit stop must immediately `shutdown(Shutdown::Both)`
    //    the active TCP stream so the remote peer observes EOF in milliseconds!
    tls.get_ref()
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let reader_handle = thread::spawn(move || {
        let t0 = Instant::now();
        loop {
            match read_frame_blocking(&mut tls) {
                Ok(SnapshotFrame::Control(SnapshotControlMsg::SnapshotListUpdate { .. })) => {
                    continue;
                }
                Ok(_) => continue,
                Err(_) => return t0.elapsed(),
            }
        }
    });

    // Give reader thread a moment to block inside read_frame_blocking.
    thread::sleep(Duration::from_millis(60));
    let t_stop = Instant::now();
    let (st_stop, body_stop) = http_request(
        web_addr,
        "POST",
        "/api/v1/folders/pub/stop",
        Some(token),
        None,
    );
    assert_eq!(st_stop, 200, "stop failed: {body_stop}");
    let stop_elapsed = t_stop.elapsed();
    let eof_elapsed = reader_handle.join().expect("reader thread joined");

    assert!(
        eof_elapsed < Duration::from_millis(1500),
        "remote peer should observe TCP EOF in milliseconds upon folder stop, took {eof_elapsed:?}"
    );
    assert!(
        stop_elapsed < Duration::from_secs(2),
        "stop_folder should complete quickly, took {stop_elapsed:?}"
    );
    assert_eq!(mgr.folder_active_connection_count("pub"), 0);

    // 3. Restart folder, connect again, then trigger a structural PUT (`io_concurrency: 8`)
    //    and verify `hot_reloaded == false`, old TCP stream immediately sees EOF, and
    //    a fresh connection succeeds!
    let (st_start, _) = http_request(
        web_addr,
        "POST",
        "/api/v1/folders/pub/start",
        Some(token),
        None,
    );
    assert_eq!(st_start, 200);

    let stream2 = TcpStream::connect(shared_addr).expect("reconnect shared listener");
    stream2
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let mut tls2 = connect_psk(stream2, &share_key).expect("TLS-PSK reconnect");
    write_frame(
        &mut tls2,
        &SnapshotFrame::Control(SnapshotControlMsg::Hello {
            protocol: SNAPSHOT_PROTOCOL_VERSION.to_owned(),
            share_id_hex: hex::encode(share_key.share_id()),
            device_name: "test-peer-2".to_owned(),
            peer_id_hex: hex::encode(random_peer_id()),
        }),
    )
    .unwrap();
    let _ = read_frame_blocking(&mut tls2).unwrap();

    let reader2 = thread::spawn(move || {
        let t0 = Instant::now();
        while read_frame_blocking(&mut tls2).is_ok() {}
        t0.elapsed()
    });
    thread::sleep(Duration::from_millis(60));

    let struct_patch = serde_json::json!({ "io_concurrency": 8 }).to_string();
    let (st_struct, body_struct) = http_request(
        web_addr,
        "PUT",
        "/api/v1/folders/pub",
        Some(token),
        Some(&struct_patch),
    );
    assert_eq!(st_struct, 200, "structural PUT failed: {body_struct}");
    let struct_json: serde_json::Value = serde_json::from_str(&body_struct).unwrap();
    assert_eq!(struct_json["hot_reloaded"], false);
    let eof2 = reader2.join().unwrap();
    assert!(
        eof2 < Duration::from_millis(1500),
        "structural PUT restart must immediately close old TCP stream, took {eof2:?}"
    );

    // Fresh connection succeeds on restarted publisher.
    let stream3 = TcpStream::connect(shared_addr).expect("connect after structural restart");
    stream3
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut tls3 = connect_psk(stream3, &share_key).expect("TLS-PSK after restart");
    write_frame(
        &mut tls3,
        &SnapshotFrame::Control(SnapshotControlMsg::Hello {
            protocol: SNAPSHOT_PROTOCOL_VERSION.to_owned(),
            share_id_hex: hex::encode(share_key.share_id()),
            device_name: "test-peer-3".to_owned(),
            peer_id_hex: hex::encode(random_peer_id()),
        }),
    )
    .unwrap();
    match read_frame_blocking(&mut tls3).unwrap() {
        SnapshotFrame::Control(SnapshotControlMsg::HelloAck { .. }) => {}
        other => panic!("expected HelloAck after restart, got {other:?}"),
    }
    drop(tls3);

    mgr.stop_all();
}
