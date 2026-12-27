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
use rustsync::sync_session::{random_peer_id, SyncNode};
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
