use filetime::FileTime;
use rustsync::bcachefs;
use rustsync::secret::ShareKey;
use rustsync::selective::SyncSelection;
use rustsync::snapshot_fs::{MockSnapshotFsBackend, SnapshotFsBackendChoice};
use rustsync::snapshot_manifest::{
    set_file_snap_xattr, SeedVerifyMode, SnapshotStore, DEFAULT_SNAPSHOT_PIECE_SIZE,
};
use rustsync::snapshot_node::{
    default_peer_id, now_unix_ms, PublisherConfig, SnapshotPublisher, SnapshotSubscriber,
    SubscriberConfig,
};
use rustsync::snapshot_policy::{SnapshotPickPolicy, SnapshotScheduleConfig};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use tempfile::tempdir;

fn make_pub_cfg(
    root: &Path,
    snap_dir: Option<&Path>,
    key: ShareKey,
    interval_secs: f64,
    publish_immediately: bool,
) -> PublisherConfig {
    PublisherConfig {
        root: root.to_path_buf(),
        subpath: None,
        snapshot_dir: snap_dir.map(Path::to_path_buf),
        listen: "127.0.0.1:0".to_owned(),
        key,
        device_name: "test-publisher".to_owned(),
        peer_id: default_peer_id(),
        schedule: SnapshotScheduleConfig {
            interval_secs,
            exp_factor: std::f64::consts::E,
            max_ttl_secs: None,
            min_retain: 1,
            gc_grace_secs: 60,
            publish_immediately,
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

fn make_sub_cfg(
    target: &Path,
    address: String,
    key: ShareKey,
    policy: SnapshotPickPolicy,
) -> SubscriberConfig {
    SubscriberConfig {
        target: target.to_path_buf(),
        address,
        key,
        device_name: "test-subscriber".to_owned(),
        peer_id: default_peer_id(),
        pick_policy: policy,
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

fn copy_exact_mtime(src: &Path, dst: &Path) {
    let m = fs::symlink_metadata(src).unwrap();
    let ft = FileTime::from_unix_time(m.mtime(), m.mtime_nsec() as u32);
    filetime::set_file_mtime(dst, ft).unwrap();
}

#[test]
fn publisher_and_subscriber_fail_fast_on_non_cow_filesystems() {
    let dir = tempdir().unwrap();
    let magic = bcachefs::statfs_magic(dir.path()).unwrap();
    if matches!(
        magic,
        bcachefs::BCACHEFS_SUPER_MAGIC
            | rustsync::snapshot_fs::BTRFS_SUPER_MAGIC
            | rustsync::snapshot_fs::ZFS_SUPER_MAGIC
    ) {
        return;
    }

    let key = ShareKey::generate_read_write();
    let src = dir.path().join("src");
    let dst = dir.path().join("dst");
    fs::create_dir_all(&src).unwrap();

    let pub_err = SnapshotPublisher::start(make_pub_cfg(&src, None, key.clone(), 60.0, false))
        .err()
        .expect("publisher must fail-fast on non-CoW filesystem");
    assert!(
        format!("{pub_err:#}").contains("real CoW snapshot filesystem"),
        "unexpected publisher error: {pub_err:#}"
    );

    let sub_err = SnapshotSubscriber::new(make_sub_cfg(
        &dst,
        "127.0.0.1:22090".to_owned(),
        key,
        SnapshotPickPolicy::NewerLongestTtl,
    ))
    .err()
    .expect("subscriber must fail-fast on non-CoW filesystem");
    assert!(
        format!("{sub_err:#}").contains("real CoW snapshot filesystem"),
        "unexpected subscriber error: {sub_err:#}"
    );
}

#[test]
fn tls_psk_rejects_wrong_share_key() {
    let dir = tempdir().unwrap();
    let src = dir.path().join("src");
    let dst = dir.path().join("dst");
    let snap_dir = dir.path().join("snaps");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("secret.txt"), b"top-secret").unwrap();

    let good_key = ShareKey::generate_read_write();
    let bad_key = ShareKey::generate_read_write();
    assert_ne!(good_key.share_id(), bad_key.share_id());

    let pub_backend = MockSnapshotFsBackend::new();
    let publisher = SnapshotPublisher::start_with_backend(
        make_pub_cfg(&src, Some(&snap_dir), good_key, 3600.0, false),
        pub_backend,
    )
    .unwrap();
    publisher.publish_once(Some(600.0)).unwrap();
    let handle = publisher.spawn_background();

    let sub_backend = MockSnapshotFsBackend::new();
    let subscriber = SnapshotSubscriber::new_with_backend(
        make_sub_cfg(
            &dst,
            handle.local_addr().to_string(),
            bad_key,
            SnapshotPickPolicy::NewerLongestTtl,
        ),
        sub_backend,
    )
    .unwrap();

    let err = subscriber
        .sync_until_caught_up()
        .expect_err("wrong TLS-PSK ShareKey must be rejected");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("TLS-PSK") || msg.contains("handshake") || msg.contains("ssl"),
        "unexpected TLS-PSK rejection error: {msg}"
    );
    handle.stop();
}

#[test]
fn e2e_multi_snapshot_delta_zero_transfer_zero_on_db_and_gc() {
    let dir = tempdir().unwrap();
    let src = dir.path().join("src");
    let dst = dir.path().join("dst");
    let snap_dir = dir.path().join("pub-snaps");
    fs::create_dir_all(src.join("nested")).unwrap();

    let mut big = vec![0x33_u8; 2 * 1024 * 1024];
    for (i, chunk) in big.chunks_mut(256 * 1024).enumerate() {
        chunk[0] = i as u8;
    }
    fs::write(src.join("big.bin"), &big).unwrap();
    fs::write(src.join("nested/keep.txt"), b"unchanged content").unwrap();
    fs::write(src.join("delete-me.txt"), b"to be deleted").unwrap();

    let key = ShareKey::generate_read_write();
    let pub_backend = MockSnapshotFsBackend::new();
    let sub_backend = MockSnapshotFsBackend::new();

    let publisher = SnapshotPublisher::start_with_backend(
        make_pub_cfg(&src, Some(&snap_dir), key.clone(), 3600.0, false),
        pub_backend.clone(),
    )
    .unwrap();
    let t0 = Instant::now();
    let s1 = publisher.publish_once(Some(10.0)).unwrap();
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "zero-prescan publish must be near-instant"
    );
    let handle = publisher.spawn_background();

    let subscriber = SnapshotSubscriber::new_with_backend(
        make_sub_cfg(
            &dst,
            handle.local_addr().to_string(),
            key.clone(),
            SnapshotPickPolicy::NewerLongestTtl,
        ),
        sub_backend.clone(),
    )
    .unwrap();

    // 1. Cold full-streaming syncs S1.
    let c1 = subscriber.sync_until_caught_up().unwrap();
    assert_eq!(c1, vec![s1.snapshot_id.clone()]);
    assert_eq!(fs::read(dst.join("latest/big.bin")).unwrap(), big);
    assert_eq!(
        fs::read(dst.join("latest/nested/keep.txt")).unwrap(),
        b"unchanged content"
    );
    assert!(dst.join("latest/delete-me.txt").exists());

    // Verify strictly zero O(N) tables & tiny SQLite DB on both sides.
    for db in [
        snap_dir.join(".rustsync-snapshots.db"),
        dst.join(".rustsync-snapshots.db"),
    ] {
        let store = SnapshotStore::open(&db).unwrap();
        assert_eq!(store.table_names().unwrap(), vec!["kv_meta", "snapshots"]);
        assert!(fs::metadata(&db).unwrap().len() < 128 * 1024);
    }

    // 2. Publish S2 with IDENTICAL content => O(1) SyncIdentical (0 B transferred)!
    thread::sleep(Duration::from_millis(5));
    let s2 = handle.publish_once(Some(120.0)).unwrap();
    let dl_before_s2 = subscriber.stats().bytes_downloaded;
    let c2 = subscriber.sync_until_caught_up().unwrap();
    assert_eq!(c2, vec![s2.snapshot_id.clone()]);
    assert_eq!(
        subscriber.stats().bytes_downloaded,
        dl_before_s2,
        "identical snapshot must transfer 0 bytes via SyncIdentical"
    );
    assert_eq!(subscriber.stats().snapshots_zero_transfer_skips, 1);

    // 3. Mutate small file + delete delete-me.txt + add fresh.txt; untouched big.bin is NOT re-sent!
    fs::remove_file(src.join("delete-me.txt")).unwrap();
    fs::write(src.join("fresh.txt"), b"brand new file").unwrap();

    thread::sleep(Duration::from_millis(5));
    let s3 = handle.publish_once(Some(3600.0)).unwrap();
    let dl_before_s3 = subscriber.stats().bytes_downloaded;
    let c3 = subscriber.sync_until_caught_up().unwrap();
    assert_eq!(c3, vec![s3.snapshot_id.clone()]);

    let dl_delta = subscriber.stats().bytes_downloaded - dl_before_s3;
    assert_eq!(
        dl_delta,
        b"brand new file".len() as u64,
        "untouched 2 MiB big.bin must stay zero-copy CoW shared from S2"
    );
    assert_eq!(fs::read(dst.join("latest/big.bin")).unwrap(), big);
    assert_eq!(
        fs::read(dst.join("latest/fresh.txt")).unwrap(),
        b"brand new file"
    );
    assert!(!dst.join("latest/delete-me.txt").exists());
    assert!(dst
        .join("snapshots")
        .join(&s1.snapshot_id)
        .join("delete-me.txt")
        .exists());

    // 4. Restart recovery: open a new Subscriber on the same `dst` -> 0 downloads!
    let subscriber2 = SnapshotSubscriber::new_with_backend(
        make_sub_cfg(
            &dst,
            handle.local_addr().to_string(),
            key,
            SnapshotPickPolicy::NewerLongestTtl,
        ),
        sub_backend,
    )
    .unwrap();
    assert_eq!(
        subscriber2.local_latest().unwrap().snapshot_id,
        s3.snapshot_id
    );
    assert!(subscriber2.sync_until_caught_up().unwrap().is_empty());

    // 5. Expiration GC on both sides protects newest/latest (min_retain=1).
    let far_future = now_unix_ms() + 10_000_000;
    assert_eq!(handle.run_gc_once(Some(far_future)).unwrap().len(), 2);
    assert_eq!(handle.current_snapshots().len(), 1);
    assert_eq!(handle.current_snapshots()[0].snapshot_id, s3.snapshot_id);

    assert_eq!(subscriber2.run_gc_once(Some(far_future)).unwrap().len(), 2);
    assert_eq!(subscriber2.local_snapshots().len(), 1);
    assert_eq!(subscriber2.local_snapshots()[0].snapshot_id, s3.snapshot_id);
    assert!(dst.join("latest/big.bin").exists());

    handle.stop();
}

#[test]
fn e2e_newer_longest_ttl_skips_dominated_and_handles_webui_auth_and_live_tree() {
    let dir = tempdir().unwrap();
    let src = dir.path().join("src");
    let dst = dir.path().join("dst");
    let snap_dir = dir.path().join("pub-snaps");
    fs::create_dir_all(&src).unwrap();

    let key = ShareKey::generate_read_write();
    let mut pub_cfg = make_pub_cfg(&src, Some(&snap_dir), key.clone(), 3600.0, false);
    pub_cfg.web_listen = Some("127.0.0.1:0".to_owned());
    pub_cfg.web_token = Some("snap-secret-key-42".to_owned());

    let publisher =
        SnapshotPublisher::start_with_backend(pub_cfg, MockSnapshotFsBackend::new()).unwrap();
    let web_addr = publisher.webui_addr().unwrap();

    fs::write(src.join("ver.txt"), b"v1").unwrap();
    let s1 = publisher.publish_once(Some(1000.0)).unwrap();
    thread::sleep(Duration::from_millis(5));
    fs::write(src.join("ver.txt"), b"v2").unwrap();
    let s2 = publisher.publish_once(Some(50.0)).unwrap();
    thread::sleep(Duration::from_millis(5));
    fs::write(src.join("ver.txt"), b"v3").unwrap();
    let s3 = publisher.publish_once(Some(500.0)).unwrap();
    thread::sleep(Duration::from_millis(5));
    fs::write(src.join("ver.txt"), b"v4").unwrap();
    let s4 = publisher.publish_once(Some(200.0)).unwrap();

    let handle = publisher.spawn_background();

    let subscriber = SnapshotSubscriber::new_with_backend(
        make_sub_cfg(
            &dst,
            handle.local_addr().to_string(),
            key,
            SnapshotPickPolicy::NewerLongestTtl,
        ),
        MockSnapshotFsBackend::new(),
    )
    .unwrap();

    let committed = subscriber.sync_until_caught_up().unwrap();
    assert_eq!(
        committed,
        vec![s1.snapshot_id.clone(), s3.snapshot_id.clone(), s4.snapshot_id.clone()],
        "must download S1 -> S3 -> S4 and skip dominated S2 ({})",
        s2.snapshot_id
    );
    assert_eq!(fs::read(dst.join("latest/ver.txt")).unwrap(), b"v4");

    // Verify WebUI `/api/v1/snapshots` & live `/api/v1/tree` honor URL Auth Key & Cookie!
    let unauth = http_raw(
        web_addr,
        "GET /api/v1/snapshots HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(unauth.starts_with("HTTP/1.1 401"));

    let first_visit = http_raw(
        web_addr,
        "GET /?key=snap-secret-key-42 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(first_visit.starts_with("HTTP/1.1 200"));
    assert!(first_visit.contains("rustsync_token=snap-secret-key-42"));
    assert!(first_visit.contains("Max-Age=315360000"));

    let authed = http_raw(
        web_addr,
        "GET /api/v1/snapshots HTTP/1.1\r\nHost: localhost\r\nCookie: rustsync_token=snap-secret-key-42\r\nConnection: close\r\n\r\n",
    );
    assert!(authed.starts_with("HTTP/1.1 200"));
    assert!(authed.contains(&s4.snapshot_id));
    assert!(authed.contains("\"role\":\"publisher\""));

    let tree_resp = http_raw(
        web_addr,
        "GET /api/v1/tree HTTP/1.1\r\nHost: localhost\r\nCookie: rustsync_token=snap-secret-key-42\r\nConnection: close\r\n\r\n",
    );
    assert!(tree_resp.starts_with("HTTP/1.1 200"));
    assert!(tree_resp.contains("\"ver.txt\""));

    handle.stop();
}

#[test]
fn e2e_mid_transfer_snapshot_expired_switches_cleanly_without_corrupting_latest() {
    let dir = tempdir().unwrap();
    let src = dir.path().join("src");
    let dst = dir.path().join("dst");
    let snap_dir = dir.path().join("pub-snaps");
    fs::create_dir_all(&src).unwrap();

    let key = ShareKey::generate_read_write();
    let publisher = SnapshotPublisher::start_with_backend(
        make_pub_cfg(&src, Some(&snap_dir), key.clone(), 3600.0, false),
        MockSnapshotFsBackend::new(),
    )
    .unwrap();

    fs::write(src.join("state.txt"), b"v1-short").unwrap();
    let s1 = publisher.publish_once(Some(0.05)).unwrap();
    thread::sleep(Duration::from_millis(60));
    fs::write(src.join("state.txt"), b"v2-long").unwrap();
    let s2 = publisher.publish_once(Some(600.0)).unwrap();

    let gc_removed = publisher.run_gc_once(None).unwrap();
    assert_eq!(gc_removed, vec![s1.snapshot_id.clone()]);

    let handle = publisher.spawn_background();

    // Verify protocol returns explicit `SnapshotExpired` for GC'd S1!
    let mut tls =
        rustsync::tls::connect_psk(TcpStream::connect(handle.local_addr()).unwrap(), &key).unwrap();
    rustsync::snapshot_protocol::write_frame(
        &mut tls,
        &rustsync::snapshot_protocol::SnapshotFrame::Control(
            rustsync::snapshot_protocol::SnapshotControlMsg::Hello {
                protocol: rustsync::snapshot_protocol::SNAPSHOT_PROTOCOL_VERSION.to_owned(),
                share_id_hex: hex::encode(key.share_id()),
                device_name: "probe".to_owned(),
                peer_id_hex: hex::encode(default_peer_id()),
            },
        ),
    )
    .unwrap();
    let _ = rustsync::snapshot_protocol::read_frame_blocking(&mut tls).unwrap();
    rustsync::snapshot_protocol::write_frame(
        &mut tls,
        &rustsync::snapshot_protocol::SnapshotFrame::Control(
            rustsync::snapshot_protocol::SnapshotControlMsg::SyncSnapshot {
                target_snapshot_id: s1.snapshot_id.clone(),
                owned_snapshot_ids: Vec::new(),
                seed_verify: "mtime-size".to_owned(),
                ignore_perms: false,
                max_batch_entries: 1024,
                max_batch_bytes: 64 * 1024 * 1024,
            },
        ),
    )
    .unwrap();
    match rustsync::snapshot_protocol::read_frame_blocking(&mut tls).unwrap() {
        rustsync::snapshot_protocol::SnapshotFrame::Control(
            rustsync::snapshot_protocol::SnapshotControlMsg::Error { code, .. },
        ) => {
            assert_eq!(
                code,
                rustsync::snapshot_protocol::SnapshotErrorCode::SnapshotExpired
            );
        }
        other => panic!("expected SnapshotExpired, got {other:?}"),
    }
    drop(tls);

    // Subscriber cleanly skips expired S1 and seals S2!
    let subscriber = SnapshotSubscriber::new_with_backend(
        make_sub_cfg(
            &dst,
            handle.local_addr().to_string(),
            key,
            SnapshotPickPolicy::NewerLongestTtl,
        ),
        MockSnapshotFsBackend::new(),
    )
    .unwrap();
    let committed = subscriber.sync_until_caught_up().unwrap();
    assert_eq!(committed, vec![s2.snapshot_id]);
    assert_eq!(fs::read(dst.join("latest/state.txt")).unwrap(), b"v2-long");
    assert!(!dst.join("staging").exists());

    handle.stop();
}

#[test]
fn e2e_subpath_stignore_and_cross_boundary_mv() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("data_root");
    let snap_dir = dir.path().join("snaps");
    let dst = dir.path().join("dst");
    fs::create_dir_all(root.join("Sync/all/docs")).unwrap();
    fs::create_dir_all(root.join("Sync/all/node_modules")).unwrap();
    fs::create_dir_all(root.join("other_dir/nested")).unwrap();

    fs::write(root.join("Sync/all/docs/keep.txt"), b"inside subpath").unwrap();
    fs::write(root.join("Sync/all/node_modules/skip.js"), b"ignored").unwrap();
    fs::write(root.join("Sync/all/.stignore"), b"(?i)**/node_modules\n").unwrap();
    fs::write(root.join("outside.txt"), b"outside subpath").unwrap();
    fs::write(root.join("other_dir/nested/moved.txt"), b"moved in later").unwrap();

    let key = ShareKey::generate_read_write();
    let mut pub_cfg = make_pub_cfg(&root, Some(&snap_dir), key.clone(), 3600.0, false);
    pub_cfg.subpath = Some(std::path::PathBuf::from("Sync/all"));
    pub_cfg.selection = SyncSelection::default()
        .with_ignore_file(&root.join("Sync/all/.stignore"))
        .unwrap();

    let publisher =
        SnapshotPublisher::start_with_backend(pub_cfg, MockSnapshotFsBackend::new()).unwrap();
    let s1 = publisher.publish_once(Some(3600.0)).unwrap();
    let handle = publisher.spawn_background();

    let subscriber = SnapshotSubscriber::new_with_backend(
        make_sub_cfg(
            &dst,
            handle.local_addr().to_string(),
            key,
            SnapshotPickPolicy::NewerLongestTtl,
        ),
        MockSnapshotFsBackend::new(),
    )
    .unwrap();
    let c1 = subscriber.sync_until_caught_up().unwrap();
    assert_eq!(c1, vec![s1.snapshot_id]);
    assert_eq!(
        fs::read(dst.join("latest/docs/keep.txt")).unwrap(),
        b"inside subpath"
    );
    assert!(!dst.join("latest/outside.txt").exists());
    assert!(!dst.join("latest/node_modules/skip.js").exists());

    // Move outside directory into Sync/all and verify it syncs cleanly.
    fs::rename(root.join("other_dir"), root.join("Sync/all/imported")).unwrap();
    let s2 = handle.publish_once(Some(3600.0)).unwrap();
    let c2 = subscriber.sync_until_caught_up().unwrap();
    assert_eq!(c2, vec![s2.snapshot_id]);
    assert_eq!(
        fs::read(dst.join("latest/imported/nested/moved.txt")).unwrap(),
        b"moved in later"
    );
    handle.stop();
}

#[test]
fn e2e_seed_from_mtime_size_and_blake3_and_xattr_staging_resume() {
    let dir = tempdir().unwrap();
    let src = dir.path().join("src");
    let seed = dir.path().join("seed");
    let dst = dir.path().join("dst");
    let dst_b3 = dir.path().join("dst-b3");
    let dst_res = dir.path().join("dst-resume");
    let snap_dir = dir.path().join("pub-snaps");
    fs::create_dir_all(src.join("sub")).unwrap();
    fs::create_dir_all(seed.join("sub")).unwrap();

    let big_matching = vec![0x7a_u8; 1024 * 1024];
    fs::write(src.join("big.bin"), &big_matching).unwrap();
    fs::write(src.join("sub/same.txt"), b"exact match").unwrap();
    fs::write(src.join("sub/changed.txt"), b"new version").unwrap();
    fs::write(src.join("new_only.txt"), b"only on publisher").unwrap();

    // Seed has identical big.bin and sub/same.txt (preserving exact mtime_ns),
    // stale sub/changed.txt, missing new_only.txt.
    fs::write(seed.join("big.bin"), &big_matching).unwrap();
    copy_exact_mtime(&src.join("big.bin"), &seed.join("big.bin"));
    fs::write(seed.join("sub/same.txt"), b"exact match").unwrap();
    copy_exact_mtime(&src.join("sub/same.txt"), &seed.join("sub/same.txt"));
    fs::write(seed.join("sub/changed.txt"), b"old version").unwrap();

    let key = ShareKey::generate_read_write();
    let publisher = SnapshotPublisher::start_with_backend(
        make_pub_cfg(&src, Some(&snap_dir), key.clone(), 3600.0, false),
        MockSnapshotFsBackend::new(),
    )
    .unwrap();
    let s1 = publisher.publish_once(Some(3600.0)).unwrap();
    let handle = publisher.spawn_background();

    // 1. mtime-size mode
    let mut sub_cfg = make_sub_cfg(
        &dst,
        handle.local_addr().to_string(),
        key.clone(),
        SnapshotPickPolicy::NewerLongestTtl,
    );
    sub_cfg.seed_from = Some(seed.clone());
    sub_cfg.seed_verify = SeedVerifyMode::MtimeSize;
    let subscriber =
        SnapshotSubscriber::new_with_backend(sub_cfg, MockSnapshotFsBackend::new()).unwrap();
    let committed = subscriber.sync_until_caught_up().unwrap();
    assert_eq!(committed, vec![s1.snapshot_id.clone()]);

    let stats = subscriber.stats();
    assert_eq!(stats.files_seeded_cow, 2);
    assert_eq!(
        stats.bytes_seeded_cow,
        (big_matching.len() + b"exact match".len()) as u64
    );
    assert_eq!(
        stats.bytes_downloaded,
        (b"new version".len() + b"only on publisher".len()) as u64
    );
    assert_eq!(fs::read(dst.join("latest/big.bin")).unwrap(), big_matching);
    assert_eq!(
        fs::read(dst.join("latest/sub/changed.txt")).unwrap(),
        b"new version"
    );
    assert_eq!(
        fs::read(dst.join("latest/new_only.txt")).unwrap(),
        b"only on publisher"
    );
    assert_eq!(fs::read(seed.join("sub/changed.txt")).unwrap(), b"old version");

    // 2. blake3 mode: shift mtime on seed/big.bin -> still seeds by content hash!
    filetime::set_file_mtime(
        seed.join("big.bin"),
        FileTime::from_unix_time(1_600_000_000, 0),
    )
    .unwrap();
    let mut sub_cfg_b3 = make_sub_cfg(
        &dst_b3,
        handle.local_addr().to_string(),
        key.clone(),
        SnapshotPickPolicy::NewerLongestTtl,
    );
    sub_cfg_b3.seed_from = Some(seed);
    sub_cfg_b3.seed_verify = SeedVerifyMode::Blake3;
    let sub_b3 =
        SnapshotSubscriber::new_with_backend(sub_cfg_b3, MockSnapshotFsBackend::new()).unwrap();
    sub_b3.sync_until_caught_up().unwrap();
    assert_eq!(sub_b3.stats().files_seeded_cow, 2);
    assert_eq!(
        sub_b3.stats().bytes_downloaded,
        (b"new version".len() + b"only on publisher".len()) as u64
    );

    // 3. Zero-DB xattr staging resume (`user.rustsync.snap`)!
    fs::create_dir_all(dst_res.join("staging")).unwrap();
    fs::write(dst_res.join("staging/big.bin"), &big_matching).unwrap();
    if set_file_snap_xattr(&dst_res.join("staging/big.bin"), &s1.snapshot_id).unwrap() {
        let st = SnapshotStore::open(&dst_res.join(".rustsync-snapshots.db")).unwrap();
        st.set_meta("staging_target_id", &s1.snapshot_id).unwrap();
        st.set_meta("staging_base_id", "").unwrap();
        drop(st);

        let sub_res = SnapshotSubscriber::new_with_backend(
            make_sub_cfg(
                &dst_res,
                handle.local_addr().to_string(),
                key,
                SnapshotPickPolicy::NewerLongestTtl,
            ),
            MockSnapshotFsBackend::new(),
        )
        .unwrap();
        sub_res.sync_until_caught_up().unwrap();
        assert_eq!(sub_res.stats().files_resumed_xattr, 1);
        assert_eq!(
            sub_res.stats().bytes_resumed_xattr,
            big_matching.len() as u64
        );
        assert_eq!(
            sub_res.stats().bytes_downloaded,
            (b"exact match".len() + b"new version".len() + b"only on publisher".len()) as u64
        );
        assert_eq!(
            fs::read(dst_res.join("latest/big.bin")).unwrap(),
            big_matching
        );
        assert!(!dst_res.join("staging").exists());
    }

    handle.stop();
}

fn http_raw(addr: std::net::SocketAddr, req: &str) -> String {
    let mut s = TcpStream::connect(addr).unwrap();
    s.write_all(req.as_bytes()).unwrap();
    let mut resp = String::new();
    s.read_to_string(&mut resp).unwrap();
    resp
}

/// Real `bcachefs` kernel QEMU end-to-end verification test for Snapshot Streaming v3.
/// Runs automatically when `RUSTSYNC_LIVE_BCACHEFS_DIR` points to a mounted
/// bcachefs filesystem (e.g. inside `qemu-joint-test/test-snapshot-guest.sh`).
#[test]
fn live_bcachefs_snapshot_folder_mode_e2e() {
    let Ok(mnt_str) = std::env::var("RUSTSYNC_LIVE_BCACHEFS_DIR") else {
        eprintln!(
            "skipping live_bcachefs_snapshot_folder_mode_e2e (RUSTSYNC_LIVE_BCACHEFS_DIR not set)"
        );
        return;
    };
    let mnt = Path::new(&mnt_str);
    assert!(
        bcachefs::is_bcachefs_path(mnt).unwrap(),
        "{} must be a mounted bcachefs filesystem",
        mnt.display()
    );

    let key = ShareKey::generate_read_write();

    // 1. Verify ordinary subdirectory inside bcachefs is REJECTED fail-fast!
    let plain_dir = mnt.join("ordinary-subdir");
    fs::create_dir_all(&plain_dir).unwrap();
    let err = SnapshotPublisher::start(make_pub_cfg(&plain_dir, None, key.clone(), 2.0, false))
        .err()
        .expect("ordinary bcachefs directory must be rejected as publisher root");
    let err_msg = format!("{err:#}");
    assert!(
        err_msg.contains("NOT an independent subvolume root"),
        "expected subvolume root error, got: {err_msg}"
    );
    println!("[LIVE-BCH-SNAP-V3] [OK] ordinary subdirectory rejected fail-fast");

    // 2. Create an independent bcachefs subvolume for publisher source + target dir for subscriber.
    let src_vol = mnt.join("snap_src_vol");
    let dst_root = mnt.join("snap_dst_root");
    let src_subvol_id = bcachefs::create_subvolume(&src_vol).unwrap();
    fs::create_dir_all(&dst_root).unwrap();
    println!(
        "[LIVE-BCH-SNAP-V3] [OK] created bcachefs source subvolume {} (subvol_id={})",
        src_vol.display(),
        src_subvol_id
    );

    // Seed initial dataset: 4 MiB binary file + nested text files.
    fs::create_dir_all(src_vol.join("docs/sub")).unwrap();
    let mut big_data = vec![0x55_u8; 4 * 1024 * 1024];
    for (i, chunk) in big_data.chunks_mut(256 * 1024).enumerate() {
        chunk[0] = (i as u8).wrapping_mul(17);
        chunk[4095] = i as u8;
    }
    fs::write(src_vol.join("big.bin"), &big_data).unwrap();
    fs::write(
        src_vol.join("docs/sub/readme.txt"),
        b"initial snapshot content",
    )
    .unwrap();
    fs::write(src_vol.join("ephemeral.txt"), b"will be deleted later").unwrap();
    let _ = File::open(src_vol.join("big.bin")).unwrap().sync_all();

    // 3. Start Publisher with Auto backend (must auto-detect bcachefs) & short interval 2s.
    let mut pub_cfg = make_pub_cfg(&src_vol, None, key.clone(), 2.0, true);
    pub_cfg.web_listen = Some("127.0.0.1:0".to_owned());
    pub_cfg.web_token = Some("bch-live-token".to_owned());
    let publisher = SnapshotPublisher::start(pub_cfg).unwrap();
    let web_addr = publisher.webui_addr().unwrap();
    let handle = publisher.spawn_background();

    let mut s1 = None;
    for _ in 0..100 {
        let list = handle.current_snapshots();
        if let Some(first) = list.first() {
            s1 = Some(first.clone());
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let s1 = s1.expect("initial snapshot should publish immediately (<10ms)");
    println!(
        "[LIVE-BCH-SNAP-V3] [OK] instant zero-prescan RO bcachefs snapshot {} published (subvol_id={})",
        s1.snapshot_id, s1.subvol_id
    );
    assert!(s1.subvol_id > 0);

    // 4. Start Subscriber with Auto backend and full-stream S1.
    let subscriber = SnapshotSubscriber::new(make_sub_cfg(
        &dst_root,
        handle.local_addr().to_string(),
        key.clone(),
        SnapshotPickPolicy::NewerLongestTtl,
    ))
    .unwrap();
    let committed1 = subscriber.sync_until_caught_up().unwrap();
    assert!(!committed1.is_empty());
    assert_eq!(fs::read(dst_root.join("latest/big.bin")).unwrap(), big_data);
    assert_eq!(
        fs::read(dst_root.join("latest/docs/sub/readme.txt")).unwrap(),
        b"initial snapshot content"
    );
    println!(
        "[LIVE-BCH-SNAP-V3] [OK] subscriber sealed initial RO snapshot -> latest={}",
        subscriber.local_latest().unwrap().snapshot_id
    );

    // 5. Partial edit of 4 MiB file (mutate only 4 KiB!) + delete ephemeral.txt + add docs/added.txt
    //    and verify BCHFS_IOC_SUBVOL_DIFF + BCHFS_IOC_EXTENT_DIFF (NO SYNC!) + in-place CoW patch!
    let edit_off = 5 * 256 * 1024 + 8192;
    {
        let f = OpenOptions::new()
            .write(true)
            .open(src_vol.join("big.bin"))
            .unwrap();
        let patch = [0xaa_u8; 4096];
        f.write_all_at(&patch, edit_off as u64).unwrap();
        f.sync_all().unwrap();
    }
    big_data[edit_off..edit_off + 4096].fill(0xaa);
    fs::remove_file(src_vol.join("ephemeral.txt")).unwrap();
    fs::write(src_vol.join("docs/added.txt"), b"added in delta").unwrap();

    let s_delta = handle.publish_once(Some(3600.0)).unwrap();
    let dl_before = subscriber.stats().bytes_downloaded;
    let committed_delta = subscriber.sync_until_caught_up().unwrap();
    assert!(committed_delta.contains(&s_delta.snapshot_id));

    let dl_used = subscriber.stats().bytes_downloaded - dl_before;
    let pub_stats = handle.stats();
    println!(
        "[LIVE-BCH-SNAP-V3] [OK] delta synced via SUBVOL_DIFF={} + EXTENT_DIFF_FILES={} : downloaded={} B (out of 4 MiB file!)",
        pub_stats.subvol_diff_builds, pub_stats.extent_diff_files, dl_used
    );
    assert!(
        pub_stats.subvol_diff_builds >= 1,
        "publisher MUST use BCHFS_IOC_SUBVOL_DIFF on live bcachefs"
    );
    assert!(
        pub_stats.extent_diff_files >= 1,
        "publisher MUST use BCHFS_IOC_EXTENT_DIFF (no SYNC) on live bcachefs"
    );
    assert!(
        dl_used < 512 * 1024,
        "expected only dirty extent (~4-64 KiB) + 14 B added.txt over the wire, got {dl_used} B"
    );
    assert_eq!(fs::read(dst_root.join("latest/big.bin")).unwrap(), big_data);
    assert!(!dst_root.join("latest/ephemeral.txt").exists());
    assert_eq!(
        fs::read(dst_root.join("latest/docs/added.txt")).unwrap(),
        b"added in delta"
    );

    // 6. Verify nearest common ancestor fallback on live bcachefs:
    //    Publish S_mid (short TTL), sync it, then mutate & publish S_new (long TTL),
    //    GC S_mid on publisher while S_delta (3600s) remains on both -> incremental diff from S_delta!
    fs::write(src_vol.join("docs/mid.txt"), b"mid-state").unwrap();
    let s_mid = handle.publish_once(Some(0.05)).unwrap();
    let _ = subscriber.sync_until_caught_up().unwrap();
    thread::sleep(Duration::from_millis(80));
    fs::write(src_vol.join("docs/after_gc.txt"), b"after-gc-state").unwrap();
    let s_new = handle.publish_once(Some(3600.0)).unwrap();
    let _ = handle.run_gc_once(Some(s_mid.expires_at_ms + 10_000)).unwrap();
    let c_new = subscriber.sync_until_caught_up().unwrap();
    assert!(c_new.contains(&s_new.snapshot_id));
    assert_eq!(
        fs::read(dst_root.join("latest/docs/after_gc.txt")).unwrap(),
        b"after-gc-state"
    );
    assert!(
        subscriber.local_latest().unwrap().base_snapshot_id.is_some(),
        "must fall back to older common ancestor on live bcachefs"
    );
    println!(
        "[LIVE-BCH-SNAP-V3] [OK] nearest common ancestor fallback succeeded (base={:?})",
        subscriber.local_latest().unwrap().base_snapshot_id
    );

    // 7. Concurrent background writer stress while Poisson publisher runs at interval=2s!
    let writer_stop = Arc::new(AtomicBool::new(false));
    let w_stop = Arc::clone(&writer_stop);
    let w_dir = src_vol.clone();
    let writer = thread::spawn(move || {
        let mut seq = 0_u64;
        while !w_stop.load(Ordering::Relaxed) {
            let payload = format!("concurrent-write-seq-{seq:08}\n").repeat(256);
            let p = w_dir.join(format!("stream-{}.log", seq % 4));
            let _ = fs::write(&p, payload.as_bytes());
            seq += 1;
            thread::sleep(Duration::from_millis(15));
        }
        seq
    });

    thread::sleep(Duration::from_millis(4500));
    writer_stop.store(true, Ordering::SeqCst);
    let writes = writer.join().unwrap();
    let _ = subscriber.sync_until_caught_up().unwrap();
    let latest_after_stress = subscriber.local_latest().unwrap();

    let latest_ro_dir = dst_root
        .join("snapshots")
        .join(&latest_after_stress.snapshot_id);
    assert!(
        fs::write(latest_ro_dir.join("should-fail-ro"), b"x").is_err(),
        "sealed subscriber snapshot MUST be read-only (EROFS)"
    );
    let mut sha = Sha256::new();
    sha.update(fs::read(latest_ro_dir.join("big.bin")).unwrap());
    let mut expected_sha = Sha256::new();
    expected_sha.update(&big_data);
    assert_eq!(sha.finalize(), expected_sha.finalize());
    println!(
        "[LIVE-BCH-SNAP-V3] [OK] concurrent writer ({writes} writes) + Poisson snapshots consistent, RO EROFS enforced"
    );

    // 8. Verify WebUI `/api/v1/snapshots` & zero-O(N) DB size!
    let snap_resp = http_raw(
        web_addr,
        "GET /api/v1/snapshots HTTP/1.1\r\nHost: localhost\r\nX-Auth-Token: bch-live-token\r\nConnection: close\r\n\r\n",
    );
    assert!(snap_resp.starts_with("HTTP/1.1 200"));
    assert!(snap_resp.contains("\"fs_backend\":\"bcachefs\""));
    let sub_db = dst_root.join(".rustsync-snapshots.db");
    let sub_store = SnapshotStore::open(&sub_db).unwrap();
    assert_eq!(sub_store.table_names().unwrap(), vec!["kv_meta", "snapshots"]);
    assert!(fs::metadata(&sub_db).unwrap().len() < 128 * 1024);

    // 9. Verify expiration GC invokes real BCH_IOCTL_SUBVOLUME_DESTROY on both sides.
    let far_future = now_unix_ms() + 100_000_000;
    let pub_gc = handle.run_gc_once(Some(far_future)).unwrap();
    let sub_gc = subscriber.run_gc_once(Some(far_future)).unwrap();
    println!(
        "[LIVE-BCH-SNAP-V3] [OK] GC destroyed pub={} sub={} expired RO snapshots; retained pub={} sub={}",
        pub_gc.len(),
        sub_gc.len(),
        handle.current_snapshots().len(),
        subscriber.local_snapshots().len()
    );
    assert_eq!(handle.current_snapshots().len(), 1);
    assert_eq!(subscriber.local_snapshots().len(), 1);
    assert!(dst_root.join("latest/big.bin").exists());
    handle.stop();

    // 10. Live bcachefs test for `--subpath Sync/all` (SUBVOL_DIFF + cross-boundary `mv`)
    //     AND `--seed-from` with `--seed-verify=mtime-size` (real bcachefs FICLONERANGE)!
    let sub_src_vol = mnt.join("subpath_src_vol");
    let sub_dst_root = mnt.join("subpath_dst_root");
    let seed_dir = mnt.join("subpath_seed_dir");
    bcachefs::create_subvolume(&sub_src_vol).unwrap();
    fs::create_dir_all(sub_src_vol.join("Sync/all/keep")).unwrap();
    fs::create_dir_all(sub_src_vol.join("outside_stage/nested")).unwrap();
    fs::create_dir_all(seed_dir.join("keep")).unwrap();

    let seed_blob = vec![0x42_u8; 2 * 1024 * 1024];
    fs::write(sub_src_vol.join("Sync/all/keep/large.bin"), &seed_blob).unwrap();
    fs::write(sub_src_vol.join("Sync/all/only_remote.txt"), b"must download").unwrap();
    fs::write(sub_src_vol.join("top_secret_outside.txt"), b"never published").unwrap();
    fs::write(
        sub_src_vol.join("outside_stage/nested/moved.txt"),
        b"moved across boundary",
    )
    .unwrap();
    fs::write(seed_dir.join("keep/large.bin"), &seed_blob).unwrap();
    copy_exact_mtime(
        &sub_src_vol.join("Sync/all/keep/large.bin"),
        &seed_dir.join("keep/large.bin"),
    );
    let _ = File::open(sub_src_vol.join("Sync/all/keep/large.bin"))
        .unwrap()
        .sync_all();
    let _ = File::open(seed_dir.join("keep/large.bin"))
        .unwrap()
        .sync_all();

    let key2 = ShareKey::generate_read_write();
    let mut sp_pub_cfg = make_pub_cfg(&sub_src_vol, None, key2.clone(), 3600.0, false);
    sp_pub_cfg.subpath = Some(std::path::PathBuf::from("Sync/all"));
    let sp_pub = SnapshotPublisher::start(sp_pub_cfg).unwrap();
    let sp_s1 = sp_pub.publish_once(Some(3600.0)).unwrap();
    let sp_handle = sp_pub.spawn_background();

    let mut sp_sub_cfg = make_sub_cfg(
        &sub_dst_root,
        sp_handle.local_addr().to_string(),
        key2,
        SnapshotPickPolicy::NewerLongestTtl,
    );
    sp_sub_cfg.seed_from = Some(seed_dir);
    sp_sub_cfg.seed_verify = SeedVerifyMode::MtimeSize;
    let sp_sub = SnapshotSubscriber::new(sp_sub_cfg).unwrap();
    let sp_c1 = sp_sub.sync_until_caught_up().unwrap();
    assert_eq!(sp_c1, vec![sp_s1.snapshot_id]);
    assert_eq!(
        sp_sub.stats().bytes_seeded_cow,
        seed_blob.len() as u64,
        "2 MiB file must be 100% seeded locally via real bcachefs FICLONERANGE (mtime-size)"
    );
    assert_eq!(
        sp_sub.stats().bytes_downloaded,
        b"must download".len() as u64,
        "only non-seeded 13B file should cross the wire"
    );
    assert!(!sub_dst_root.join("latest/top_secret_outside.txt").exists());

    // Now mv `outside_stage` from OUTSIDE `Sync/all` into `Sync/all/moved_in`!
    fs::rename(
        sub_src_vol.join("outside_stage"),
        sub_src_vol.join("Sync/all/moved_in"),
    )
    .unwrap();
    let sp_s2 = sp_handle.publish_once(Some(3600.0)).unwrap();
    let sp_c2 = sp_sub.sync_until_caught_up().unwrap();
    assert_eq!(sp_c2, vec![sp_s2.snapshot_id]);
    assert_eq!(
        fs::read(sub_dst_root.join("latest/moved_in/nested/moved.txt")).unwrap(),
        b"moved across boundary"
    );
    println!(
        "[LIVE-BCH-SNAP-V3] [OK] --subpath Sync/all (SUBVOL_DIFF + cross-boundary mv) & --seed-from mtime-size (FICLONERANGE seeded={} B, dl={} B) passed!",
        sp_sub.stats().bytes_seeded_cow,
        sp_sub.stats().bytes_downloaded
    );
    sp_handle.stop();
}

#[test]
fn publisher_abort_mid_full_stream_with_saturated_scan_channel_never_deadlocks() {
    use rustsync::snapshot_protocol::{
        read_frame_blocking, write_frame, SnapshotControlMsg, SnapshotFrame,
        SNAPSHOT_PROTOCOL_VERSION,
    };
    use rustsync::tls::connect_psk;

    let tmp = tempdir().unwrap();
    let src = tmp.path().join("src");
    let snap_dir = tmp.path().join("snaps");
    fs::create_dir_all(&src).unwrap();
    // Create 20 dirs x 150 files = 3,000 files so 16 scanner threads saturate `scan_tx` (cap=8).
    for d in 0..20 {
        let dir = src.join(format!("dir-{d:02}"));
        fs::create_dir_all(&dir).unwrap();
        for f in 0..150 {
            fs::write(dir.join(format!("f-{f:03}.txt")), b"payload").unwrap();
        }
    }

    let key = ShareKey::generate_read_write();
    let mut pub_cfg = make_pub_cfg(&src, Some(&snap_dir), key.clone(), 3600.0, false);
    pub_cfg.io_concurrency = 16;
    let pub_srv = SnapshotPublisher::start_with_backend(pub_cfg, MockSnapshotFsBackend::new())
        .unwrap();
    let s1 = pub_srv.publish_once(Some(3600.0)).unwrap();
    let dispatcher = pub_srv.dispatcher();
    let handle = pub_srv.spawn_background();

    // Connect a raw subscriber that starts SyncSnapshot with max_batch_entries=64,
    // waits until in-flight window & scanner channel are saturated, then abruptly drops TCP.
    let stream = TcpStream::connect(handle.local_addr()).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut tls = connect_psk(stream, &key).unwrap();
    write_frame(
        &mut tls,
        &SnapshotFrame::Control(SnapshotControlMsg::Hello {
            protocol: SNAPSHOT_PROTOCOL_VERSION.to_owned(),
            share_id_hex: hex::encode(key.share_id()),
            device_name: "abrupt-client".to_owned(),
            peer_id_hex: "aa".repeat(20),
        }),
    )
    .unwrap();
    match read_frame_blocking(&mut tls).unwrap() {
        SnapshotFrame::Control(SnapshotControlMsg::HelloAck { .. }) => {}
        other => panic!("expected HelloAck, got {other:?}"),
    }

    write_frame(
        &mut tls,
        &SnapshotFrame::Control(SnapshotControlMsg::SyncSnapshot {
            target_snapshot_id: s1.snapshot_id.clone(),
            owned_snapshot_ids: Vec::new(),
            seed_verify: "mtime-size".to_owned(),
            ignore_perms: true,
            max_batch_entries: 64,
            max_batch_bytes: 1024 * 1024,
        }),
    )
    .unwrap();

    // Read SyncStart + a couple FullBatchMeta frames so scanner workers fill scan_tx & block.
    let mut got_batches = 0;
    while got_batches < 4 {
        match read_frame_blocking(&mut tls).unwrap() {
            SnapshotFrame::Control(SnapshotControlMsg::SyncStart { .. }) => {}
            SnapshotFrame::FullBatchMeta(_) => got_batches += 1,
            other => panic!("unexpected frame: {other:?}"),
        }
    }
    thread::sleep(Duration::from_millis(150));
    assert_eq!(dispatcher.active_lease_count(), 1);

    // Abruptly disconnect without sending NeedFiles!
    drop(tls);

    // Publisher handler MUST exit `thread::scope` cleanly (releasing ConnLease) within 3s!
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if dispatcher.active_lease_count() == 0 && dispatcher.active_connection_count() == 0 {
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }
    assert_eq!(
        dispatcher.active_lease_count(),
        0,
        "publisher deadlocked in thread::scope after abrupt mid-stream disconnect (ConnLease leaked!)"
    );
    assert_eq!(dispatcher.active_connection_count(), 0);

    handle.stop();
}
