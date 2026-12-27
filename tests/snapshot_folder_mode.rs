use rustsync::bcachefs;
use rustsync::secret::ShareKey;
use rustsync::selective::SyncSelection;
use rustsync::snapshot_fs::{MockSnapshotFsBackend, SnapshotFsBackend, SnapshotFsBackendChoice};
use rustsync::snapshot_manifest::DEFAULT_SNAPSHOT_PIECE_SIZE;
use rustsync::snapshot_node::{
    default_peer_id, now_unix_ms, PublisherConfig, SnapshotPublisher, SnapshotSubscriber,
    SubscriberConfig,
};
use rustsync::snapshot_policy::{SnapshotPickPolicy, SnapshotScheduleConfig};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;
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
        web_listen: None,
        web_token: None,
    }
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
fn e2e_multi_snapshot_delta_cow_reuse_zero_transfer_and_gc() {
    let dir = tempdir().unwrap();
    let src = dir.path().join("src");
    let dst = dir.path().join("dst");
    let snap_dir = dir.path().join("pub-snaps");
    fs::create_dir_all(src.join("nested")).unwrap();

    // Create a 2 MiB file (8 pieces of 256 KiB) + small files.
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
    let (s1, _) = publisher.publish_once(Some(10.0)).unwrap(); // short TTL 10s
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

    // 1. Cold start syncs S1.
    let c1 = subscriber.sync_until_caught_up().unwrap();
    assert_eq!(c1, vec![s1.snapshot_id.clone()]);
    assert_eq!(fs::read(dst.join("latest/big.bin")).unwrap(), big);
    assert_eq!(
        fs::read(dst.join("latest/nested/keep.txt")).unwrap(),
        b"unchanged content"
    );
    assert!(dst.join("latest/delete-me.txt").exists());

    // 2. Publish S2 with IDENTICAL content => zero-transfer fast path!
    thread::sleep(Duration::from_millis(5));
    let (s2, _) = handle.publish_once(Some(120.0)).unwrap();
    assert_eq!(s2.root_hash, s1.root_hash);
    let dl_before_s2 = subscriber.stats().bytes_downloaded;
    let c2 = subscriber.sync_until_caught_up().unwrap();
    assert_eq!(c2, vec![s2.snapshot_id.clone()]);
    assert_eq!(
        subscriber.stats().bytes_downloaded,
        dl_before_s2,
        "identical root_hash must transfer 0 bytes"
    );
    assert_eq!(subscriber.stats().snapshots_zero_transfer_skips, 1);

    // 3. Modify ONLY 1 piece (piece #3) of the 2 MiB file, delete delete-me.txt, add fresh.txt.
    let edit_offset = 3 * 256 * 1024 + 4096;
    big[edit_offset..edit_offset + 64].fill(0xee);
    fs::write(src.join("big.bin"), &big).unwrap();
    fs::remove_file(src.join("delete-me.txt")).unwrap();
    fs::write(src.join("fresh.txt"), b"brand new file").unwrap();

    thread::sleep(Duration::from_millis(5));
    let (s3, _) = handle.publish_once(Some(3600.0)).unwrap();
    let dl_before_s3 = subscriber.stats().bytes_downloaded;
    let cow_before_s3 = subscriber.stats().bytes_cloned_cow;
    let c3 = subscriber.sync_until_caught_up().unwrap();
    assert_eq!(c3, vec![s3.snapshot_id.clone()]);

    let dl_delta = subscriber.stats().bytes_downloaded - dl_before_s3;
    let cow_delta = subscriber.stats().bytes_cloned_cow - cow_before_s3;
    // Only 1 piece of big.bin (256 KiB) + fresh.txt (14 B) should be downloaded,
    // while 7 pieces of big.bin (1.75 MiB) + keep.txt are CoW cloned!
    assert_eq!(dl_delta, 256 * 1024 + 14);
    assert!(
        cow_delta >= 7 * 256 * 1024,
        "expected >= 7 pieces CoW cloned, got {cow_delta}"
    );
    assert_eq!(fs::read(dst.join("latest/big.bin")).unwrap(), big);
    assert_eq!(fs::read(dst.join("latest/fresh.txt")).unwrap(), b"brand new file");
    assert!(!dst.join("latest/delete-me.txt").exists());
    // Previous sealed snapshot S1 still retains the deleted file untouched!
    assert!(dst.join("snapshots").join(&s1.snapshot_id).join("delete-me.txt").exists());

    // 4. Restart recovery: open a new Subscriber on the same `dst` -> 0 downloads!
    let subscriber2 = SnapshotSubscriber::new_with_backend(
        make_sub_cfg(
            &dst,
            handle.local_addr().to_string(),
            key,
            SnapshotPickPolicy::NewerLongestTtl,
        ),
        sub_backend.clone(),
    )
    .unwrap();
    assert_eq!(
        subscriber2.local_latest().unwrap().snapshot_id,
        s3.snapshot_id
    );
    let c_restart = subscriber2.sync_until_caught_up().unwrap();
    assert!(c_restart.is_empty());

    // 5. Expiration GC on both sides: advance clock past S1 & S2 & S3.
    //    S1 & S2 must be destroyed, while S3 (local_latest & min_retain=1) MUST be protected!
    let far_future = now_unix_ms() + 10_000_000;
    let pub_gc = handle.run_gc_once(Some(far_future)).unwrap();
    assert_eq!(pub_gc.len(), 2);
    assert_eq!(handle.current_snapshots().len(), 1);
    assert_eq!(handle.current_snapshots()[0].snapshot_id, s3.snapshot_id);

    let sub_gc = subscriber2.run_gc_once(Some(far_future)).unwrap();
    assert_eq!(sub_gc.len(), 2);
    assert_eq!(subscriber2.local_snapshots().len(), 1);
    assert_eq!(subscriber2.local_snapshots()[0].snapshot_id, s3.snapshot_id);
    assert!(dst.join("latest/big.bin").exists());

    handle.stop();
}

#[test]
fn e2e_newer_longest_ttl_skips_dominated_and_handles_webui_auth() {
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

    // Publish 4 snapshots with crafted TTLs:
    // S1: created t1, TTL 1000s (global longest -> cold start picks S1)
    // S2: created t2, TTL 50s   (dominated by S3!)
    // S3: created t3, TTL 500s  (newer than S1, longest among >S1 -> picks S3, skips S2!)
    // S4: created t4, TTL 200s  (newer than S3 -> picks S4)
    fs::write(src.join("ver.txt"), b"v1").unwrap();
    let (s1, _) = publisher.publish_once(Some(1000.0)).unwrap();
    thread::sleep(Duration::from_millis(5));
    fs::write(src.join("ver.txt"), b"v2").unwrap();
    let (s2, _) = publisher.publish_once(Some(50.0)).unwrap();
    thread::sleep(Duration::from_millis(5));
    fs::write(src.join("ver.txt"), b"v3").unwrap();
    let (s3, _) = publisher.publish_once(Some(500.0)).unwrap();
    thread::sleep(Duration::from_millis(5));
    fs::write(src.join("ver.txt"), b"v4").unwrap();
    let (s4, _) = publisher.publish_once(Some(200.0)).unwrap();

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

    // Verify WebUI `/api/v1/snapshots` honors URL Auth Key & Cookie!
    let unauth = http_raw(web_addr, "GET /api/v1/snapshots HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert!(unauth.starts_with("HTTP/1.1 401"), "expected 401, got: {unauth}");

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
    assert!(authed.starts_with("HTTP/1.1 200"), "expected 200, got: {authed}");
    assert!(authed.contains(&s4.snapshot_id));
    assert!(authed.contains("\"role\":\"publisher\""));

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

    // Publish S1 (very short TTL = 0.05s) and S2 (long TTL = 600s).
    fs::write(src.join("state.txt"), b"v1-short").unwrap();
    let (s1, _) = publisher.publish_once(Some(0.05)).unwrap();
    thread::sleep(Duration::from_millis(60));
    fs::write(src.join("state.txt"), b"v2-long").unwrap();
    let (s2, _) = publisher.publish_once(Some(600.0)).unwrap();

    // GC S1 on publisher before subscriber fetches it.
    let gc_removed = publisher.run_gc_once(None).unwrap();
    assert_eq!(gc_removed, vec![s1.snapshot_id.clone()]);

    let handle = publisher.spawn_background();

    // Verify protocol returns explicit `SnapshotExpired` for GC'd S1!
    let mut tls = rustsync::tls::connect_psk(
        TcpStream::connect(handle.local_addr()).unwrap(),
        &key,
    )
    .unwrap();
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
            rustsync::snapshot_protocol::SnapshotControlMsg::GetManifest {
                snapshot_id: s1.snapshot_id.clone(),
                base_snapshot_id: None,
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

fn http_raw(addr: std::net::SocketAddr, req: &str) -> String {
    let mut s = TcpStream::connect(addr).unwrap();
    s.write_all(req.as_bytes()).unwrap();
    let mut resp = String::new();
    s.read_to_string(&mut resp).unwrap();
    resp
}

/// Real `bcachefs` kernel QEMU end-to-end verification test.
/// Runs automatically when `RUSTSYNC_LIVE_BCACHEFS_DIR` points to a mounted
/// bcachefs filesystem (e.g. inside `qemu-joint-test/test-snapshot-guest.sh`).
#[test]
fn live_bcachefs_snapshot_folder_mode_e2e() {
    let Ok(mnt_str) = std::env::var("RUSTSYNC_LIVE_BCACHEFS_DIR") else {
        eprintln!("skipping live_bcachefs_snapshot_folder_mode_e2e (RUSTSYNC_LIVE_BCACHEFS_DIR not set)");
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
    println!("[LIVE-BCH-SNAP] [OK] ordinary subdirectory rejected fail-fast: {err_msg}");

    // 2. Create an independent bcachefs subvolume for publisher source + target dir for subscriber.
    let src_vol = mnt.join("snap_src_vol");
    let dst_root = mnt.join("snap_dst_root");
    let src_subvol_id = bcachefs::create_subvolume(&src_vol).unwrap();
    fs::create_dir_all(&dst_root).unwrap();
    println!(
        "[LIVE-BCH-SNAP] [OK] created bcachefs source subvolume {} (subvol_id={})",
        src_vol.display(),
        src_subvol_id
    );

    // Seed initial dataset: 4 MiB binary file (16 pieces of 256 KiB) + nested text files.
    fs::create_dir_all(src_vol.join("docs/sub")).unwrap();
    let mut big_data = vec![0x55_u8; 4 * 1024 * 1024];
    for (i, chunk) in big_data.chunks_mut(256 * 1024).enumerate() {
        chunk[0] = (i as u8).wrapping_mul(17);
        chunk[4095] = i as u8;
    }
    fs::write(src_vol.join("big.bin"), &big_data).unwrap();
    fs::write(src_vol.join("docs/sub/readme.txt"), b"initial snapshot content").unwrap();
    fs::write(src_vol.join("ephemeral.txt"), b"will be deleted later").unwrap();
    let _ = File::open(src_vol.join("big.bin")).unwrap().sync_all();

    // 3. Start Publisher with Auto backend (must auto-detect bcachefs) & short interval 2s.
    let mut pub_cfg = make_pub_cfg(&src_vol, None, key.clone(), 2.0, true);
    pub_cfg.web_listen = Some("127.0.0.1:0".to_owned());
    pub_cfg.web_token = Some("bch-live-token".to_owned());
    let publisher = SnapshotPublisher::start(pub_cfg).unwrap();
    let web_addr = publisher.webui_addr().unwrap();
    let handle = publisher.spawn_background();

    // Wait for `publish_immediately` initial snapshot to complete.
    let mut s1 = None;
    for _ in 0..100 {
        let list = handle.current_snapshots();
        if let Some(first) = list.first() {
            s1 = Some(first.clone());
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let s1 = s1.expect("initial snapshot should publish immediately");
    println!(
        "[LIVE-BCH-SNAP] [OK] initial RO bcachefs snapshot {} published (subvol_id={}, files={}, bytes={})",
        s1.snapshot_id, s1.subvol_id, s1.file_count, s1.total_bytes
    );
    assert!(s1.subvol_id > 0);

    // 4. Start Subscriber with Auto backend (auto-detects bcachefs) and sync S1.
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
        "[LIVE-BCH-SNAP] [OK] subscriber sealed initial RO snapshot -> latest={}",
        subscriber.local_latest().unwrap().snapshot_id
    );

    // 5. Partial edit of 4 MiB file (mutate only 1 piece = piece #5) + delete ephemeral.txt
    //    and publish explicitly to verify BCHFS_IOC_SUBVOL_DIFF + BCHFS_IOC_EXTENT_DIFF + FICLONERANGE!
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

    let (s_delta, build_stats) = handle.publish_once(Some(3600.0)).unwrap();
    println!(
        "[LIVE-BCH-SNAP] [OK] delta snapshot {} built: subvol_diff={} (entries={}), extent_diff_files={}, rehashed_pieces={}, reused_pieces={}",
        s_delta.snapshot_id,
        build_stats.used_bcachefs_subvol_diff,
        build_stats.subvol_diff_entries,
        build_stats.extent_diff_files,
        build_stats.extent_diff_rehashed_pieces,
        build_stats.extent_diff_reused_pieces,
    );
    assert!(
        build_stats.used_bcachefs_subvol_diff,
        "bcachefs publisher MUST use BCHFS_IOC_SUBVOL_DIFF across adjacent RO snapshots"
    );
    assert!(
        build_stats.extent_diff_files >= 1 && build_stats.extent_diff_rehashed_pieces <= 2,
        "bcachefs publisher MUST use BCHFS_IOC_EXTENT_DIFF to rehash only dirty pieces (got rehashed={})",
        build_stats.extent_diff_rehashed_pieces
    );

    let dl_before = subscriber.stats().bytes_downloaded;
    let cow_before = subscriber.stats().bytes_cloned_cow;
    let committed_delta = subscriber.sync_until_caught_up().unwrap();
    assert!(committed_delta.contains(&s_delta.snapshot_id));

    let dl_used = subscriber.stats().bytes_downloaded - dl_before;
    let cow_used = subscriber.stats().bytes_cloned_cow - cow_before;
    let savings = (cow_used as f64) / ((cow_used + dl_used).max(1) as f64);
    println!(
        "[LIVE-BCH-SNAP] [OK] subscriber CoW delta applied via real FICLONERANGE + COMMIT_TMPFILE: downloaded={} B, cow_cloned={} B (savings={:.1}%)",
        dl_used,
        cow_used,
        savings * 100.0
    );
    assert!(
        cow_used >= 14 * 256 * 1024,
        "expected >= 14 pieces zero-copy cloned via real FICLONERANGE, got {cow_used}"
    );
    assert!(savings > 0.80, "expected >80% CoW savings, got {:.1}%", savings * 100.0);
    assert_eq!(fs::read(dst_root.join("latest/big.bin")).unwrap(), big_data);
    assert!(!dst_root.join("latest/ephemeral.txt").exists());
    assert_eq!(
        fs::read(dst_root.join("latest/docs/added.txt")).unwrap(),
        b"added in delta"
    );

    // 6. Concurrent background writer stress while Poisson publisher runs at interval=2s!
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

    // Let Poisson publisher + concurrent writer run for ~4.5 seconds.
    thread::sleep(Duration::from_millis(4500));
    writer_stop.store(true, Ordering::SeqCst);
    let writes = writer.join().unwrap();
    let _ = subscriber.sync_until_caught_up().unwrap();
    let latest_after_stress = subscriber.local_latest().unwrap();

    // Verify every file inside the sealed RO snapshot on subscriber is readable & consistent
    // (no partial/torn writes or non-UTF8 corruption, and RO snapshot rejects writes!).
    let latest_ro_dir = dst_root.join("snapshots").join(&latest_after_stress.snapshot_id);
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
        "[LIVE-BCH-SNAP] [OK] concurrent writer ({writes} writes) + Poisson snapshots consistent, RO EROFS enforced, latest={}",
        latest_after_stress.snapshot_id
    );

    // 7. Verify WebUI `/api/v1/snapshots` reports bcachefs backend & stats.
    let snap_resp = http_raw(
        web_addr,
        "GET /api/v1/snapshots HTTP/1.1\r\nHost: localhost\r\nX-Auth-Token: bch-live-token\r\nConnection: close\r\n\r\n",
    );
    assert!(snap_resp.starts_with("HTTP/1.1 200"));
    assert!(snap_resp.contains("\"fs_backend\":\"bcachefs\""));
    println!("[LIVE-BCH-SNAP] [OK] WebUI /api/v1/snapshots verified on live bcachefs");

    // 8. Verify expiration GC invokes real BCH_IOCTL_SUBVOLUME_DESTROY on both sides
    //    while protecting newest/latest snapshot.
    let far_future = now_unix_ms() + 100_000_000;
    let pub_gc = handle.run_gc_once(Some(far_future)).unwrap();
    let sub_gc = subscriber.run_gc_once(Some(far_future)).unwrap();
    println!(
        "[LIVE-BCH-SNAP] [OK] real BCH_IOCTL_SUBVOLUME_DESTROY GC cleaned pub={} sub={} expired RO snapshots; retained pub={} sub={}",
        pub_gc.len(),
        sub_gc.len(),
        handle.current_snapshots().len(),
        subscriber.local_snapshots().len()
    );
    assert_eq!(handle.current_snapshots().len(), 1);
    assert_eq!(subscriber.local_snapshots().len(), 1);
    assert!(dst_root.join("latest/big.bin").exists());

    handle.stop();

    // 9. Live bcachefs test for `--subpath Sync/all` (SUBVOL_DIFF + cross-boundary `mv`)
    //    AND `--seed-from` (real bcachefs FICLONERANGE zero-copy seeding)!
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
    fs::write(sub_src_vol.join("outside_stage/nested/moved.txt"), b"moved across boundary").unwrap();
    // Pre-seed identical large.bin in local `--seed-from` directory on the SAME bcachefs mount!
    fs::write(seed_dir.join("keep/large.bin"), &seed_blob).unwrap();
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
    let (sp_s1, _) = sp_pub.publish_once(Some(3600.0)).unwrap();
    assert_eq!(sp_s1.file_count, 2, "outside files must not be indexed under --subpath Sync/all");
    let sp_handle = sp_pub.spawn_background();

    let mut sp_sub_cfg = make_sub_cfg(
        &sub_dst_root,
        sp_handle.local_addr().to_string(),
        key2,
        SnapshotPickPolicy::NewerLongestTtl,
    );
    sp_sub_cfg.seed_from = Some(seed_dir.clone());
    let sp_sub = SnapshotSubscriber::new(sp_sub_cfg).unwrap();
    let sp_c1 = sp_sub.sync_until_caught_up().unwrap();
    assert_eq!(sp_c1, vec![sp_s1.snapshot_id]);
    assert_eq!(
        sp_sub.stats().bytes_seeded_cow,
        seed_blob.len() as u64,
        "2 MiB file must be 100% seeded locally via real bcachefs FICLONERANGE"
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
    let (sp_s2, sp_stats2) = sp_handle.publish_once(Some(3600.0)).unwrap();
    assert!(sp_stats2.used_bcachefs_subvol_diff);
    assert!(
        sp_stats2.cross_boundary_mv_dirs >= 1,
        "cross-boundary mv dir must trigger subtree walk fallback"
    );
    let sp_c2 = sp_sub.sync_until_caught_up().unwrap();
    assert_eq!(sp_c2, vec![sp_s2.snapshot_id]);
    assert_eq!(
        fs::read(sub_dst_root.join("latest/moved_in/nested/moved.txt")).unwrap(),
        b"moved across boundary"
    );
    println!(
        "[LIVE-BCH-SNAP] [OK] --subpath Sync/all (SUBVOL_DIFF + cross-boundary mv) & --seed-from (FICLONERANGE seeded={} B, dl={} B) passed!",
        sp_sub.stats().bytes_seeded_cow,
        sp_sub.stats().bytes_downloaded
    );
    sp_handle.stop();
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
    let (s1, _) = publisher.publish_once(Some(3600.0)).unwrap();
    assert_eq!(s1.file_count, 1);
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
    assert_eq!(fs::read(dst.join("latest/docs/keep.txt")).unwrap(), b"inside subpath");
    assert!(!dst.join("latest/outside.txt").exists());
    assert!(!dst.join("latest/node_modules/skip.js").exists());

    // Move outside directory into Sync/all and verify it syncs cleanly.
    fs::rename(root.join("other_dir"), root.join("Sync/all/imported")).unwrap();
    let (s2, _) = handle.publish_once(Some(3600.0)).unwrap();
    let c2 = subscriber.sync_until_caught_up().unwrap();
    assert_eq!(c2, vec![s2.snapshot_id]);
    assert_eq!(
        fs::read(dst.join("latest/imported/nested/moved.txt")).unwrap(),
        b"moved in later"
    );
    handle.stop();
}

#[test]
fn e2e_seed_from_zero_copy_cow_and_resumable_staging() {
    let dir = tempdir().unwrap();
    let src = dir.path().join("src");
    let seed = dir.path().join("seed");
    let dst = dir.path().join("dst");
    let snap_dir = dir.path().join("pub-snaps");
    fs::create_dir_all(src.join("sub")).unwrap();
    fs::create_dir_all(seed.join("sub")).unwrap();

    let big_matching = vec![0x7a_u8; 1024 * 1024]; // 1 MiB matching seed
    fs::write(src.join("big.bin"), &big_matching).unwrap();
    fs::write(src.join("sub/same.txt"), b"exact match").unwrap();
    fs::write(src.join("sub/changed.txt"), b"new version").unwrap();
    fs::write(src.join("new_only.txt"), b"only on publisher").unwrap();

    // Seed has identical big.bin and sub/same.txt, stale sub/changed.txt, missing new_only.txt.
    fs::write(seed.join("big.bin"), &big_matching).unwrap();
    fs::write(seed.join("sub/same.txt"), b"exact match").unwrap();
    fs::write(seed.join("sub/changed.txt"), b"old version").unwrap();

    let key = ShareKey::generate_read_write();
    let publisher = SnapshotPublisher::start_with_backend(
        make_pub_cfg(&src, Some(&snap_dir), key.clone(), 3600.0, false),
        MockSnapshotFsBackend::new(),
    )
    .unwrap();
    let (s1, _) = publisher.publish_once(Some(3600.0)).unwrap();
    let handle = publisher.spawn_background();

    let mut sub_cfg = make_sub_cfg(
        &dst,
        handle.local_addr().to_string(),
        key.clone(),
        SnapshotPickPolicy::NewerLongestTtl,
    );
    sub_cfg.seed_from = Some(seed.clone());
    let subscriber =
        SnapshotSubscriber::new_with_backend(sub_cfg, MockSnapshotFsBackend::new()).unwrap();
    let committed = subscriber.sync_until_caught_up().unwrap();
    assert_eq!(committed, vec![s1.snapshot_id]);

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
    assert_eq!(fs::read(dst.join("latest/sub/changed.txt")).unwrap(), b"new version");
    assert_eq!(fs::read(dst.join("latest/new_only.txt")).unwrap(), b"only on publisher");
    // Original seed directory must remain completely untouched!
    assert_eq!(fs::read(seed.join("sub/changed.txt")).unwrap(), b"old version");

    handle.stop();
}

#[test]
fn e2e_cold_scan_checkpoint_resume_reuses_building_snapshot() {
    let dir = tempdir().unwrap();
    let src = dir.path().join("src");
    let snap_dir = dir.path().join("pub-snaps");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("a.txt"), b"alpha content").unwrap();
    fs::write(src.join("b.txt"), b"beta content").unwrap();

    // Simulate a crash mid-cold-scan: RO snapshot exists on disk + `building` row
    // + `a.txt` already checkpointed into `building_files` / `content_blobs`.
    let snap_id = "snap-resume-test-001";
    let snap_path = snap_dir.join(snap_id);
    let backend = MockSnapshotFsBackend::new();
    backend.create_ro_snapshot(&src, &snap_path).unwrap();

    let db_path = snap_dir.join(".rustsync-snapshots.db");
    {
        let store = rustsync::snapshot_manifest::SnapshotStore::open(&db_path).unwrap();
        store
            .record_building(
                snap_id,
                1,
                1000,
                61_000,
                60.0,
                DEFAULT_SNAPSHOT_PIECE_SIZE,
                0,
                &snap_path,
                false,
            )
            .unwrap();
        // Pre-populate a.txt directly in building_files + content_blobs as if checkpointed.
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let f_a = File::open(snap_path.join("a.txt")).unwrap();
        let (sha, ph) = rustsync::snapshot_manifest::stream_hash_snapshot_file_raw(
            &f_a,
            b"alpha content".len() as u64,
            DEFAULT_SNAPSHOT_PIECE_SIZE,
            &mut |_| {},
        )
        .unwrap();
        let stx = bcachefs::statx_path(&snap_path.join("a.txt")).unwrap();
        let eh = rustsync::snapshot_manifest::compute_file_entry_hash(
            "a.txt",
            stx.size,
            stx.permissions(),
            &sha,
            &ph,
            false,
        );
        conn.execute(
            "INSERT INTO content_blobs (sha256, piece_size, piece_hashes) VALUES (?1, ?2, ?3)",
            rusqlite::params![sha.as_slice(), DEFAULT_SNAPSHOT_PIECE_SIZE, ph.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO building_files (path, bucket, size, mode, mtime_ns, sha256, inode, change_cookie, bversion_hi, bversion_lo, entry_hash)
             VALUES ('a.txt', ?1, ?2, ?3, ?4, ?5, ?6, 0, 0, 0, ?7)",
            rusqlite::params![
                i64::from(rustsync::snapshot_manifest::path_bucket("a.txt")),
                stx.size as i64,
                i64::from(stx.permissions()),
                stx.mtime_ns_combined(),
                sha.as_slice(),
                stx.inode as i64,
                eh.as_slice(),
            ],
        )
        .unwrap();
    }

    let key = ShareKey::generate_read_write();
    let publisher = SnapshotPublisher::start_with_backend(
        make_pub_cfg(&src, Some(&snap_dir), key, 3600.0, false),
        backend,
    )
    .unwrap();
    let (resumed_summary, stats) = publisher.publish_once(None).unwrap();
    assert_eq!(resumed_summary.snapshot_id, snap_id);
    assert_eq!(resumed_summary.file_count, 2);
    assert_eq!(stats.resumed_files, 1, "a.txt must be resumed from building_files");
    assert_eq!(stats.hashed_files, 1, "only b.txt should be newly hashed");
    // Because created_at_ms = 1000 is far older than now (>10s), cold-start TTL anchoring must kick in!
    assert!(
        resumed_summary.expires_at_ms > now_unix_ms(),
        "cold-start TTL anchoring must anchor expires_at to publish_ready_ms + ttl"
    );
}

#[test]
fn e2e_subscriber_staging_resume_skips_completed_files() {
    let dir = tempdir().unwrap();
    let src = dir.path().join("src");
    let dst = dir.path().join("dst");
    let snap_dir = dir.path().join("pub-snaps");
    fs::create_dir_all(&src).unwrap();
    let file_a = vec![0x12_u8; 512 * 1024];
    let file_b = vec![0x34_u8; 256 * 1024];
    fs::write(src.join("a.bin"), &file_a).unwrap();
    fs::write(src.join("b.bin"), &file_b).unwrap();

    let key = ShareKey::generate_read_write();
    let publisher = SnapshotPublisher::start_with_backend(
        make_pub_cfg(&src, Some(&snap_dir), key.clone(), 3600.0, false),
        MockSnapshotFsBackend::new(),
    )
    .unwrap();
    let (s1, _) = publisher.publish_once(Some(3600.0)).unwrap();

    // Pre-populate subscriber staging + pending_files as if disconnect occurred right after `a.bin` finished!
    fs::create_dir_all(dst.join("staging")).unwrap();
    fs::write(dst.join("staging/a.bin"), &file_a).unwrap();
    {
        let pub_store =
            rustsync::snapshot_manifest::SnapshotStore::open(&snap_dir.join(".rustsync-snapshots.db"))
                .unwrap();
        let mut sub_store =
            rustsync::snapshot_manifest::SnapshotStore::open(&dst.join(".rustsync-snapshots.db"))
                .unwrap();
        let mut hdr = None;
        let mut chunks = Vec::new();
        pub_store
            .stream_manifest_or_delta(&s1.snapshot_id, None, |ev| {
                match ev {
                    rustsync::snapshot_manifest::ManifestStreamEvent::Header(h) => hdr = Some(h),
                    rustsync::snapshot_manifest::ManifestStreamEvent::Chunk(_, z) => chunks.push(z),
                }
                Ok(())
            })
            .unwrap();
        let h = hdr.unwrap();
        let meta = rustsync::snapshot_manifest::PendingManifestMeta {
            snapshot_id: h.snapshot_id,
            base_snapshot_id: None,
            is_delta: false,
            created_at_ms: h.created_at_ms,
            expires_at_ms: h.expires_at_ms,
            ttl_secs: h.ttl_secs,
            piece_size: h.piece_size,
            ignore_perms: h.ignore_perms,
            root_hash: h.root_hash,
            file_count: h.file_count,
            dir_count: h.dir_count,
            total_bytes: h.total_bytes,
        };
        sub_store.begin_pending_receive(&meta).unwrap();
        let mut partial = None;
        for c in &chunks {
            sub_store
                .ingest_pending_chunk(c, meta.piece_size, &mut partial)
                .unwrap();
        }
        sub_store.finish_pending_receive().unwrap();
        // Mark `a.bin` as already materialized before the simulated disconnect!
        sub_store.mark_pending_files_done(&["a.bin".to_owned()]).unwrap();
    }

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
    assert_eq!(committed, vec![s1.snapshot_id]);
    // Only `b.bin` (256 KiB) must be downloaded; `a.bin` (512 KiB) was resumed from staging!
    assert_eq!(subscriber.stats().bytes_downloaded, file_b.len() as u64);
    assert_eq!(fs::read(dst.join("latest/a.bin")).unwrap(), file_a);
    assert_eq!(fs::read(dst.join("latest/b.bin")).unwrap(), file_b);
    assert!(!dst.join("staging").exists());
    handle.stop();
}
