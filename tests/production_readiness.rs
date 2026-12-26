//! Production-readiness E2E & scale test suite for rustsync:
//! 1. Syncthing-style Staggered versioning (overwrite + delete + 5-tier thinning + empty dir pruning)
//! 2. Real `/data/Sync/all/.stignore` (120 lines + 4 trailing `!` exceptions + built-in excludes)
//! 3. Symlink & special file (FIFO) safety + `--ignore-perms`
//! 4. `--keep-alive` persistent connection past settle window with live incremental propagation
//! 5. Initial alignment without baseline (`--initial-conflict-policy conflict|newer`)
//! 6. 120,000-entry tree construction & `.stignore` evaluation scale/memory benchmark

use rustsync::protocol::{build_file_tree_with_mode, EntryState, EntryType, FileMetadata};
use rustsync::scan::scan_root_with_selection;
use rustsync::secret::ShareKey;
use rustsync::selective::SyncSelection;
use rustsync::srpeh;
use rustsync::sync_session::{InitialConflictPolicy, SyncNode};
use rustsync::versioning::{
    cleanup_archive_at, next_archive_destination, parse_timestamp_utc, VersioningConfig,
};
use rustsync::watcher::{ChangeWatcher, WatchConfig, WatchMode};
use std::fs;
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::tempdir;

fn read_vm_rss_kib() -> Option<u64> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            return rest.split_whitespace().next()?.parse::<u64>().ok();
        }
    }
    None
}

fn find_files_recursive(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if !root.is_dir() {
        return out;
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if entry.file_type().is_ok_and(|ft| ft.is_dir()) {
                stack.push(path);
            } else {
                out.push(path);
            }
        }
    }
    out.sort();
    out
}

fn sync_pair_once(node_a: SyncNode, node_b: SyncNode) {
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);
    let handle = thread::spawn(move || node_a.serve_once(&addr.to_string()));
    thread::sleep(Duration::from_millis(80));
    node_b.connect_srpeh_once(&addr.to_string()).unwrap();
    handle.join().unwrap().unwrap();
}

#[test]
fn staggered_versioning_archives_remote_overwrites_deletions_and_prunes_tiers() {
    let dir_a = tempdir().unwrap();
    let dir_b = tempdir().unwrap();
    let key = ShareKey::generate_read_write();

    // Round 1: initial sync of nested files.
    fs::create_dir_all(dir_a.path().join("docs/sub")).unwrap();
    fs::create_dir_all(dir_a.path().join("obsolete/deep")).unwrap();
    fs::write(dir_a.path().join("docs/sub/plan.txt"), b"version-1").unwrap();
    fs::write(dir_a.path().join("obsolete/deep/old.dat"), b"old-payload").unwrap();

    sync_pair_once(
        SyncNode::new(dir_a.path(), key.clone(), "peer-a").unwrap(),
        SyncNode::new(dir_b.path(), key.clone(), "peer-b").unwrap(),
    );
    assert_eq!(
        fs::read(dir_b.path().join("docs/sub/plan.txt")).unwrap(),
        b"version-1"
    );
    assert_eq!(
        fs::read(dir_b.path().join("obsolete/deep/old.dat")).unwrap(),
        b"old-payload"
    );

    // Round 2: remote overwrite + remote deletion on Peer A.
    // Bump mtime explicitly so file timestamps differ unambiguously.
    thread::sleep(Duration::from_millis(1100));
    fs::write(dir_a.path().join("docs/sub/plan.txt"), b"version-2-updated").unwrap();
    fs::remove_file(dir_a.path().join("obsolete/deep/old.dat")).unwrap();

    sync_pair_once(
        SyncNode::new(dir_a.path(), key.clone(), "peer-a").unwrap(),
        SyncNode::new(dir_b.path(), key.clone(), "peer-b").unwrap(),
    );

    // Peer B has the new version and deleted live file.
    assert_eq!(
        fs::read(dir_b.path().join("docs/sub/plan.txt")).unwrap(),
        b"version-2-updated"
    );
    assert!(!dir_b.path().join("obsolete/deep/old.dat").exists());

    // Peer B archived BOTH the overwritten file AND the deleted file under `.sync/Archive`
    // preserving their full relative directory hierarchy and `~YYYYMMDD-HHMMSS` naming!
    let archive_b = dir_b.path().join(".sync/Archive");
    let archived_files = find_files_recursive(&archive_b);
    assert_eq!(
        archived_files.len(),
        2,
        "expected 2 archived files, got {archived_files:?}"
    );
    let plan_arch = archived_files
        .iter()
        .find(|p| {
            let s = p.to_string_lossy();
            s.contains("docs/sub/plan~") && s.ends_with(".txt")
        })
        .expect("overwritten docs/sub/plan.txt must be archived");
    assert_eq!(fs::read(plan_arch).unwrap(), b"version-1");

    let old_arch = archived_files
        .iter()
        .find(|p| {
            let s = p.to_string_lossy();
            s.contains("obsolete/deep/old~") && s.ends_with(".dat")
        })
        .expect("deleted obsolete/deep/old.dat must be archived");
    assert_eq!(fs::read(old_arch).unwrap(), b"old-payload");

    // Archive directory must NEVER be synced back to Peer A!
    assert!(!dir_a.path().join(".sync/Archive").exists());

    // Verify 5-tier Staggered thinning on Peer B's archive using synthetic timestamps.
    let now = parse_timestamp_utc("20261226-180000").unwrap();
    let cfg = VersioningConfig::default();
    let make_ver = |rel: &str, age: i64| {
        let p = next_archive_destination(&archive_b, rel, now - age).unwrap();
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, format!("age-{age}")).unwrap();
        p
    };
    let keep_30s_a = make_ver("tier/f.bin", 15);
    let drop_30s = make_ver("tier/f.bin", 25);
    let keep_30s_b = make_ver("tier/f.bin", 60);
    let keep_1h_a = make_ver("tier/f.bin", 3700);
    let drop_1h = make_ver("tier/f.bin", 4200);
    let keep_1h_b = make_ver("tier/f.bin", 7500);
    let keep_1d = make_ver("tier/f.bin", 2 * 86_400);
    let drop_1d = make_ver("tier/f.bin", 2 * 86_400 + 3600);
    let keep_1w = make_ver("tier/f.bin", 45 * 86_400);
    let drop_1w = make_ver("tier/f.bin", 47 * 86_400);
    let drop_expired = make_ver("expired_only/g.bin", 400 * 86_400);

    let stats = cleanup_archive_at(dir_b.path(), &cfg, now).unwrap();
    assert!(stats.deleted_files >= 5);
    assert!(keep_30s_a.exists() && keep_30s_b.exists());
    assert!(!drop_30s.exists());
    assert!(keep_1h_a.exists() && keep_1h_b.exists());
    assert!(!drop_1h.exists());
    assert!(keep_1d.exists() && !drop_1d.exists());
    assert!(keep_1w.exists() && !drop_1w.exists());
    assert!(!drop_expired.exists());
    assert!(!archive_b.join("expired_only").exists());
}

#[test]
fn staggered_versioning_disabled_skips_normal_archive() {
    let dir_a = tempdir().unwrap();
    let dir_b = tempdir().unwrap();
    let key = ShareKey::generate_read_write();

    fs::write(dir_a.path().join("item.txt"), b"v1").unwrap();
    sync_pair_once(
        SyncNode::new(dir_a.path(), key.clone(), "a")
            .unwrap()
            .with_versioning(VersioningConfig::disabled()),
        SyncNode::new(dir_b.path(), key.clone(), "b")
            .unwrap()
            .with_versioning(VersioningConfig::disabled()),
    );
    thread::sleep(Duration::from_millis(1100));
    fs::write(dir_a.path().join("item.txt"), b"v2").unwrap();
    sync_pair_once(
        SyncNode::new(dir_a.path(), key.clone(), "a")
            .unwrap()
            .with_versioning(VersioningConfig::disabled()),
        SyncNode::new(dir_b.path(), key, "b")
            .unwrap()
            .with_versioning(VersioningConfig::disabled()),
    );
    assert_eq!(fs::read(dir_b.path().join("item.txt")).unwrap(), b"v2");
    assert!(find_files_recursive(&dir_b.path().join(".sync/Archive")).is_empty());
}

#[test]
fn real_production_stignore_120_lines_and_four_negation_exceptions() {
    let real_stignore = Path::new("/data/Sync/all/.stignore");
    assert!(
        real_stignore.is_file(),
        "expected production /data/Sync/all/.stignore to exist"
    );

    let sel = SyncSelection::all()
        .with_ignore_file(real_stignore)
        .expect("parse real /data/Sync/all/.stignore");
    assert!(
        sel.ignore_rule_count() >= 80,
        "expected >=80 parsed rules from 120-line .stignore, got {}",
        sel.ignore_rule_count()
    );

    // 1. Built-in hard excludes.
    for p in [
        ".sync/rustsync-state.db",
        ".stversions/projects/foo~20261226-000000.txt",
        ".stfolder",
        ".stignore",
        ".stignore.bak-20261029",
        "projects/a/.syncthing.data.bin.tmp",
    ] {
        assert!(!sel.allows_path(p), "built-in exclude failed for {p}");
    }

    // 2. Explicit paths & glob ignores from /data/Sync/all/.stignore.
    for ignored in [
        "projects/2025-08-13-cogbt/riscv-rootfs/etc/passwd",
        "projects/2026-02-11-cc-work/2026-02-28-litellm/data/postgres/PG_VERSION",
        "projects/web-app/node_modules/react/index.js",
        "projects/web-app/NODE_MODULES/react/index.js",
        "projects/py-app/.venv/bin/python",
        "projects/py-app/.venv-312/lib/site.py",
        "projects/py-app/pkg/__pycache__/mod.cpython-312.pyc",
        "projects/rust-app/target/debug/rustsync",
        "projects/rust-app/target/release/rustsync",
        "projects/2024-03-29-blc/prog/target/anything",
        "ouisync/dist/bundle.js",
        "projects/android/app/build/outputs/apk/app.apk",
    ] {
        assert!(!sel.allows_path(ignored), "should ignore {ignored}");
    }

    // Non-exception node_modules directory must be pruned at traversal time!
    assert!(!sel.allows_traversal("projects/web-app/node_modules", true));
    assert!(!sel.allows_traversal("projects/py-app/__pycache__", true));

    // Rust QEMU source target/ MUST NOT be ignored!
    assert!(sel.allows_path("projects/qemu/target/riscv/cpu.c"));
    assert!(sel.allows_traversal("projects/qemu/target", true));

    // 3. All 4 trailing `!` exceptions MUST penetrate earlier ignores AND allow traversal!
    let exceptions = [
        "projects/2025-08-18-miniapp/app/node_modules",
        "projects/2025-08-18-miniapp/app/node_modules/wx/index.js",
        "projects/2025-08-18-miniapp/deep/sub/NODE_MODULES/pkg/a.js",
        "projects/2026-02-11-cc-work/2026-02-24-wechat-miniprogram/pkg/node_modules/x.js",
        "projects/2026-02-11-cc-work/2026-02-13-mt5-wine/drive_c/py/Lib/__pycache__/os.pyc",
        "projects/2026-02-11-cc-work/mt5-wine/prefix/Lib/__PYCACHE__/sys.pyc",
    ];
    for kept in exceptions {
        assert!(sel.allows_path(kept), "trailing ! exception must allow {kept}");
        assert!(
            sel.allows_traversal(kept, true),
            "trailing ! exception must allow traversal of {kept}"
        );
    }

    // 4. E2E two-node sync verifying real .stignore filtering + `!` exception preservation.
    let dir_a = tempdir().unwrap();
    let dir_b = tempdir().unwrap();
    fs::create_dir_all(dir_a.path().join("projects/other/node_modules")).unwrap();
    fs::create_dir_all(dir_a.path().join("projects/2025-08-18-miniapp/app/node_modules/wx")).unwrap();
    fs::create_dir_all(dir_a.path().join("projects/2026-02-11-cc-work/mt5-wine/lib/__pycache__")).unwrap();
    fs::create_dir_all(dir_a.path().join(".stversions")).unwrap();

    fs::write(dir_a.path().join("projects/other/node_modules/skip.js"), b"skip").unwrap();
    fs::write(dir_a.path().join(".stversions/old.txt"), b"skip").unwrap();
    fs::write(
        dir_a.path().join("projects/2025-08-18-miniapp/app/node_modules/wx/keep.js"),
        b"must-keep-wx",
    )
    .unwrap();
    fs::write(
        dir_a.path().join("projects/2026-02-11-cc-work/mt5-wine/lib/__pycache__/keep.pyc"),
        b"must-keep-pyc",
    )
    .unwrap();

    let key = ShareKey::generate_read_write();
    sync_pair_once(
        SyncNode::new(dir_a.path(), key.clone(), "st-a")
            .unwrap()
            .with_selection(sel.clone()),
        SyncNode::new(dir_b.path(), key, "st-b")
            .unwrap()
            .with_selection(sel),
    );

    assert!(!dir_b.path().join("projects/other/node_modules/skip.js").exists());
    assert!(!dir_b.path().join(".stversions/old.txt").exists());
    assert_eq!(
        fs::read(dir_b.path().join("projects/2025-08-18-miniapp/app/node_modules/wx/keep.js")).unwrap(),
        b"must-keep-wx"
    );
    assert_eq!(
        fs::read(dir_b.path().join("projects/2026-02-11-cc-work/mt5-wine/lib/__pycache__/keep.pyc")).unwrap(),
        b"must-keep-pyc"
    );
}

#[test]
fn symlinks_and_special_files_skipped_safely_in_scan_watcher_and_sync() {
    let dir_a = tempdir().unwrap();
    let dir_b = tempdir().unwrap();

    fs::create_dir_all(dir_a.path().join("sub")).unwrap();
    fs::write(dir_a.path().join("sub/real.txt"), b"real-content").unwrap();
    // File symlink, dangling symlink, and circular directory symlink!
    symlink(dir_a.path().join("sub/real.txt"), dir_a.path().join("link.txt")).unwrap();
    symlink("/nonexistent/target/xyz", dir_a.path().join("dangling")).unwrap();
    symlink(dir_a.path(), dir_a.path().join("sub/loop_back")).unwrap();
    // Named FIFO special file.
    let fifo_path = dir_a.path().join("pipe.fifo");
    let c_fifo = std::ffi::CString::new(fifo_path.to_str().unwrap()).unwrap();
    let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo failed");

    // 1. Manifest scanner must not crash.
    let manifest = scan_root_with_selection(dir_a.path(), &SyncSelection::all()).unwrap();
    assert!(manifest.entries.iter().any(|e| e.path == "sub/real.txt"));
    assert!(!manifest.entries.iter().any(|e| e.path == "link.txt"));
    assert!(!manifest.entries.iter().any(|e| e.path == "pipe.fifo"));

    // 2. ChangeWatcher must not crash on circular symlinks or FIFOs.
    let mut watcher = ChangeWatcher::with_config(
        dir_a.path(),
        &SyncSelection::all(),
        rustsync::bcachefs::FsCapabilities::default(),
        0,
        WatchConfig {
            mode: WatchMode::Inotify,
            rescan_interval: Duration::from_secs(3600),
            enable_anchor_snapshot: false,
        },
    );
    let _ = watcher.poll_changes();

    // 3. Full two-node SRPEH sync must succeed and sync only regular files/dirs.
    let key = ShareKey::generate_read_write();
    sync_pair_once(
        SyncNode::new(dir_a.path(), key.clone(), "sym-a").unwrap(),
        SyncNode::new(dir_b.path(), key, "sym-b").unwrap(),
    );
    assert_eq!(
        fs::read(dir_b.path().join("sub/real.txt")).unwrap(),
        b"real-content"
    );
    assert!(!dir_b.path().join("link.txt").exists());
    assert!(!dir_b.path().join("dangling").exists());
    assert!(!dir_b.path().join("pipe.fifo").exists());
}

#[test]
fn ignore_perms_prevents_chmod_churn() {
    let dir_a = tempdir().unwrap();
    let dir_b = tempdir().unwrap();
    let key = ShareKey::generate_read_write();

    let fa = dir_a.path().join("script.sh");
    let fb = dir_b.path().join("script.sh");
    fs::write(&fa, b"#!/bin/sh\necho hi\n").unwrap();
    fs::write(&fb, b"#!/bin/sh\necho hi\n").unwrap();
    fs::set_permissions(&fa, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&fb, fs::Permissions::from_mode(0o600)).unwrap();

    sync_pair_once(
        SyncNode::new(dir_a.path(), key.clone(), "perm-a")
            .unwrap()
            .with_ignore_perms(true),
        SyncNode::new(dir_b.path(), key, "perm-b")
            .unwrap()
            .with_ignore_perms(true),
    );

    let mode_b = fs::metadata(&fb).unwrap().permissions().mode() & 0o7777;
    assert_eq!(
        mode_b, 0o600,
        "--ignore-perms must not chmod existing file on disk"
    );
}

#[test]
fn keep_alive_persists_past_settle_window_and_syncs_live_updates() {
    let dir_a = tempdir().unwrap();
    let dir_b = tempdir().unwrap();
    fs::write(dir_a.path().join("initial.txt"), b"v1-initial").unwrap();

    let key = ShareKey::generate_read_write();
    let node_a = SyncNode::new(dir_a.path(), key.clone(), "ka-a")
        .unwrap()
        .with_keep_alive(true);
    let node_b = SyncNode::new(dir_b.path(), key.clone(), "ka-b")
        .unwrap()
        .with_keep_alive(true);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    // Establish one persistent SRPEH connection and hold a clone of the raw socket
    // so the test can cleanly close the connection after verification.
    let key_srv = key.clone();
    let srv_handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        stream.set_write_timeout(Some(Duration::from_secs(30))).unwrap();
        let material = srpeh::server_handshake_material(&mut stream, &key_srv).unwrap();
        let peer_enc = material.peer_is_encrypted_only();
        stream
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let mut srpeh_stream = material.server_stream(stream);
        let _ = node_a.run_connection(&mut srpeh_stream, false, peer_enc);
    });

    let mut client_tcp = TcpStream::connect(addr).unwrap();
    client_tcp
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    client_tcp
        .set_write_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let shutdown_handle = client_tcp.try_clone().unwrap();
    let material = srpeh::client_handshake_material(&mut client_tcp, &key).unwrap();
    let peer_enc = material.peer_is_encrypted_only();
    client_tcp
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let cli_handle = thread::spawn(move || {
        let mut srpeh_stream = material.client_stream(client_tcp);
        let _ = node_b.run_connection(&mut srpeh_stream, true, peer_enc);
    });

    // Wait for initial sync.
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if dir_b.path().join("initial.txt").exists() {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(
        fs::read(dir_b.path().join("initial.txt")).unwrap(),
        b"v1-initial"
    );

    // Wait 7 seconds — well past SYNC_SETTLE_SECONDS (5s) — to prove the
    // keep-alive connection stays open without disconnecting or reconnecting!
    thread::sleep(Duration::from_secs(7));
    assert!(!srv_handle.is_finished(), "server exited during keep-alive");
    assert!(!cli_handle.is_finished(), "client exited during keep-alive");

    // Mutate Peer A over the SAME persistent connection.
    fs::write(dir_a.path().join("post-settle.txt"), b"arrived-over-keepalive").unwrap();
    fs::write(dir_a.path().join("initial.txt"), b"v2-live-edit").unwrap();

    let deadline2 = Instant::now() + Duration::from_secs(12);
    while Instant::now() < deadline2 {
        let got_new = dir_b.path().join("post-settle.txt").exists();
        let got_edit = fs::read(dir_b.path().join("initial.txt"))
            .map(|b| b == b"v2-live-edit")
            .unwrap_or(false);
        if got_new && got_edit {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }

    assert_eq!(
        fs::read(dir_b.path().join("post-settle.txt")).unwrap(),
        b"arrived-over-keepalive"
    );
    assert_eq!(
        fs::read(dir_b.path().join("initial.txt")).unwrap(),
        b"v2-live-edit"
    );
    // And the overwritten `initial.txt` was archived!
    let archived = find_files_recursive(&dir_b.path().join(".sync/Archive"));
    assert!(
        archived
            .iter()
            .any(|p| fs::read(p).map(|b| b == b"v1-initial").unwrap_or(false)),
        "live overwrite over keep-alive must archive previous version"
    );

    // Tear down the persistent TCP connection cleanly.
    let _ = shutdown_handle.shutdown(Shutdown::Both);
    let _ = cli_handle.join();
    let _ = srv_handle.join();
}

#[test]
fn initial_alignment_zero_conflict_for_identical_and_newer_policy_archives_older() {
    let key = ShareKey::generate_read_write();

    // Case 1: Identical pre-existing files + differing file under `newer` policy.
    let dir_a = tempdir().unwrap();
    let dir_b = tempdir().unwrap();

    fs::write(dir_a.path().join("same.bin"), b"identical-content-12345").unwrap();
    fs::write(dir_b.path().join("same.bin"), b"identical-content-12345").unwrap();

    let na = dir_a.path().join("notes.txt");
    let nb = dir_b.path().join("notes.txt");
    fs::write(&na, b"newer-from-s500").unwrap();
    fs::write(&nb, b"older-from-dec21").unwrap();
    filetime::set_file_mtime(&na, filetime::FileTime::from_unix_time(1_766_700_000, 0)).unwrap();
    filetime::set_file_mtime(&nb, filetime::FileTime::from_unix_time(1_766_200_000, 0)).unwrap();

    sync_pair_once(
        SyncNode::new(dir_a.path(), key.clone(), "init-a")
            .unwrap()
            .with_initial_conflict_policy(InitialConflictPolicy::Newer),
        SyncNode::new(dir_b.path(), key.clone(), "init-b")
            .unwrap()
            .with_initial_conflict_policy(InitialConflictPolicy::Newer),
    );

    assert!(!dir_a.path().join("same.bin.Conflict").exists());
    assert!(!dir_b.path().join("same.bin.Conflict").exists());
    assert!(!dir_b.path().join("notes.txt.Conflict").exists());
    assert_eq!(fs::read(&na).unwrap(), b"newer-from-s500");
    assert_eq!(fs::read(&nb).unwrap(), b"newer-from-s500");
    // Older Dec-21 copy on Peer B was safely preserved in Staggered Archive!
    let archived = find_files_recursive(&dir_b.path().join(".sync/Archive"));
    assert!(
        archived
            .iter()
            .any(|p| fs::read(p).map(|b| b == b"older-from-dec21").unwrap_or(false)),
        "initial newer overwrite must archive older file in .sync/Archive"
    );

    // Case 2: Default `conflict` policy preserves `.Conflict` sibling.
    let dir_c = tempdir().unwrap();
    let dir_d = tempdir().unwrap();
    let nc = dir_c.path().join("doc.txt");
    let nd = dir_d.path().join("doc.txt");
    fs::write(&nc, b"side-c").unwrap();
    fs::write(&nd, b"side-d").unwrap();
    filetime::set_file_mtime(&nc, filetime::FileTime::from_unix_time(1_766_700_000, 0)).unwrap();
    filetime::set_file_mtime(&nd, filetime::FileTime::from_unix_time(1_766_200_000, 0)).unwrap();

    sync_pair_once(
        SyncNode::new(dir_c.path(), key.clone(), "init-c").unwrap(),
        SyncNode::new(dir_d.path(), key, "init-d").unwrap(),
    );
    assert!(
        dir_c.path().join("doc.txt.Conflict").exists()
            || dir_d.path().join("doc.txt.Conflict").exists(),
        "default conflict policy must preserve .Conflict copy on divergent initial files"
    );
}

#[test]
fn scale_benchmark_120k_entries_tree_and_stignore_no_quadratic_blowup() {
    const DIRS: usize = 1200;
    const FILES_PER_DIR: usize = 100; // 120,000 files + 1,200 dirs = 121,200 entries

    let rss_start = read_vm_rss_kib().unwrap_or(0);
    let mut entries = Vec::with_capacity(DIRS * (FILES_PER_DIR + 1));
    let owner = [0x42_u8; 20];
    let sig = vec![0x11_u8; 64];

    for d in 0..DIRS {
        let dir_name = format!("dir_{d:04}");
        entries.push(FileMetadata {
            relative_path: vec!["projects".to_owned(), dir_name.clone()],
            entry_type: EntryType::Directory,
            size: 0,
            mode: 0o755,
            mtime_seconds: 1_766_000_000,
            time_seconds: 1_766_000_000,
            state: EntryState::Active,
            file_hash: [0_u8; 20],
            piece_hashes: Vec::new(),
            piece_count: 0,
            random_prefix: Vec::new(),
            owner,
            otime: 1_766_000_000,
            write_times: 2,
            signature: sig.clone(),
            encrypted_path: None,
            encrypted_epart: None,
            encrypted_main: None,
            cached_metadata_hash: None,
            has_encrypted_wire: false,
        });
        for f in 0..FILES_PER_DIR {
            let mut hash = [0_u8; 20];
            hash[0..4].copy_from_slice(&(d as u32).to_le_bytes());
            hash[4..8].copy_from_slice(&(f as u32).to_le_bytes());
            entries.push(FileMetadata {
                relative_path: vec![
                    "projects".to_owned(),
                    dir_name.clone(),
                    format!("file_{f:03}.dat"),
                ],
                entry_type: EntryType::RegularFile,
                size: 4096,
                mode: 0o644,
                mtime_seconds: 1_766_000_000,
                time_seconds: 1_766_000_000,
                state: EntryState::Active,
                file_hash: hash,
                piece_hashes: Vec::new(),
                piece_count: 1,
                random_prefix: Vec::new(),
                owner,
                otime: 1_766_000_000,
                write_times: 2,
                signature: sig.clone(),
                encrypted_path: None,
                encrypted_epart: None,
                encrypted_main: None,
                cached_metadata_hash: None,
                has_encrypted_wire: false,
            });
        }
    }
    let rss_after_entries = read_vm_rss_kib().unwrap_or(0);

    // 1. O(N) Merkle tree construction benchmark on 121,200 entries.
    let t0 = Instant::now();
    let tree = build_file_tree_with_mode(entries.iter(), false).unwrap();
    let tree_elapsed = t0.elapsed();
    let rss_after_tree = read_vm_rss_kib().unwrap_or(0);

    assert_ne!(tree.root_hash, [0_u8; 20]);
    assert!(tree.node("projects/dir_0500").is_some());
    assert!(tree.node("projects/dir_0500/file_050.dat").is_some());

    // 2. Evaluate all 120 real `/data/Sync/all/.stignore` rules over 100,000 paths.
    let sel = SyncSelection::all()
        .with_ignore_file(Path::new("/data/Sync/all/.stignore"))
        .unwrap();
    let t1 = Instant::now();
    let mut allowed = 0usize;
    for i in 0..100_000usize {
        let path = match i % 5 {
            0 => "projects/2026-02-11-cc-work/app/src/main.rs",
            1 => "projects/web-app/node_modules/lodash/index.js",
            2 => "projects/2025-08-18-miniapp/app/node_modules/wx/a.js",
            3 => "projects/2026-02-11-cc-work/2026-02-13-mt5-wine/lib/__pycache__/x.pyc",
            _ => "Pictures/2026/IMG_0001.JPG",
        };
        if sel.allows_path(path) {
            allowed += 1;
        }
    }
    let ignore_elapsed = t1.elapsed();
    assert_eq!(allowed, 80_000);

    eprintln!(
        "[SCALE-BENCH] 121,200 entries: build_file_tree={:.3}s, entries_RSS={:.1} MiB, tree_RSS_delta={:.1} MiB; 100k .stignore evals={:.3}s ({:.0} paths/s)",
        tree_elapsed.as_secs_f64(),
        rss_after_entries.saturating_sub(rss_start) as f64 / 1024.0,
        rss_after_tree.saturating_sub(rss_after_entries) as f64 / 1024.0,
        ignore_elapsed.as_secs_f64(),
        100_000.0 / ignore_elapsed.as_secs_f64().max(1e-9),
    );
}
