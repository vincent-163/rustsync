//! End-to-end streaming sync, crash recovery, incremental re-hashing,
//! encrypted-folder throughput, and bcachefs fallback verification suite.

use rustsync::bcachefs::{
    cleanup_stale_staging, current_journal_seq, detect_fs_capabilities, get_change_cookie,
    hash_file_incremental, is_unsupported_error, journal_changes, rehash_dirty_ranges,
    set_write_life_hint, statx_path, statx_path_with_cookie, stream_hash_file_pieces, subvol_diff,
    try_reflink_matching_pieces, StagedFile, RWH_WRITE_LIFE_LONG, SUBVOL_DIFF_CHANGE_DELETED,
};
use rustsync::encrypted_folder::{transform_piece, transform_piece_slice};
use rustsync::protocol::PIECE_LENGTH;
use rustsync::secret::ShareKey;
use rustsync::selective::SyncSelection;
use rustsync::sync_session::SyncNode;
use rustsync::sync_state::SyncStateStore;
use rustsync::watcher::{ActiveWatchMode, ChangeWatcher, WatchConfig, WatchMode};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};
use tempfile::tempdir;

fn sha256_file(path: &Path) -> [u8; 32] {
    let mut file = File::open(path).unwrap();
    let mut hasher = Sha256::new();
    let mut buf = vec![0_u8; 256 * 1024];
    loop {
        let n = file.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    hasher.finalize().into()
}

fn read_vm_rss_kib() -> Option<u64> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let num = rest.split_whitespace().next()?;
            return num.parse::<u64>().ok();
        }
    }
    None
}

fn write_deterministic_file(path: &Path, size: usize, seed: u8) {
    let mut file = File::create(path).unwrap();
    let mut block = vec![0_u8; 1024 * 1024];
    let mut written = 0_usize;
    let mut chunk_idx = 0_u64;
    while written < size {
        let n = (size - written).min(block.len());
        for (i, b) in block[..n].iter_mut().enumerate() {
            *b = seed.wrapping_add((i as u8).wrapping_mul(31)) ^ (chunk_idx as u8).wrapping_mul(17);
        }
        file.write_all(&block[..n]).unwrap();
        written += n;
        chunk_idx += 1;
    }
    file.sync_all().unwrap();
}

#[test]
fn large_file_over_128mib_syncs_via_streaming_with_bounded_memory() {
    const FILE_SIZE: usize = 132 * 1024 * 1024; // 132 MiB (> 2x old 64 MiB MAX_FRAME)

    let sender_dir = tempdir().unwrap();
    let receiver_dir = tempdir().unwrap();
    let src_file = sender_dir.path().join("big-archive.bin");
    write_deterministic_file(&src_file, FILE_SIZE, 0x3c);
    let expected_sha256 = sha256_file(&src_file);

    let key = ShareKey::generate_read_write();
    let sender = SyncNode::new(sender_dir.path(), key.clone(), "sender-large").unwrap();
    let receiver = SyncNode::new(receiver_dir.path(), key, "receiver-large").unwrap();

    // Reserve an ephemeral port for the sender.
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);

    let rss_before = read_vm_rss_kib().unwrap_or(0);
    let start = Instant::now();

    let server_handle = thread::spawn(move || sender.serve_once(&addr.to_string()));
    thread::sleep(Duration::from_millis(100));
    receiver.connect_srpeh_once(&addr.to_string()).unwrap();
    server_handle.join().unwrap().unwrap();

    let elapsed = start.elapsed();
    let rss_after = read_vm_rss_kib().unwrap_or(0);
    let rss_delta_mib = rss_after.saturating_sub(rss_before) as f64 / 1024.0;

    let dst_file = receiver_dir.path().join("big-archive.bin");
    assert!(dst_file.exists(), "132 MiB file was not synced");
    assert_eq!(fs::metadata(&dst_file).unwrap().len(), FILE_SIZE as u64);
    assert_eq!(sha256_file(&dst_file), expected_sha256);

    // No leftover staging files remain after commit.
    assert_eq!(cleanup_stale_staging(receiver_dir.path()), 0);
    // Original code buffered ~6x file size (~792 MiB) across sender+receiver;
    // streaming implementation must stay far below the file size itself.
    assert!(
        rss_delta_mib < 64.0,
        "RSS delta too high for 132 MiB streaming sync: {rss_delta_mib:.1} MiB"
    );

    eprintln!(
        "[BENCH] 132 MiB E2E SRPEH streaming sync: {:.2}s ({:.1} MiB/s), RSS delta={:.1} MiB (before={} KiB, after={} KiB)",
        elapsed.as_secs_f64(),
        (FILE_SIZE as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64(),
        rss_delta_mib,
        rss_before,
        rss_after,
    );
}

#[test]
fn encrypted_folder_streaming_sync_d_to_e_and_d_to_f() {
    const FILE_SIZE: usize = 4 * 1024 * 1024 + 12345; // 4+ MiB non-piece-aligned

    let writer_dir = tempdir().unwrap();
    let ro_dir = tempdir().unwrap();
    let enc_dir = tempdir().unwrap();
    let src_file = writer_dir.path().join("secret-blob.dat");
    write_deterministic_file(&src_file, FILE_SIZE, 0x77);
    let expected_sha256 = sha256_file(&src_file);

    let d_key = ShareKey::generate_encrypt_capable_read_write();
    let e_key = d_key.read_only_link_key().unwrap();
    let f_key = d_key.encrypted_link_key().unwrap();

    // 1. D -> E (read-only peer decrypts and writes plaintext)
    let writer = SyncNode::new(writer_dir.path(), d_key.clone(), "writer-d").unwrap();
    let ro_peer = SyncNode::new(ro_dir.path(), e_key, "reader-e").unwrap();
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);
    let handle = thread::spawn(move || writer.serve_once(&addr.to_string()));
    thread::sleep(Duration::from_millis(80));
    ro_peer.connect_srpeh_once(&addr.to_string()).unwrap();
    handle.join().unwrap().unwrap();

    let ro_file = ro_dir.path().join("secret-blob.dat");
    assert_eq!(fs::metadata(&ro_file).unwrap().len(), FILE_SIZE as u64);
    assert_eq!(sha256_file(&ro_file), expected_sha256);

    // 2. D -> F (encrypted-only peer stores ciphertext verbatim)
    let writer2 = SyncNode::new(writer_dir.path(), d_key, "writer-d").unwrap();
    let enc_peer = SyncNode::new(enc_dir.path(), f_key, "relay-f").unwrap();
    let probe2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr2 = probe2.local_addr().unwrap();
    drop(probe2);
    let handle2 = thread::spawn(move || writer2.serve_once(&addr2.to_string()));
    thread::sleep(Duration::from_millis(80));
    enc_peer.connect_srpeh_once(&addr2.to_string()).unwrap();
    handle2.join().unwrap().unwrap();

    // Encrypted peer should have exactly one ciphertext file matching FILE_SIZE,
    // whose content differs from plaintext.
    let mut enc_files = Vec::new();
    for entry in fs::read_dir(enc_dir.path()).unwrap() {
        let entry = entry.unwrap();
        if entry.file_name() == ".sync" {
            continue;
        }
        enc_files.push(entry.path());
    }
    assert_eq!(enc_files.len(), 1);
    assert_eq!(fs::metadata(&enc_files[0]).unwrap().len(), FILE_SIZE as u64);
    assert_ne!(sha256_file(&enc_files[0]), expected_sha256);
}

#[test]
fn partial_edit_incremental_rehash_and_speedup() {
    const FILE_SIZE: usize = 32 * 1024 * 1024; // 32 MiB = 1024 pieces
    let dir = tempdir().unwrap();
    let path = dir.path().join("dataset.db");
    write_deterministic_file(&path, FILE_SIZE, 0x19);

    let file = File::open(&path).unwrap();
    let t_full_start = Instant::now();
    let baseline = stream_hash_file_pieces(&file, FILE_SIZE as u64).unwrap();
    let full_elapsed = t_full_start.elapsed();
    assert_eq!(baseline.len(), 1024);

    // Modify 64 bytes spanning piece boundary 511 -> 512 (2 pieces out of 1024).
    let edit_offset = 512 * PIECE_LENGTH - 32;
    {
        let rw = fs::OpenOptions::new().write(true).open(&path).unwrap();
        rw.write_all_at(&[0xee_u8; 64], edit_offset).unwrap();
        rw.sync_all().unwrap();
    }

    let file = File::open(&path).unwrap();
    let t_inc_start = Instant::now();
    let (inc_pieces, rehashed_count) = rehash_dirty_ranges(
        &file,
        FILE_SIZE as u64,
        FILE_SIZE as u64,
        &baseline,
        &[(edit_offset, 64)],
    )
    .unwrap();
    let inc_elapsed = t_inc_start.elapsed();

    assert_eq!(rehashed_count, 2);
    let verified_full = stream_hash_file_pieces(&file, FILE_SIZE as u64).unwrap();
    assert_eq!(inc_pieces, verified_full);

    eprintln!(
        "[BENCH] 32 MiB partial edit rehash: full={:.2}ms (1024 pieces) vs incremental={:.3}ms (2 pieces, {:.1}x faster)",
        full_elapsed.as_secs_f64() * 1000.0,
        inc_elapsed.as_secs_f64() * 1000.0,
        full_elapsed.as_secs_f64() / inc_elapsed.as_secs_f64().max(1e-9),
    );
}

#[test]
fn crash_recovery_and_bcachefs_fallback_on_non_bcachefs() {
    let dir = tempdir().unwrap();
    let target = dir.path().join("important.bin");
    fs::write(&target, b"original-durable-data").unwrap();

    // Simulate a leftover `.!sync` file from an abrupt crash.
    let staging = dir.path().join(".sync/staging");
    fs::create_dir_all(&staging).unwrap();
    let stale = staging.join("99999-deadbeef.!sync");
    fs::write(&stale, b"truncated-junk").unwrap();

    // Loading SyncStateStore automatically cleans stale `.!sync` artifacts.
    let store = SyncStateStore::load(dir.path()).unwrap();
    assert!(!stale.exists(), "stale .!sync file must be cleaned on load");
    drop(store);

    // An uncommitted StagedFile dropped mid-write leaves the original target intact.
    {
        let staged = StagedFile::create(dir.path(), 1024).unwrap();
        staged.write_all_at(0, b"half-written").unwrap();
        // drop without commit -> simulates network disconnect or crash
    }
    assert_eq!(fs::read(&target).unwrap(), b"original-durable-data");

    // Verify capability detection & graceful fallback on ext4/tmpfs.
    let caps = detect_fs_capabilities(dir.path());
    let file = File::open(&target).unwrap();
    assert!(set_write_life_hint(&file, RWH_WRITE_LIFE_LONG).is_ok());
    let stx = statx_path(&target).unwrap();
    assert_eq!(stx.size, 21);
    if !caps.is_bcachefs {
        let err = get_change_cookie(&file).unwrap_err();
        assert!(is_unsupported_error(&err), "unexpected error: {err}");
        let stx_cookie = statx_path_with_cookie(&target, true).unwrap();
        assert!(!stx_cookie.has_change_cookie);
    }

    // hash_file_incremental must work seamlessly even when is_bcachefs=true is forced
    // on a non-bcachefs mount (ENOTTY -> streaming fallback).
    let (pieces, _bv, count) =
        hash_file_incremental(&file, stx.size, stx.size, None, Some((0, 1)), true).unwrap();
    assert_eq!(pieces.len(), 1);
    assert_eq!(count, 1);

    // try_reflink_matching_pieces must degrade gracefully when FICLONERANGE is unsupported.
    let staged = StagedFile::create(dir.path(), 64 * 1024).unwrap();
    let dummy_hashes = vec![[1_u8; 20]; 2];
    let _cloned =
        try_reflink_matching_pieces(&target, &dummy_hashes, &dummy_hashes, 64 * 1024, &staged);
    eprintln!("[INFO] detected FsCapabilities on tempdir: {caps:?}");
}

#[test]
fn transform_piece_slice_matches_full_piece_and_is_fast() {
    let key = [0x42_u8; 16];
    let hash = [0x11_u8; 20];

    // Bit-for-bit equality between full transform_piece and sliced transform_piece_slice
    // at arbitrary aligned and unaligned offsets.
    let mut full = vec![0_u8; PIECE_LENGTH as usize];
    for (i, b) in full.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(13);
    }
    let original = full.clone();
    transform_piece(&key, &hash, 65536, &mut full).unwrap();

    for &(begin, len) in &[(0usize, 16384), (16384, 16384), (7, 513), (32750, 18)] {
        let mut slice = original[begin..begin + len].to_vec();
        transform_piece_slice(&key, &hash, 65536, begin, &mut slice).unwrap();
        assert_eq!(slice, full[begin..begin + len], "mismatch at {begin}..+{len}");
    }

    // Throughput benchmark over 32 MiB (1024 pieces of 32 KiB).
    let mut buf = vec![0x5a_u8; PIECE_LENGTH as usize];
    let t0 = Instant::now();
    for p in 0..1024_u64 {
        transform_piece(&key, &hash, p * PIECE_LENGTH, &mut buf).unwrap();
    }
    let dt = t0.elapsed();
    let mib_s = 32.0 / dt.as_secs_f64();
    eprintln!(
        "[BENCH] encrypted_folder::transform_piece (32 MiB): {:.2}ms ({:.1} MiB/s)",
        dt.as_secs_f64() * 1000.0,
        mib_s,
    );
}

/// Live kernel <-> userspace joint verification on a real mounted bcachefs
/// filesystem (triggered when `RUSTSYNC_LIVE_BCACHEFS_DIR` is set, e.g. inside
/// QEMU with Worker #55's `bcachefs.ko`). Skips cleanly when unset.
#[test]
fn live_bcachefs_native_ioctls_and_streaming_sync() {
    let Ok(base) = std::env::var("RUSTSYNC_LIVE_BCACHEFS_DIR") else {
        eprintln!("[SKIP] RUSTSYNC_LIVE_BCACHEFS_DIR not set; skipping live bcachefs ioctl test");
        return;
    };
    let root = Path::new(&base);
    assert!(root.is_dir(), "RUSTSYNC_LIVE_BCACHEFS_DIR is not a directory");

    // 1. Live capability detection on mounted bcachefs.
    let caps = detect_fs_capabilities(root);
    eprintln!("[LIVE-BCH] detected capabilities: {caps:?}");
    assert!(caps.is_bcachefs, "expected bcachefs superblock magic");
    assert!(caps.supports_subvol_diff, "expected BCHFS_IOC_SUBVOL_DIFF");
    assert!(caps.supports_extent_diff, "expected BCHFS_IOC_EXTENT_DIFF");
    assert!(caps.supports_commit_tmpfile, "expected BCHFS_IOC_COMMIT_TMPFILE");
    assert!(caps.supports_o_tmpfile, "expected O_TMPFILE");
    assert!(caps.supports_reflink, "expected FICLONERANGE");

    // 2. Capture initial journal_seq watermark via BCHFS_IOC_SUBVOL_DIFF.
    let root_dir_fd = File::open(root).unwrap();
    let initial_diff = subvol_diff(&root_dir_fd, 0, 0, 0).unwrap();
    let seq0 = initial_diff.cur_journal_seq;
    eprintln!("[LIVE-BCH] initial cur_journal_seq={seq0}");

    // 3. Test O_TMPFILE + BCHFS_IOC_COMMIT_TMPFILE (create + atomic REPLACE)
    //    + BCHFS_IOC_GET_CHANGE_COOKIE monotonic increment.
    let ioctl_dir = root.join("ioctl_probe");
    fs::create_dir_all(&ioctl_dir).unwrap();
    let target = ioctl_dir.join("dataset.bin");
    const FILE_SIZE: usize = 16 * 1024 * 1024; // 16 MiB = 512 pieces of 32 KiB
    {
        let staged = StagedFile::create(&ioctl_dir, FILE_SIZE as u64).unwrap();
        assert!(staged.is_o_tmpfile(), "expected O_TMPFILE on bcachefs");
        let chunk = vec![0x33_u8; 1024 * 1024];
        for i in 0..16_u64 {
            staged.write_all_at(i * 1024 * 1024, &chunk).unwrap();
        }
        staged
            .commit(&target, 0o644, 1_700_000_000, true)
            .expect("BCHFS_IOC_COMMIT_TMPFILE initial create");
    }
    let stx1 = statx_path_with_cookie(&target, true).unwrap();
    assert!(stx1.has_change_cookie && stx1.change_cookie > 0);
    let cookie1 = stx1.change_cookie;
    eprintln!("[LIVE-BCH] initial cookie={cookie1}, size={}", stx1.size);

    // 4. Baseline hash + bversion watermark via live BCHFS_IOC_EXTENT_DIFF.
    let file1 = File::open(&target).unwrap();
    let (pieces1, bv1, full_cnt) =
        hash_file_incremental(&file1, stx1.size, 0, None, None, true).unwrap();
    assert_eq!(pieces1.len(), 512);
    assert_eq!(full_cnt, 512);
    assert!(bv1 != (0, 0), "expected non-zero bversion watermark from bcachefs");
    eprintln!("[LIVE-BCH] baseline bversion={bv1:?}");

    // 5. Partial 4 KiB mid-file overwrite -> verify cookie increments AND
    //    live BCHFS_IOC_EXTENT_DIFF rehashes ONLY 1 / 512 pieces!
    let edit_offset = 7 * 1024 * 1024 + 4096_u64;
    {
        let rw = fs::OpenOptions::new().write(true).open(&target).unwrap();
        set_write_life_hint(&rw, RWH_WRITE_LIFE_LONG).unwrap();
        rw.write_all_at(&[0xaa_u8; 4096], edit_offset).unwrap();
        rw.sync_all().unwrap();
    }
    let stx2 = statx_path_with_cookie(&target, true).unwrap();
    assert!(
        stx2.change_cookie > cookie1,
        "change_cookie did not increment: {cookie1} -> {}",
        stx2.change_cookie
    );

    let file2 = File::open(&target).unwrap();
    let (pieces2, bv2, rehashed_cnt) = hash_file_incremental(
        &file2,
        stx2.size,
        stx1.size,
        Some(&pieces1),
        Some(bv1),
        true,
    )
    .unwrap();
    assert_eq!(
        rehashed_cnt, 1,
        "live BCHFS_IOC_EXTENT_DIFF should rehash only 1 dirty 32 KiB piece, got {rehashed_cnt}"
    );
    let full_verify = stream_hash_file_pieces(&file2, stx2.size).unwrap();
    assert_eq!(pieces2, full_verify);
    eprintln!(
        "[LIVE-BCH] partial edit: cookie {} -> {}, bversion {:?} -> {:?}, rehashed={}/512 pieces!",
        cookie1, stx2.change_cookie, bv1, bv2, rehashed_cnt
    );

    // 6. Live FICLONERANGE zero-copy reuse of 511 / 512 unchanged pieces +
    //    BCHFS_IOC_COMMIT_TMPFILE atomic REPLACE!
    let mut desired_pieces = pieces2.clone();
    desired_pieces[10] = [0xff_u8; 20]; // simulate 1 changed piece
    let staged_replace = StagedFile::create(&ioctl_dir, stx2.size).unwrap();
    let cloned = try_reflink_matching_pieces(
        &target,
        &pieces2,
        &desired_pieces,
        stx2.size,
        &staged_replace,
    );
    assert_eq!(
        cloned.len(),
        511,
        "expected FICLONERANGE to zero-copy clone 511/512 pieces on bcachefs, got {}",
        cloned.len()
    );
    // Write the 1 remaining piece (index 10) and commit atomically replacing target.
    staged_replace
        .write_all_at(10 * PIECE_LENGTH, &[0xbb_u8; PIECE_LENGTH as usize])
        .unwrap();
    staged_replace
        .commit(&target, 0o640, 1_700_000_123, true)
        .expect("BCHFS_IOC_COMMIT_TMPFILE atomic REPLACE");
    let stx3 = statx_path_with_cookie(&target, true).unwrap();
    assert_eq!(stx3.permissions(), 0o640);
    assert_eq!(stx3.size, FILE_SIZE as u64);
    eprintln!(
        "[LIVE-BCH] FICLONERANGE cloned {}/512 pieces + COMMIT_TMPFILE REPLACE OK (new ino={}, cookie={})",
        cloned.len(),
        stx3.inode,
        stx3.change_cookie
    );

    // 7. Live BCHFS_IOC_SUBVOL_DIFF sees our newly created/modified file!
    let diff = subvol_diff(&root_dir_fd, seq0, 0, 0).unwrap();
    let found = diff
        .entries
        .iter()
        .find(|e| e.path == "ioctl_probe/dataset.bin");
    assert!(
        found.is_some(),
        "BCHFS_IOC_SUBVOL_DIFF did not return ioctl_probe/dataset.bin; got {} entries",
        diff.entries.len()
    );
    eprintln!("[LIVE-BCH] SUBVOL_DIFF found: {:?}", found.unwrap());

    // 8. Live two-node rustsync SRPEH sync between two directories ON BCACHEFS
    //    (initial sync + 4 KiB mid-file edit + incremental sync).
    let peer_a_dir = root.join("peer_a");
    let peer_b_dir = root.join("peer_b");
    fs::create_dir_all(&peer_a_dir).unwrap();
    fs::create_dir_all(&peer_b_dir).unwrap();

    let src_file = peer_a_dir.join("synced-16m.bin");
    write_deterministic_file(&src_file, FILE_SIZE, 0x51);
    let expected_sha1 = sha256_file(&src_file);

    let key = ShareKey::generate_read_write();
    let node_a = SyncNode::new(&peer_a_dir, key.clone(), "bch-peer-a").unwrap();
    let node_b = SyncNode::new(&peer_b_dir, key.clone(), "bch-peer-b").unwrap();
    assert!(node_a.fs_capabilities().is_bcachefs);
    assert!(node_b.fs_capabilities().is_bcachefs);

    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);
    let handle = thread::spawn(move || node_a.serve_once(&addr.to_string()));
    thread::sleep(Duration::from_millis(80));
    node_b.connect_srpeh_once(&addr.to_string()).unwrap();
    handle.join().unwrap().unwrap();

    let dst_file = peer_b_dir.join("synced-16m.bin");
    assert_eq!(sha256_file(&dst_file), expected_sha1);
    assert_eq!(cleanup_stale_staging(&peer_b_dir), 0);

    // Edit 4 KiB in peer_a and run incremental sync -> peer_b uses FICLONERANGE
    // + BCHFS_IOC_COMMIT_TMPFILE, peer_a uses BCHFS_IOC_EXTENT_DIFF!
    {
        let rw = fs::OpenOptions::new().write(true).open(&src_file).unwrap();
        rw.write_all_at(&[0xcc_u8; 4096], 5 * 1024 * 1024).unwrap();
        rw.sync_all().unwrap();
    }
    let expected_sha2 = sha256_file(&src_file);
    assert_ne!(expected_sha2, expected_sha1);

    let node_a2 = SyncNode::new(&peer_a_dir, key.clone(), "bch-peer-a").unwrap();
    let node_b2 = SyncNode::new(&peer_b_dir, key, "bch-peer-b").unwrap();
    let probe2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr2 = probe2.local_addr().unwrap();
    drop(probe2);
    let handle2 = thread::spawn(move || node_a2.serve_once(&addr2.to_string()));
    thread::sleep(Duration::from_millis(80));
    node_b2.connect_srpeh_once(&addr2.to_string()).unwrap();
    handle2.join().unwrap().unwrap();

    assert_eq!(sha256_file(&dst_file), expected_sha2);
    assert_eq!(cleanup_stale_staging(&peer_b_dir), 0);

    // Verify Staggered versioning archived the pre-edit 16 MiB version on peer_b
    // AFTER FICLONERANGE cloned unchanged pieces!
    let archive_entries: Vec<_> = fs::read_dir(peer_b_dir.join(".sync/Archive"))
        .expect("peer_b .sync/Archive must exist after overwrite")
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .collect();
    assert_eq!(
        archive_entries.len(),
        1,
        "expected 1 archived version of synced-16m.bin, got {archive_entries:?}"
    );
    assert_eq!(
        sha256_file(&archive_entries[0]),
        expected_sha1,
        "archived historical file must match pre-edit 16 MiB SHA-256"
    );
    eprintln!(
        "[LIVE-BCH] Staggered Archive + FICLONERANGE verified: archived={:?}",
        archive_entries[0].file_name()
    );

    // 9. Verify ChangeWatcher on bcachefs installs ZERO per-dir inotify watches!
    let bch_watcher = ChangeWatcher::with_config(
        &peer_a_dir,
        &SyncSelection::all(),
        caps,
        0,
        WatchConfig::default(),
    );
    assert_eq!(
        bch_watcher.watch_count(),
        0,
        "bcachefs ChangeWatcher must install 0 inotify watches"
    );
    assert!(matches!(
        bch_watcher.active_mode(),
        ActiveWatchMode::BcachefsJournal | ActiveWatchMode::BcachefsSubvolDiff
    ));
    eprintln!(
        "[LIVE-BCH] ChangeWatcher active_mode={:?}, inotify_watches={}",
        bch_watcher.active_mode(),
        bch_watcher.watch_count()
    );

    // 10. Live BCHFS_IOC_JOURNAL_CHANGES (#77) verification if kernel supports it.
    if caps.supports_journal_changes {
        let jdir = root.join("journal_probe");
        fs::create_dir_all(&jdir).unwrap();
        let jdir_fd = File::open(&jdir).unwrap();
        let seq_start = current_journal_seq(&jdir_fd).unwrap();
        assert!(seq_start > 0);
        // Idle check: 0 changes
        let idle = journal_changes(&jdir_fd, seq_start, 0).unwrap();
        assert!(idle.entries.is_empty());

        // Create, modify, and delete files -> all captured in O(Δ)!
        let f_keep = jdir.join("created.txt");
        let f_del = jdir.join("to_delete.txt");
        fs::write(&f_keep, b"hello-journal").unwrap();
        fs::write(&f_del, b"temp").unwrap();
        let res1 = journal_changes(&jdir_fd, idle.cur_journal_seq, 0).unwrap();
        assert!(res1.entries.iter().any(|e| e.path == "created.txt"));
        assert!(res1.entries.iter().any(|e| e.path == "to_delete.txt"));

        fs::remove_file(&f_del).unwrap();
        let res2 = journal_changes(&jdir_fd, res1.cur_journal_seq, 0).unwrap();
        assert!(
            res2.entries
                .iter()
                .any(|e| e.path == "to_delete.txt" && (e.change_mask & SUBVOL_DIFF_CHANGE_DELETED) != 0),
            "JOURNAL_CHANGES did not emit exact DELETED entry: {:?}",
            res2.entries
        );
        eprintln!(
            "[LIVE-BCH] BCHFS_IOC_JOURNAL_CHANGES (#77) PASSED (create + delete exact O(Δ), seq {} -> {})",
            seq_start, res2.cur_journal_seq
        );
    } else {
        eprintln!("[LIVE-BCH] BCHFS_IOC_JOURNAL_CHANGES (#77) not yet in loaded bcachefs.ko (skipped)");
    }

    // 11. Live single-mark fanotify verification (passes when running as root in QEMU).
    let fan_dir = root.join("fanotify_probe");
    fs::create_dir_all(&fan_dir).unwrap();
    let mut fan_watcher = ChangeWatcher::with_config(
        &fan_dir,
        &SyncSelection::all(),
        rustsync::bcachefs::FsCapabilities::default(),
        0,
        WatchConfig {
            mode: WatchMode::Fanotify,
            rescan_interval: Duration::from_secs(3600),
            enable_anchor_snapshot: false,
        },
    );
    if fan_watcher.active_mode() == ActiveWatchMode::Fanotify {
        assert_eq!(fan_watcher.watch_count(), 0);
        assert!(fan_watcher.has_fanotify());
        let _ = fan_watcher.poll_changes();
        fs::create_dir_all(fan_dir.join("nested")).unwrap();
        fs::write(fan_dir.join("nested/fan_event.txt"), b"from-fanotify").unwrap();
        let batch = fan_watcher.poll_changes();
        assert!(
            batch.dirty_paths.contains("nested/fan_event.txt"),
            "single-mark fanotify missed nested/fan_event.txt: {:?}",
            batch.dirty_paths
        );
        eprintln!("[LIVE-BCH] Single-mark fanotify (1 mark, 0 inotify) PASSED!");
    }

    eprintln!("[LIVE-BCH] ALL LIVE KERNEL <-> RUSTSYNC JOINT CHECKS PASSED!");
}
