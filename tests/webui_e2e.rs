use rustsync::secret::ShareKey;
use rustsync::selective::{SyncSelection, WebSelectionConfig};
use rustsync::sync_session::SyncNode;
use rustsync::sync_state::{local_fingerprint, SyncStateStore};
use rustsync::versioning::{self, VersioningConfig};
use rustsync::webui::SyncWebUiServer;
use rustsync::protocol::FileMetadata;
use ed25519_dalek::SigningKey;
use serde_json::Value;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use tempfile::tempdir;

fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> (u16, Vec<(String, String)>, String) {
    let mut stream = TcpStream::connect(addr).expect("connect webui");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let payload = body.unwrap_or("");
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        payload.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    if !payload.is_empty() {
        stream.write_all(payload.as_bytes()).unwrap();
    }
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(raw.len());
    let head_bytes = &raw[..split];
    let body_bytes = if split + 4 <= raw.len() {
        &raw[split + 4..]
    } else {
        &[]
    };
    let head = String::from_utf8_lossy(head_bytes);
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let mut hdrs = Vec::new();
    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_owned();
            if key == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            }
            hdrs.push((key, val));
        }
    }
    let decoded_bytes = if is_chunked {
        decode_chunked_bytes(body_bytes)
    } else {
        body_bytes.to_vec()
    };
    (status, hdrs, String::from_utf8_lossy(&decoded_bytes).into_owned())
}

fn decode_chunked_bytes(mut input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(pos) = input.windows(2).position(|w| w == b"\r\n") {
        let size_line = std::str::from_utf8(&input[..pos]).unwrap_or("");
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let Ok(len) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        if len == 0 {
            break;
        }
        let rest = &input[pos + 2..];
        if rest.len() < len {
            out.extend_from_slice(rest);
            break;
        }
        out.extend_from_slice(&rest[..len]);
        input = rest[len..].strip_prefix(b"\r\n").unwrap_or(&rest[len..]);
    }
    out
}

fn http_json(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> (u16, Value) {
    let (status, _, body) = http_request(addr, method, path, headers, body);
    let val = serde_json::from_str(&body)
        .unwrap_or_else(|e| panic!("invalid JSON for {method} {path} (status {status}): {e}\n{body}"));
    (status, val)
}

fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        thread::sleep(Duration::from_millis(50));
    }
    pred()
}

#[test]
fn webui_tree_dir_stats_entry_metadata_and_rules_tester() {
    let root = tempdir().unwrap();
    fs::create_dir_all(root.path().join("alpha/sub")).unwrap();
    fs::create_dir_all(root.path().join("beta")).unwrap();
    fs::create_dir_all(root.path().join("ignored_dir")).unwrap();
    fs::write(root.path().join("alpha/a.txt"), vec![b'A'; 1000]).unwrap();
    fs::write(root.path().join("alpha/sub/b.bin"), vec![b'B'; 2500]).unwrap();
    fs::write(root.path().join("beta/c.log"), vec![b'C'; 400]).unwrap();
    fs::write(root.path().join("ignored_dir/skip.tmp"), b"ignored").unwrap();
    fs::write(root.path().join("top.txt"), b"hello-top").unwrap();
    fs::write(
        root.path().join(".stignore"),
        "// test ignore\n(?i)ignored_dir\n*.tmp\n",
    )
    .unwrap();

    // Archive one historical version of `top.txt` so entry details report it.
    let vcfg = VersioningConfig::default();
    let staged_old = root.path().join("top_old_tmp.txt");
    fs::write(&staged_old, b"old-top").unwrap();
    versioning::archive_path_at(root.path(), &vcfg, &staged_old, "top.txt", 1_760_000_000).unwrap();

    let key = ShareKey::parse("DAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap();
    let sel = SyncSelection::all()
        .with_ignore_file(&root.path().join(".stignore"))
        .unwrap();
    let node = SyncNode::new(root.path(), key, "test-node")
        .unwrap()
        .with_selection(sel)
        .with_ignore_file_path(Some(root.path().join(".stignore")))
        .with_versioning(vcfg);
    let rt = node.build_web_runtime("server", "127.0.0.1:22080").unwrap();
    let node = node.with_web_runtime(Arc::clone(&rt));

    // Run warm_scan to populate SQLite + tree_index + dir_stats.
    let indexed = node.warm_scan().unwrap();
    assert!(indexed >= 6, "expected >=6 indexed entries, got {indexed}");

    // Spawn WebUI server on ephemeral port.
    let web = SyncWebUiServer::bind("127.0.0.1:0", Arc::clone(&rt), None).unwrap();
    let addr = web.local_addr().unwrap();
    let _handle = web.spawn();

    // 1. Embedded SPA HTML loads with zero CDN dependencies.
    let (st, _, html) = http_request(addr, "GET", "/", &[], None);
    assert_eq!(st, 200);
    assert!(html.contains("rustsync WebUI"));
    assert!(!html.contains("https://cdn."));

    // 2. Status overview & recursive root dir_stats.
    let (st, status_json) = http_json(addr, "GET", "/api/v1/status", &[], None);
    assert_eq!(st, 200);
    assert_eq!(status_json["config"]["device_name"], "test-node");
    assert_eq!(status_json["config"]["key_type"], "D");
    assert_eq!(status_json["stats"]["file_count"], 4); // a.txt, b.bin, c.log, top.txt
    assert_eq!(status_json["stats"]["dir_count"], 3); // alpha, alpha/sub, beta
    assert_eq!(status_json["stats"]["total_size"], 1000 + 2500 + 400 + 9);
    assert_eq!(status_json["scan"]["active"], false);

    // 3. Root tree listing shows recursive dir_stats for `alpha` and disk-merged `ignored_dir`.
    let (st, tree) = http_json(addr, "GET", "/api/v1/tree?dir=&sort=name&order=asc", &[], None);
    assert_eq!(st, 200);
    let items = tree["items"].as_array().unwrap();
    let alpha = items.iter().find(|i| i["path"] == "alpha").unwrap();
    assert_eq!(alpha["is_dir"], true);
    assert_eq!(alpha["file_count"], 2);
    assert_eq!(alpha["dir_count"], 1);
    assert_eq!(alpha["size"], 3500);
    assert_eq!(alpha["selection_state"], "checked");
    assert_eq!(alpha["selection_reason"], "included");

    let ignored = items.iter().find(|i| i["path"] == "ignored_dir").unwrap();
    assert_eq!(ignored["selection_state"], "ignored");
    assert_eq!(ignored["selection_reason"], "stignore");

    // 4. Entry full metadata inspection includes hashes, perm_octal, inode, archived_versions.
    let (st, entry) = http_json(addr, "GET", "/api/v1/entry?path=top.txt", &[], None);
    assert_eq!(st, 200);
    assert_eq!(entry["metadata"]["size"], 9);
    assert!(!entry["metadata"]["file_hash"].as_str().unwrap().is_empty());
    assert!(!entry["metadata"]["metadata_hash"].as_str().unwrap().is_empty());
    assert!(!entry["metadata"]["local_fingerprint"].as_str().unwrap().is_empty());
    assert!(!entry["metadata"]["signature"].as_str().unwrap().is_empty());
    assert!(entry["metadata"]["inode"].as_u64().unwrap() > 0);
    assert!(entry["metadata"]["updated_at"].as_i64().unwrap() > 0);
    assert_eq!(entry["archived_versions"].as_array().unwrap().len(), 1);

    // 5. Selective sync nested rules: exclude `alpha`, then re-include `alpha/sub/b.bin`.
    let (st, _) = http_json(
        addr,
        "PUT",
        "/api/v1/selection",
        &[("Content-Type", "application/json")],
        Some(r#"{"changes":[{"path":"alpha","action":"exclude","is_dir":true},{"path":"alpha/sub/b.bin","action":"include","is_dir":false}]}"#),
    );
    assert_eq!(st, 200);
    assert!(WebSelectionConfig::file_path(root.path()).exists());

    // Verify all 5 rule test reasons + tri-state indeterminate on `alpha`.
    let (_, t1) = http_json(addr, "GET", "/api/v1/selection/test?path=top.txt", &[], None);
    assert_eq!(t1["explanation"]["reason"], "included");
    let (_, t2) = http_json(addr, "GET", "/api/v1/selection/test?path=alpha/a.txt", &[], None);
    assert_eq!(t2["explanation"]["reason"], "ui-excluded");
    assert_eq!(t2["explanation"]["allowed"], false);
    let (_, t3) = http_json(addr, "GET", "/api/v1/selection/test?path=alpha/sub/b.bin", &[], None);
    assert_eq!(t3["explanation"]["reason"], "ui-re-included");
    assert_eq!(t3["explanation"]["allowed"], true);
    let (_, t4) = http_json(addr, "GET", "/api/v1/selection/test?path=ignored_dir/skip.tmp", &[], None);
    assert_eq!(t4["explanation"]["reason"], "stignore");
    assert!(t4["explanation"]["matched_line"].as_u64().is_some());
    let (_, t5) = http_json(addr, "GET", "/api/v1/selection/test?path=.sync/rustsync-state.db", &[], None);
    assert_eq!(t5["explanation"]["reason"], "builtin-ignored");
    let (_, t_alpha) = http_json(addr, "GET", "/api/v1/selection/test?path=alpha&is_dir=1", &[], None);
    assert_eq!(t_alpha["tri_state"], "indeterminate");
    assert_eq!(t_alpha["allows_traversal"], true);

    // 6. `.stignore` edit saves automatic backup and hot-reloads rules.
    let (st, st_put) = http_json(
        addr,
        "PUT",
        "/api/v1/stignore",
        &[("Content-Type", "application/json")],
        Some(r#"{"content":"// updated\n(?i)ignored_dir\n*.tmp\n*.log\n"}"#),
    );
    assert_eq!(st, 200);
    assert_eq!(st_put["rule_count"], 3);
    assert!(st_put["backup"].as_str().unwrap().contains(".stignore.bak-"));
    let (_, t_log) = http_json(addr, "GET", "/api/v1/selection/test?path=beta/c.log", &[], None);
    assert_eq!(t_log["explanation"]["reason"], "stignore");
}

#[test]
fn webui_token_auth_bearer_and_cookie() {
    let root = tempdir().unwrap();
    fs::write(root.path().join("x.txt"), b"hello").unwrap();
    let key = ShareKey::parse("DAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap();
    let node = SyncNode::new(root.path(), key, "auth-node").unwrap();
    let rt = node.build_web_runtime("server", "127.0.0.1:0").unwrap();
    let token = "UrlSafe_Test-Key_0123456789abcdef";
    let web = SyncWebUiServer::bind("127.0.0.1:0", rt, Some(token.to_owned())).unwrap();
    let addr = web.local_addr().unwrap();
    let _handle = web.spawn();

    // 1. SPA HTML is accessible without token (so login prompt can render), with Cache-Control: no-store and no Set-Cookie.
    let (st, hdrs, html) = http_request(addr, "GET", "/", &[], None);
    assert_eq!(st, 200);
    assert!(hdrs.iter().any(|(k, v)| k == "cache-control" && v.contains("no-store")));
    assert!(!hdrs.iter().any(|(k, _)| k == "set-cookie"));
    assert!(html.contains("rustsync_web_token"));
    assert!(html.contains("replaceState"));
    assert!(html.contains("btnLogout"));
    assert!(html.contains("/api/v1/auth/check"));
    assert!(html.contains("/api/v1/auth/logout"));

    // 2. All API endpoints reject missing credentials with 401 (zero metadata leakage).
    for ep in [
        "/api/v1/auth/check",
        "/api/v1/status",
        "/api/v1/tree?dir=",
        "/api/v1/entry?path=x.txt",
        "/api/v1/peers",
        "/api/v1/selection",
        "/api/v1/stignore",
    ] {
        let (st, body) = http_json(addr, "GET", ep, &[], None);
        assert_eq!(st, 401, "expected 401 for unauthenticated {ep}");
        assert_eq!(body["error"], "unauthorized");
    }

    // 3. Wrong key via header, X-Auth-Token, Cookie, or Query all return 401.
    let (st, _) = http_json(addr, "GET", "/api/v1/status", &[("Authorization", "Bearer wrong")], None);
    assert_eq!(st, 401);
    let (st, _) = http_json(addr, "GET", "/api/v1/status", &[("X-Auth-Token", "wrong")], None);
    assert_eq!(st, 401);
    let (st, _) = http_json(addr, "GET", "/api/v1/status", &[("Cookie", "rustsync_token=wrong")], None);
    assert_eq!(st, 401);
    let (st, _) = http_json(addr, "GET", "/api/v1/status?key=wrong", &[], None);
    assert_eq!(st, 401);
    let (st, _) = http_json(addr, "GET", "/api/v1/status?token=wrong", &[], None);
    assert_eq!(st, 401);
    let (st, _) = http_json(addr, "GET", "/api/v1/status?auth_key=wrong", &[], None);
    assert_eq!(st, 401);

    // 4. GET /?key=wrong must NOT set a cookie.
    let (st, hdrs, _) = http_request(addr, "GET", "/?key=wrong", &[], None);
    assert_eq!(st, 200);
    assert!(!hdrs.iter().any(|(k, _)| k == "set-cookie"));

    // 5. First visit GET /?key=<valid> sets persistent 10-year HttpOnly SameSite=Lax Cookie.
    for url_path in [
        format!("/?key={token}"),
        format!("/index.html?token={token}"),
        format!("/?auth_key={token}"),
    ] {
        let (st, hdrs, _) = http_request(addr, "GET", &url_path, &[], None);
        assert_eq!(st, 200, "failed first visit on {url_path}");
        assert!(hdrs.iter().any(|(k, v)| k == "cache-control" && v.contains("no-store")));
        let set_cookie = hdrs
            .iter()
            .find(|(k, _)| k == "set-cookie")
            .map(|(_, v)| v.clone())
            .unwrap_or_else(|| panic!("missing Set-Cookie for {url_path}"));
        assert_eq!(
            set_cookie,
            format!("rustsync_token={token}; Path=/; Max-Age=315360000; HttpOnly; SameSite=Lax")
        );
    }

    // 6. Subsequent requests using ONLY the issued Cookie (no ?key=) succeed with 200.
    let cookie_hdr = format!("rustsync_token={token}");
    let (st, check) = http_json(
        addr,
        "GET",
        "/api/v1/auth/check",
        &[("Cookie", cookie_hdr.as_str())],
        None,
    );
    assert_eq!(st, 200);
    assert_eq!(check["authenticated"], true);
    assert_eq!(check["auth_required"], true);
    assert_eq!(check["has_cookie"], true);

    let (st, status) = http_json(
        addr,
        "GET",
        "/api/v1/status",
        &[("Cookie", cookie_hdr.as_str())],
        None,
    );
    assert_eq!(st, 200);
    assert_eq!(status["config"]["device_name"], "auth-node");

    let (st, _) = http_json(
        addr,
        "GET",
        "/api/v1/tree?dir=",
        &[("Cookie", cookie_hdr.as_str())],
        None,
    );
    assert_eq!(st, 200);

    // 7. Authorization: Bearer, X-Auth-Token, and URL query ?key= / ?token= / ?auth_key= all return 200.
    let bearer_hdr = format!("Bearer {token}");
    let (st, check_bearer) = http_json(
        addr,
        "GET",
        "/api/v1/auth/check",
        &[("Authorization", bearer_hdr.as_str())],
        None,
    );
    assert_eq!(st, 200);
    assert_eq!(check_bearer["authenticated"], true);
    assert_eq!(check_bearer["has_cookie"], false);

    let (st, _) = http_json(
        addr,
        "GET",
        "/api/v1/status",
        &[("X-Auth-Token", token)],
        None,
    );
    assert_eq!(st, 200);

    for q in [
        format!("/api/v1/status?key={token}"),
        format!("/api/v1/status?token={token}"),
        format!("/api/v1/status?auth_key={token}"),
        format!("/api/v1/tree?dir=&key={token}"),
    ] {
        let (st, _) = http_json(addr, "GET", &q, &[], None);
        assert_eq!(st, 200, "expected 200 for query auth {q}");
    }

    // 8. POST /api/v1/auth/login issues 10-year persistent Cookie; wrong password returns 401.
    let (st, _) = http_json(
        addr,
        "POST",
        "/api/v1/auth/login",
        &[("Content-Type", "application/json")],
        Some(r#"{"token":"wrong"}"#),
    );
    assert_eq!(st, 401);

    let login_body = format!(r#"{{"token":"{token}"}}"#);
    let (st, hdrs, _) = http_request(
        addr,
        "POST",
        "/api/v1/auth/login",
        &[("Content-Type", "application/json")],
        Some(&login_body),
    );
    assert_eq!(st, 200);
    let set_cookie = hdrs
        .iter()
        .find(|(k, _)| k == "set-cookie")
        .map(|(_, v)| v.clone())
        .expect("missing Set-Cookie header on login");
    assert_eq!(
        set_cookie,
        format!("rustsync_token={token}; Path=/; Max-Age=315360000; HttpOnly; SameSite=Lax")
    );

    // 9. POST /api/v1/auth/logout clears Cookie with Max-Age=0; HttpOnly; SameSite=Lax.
    let (st, hdrs, _) = http_request(addr, "POST", "/api/v1/auth/logout", &[], None);
    assert_eq!(st, 200);
    let clear_cookie = hdrs
        .iter()
        .find(|(k, _)| k == "set-cookie")
        .map(|(_, v)| v.clone())
        .expect("missing Set-Cookie header on logout");
    assert_eq!(
        clear_cookie,
        "rustsync_token=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax"
    );
}

#[test]
fn webui_live_hot_reload_selective_sync_is_strictly_non_destructive() {
    let dir_a = tempdir().unwrap();
    let dir_b = tempdir().unwrap();

    fs::create_dir_all(dir_a.path().join("keep")).unwrap();
    fs::create_dir_all(dir_a.path().join("stop")).unwrap();
    fs::write(dir_a.path().join("keep/a.txt"), b"v1-keep").unwrap();
    fs::write(dir_a.path().join("stop/b.txt"), b"v1-stop").unwrap();

    let key = ShareKey::parse("DAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let sync_addr = listener.local_addr().unwrap();
    drop(listener);

    let node_a = SyncNode::new(dir_a.path(), key.clone(), "peer-a")
        .unwrap()
        .with_keep_alive(true);
    let rt_a = node_a
        .build_web_runtime("server", &sync_addr.to_string())
        .unwrap();
    let web_a = SyncWebUiServer::bind("127.0.0.1:0", Arc::clone(&rt_a), None).unwrap();
    let web_addr = web_a.local_addr().unwrap();
    let _web_handle = web_a.spawn();
    let node_a = node_a.with_web_runtime(Arc::clone(&rt_a));

    let node_b = SyncNode::new(dir_b.path(), key, "peer-b")
        .unwrap()
        .with_keep_alive(true);

    let serve_addr = sync_addr.to_string();
    let _server_thread = thread::spawn(move || {
        let _ = node_a.serve_with_discovery(&serve_addr, false);
    });
    let connect_addr = sync_addr.to_string();
    let _client_thread = thread::spawn(move || {
        thread::sleep(Duration::from_millis(200));
        let _ = node_b.connect(&connect_addr);
    });

    // Wait for initial sync to converge on peer-b.
    assert!(
        wait_until(Duration::from_secs(15), || {
            fs::read(dir_b.path().join("keep/a.txt")).ok().as_deref() == Some(b"v1-keep")
                && fs::read(dir_b.path().join("stop/b.txt")).ok().as_deref() == Some(b"v1-stop")
        }),
        "initial sync did not converge"
    );

    // Verify peer monitoring API sees connected peer + upload stats (wait briefly for server finish_transfer).
    assert!(
        wait_until(Duration::from_secs(5), || {
            let (st, peers_json) = http_json(web_addr, "GET", "/api/v1/peers", &[], None);
            st == 200
                && !peers_json["peers"].as_array().unwrap().is_empty()
                && peers_json["totals"]["files_uploaded"].as_u64().unwrap() >= 2
        }),
        "peer monitoring API did not report >=2 uploaded files"
    );

    // Uncheck `stop` directory via WebUI API on peer-a!
    let (st, _) = http_json(
        web_addr,
        "PUT",
        "/api/v1/selection",
        &[("Content-Type", "application/json")],
        Some(r#"{"changes":[{"path":"stop","action":"exclude","is_dir":true}]}"#),
    );
    assert_eq!(st, 200);

    // Modify BOTH `stop/b.txt` and `keep/a.txt` on peer-a.
    thread::sleep(Duration::from_millis(1200));
    fs::write(dir_a.path().join("stop/b.txt"), b"v2-stop-local-only").unwrap();
    fs::write(dir_a.path().join("keep/a.txt"), b"v2-keep-synced").unwrap();

    // Wait for `keep/a.txt` to sync to peer-b.
    assert!(
        wait_until(Duration::from_secs(15), || {
            fs::read(dir_b.path().join("keep/a.txt")).ok().as_deref() == Some(b"v2-keep-synced")
        }),
        "keep/a.txt edit did not sync after hot-reload"
    );

    // Give a brief settle window and assert NON-DESTRUCTIVE invariants:
    // 1. `stop/b.txt` still exists on BOTH peer-a AND peer-b (NEVER deleted!).
    // 2. Peer-b still has `v1-stop` (the edit did NOT sync while unchecked!).
    thread::sleep(Duration::from_millis(800));
    assert_eq!(
        fs::read(dir_a.path().join("stop/b.txt")).unwrap(),
        b"v2-stop-local-only"
    );
    assert_eq!(
        fs::read(dir_b.path().join("stop/b.txt")).unwrap(),
        b"v1-stop",
        "excluded folder must neither be deleted nor updated on peer-b"
    );

    // Re-check `stop` via WebUI API -> hot-reload resumes syncing `stop/b.txt`!
    let (st, _) = http_json(
        web_addr,
        "PUT",
        "/api/v1/selection",
        &[("Content-Type", "application/json")],
        Some(r#"{"changes":[{"path":"stop","action":"include","is_dir":true}]}"#),
    );
    assert_eq!(st, 200);
    assert!(
        wait_until(Duration::from_secs(15), || {
            fs::read(dir_b.path().join("stop/b.txt")).ok().as_deref() == Some(b"v2-stop-local-only")
        }),
        "re-checking stop did not hot-sync updated stop/b.txt"
    );
}

#[test]
fn webui_large_dir_pagination_and_concurrent_wal_reads() {
    let root = tempdir().unwrap();
    let mut store = SyncStateStore::load(root.path()).unwrap();
    let signing = SigningKey::from_bytes(&[7_u8; 32]);

    // Populate 1,200 entries directly in SQLite (simulating large directory tree).
    for i in 0..1200_usize {
        let rel = format!("bigdir/file_{i:04}.dat");
        let mut meta = FileMetadata {
            relative_path: vec!["bigdir".to_owned(), format!("file_{i:04}.dat")],
            entry_type: rustsync::protocol::EntryType::RegularFile,
            size: (i as u64 + 1) * 100,
            mode: 0o100644,
            mtime_seconds: 1_760_000_000 + i as i64,
            time_seconds: 1_760_000_000 + i as i64,
            state: rustsync::protocol::EntryState::Active,
            file_hash: [(i % 251) as u8; 20],
            piece_count: 1,
            piece_hashes: Vec::new(),
            random_prefix: Vec::new(),
            owner: [1_u8; 20],
            otime: 1_760_000_000,
            write_times: 1,
            signature: Vec::new(),
            encrypted_path: None,
            encrypted_epart: None,
            encrypted_main: None,
            cached_metadata_hash: None,
            has_encrypted_wire: false,
        };
        meta.sign(&signing).unwrap();
        let fp = local_fingerprint(&meta);
        store.insert(&meta, &fp);
        let _ = rel;
    }
    store.save().unwrap();

    let key = ShareKey::parse("DAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap();
    let node = SyncNode::new(root.path(), key, "scale-node").unwrap();
    let rt = node.build_web_runtime("server", "127.0.0.1:0").unwrap();
    let web = SyncWebUiServer::bind("127.0.0.1:0", rt, None).unwrap();
    let addr = web.local_addr().unwrap();
    let _handle = web.spawn();

    // Concurrent readers + active WAL writer must never hit SQLITE_BUSY.
    let reader_threads: Vec<_> = (0..4)
        .map(|tid| {
            thread::spawn(move || {
                for page in 0..5 {
                    let t0 = Instant::now();
                    let offset = page * 100;
                    let (st, resp) = http_json(
                        addr,
                        "GET",
                        &format!(
                            "/api/v1/tree?dir=bigdir&offset={offset}&limit=100&sort=size&order=desc&show_disk=0"
                        ),
                        &[],
                        None,
                    );
                    assert_eq!(st, 200, "reader {tid} page {page} failed");
                    assert_eq!(resp["items"].as_array().unwrap().len(), 100);
                    assert!(resp["total"].as_u64().unwrap() >= 1200);
                    assert!(
                        t0.elapsed() < Duration::from_secs(2),
                        "query took too long: {:?}",
                        t0.elapsed()
                    );
                }
            })
        })
        .collect();

    // Simultaneously commit additional writes to WAL on the main thread.
    for extra in 1200..1300_usize {
        let mut meta = FileMetadata {
            relative_path: vec!["bigdir".to_owned(), format!("file_{extra:04}.dat")],
            entry_type: rustsync::protocol::EntryType::RegularFile,
            size: 512,
            mode: 0o100644,
            mtime_seconds: 1_760_100_000,
            time_seconds: 1_760_100_000,
            state: rustsync::protocol::EntryState::Active,
            file_hash: [9_u8; 20],
            piece_count: 1,
            piece_hashes: Vec::new(),
            random_prefix: Vec::new(),
            owner: [1_u8; 20],
            otime: 1_760_100_000,
            write_times: 1,
            signature: Vec::new(),
            encrypted_path: None,
            encrypted_epart: None,
            encrypted_main: None,
            cached_metadata_hash: None,
            has_encrypted_wire: false,
        };
        meta.sign(&signing).unwrap();
        let fp = local_fingerprint(&meta);
        store.insert(&meta, &fp);
        if extra % 25 == 0 {
            store.save().unwrap();
        }
    }
    store.save().unwrap();

    for t in reader_threads {
        t.join().unwrap();
    }

    // Verify exact recursive stats on root and `bigdir` after all 1,300 inserts.
    let (st, tree) = http_json(
        addr,
        "GET",
        "/api/v1/tree?dir=bigdir&offset=0&limit=5&sort=name&order=asc&show_disk=0",
        &[],
        None,
    );
    assert_eq!(st, 200);
    assert_eq!(tree["dir_summary"]["file_count"], 1300);
    let expected_size: u64 = (1..=1200_u64).map(|x| x * 100).sum::<u64>() + 100 * 512;
    assert_eq!(tree["dir_summary"]["total_size"], expected_size);
}
