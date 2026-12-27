//! Zero-O(N) lightweight metadata store, streaming BLAKE3 hasher, and xattr
//! resume helpers for Snapshot Streaming v3 (`rustsync-snapshot/3`).
//!
//! Unlike v2, Snapshot Streaming v3 stores **zero per-file or per-directory rows**
//! in SQLite. The SQLite database holds only:
//! - `kv_meta(key, value)` — small runtime keys (`local_latest_id`,
//!   `staging_target_id`, `staging_base_id`, `schema_version`).
//! - `snapshots(...)` — one row per active published/sealed snapshot (typically
//!   10–50 rows total, keeping the entire DB file at tens of KiB even for
//!   10M+ files).

use crate::bcachefs;
use crate::snapshot_policy::SnapshotSummary;
use anyhow::{bail, Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::ffi::CString;
use std::fs::File;
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

/// Legacy piece-size default preserved for CLI/config compatibility.
pub const DEFAULT_SNAPSHOT_PIECE_SIZE: u32 = 256 * 1024;
pub const MIN_SNAPSHOT_PIECE_SIZE: u32 = 4 * 1024;
pub const MAX_SNAPSHOT_PIECE_SIZE: u32 = 4 * 1024 * 1024;

/// Streaming read buffer for BLAKE3 / file transfer (256 KiB).
pub const STREAM_IO_BUF_SIZE: usize = 256 * 1024;
/// Drop read page cache every 64 MiB so multi-TiB transfers never bloat RAM.
pub const STREAM_FADVISE_WINDOW_BYTES: u64 = 64 * 1024 * 1024;

/// Extended attribute marking a completed file inside `staging` for zero-DB resume.
pub const SNAP_XATTR_NAME: &str = "user.rustsync.snap";

const SCHEMA_VERSION_V3: &str = "3";

/// Verification mode for `--seed-from` local CoW zero-copy seeding.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SeedVerifyMode {
    /// Compare `(size, mtime_ns)` against local seed file and zero-copy clone
    /// via `FICLONERANGE` without reading file data (0 content I/O on match).
    #[default]
    MtimeSize,
    /// Compute streaming BLAKE3 on both publisher and subscriber seed file
    /// before zero-copy cloning.
    Blake3,
}

impl SeedVerifyMode {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "mtime-size" | "mtime_size" => Ok(Self::MtimeSize),
            "blake3" => Ok(Self::Blake3),
            other => bail!("invalid --seed-verify '{other}': expected 'mtime-size' or 'blake3'"),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::MtimeSize => "mtime-size",
            Self::Blake3 => "blake3",
        }
    }
}

/// Validate piece size configuration (4 KiB aligned, 4 KiB..=4 MiB).
pub fn validate_piece_size(piece_size: u32) -> Result<u32> {
    if piece_size < MIN_SNAPSHOT_PIECE_SIZE
        || piece_size > MAX_SNAPSHOT_PIECE_SIZE
        || piece_size % 4096 != 0
    {
        bail!(
            "snapshot piece_size must be a 4096-byte multiple between {} and {} (got {})",
            MIN_SNAPSHOT_PIECE_SIZE,
            MAX_SNAPSHOT_PIECE_SIZE,
            piece_size
        );
    }
    Ok(piece_size)
}

/// Validate and normalize an optional relative `--subpath` (e.g. `Sync/all`).
pub fn normalize_subpath(subpath: Option<&Path>) -> Result<Option<PathBuf>> {
    let Some(raw) = subpath else {
        return Ok(None);
    };
    let mut cleaned = PathBuf::new();
    for comp in raw.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => cleaned.push(seg),
            Component::RootDir | Component::Prefix(_) => {
                bail!("--subpath '{}' must be relative to root", raw.display());
            }
            Component::ParentDir => {
                bail!("--subpath '{}' must not contain '..'", raw.display());
            }
        }
    }
    if cleaned.as_os_str().is_empty() {
        Ok(None)
    } else {
        Ok(Some(cleaned))
    }
}

/// Resolve the actual directory to index/serve inside a snapshot root.
pub fn resolve_index_root(snap_path: &Path, subpath: Option<&Path>) -> PathBuf {
    match subpath {
        Some(sub) if !sub.as_os_str().is_empty() => snap_path.join(sub),
        _ => snap_path.to_path_buf(),
    }
}

/// Compute streaming BLAKE3 digest of a file using a 256 KiB stack/heap buffer
/// and segmented 64 MiB `POSIX_FADV_DONTNEED` to prevent page-cache bloat.
pub fn stream_blake3_file(path: &Path, fadvise_dontneed: bool) -> Result<[u8; 32]> {
    let file = File::open(path).with_context(|| format!("open {} for blake3", path.display()))?;
    stream_blake3_from_file(&file, fadvise_dontneed)
}

/// Compute streaming BLAKE3 digest from an already-open `File` (rewinding/reading sequentially).
pub fn stream_blake3_from_file(mut file: &File, fadvise_dontneed: bool) -> Result<[u8; 32]> {
    if fadvise_dontneed {
        bcachefs::advise_sequential(file);
    }
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0_u8; STREAM_IO_BUF_SIZE];
    let mut total_read = 0_u64;
    let mut last_evicted = 0_u64;

    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total_read = total_read.saturating_add(n as u64);
        if fadvise_dontneed && total_read.saturating_sub(last_evicted) >= STREAM_FADVISE_WINDOW_BYTES
        {
            bcachefs::advise_dontneed_range(
                file,
                last_evicted,
                total_read.saturating_sub(last_evicted),
            );
            last_evicted = total_read;
        }
    }
    if fadvise_dontneed && total_read > 1024 * 1024 {
        bcachefs::advise_dontneed_range(
            file,
            last_evicted,
            total_read.saturating_sub(last_evicted),
        );
    }
    Ok(*hasher.finalize().as_bytes())
}

/// Mark a completed file in `staging` with `user.rustsync.snap = <snapshot_id>`.
/// Returns `Ok(false)` gracefully if the underlying filesystem does not support
/// `user.*` extended attributes (`EOPNOTSUPP` / `ENOTSUP`).
pub fn set_file_snap_xattr(path: &Path, snapshot_id: &str) -> io::Result<bool> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))?;
    let c_name = CString::new(SNAP_XATTR_NAME).expect("static xattr name valid");
    let val = snapshot_id.as_bytes();
    let rc = unsafe {
        libc::lsetxattr(
            c_path.as_ptr(),
            c_name.as_ptr(),
            val.as_ptr() as *const libc::c_void,
            val.len(),
            0,
        )
    };
    if rc == 0 {
        return Ok(true);
    }
    let err = io::Error::last_os_error();
    if matches!(
        err.raw_os_error(),
        Some(libc::EOPNOTSUPP | libc::ENOSYS)
    ) {
        return Ok(false);
    }
    Err(err)
}

/// Read `user.rustsync.snap` extended attribute from a file in `staging`.
/// Returns `Ok(None)` when absent or when xattrs are unsupported.
pub fn get_file_snap_xattr(path: &Path) -> io::Result<Option<String>> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))?;
    let c_name = CString::new(SNAP_XATTR_NAME).expect("static xattr name valid");
    let mut buf = [0_u8; 256];
    let rc = unsafe {
        libc::lgetxattr(
            c_path.as_ptr(),
            c_name.as_ptr(),
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
        )
    };
    if rc < 0 {
        let err = io::Error::last_os_error();
        if matches!(
            err.raw_os_error(),
            Some(libc::ENODATA | libc::ENOENT | libc::EOPNOTSUPP | libc::ENOSYS)
        ) {
            return Ok(None);
        }
        return Err(err);
    }
    let len = (rc as usize).min(buf.len());
    Ok(String::from_utf8(buf[..len].to_vec()).ok())
}

// ============================================================================
// Zero-O(N) Lightweight SQLite Metadata Store
// ============================================================================

#[derive(Clone, Debug)]
pub struct StoredSnapshotRecord {
    pub seq: i64,
    pub status: String,
    pub local_path: String,
    pub summary: SnapshotSummary,
}

/// Constant-size SQLite WAL store for Snapshot Streaming v3.
/// Contains ONLY `kv_meta` and `snapshots` — strictly zero per-file/per-dir rows.
pub struct SnapshotStore {
    conn: Connection,
}

impl SnapshotStore {
    pub fn open(db_path: &Path) -> Result<Self> {
        if let Some(parent) = db_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(db_path)
            .with_context(|| format!("open snapshot sqlite {}", db_path.display()))?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             PRAGMA busy_timeout=5000;
             PRAGMA temp_store=MEMORY;",
        )?;

        // Check existing schema version; drop any legacy v2 O(N) tables cleanly.
        let prev_ver: Option<String> = conn
            .query_row(
                "SELECT value FROM kv_meta WHERE key = 'schema_version'",
                [],
                |row| row.get(0),
            )
            .optional()
            .unwrap_or(None);

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS kv_meta (
                 key TEXT PRIMARY KEY,
                 value TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS snapshots (
                 snapshot_id TEXT PRIMARY KEY,
                 seq INTEGER NOT NULL,
                 status TEXT NOT NULL,
                 created_at_ms INTEGER NOT NULL,
                 expires_at_ms INTEGER NOT NULL,
                 ttl_secs REAL NOT NULL,
                 subvol_id INTEGER NOT NULL DEFAULT 0,
                 local_path TEXT NOT NULL,
                 file_count INTEGER NOT NULL DEFAULT 0,
                 dir_count INTEGER NOT NULL DEFAULT 0,
                 total_bytes INTEGER NOT NULL DEFAULT 0,
                 base_snapshot_id TEXT,
                 stream_digest TEXT NOT NULL DEFAULT ''
             );
             CREATE INDEX IF NOT EXISTS idx_snapshots_status_created
                 ON snapshots(status, created_at_ms DESC);",
        )?;

        if prev_ver.as_deref() != Some(SCHEMA_VERSION_V3) {
            // Migrate existing v2 snapshots table columns if needed, and drop all O(N) tables.
            let _ = conn.execute("ALTER TABLE snapshots ADD COLUMN base_snapshot_id TEXT", []);
            let _ = conn.execute(
                "ALTER TABLE snapshots ADD COLUMN stream_digest TEXT NOT NULL DEFAULT ''",
                [],
            );
            let _ = conn.execute_batch(
                "DROP TABLE IF EXISTS current_dirs;
                 DROP TABLE IF EXISTS current_files;
                 DROP TABLE IF EXISTS content_blobs;
                 DROP TABLE IF EXISTS building_dirs;
                 DROP TABLE IF EXISTS building_files;
                 DROP TABLE IF EXISTS pending_dirs;
                 DROP TABLE IF EXISTS pending_files;
                 DROP TABLE IF EXISTS pending_removed_dirs;
                 DROP TABLE IF EXISTS pending_removed_files;
                 DROP TABLE IF EXISTS pending_done_files;
                 DROP TABLE IF EXISTS snapshot_deltas;
                 DROP TABLE IF EXISTS bucket_hashes;",
            );
            conn.execute(
                "INSERT OR REPLACE INTO kv_meta(key, value) VALUES ('schema_version', ?1)",
                params![SCHEMA_VERSION_V3],
            )?;
        }

        Ok(Self { conn })
    }

    pub fn next_seq(&self) -> Result<i64> {
        let cur: i64 = self.conn.query_row(
            "SELECT COALESCE(MAX(seq), 0) FROM snapshots",
            [],
            |row| row.get(0),
        )?;
        Ok(cur + 1)
    }

    pub fn insert_snapshot(&self, rec: &StoredSnapshotRecord) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO snapshots
             (snapshot_id, seq, status, created_at_ms, expires_at_ms, ttl_secs,
              subvol_id, local_path, file_count, dir_count, total_bytes,
              base_snapshot_id, stream_digest)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                rec.summary.snapshot_id,
                rec.seq,
                rec.status,
                rec.summary.created_at_ms,
                rec.summary.expires_at_ms,
                rec.summary.ttl_secs,
                rec.summary.subvol_id as i64,
                rec.local_path,
                rec.summary.file_count as i64,
                rec.summary.dir_count as i64,
                rec.summary.total_bytes as i64,
                rec.summary.base_snapshot_id,
                rec.summary.stream_digest,
            ],
        )?;
        Ok(())
    }

    pub fn update_snapshot_stats(
        &self,
        snapshot_id: &str,
        file_count: u64,
        dir_count: u64,
        total_bytes: u64,
        stream_digest: &str,
    ) -> Result<()> {
        self.conn.execute(
            "UPDATE snapshots
             SET file_count = ?2, dir_count = ?3, total_bytes = ?4, stream_digest = ?5
             WHERE snapshot_id = ?1",
            params![
                snapshot_id,
                file_count as i64,
                dir_count as i64,
                total_bytes as i64,
                stream_digest,
            ],
        )?;
        Ok(())
    }

    pub fn list_by_status(&self, status: &str) -> Result<Vec<StoredSnapshotRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT snapshot_id, seq, status, created_at_ms, expires_at_ms, ttl_secs,
                    subvol_id, local_path, file_count, dir_count, total_bytes,
                    base_snapshot_id, stream_digest
             FROM snapshots
             WHERE status = ?1
             ORDER BY created_at_ms DESC, snapshot_id DESC",
        )?;
        let rows = stmt.query_map(params![status], row_to_record)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn get_snapshot(&self, snapshot_id: &str) -> Result<Option<StoredSnapshotRecord>> {
        self.conn
            .query_row(
                "SELECT snapshot_id, seq, status, created_at_ms, expires_at_ms, ttl_secs,
                        subvol_id, local_path, file_count, dir_count, total_bytes,
                        base_snapshot_id, stream_digest
                 FROM snapshots WHERE snapshot_id = ?1",
                params![snapshot_id],
                row_to_record,
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn delete_snapshot_record(&self, snapshot_id: &str) -> Result<()> {
        self.conn.execute(
            "DELETE FROM snapshots WHERE snapshot_id = ?1",
            params![snapshot_id],
        )?;
        Ok(())
    }

    pub fn get_meta(&self, key: &str) -> Result<Option<String>> {
        self.conn
            .query_row(
                "SELECT value FROM kv_meta WHERE key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn set_meta(&self, key: &str, value: &str) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO kv_meta(key, value) VALUES (?1, ?2)",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn delete_meta(&self, key: &str) -> Result<()> {
        self.conn
            .execute("DELETE FROM kv_meta WHERE key = ?1", params![key])?;
        Ok(())
    }

    pub fn table_names(&self) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn checkpoint_truncate(&self) {
        let _ = self.conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    }
}

fn row_to_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredSnapshotRecord> {
    let stream_digest: String = row.get(12)?;
    let root_hash = stream_digest.clone();
    Ok(StoredSnapshotRecord {
        seq: row.get(1)?,
        status: row.get(2)?,
        local_path: row.get(7)?,
        summary: SnapshotSummary {
            snapshot_id: row.get(0)?,
            created_at_ms: row.get(3)?,
            expires_at_ms: row.get(4)?,
            ttl_secs: row.get(5)?,
            root_hash,
            piece_size: DEFAULT_SNAPSHOT_PIECE_SIZE,
            file_count: row.get::<_, i64>(8)?.max(0) as u64,
            dir_count: row.get::<_, i64>(9)?.max(0) as u64,
            total_bytes: row.get::<_, i64>(10)?.max(0) as u64,
            subvol_id: row.get::<_, i64>(6)?.max(0) as u32,
            base_snapshot_id: row.get(11)?,
            stream_digest,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::tempdir;

    #[test]
    fn zero_on_store_contains_only_metadata_tables_and_stays_tiny() {
        let dir = tempdir().unwrap();
        let db = dir.path().join(".rustsync-snapshots.db");
        let store = SnapshotStore::open(&db).unwrap();

        let tables = store.table_names().unwrap();
        assert_eq!(tables, vec!["kv_meta", "snapshots"]);

        for i in 0..20 {
            let rec = StoredSnapshotRecord {
                seq: i + 1,
                status: "published".to_owned(),
                local_path: format!("/data/.rustsync-snapshots/snap-{i}"),
                summary: SnapshotSummary {
                    snapshot_id: format!("snap-{i:04}"),
                    created_at_ms: 1_700_000_000_000 + i * 60_000,
                    expires_at_ms: 1_700_000_060_000 + i * 60_000,
                    ttl_secs: 60.0,
                    root_hash: String::new(),
                    piece_size: DEFAULT_SNAPSHOT_PIECE_SIZE,
                    file_count: 2_960_000,
                    dir_count: 414_000,
                    total_bytes: 2_400_000_000_000,
                    subvol_id: (100 + i) as u32,
                    base_snapshot_id: None,
                    stream_digest: "deadbeef".to_owned(),
                },
            };
            store.insert_snapshot(&rec).unwrap();
        }
        store.checkpoint_truncate();

        let db_len = std::fs::metadata(&db).unwrap().len();
        assert!(
            db_len < 128 * 1024,
            "v3 snapshot DB should stay tiny (<128 KiB), got {} B",
            db_len
        );
        assert_eq!(store.list_by_status("published").unwrap().len(), 20);
    }

    #[test]
    fn streaming_blake3_matches_reference_and_xattr_roundtrips() {
        let dir = tempdir().unwrap();
        let p = dir.path().join("sample.bin");
        let payload = vec![0xA5_u8; 300_000];
        {
            let mut f = File::create(&p).unwrap();
            f.write_all(&payload).unwrap();
        }
        let got = stream_blake3_file(&p, true).unwrap();
        let expected = *blake3::hash(&payload).as_bytes();
        assert_eq!(got, expected);

        if set_file_snap_xattr(&p, "snap-20261228-001").unwrap() {
            let read_back = get_file_snap_xattr(&p).unwrap();
            assert_eq!(read_back.as_deref(), Some("snap-20261228-001"));
        }
    }

    #[test]
    fn seed_verify_mode_parse_roundtrip() {
        assert_eq!(
            SeedVerifyMode::parse("mtime-size").unwrap(),
            SeedVerifyMode::MtimeSize
        );
        assert_eq!(
            SeedVerifyMode::parse("blake3").unwrap(),
            SeedVerifyMode::Blake3
        );
        assert!(SeedVerifyMode::parse("sha1").is_err());
    }
}
