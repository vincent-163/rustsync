use crate::bcachefs::{self, StatxMeta};
use crate::bencode::{decode, encode};
use crate::protocol::{EntryState, EntryType, FileMetadata};
use anyhow::{Context, Result};
use fs2::FileExt;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_TOMBSTONE_MAX_AGE_SECS: i64 = 30 * 24 * 3600;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DiskStatCache {
    pub inode: u64,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
    pub change_cookie: u64,
    pub bversion_hi: u32,
    pub bversion_lo: u64,
}

impl DiskStatCache {
    pub fn from_statx(stx: &StatxMeta, bcachefs_version: Option<u64>, bversion: (u32, u64)) -> Self {
        let ctime_ns = stx
            .ctime_sec
            .saturating_mul(1_000_000_000)
            .saturating_add(i64::from(stx.ctime_nsec));
        let cookie = bcachefs_version
            .filter(|&v| v > 0)
            .or_else(|| stx.has_change_cookie.then_some(stx.change_cookie))
            .unwrap_or(0);
        Self {
            inode: stx.inode,
            mtime_ns: stx.mtime_ns_combined(),
            ctime_ns,
            change_cookie: cookie,
            bversion_hi: bversion.0,
            bversion_lo: bversion.1,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct StateRecord {
    pub entry_type: u8,
    pub state: u8,
    pub metadata_hash: String,
    pub owner: String,
    pub otime: i64,
    pub write_times: i64,
    pub perm: u32,
    pub size: u64,
    pub npieces: usize,
    pub mtime: i64,
    pub time: i64,
    pub file_hash: String,
    pub signature: String,
    pub local_fingerprint: String,
    #[serde(default)]
    pub sync_file_hash: String,
    #[serde(default)]
    pub sync_fingerprint: String,
    #[serde(default)]
    pub sync_metadata_hash: String,
    #[serde(default)]
    pub wire_main: Option<String>,
    #[serde(default)]
    pub has_wire_main: bool,
    #[serde(default)]
    pub inode: u64,
    #[serde(default)]
    pub mtime_ns: i64,
    #[serde(default)]
    pub ctime_ns: i64,
    #[serde(default)]
    pub change_cookie: u64,
    #[serde(default)]
    pub bversion_hi: u32,
    #[serde(default)]
    pub bversion_lo: u64,
    #[serde(default)]
    pub updated_at: i64,
}

#[derive(Debug, Default, Deserialize, Serialize)]
pub struct SyncState {
    pub version: u8,
    pub entries: BTreeMap<String, StateRecord>,
    /// The metadata signing key of the folder's writer, learned from a peer's
    /// identity message and remembered so a read-only folder can still relay
    /// the writer's entries after the writer goes offline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writer_public_key: Option<String>,
}

pub struct SyncStateStore {
    db_path: PathBuf,
    conn: Connection,
    state: SyncState,
    last_journal_seq: u64,
    dirty_paths: BTreeSet<String>,
    removed_paths: BTreeSet<String>,
    /// Pre-mutation committed `(entry_type, state, size)` per dirty/removed path
    /// (`None` means the path did not exist in the last committed SQLite state).
    pre_dirty_summary: HashMap<String, Option<(u8, u8, u64)>>,
    pending_piece_hashes: HashMap<String, Vec<u8>>,
    pending_cipher_hashes: HashMap<String, Vec<u8>>,
    pending_wire_main: HashMap<String, Option<String>>,
    just_committed: HashMap<String, DiskStatCache>,
    dirty_meta: bool,
    _state_lock: File,
}

const TREE_INDEX_VERSION: &str = "1";

#[derive(Default)]
struct DirStatsDelta {
    file_count: i64,
    dir_count: i64,
    total_size: i64,
    tombstone_count: i64,
    latest_mtime: i64,
    latest_updated_at: i64,
}

pub fn parent_and_name(path: &str) -> (&str, &str) {
    match path.rsplit_once('/') {
        Some((parent, name)) => (parent, name),
        None => ("", path),
    }
}

/// All ancestor directories of `path`, always including `""` (root).
/// For `"a/b/c.txt"` returns `["", "a", "a/b"]`.
/// For `"top.txt"` returns `[""]`.
pub fn ancestors_of(path: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut cur = path;
    let mut prefixes = Vec::new();
    while let Some((parent, _)) = cur.rsplit_once('/') {
        if !parent.is_empty() {
            prefixes.push(parent.to_owned());
        }
        cur = parent;
    }
    prefixes.reverse();
    out.extend(prefixes);
    out
}

/// Open a dedicated read-only WAL SQLite connection for WebUI queries so reads
/// never block or contend with the sync engine's writer connection.
pub fn open_readonly_connection(db_path: &Path) -> Result<Connection> {
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .with_context(|| format!("open readonly sqlite {}", db_path.display()))?;
    conn.pragma_update(None, "query_only", "ON")?;
    conn.pragma_update(None, "busy_timeout", 5000_i64)?;
    conn.pragma_update(None, "temp_store", "MEMORY")?;
    Ok(conn)
}

impl SyncStateStore {
    pub fn load(root: &Path) -> Result<Self> {
        let directory = root.join(".sync");
        fs::create_dir_all(&directory)
            .with_context(|| format!("create {}", directory.display()))?;
        let db_path = directory.join("rustsync-state.db");
        let legacy_json_path = directory.join("rustsync-state.json");
        let lock_path = directory.join("rustsync-state.lock");

        let state_lock = File::options()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)
            .with_context(|| format!("open {}", lock_path.display()))?;
        state_lock
            .lock_exclusive()
            .with_context(|| format!("lock {}", lock_path.display()))?;

        // Clean up any stale fallback staging files left by a prior crash.
        let _ = bcachefs::cleanup_stale_staging(root);

        let db_existed = db_path.exists();
        let conn = Connection::open(&db_path)
            .with_context(|| format!("open sqlite {}", db_path.display()))?;
        configure_sqlite(&conn)?;
        init_schema(&conn)?;

        let mut store = Self {
            db_path,
            conn,
            state: SyncState {
                version: 2,
                ..SyncState::default()
            },
            last_journal_seq: 0,
            dirty_paths: BTreeSet::new(),
            removed_paths: BTreeSet::new(),
            pre_dirty_summary: HashMap::new(),
            pending_piece_hashes: HashMap::new(),
            pending_cipher_hashes: HashMap::new(),
            pending_wire_main: HashMap::new(),
            just_committed: HashMap::new(),
            dirty_meta: false,
            _state_lock: state_lock,
        };

        if !db_existed && legacy_json_path.exists() {
            store.migrate_from_legacy_json(&legacy_json_path)?;
        } else {
            store.load_from_sqlite()?;
        }

        Ok(store)
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    fn migrate_from_legacy_json(&mut self, legacy_path: &Path) -> Result<()> {
        let raw = fs::read(legacy_path)
            .with_context(|| format!("read legacy {}", legacy_path.display()))?;
        let legacy: SyncState = serde_json::from_slice(&raw)
            .with_context(|| format!("parse legacy {}", legacy_path.display()))?;
        self.state.writer_public_key = legacy.writer_public_key;
        self.dirty_meta = true;
        for (path, mut record) in legacy.entries {
            self.pre_dirty_summary.entry(path.clone()).or_insert(None);
            if let Some(wm) = record.wire_main.take() {
                record.has_wire_main = true;
                self.pending_wire_main.insert(path.clone(), Some(wm));
            }
            self.dirty_paths.insert(path.clone());
            self.state.entries.insert(path, record);
        }
        self.save()?;
        let backup = legacy_path.with_extension("json.migrated");
        let _ = fs::rename(legacy_path, backup);
        Ok(())
    }

    fn load_from_sqlite(&mut self) -> Result<()> {
        self.state.writer_public_key = self
            .conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'writer_public_key'",
                [],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        self.last_journal_seq = self
            .conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'last_journal_seq'",
                [],
                |row| row.get::<_, String>(0),
            )
            .optional()?
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);

        let mut stmt = self.conn.prepare(
            "SELECT path, entry_type, state, metadata_hash, owner, otime, write_times,
                    perm, size, npieces, mtime, mtime_ns, ctime_ns, time, file_hash,
                    signature, local_fingerprint, sync_file_hash, sync_fingerprint,
                    sync_metadata_hash, (wire_main IS NOT NULL), inode, change_cookie, bversion_hi,
                    bversion_lo, updated_at
             FROM entries",
        )?;
        let rows = stmt.query_map([], |row| {
            let path: String = row.get(0)?;
            let has_wire_main = row.get::<_, i64>(20)? != 0;
            let record = StateRecord {
                entry_type: row.get::<_, i64>(1)? as u8,
                state: row.get::<_, i64>(2)? as u8,
                metadata_hash: row.get(3)?,
                owner: row.get(4)?,
                otime: row.get(5)?,
                write_times: row.get(6)?,
                perm: row.get::<_, i64>(7)? as u32,
                size: row.get::<_, i64>(8)? as u64,
                npieces: row.get::<_, i64>(9)? as usize,
                mtime: row.get(10)?,
                mtime_ns: row.get(11)?,
                ctime_ns: row.get(12)?,
                time: row.get(13)?,
                file_hash: row.get(14)?,
                signature: row.get(15)?,
                local_fingerprint: row.get(16)?,
                sync_file_hash: row.get(17)?,
                sync_fingerprint: row.get(18)?,
                sync_metadata_hash: row.get(19)?,
                wire_main: None,
                has_wire_main,
                inode: row.get::<_, i64>(21)? as u64,
                change_cookie: row.get::<_, i64>(22)? as u64,
                bversion_hi: row.get::<_, i64>(23)? as u32,
                bversion_lo: row.get::<_, i64>(24)? as u64,
                updated_at: row.get::<_, i64>(25)?,
            };
            Ok((path, record))
        })?;
        for row in rows {
            let (path, record) = row?;
            self.state.entries.insert(path, record);
        }
        drop(stmt);

        let tree_index_ver: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'tree_index_version'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        if tree_index_ver.as_deref() != Some(TREE_INDEX_VERSION) {
            self.rebuild_tree_index_and_dir_stats()?;
        }
        Ok(())
    }

    fn rebuild_tree_index_and_dir_stats(&mut self) -> Result<()> {
        let t0 = std::time::Instant::now();
        let total = self.state.entries.len();
        if total >= 10_000 {
            eprintln!(
                "[rustsync] building tree_index & dir_stats for {total} existing SQLite entries..."
            );
        }
        let mut stats: HashMap<String, DirStatsDelta> = HashMap::new();
        stats.entry(String::new()).or_default();

        for (path, rec) in &self.state.entries {
            let (df, dd, ds, dt) = entry_contribution(rec.entry_type, rec.state, rec.size);
            for anc in ancestors_of(path) {
                let agg = stats.entry(anc).or_default();
                agg.file_count += df;
                agg.dir_count += dd;
                agg.total_size += ds;
                agg.tombstone_count += dt;
                if rec.state == EntryState::Active.wire_value() as u8 {
                    if rec.mtime > agg.latest_mtime {
                        agg.latest_mtime = rec.mtime;
                    }
                    if rec.updated_at > agg.latest_updated_at {
                        agg.latest_updated_at = rec.updated_at;
                    }
                }
            }
            if rec.entry_type == EntryType::Directory.wire_value() as u8
                && rec.state == EntryState::Active.wire_value() as u8
            {
                let self_agg = stats.entry(path.clone()).or_default();
                if rec.mtime > self_agg.latest_mtime {
                    self_agg.latest_mtime = rec.mtime;
                }
                if rec.updated_at > self_agg.latest_updated_at {
                    self_agg.latest_updated_at = rec.updated_at;
                }
            }
        }

        let tx = self.conn.transaction()?;
        tx.execute("DELETE FROM tree_index", [])?;
        tx.execute("DELETE FROM dir_stats", [])?;
        {
            let mut ins_tree = tx.prepare(
                "INSERT INTO tree_index (path, parent_dir, name, entry_type, state, size, mtime, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?;
            for (path, rec) in &self.state.entries {
                let (parent, name) = parent_and_name(path);
                ins_tree.execute(params![
                    path,
                    parent,
                    name,
                    i64::from(rec.entry_type),
                    i64::from(rec.state),
                    rec.size as i64,
                    rec.mtime,
                    rec.updated_at,
                ])?;
            }
        }
        {
            let mut ins_stats = tx.prepare(
                "INSERT INTO dir_stats (path, file_count, dir_count, total_size, tombstone_count, latest_mtime, latest_updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )?;
            for (dir_path, agg) in &stats {
                ins_stats.execute(params![
                    dir_path,
                    agg.file_count.max(0),
                    agg.dir_count.max(0),
                    agg.total_size.max(0),
                    agg.tombstone_count.max(0),
                    agg.latest_mtime,
                    agg.latest_updated_at,
                ])?;
            }
        }
        tx.execute(
            "INSERT INTO meta(key, value) VALUES('tree_index_version', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![TREE_INDEX_VERSION],
        )?;
        tx.commit()?;
        if total >= 10_000 {
            eprintln!(
                "[rustsync] built tree_index ({total} rows) & dir_stats ({} dirs) in {:.2}s",
                stats.len(),
                t0.elapsed().as_secs_f64()
            );
        }
        Ok(())
    }

    pub fn save(&mut self) -> Result<()> {
        if self.dirty_paths.is_empty() && self.removed_paths.is_empty() && !self.dirty_meta {
            return Ok(());
        }
        let now = current_unix_time();
        let tx = self.conn.transaction()?;

        if self.dirty_meta {
            tx.execute(
                "INSERT INTO meta(key, value) VALUES('schema_version', '2')
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                [],
            )?;
            if let Some(pk) = &self.state.writer_public_key {
                tx.execute(
                    "INSERT INTO meta(key, value) VALUES('writer_public_key', ?1)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![pk],
                )?;
            } else {
                tx.execute("DELETE FROM meta WHERE key = 'writer_public_key'", [])?;
            }
            tx.execute(
                "INSERT INTO meta(key, value) VALUES('last_journal_seq', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![self.last_journal_seq.to_string()],
            )?;
        }

        let mut ancestor_deltas: HashMap<String, DirStatsDelta> = HashMap::new();

        if !self.removed_paths.is_empty() {
            let mut del = tx.prepare_cached("DELETE FROM entries WHERE path = ?1")?;
            let mut del_tree = tx.prepare_cached("DELETE FROM tree_index WHERE path = ?1")?;
            for path in &self.removed_paths {
                del.execute(params![path])?;
                del_tree.execute(params![path])?;
                if let Some(Some((old_type, old_state, old_size))) =
                    self.pre_dirty_summary.remove(path)
                {
                    let (df, dd, ds, dt) = entry_contribution(old_type, old_state, old_size);
                    for anc in ancestors_of(path) {
                        let agg = ancestor_deltas.entry(anc).or_default();
                        agg.file_count -= df;
                        agg.dir_count -= dd;
                        agg.total_size -= ds;
                        agg.tombstone_count -= dt;
                    }
                }
            }
        }

        if !self.dirty_paths.is_empty() {
            let mut upsert = tx.prepare_cached(
                "INSERT INTO entries (
                    path, entry_type, state, metadata_hash, owner, otime, write_times,
                    perm, size, npieces, mtime, mtime_ns, ctime_ns, time, file_hash,
                    signature, local_fingerprint, sync_file_hash, sync_fingerprint,
                    sync_metadata_hash, wire_main, inode, change_cookie, bversion_hi,
                    bversion_lo, piece_hashes, cipher_piece_hashes, updated_at
                 ) VALUES (
                    ?1, ?2, ?3, ?4, ?5, ?6, ?7,
                    ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15,
                    ?16, ?17, ?18, ?19,
                    ?20, ?21, ?22, ?23, ?24,
                    ?25, ?26, ?27, ?28
                 )
                 ON CONFLICT(path) DO UPDATE SET
                    entry_type = excluded.entry_type,
                    state = excluded.state,
                    metadata_hash = excluded.metadata_hash,
                    owner = excluded.owner,
                    otime = excluded.otime,
                    write_times = excluded.write_times,
                    perm = excluded.perm,
                    size = excluded.size,
                    npieces = excluded.npieces,
                    mtime = excluded.mtime,
                    mtime_ns = excluded.mtime_ns,
                    ctime_ns = excluded.ctime_ns,
                    time = excluded.time,
                    file_hash = excluded.file_hash,
                    signature = excluded.signature,
                    local_fingerprint = excluded.local_fingerprint,
                    sync_file_hash = excluded.sync_file_hash,
                    sync_fingerprint = excluded.sync_fingerprint,
                    sync_metadata_hash = excluded.sync_metadata_hash,
                    wire_main = COALESCE(excluded.wire_main, entries.wire_main),
                    inode = excluded.inode,
                    change_cookie = excluded.change_cookie,
                    bversion_hi = excluded.bversion_hi,
                    bversion_lo = excluded.bversion_lo,
                    piece_hashes = COALESCE(excluded.piece_hashes, entries.piece_hashes),
                    cipher_piece_hashes = COALESCE(excluded.cipher_piece_hashes, entries.cipher_piece_hashes),
                    updated_at = excluded.updated_at",
            )?;
            let mut upsert_tree = tx.prepare_cached(
                "INSERT INTO tree_index (path, parent_dir, name, entry_type, state, size, mtime, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(path) DO UPDATE SET
                    parent_dir = excluded.parent_dir,
                    name = excluded.name,
                    entry_type = excluded.entry_type,
                    state = excluded.state,
                    size = excluded.size,
                    mtime = excluded.mtime,
                    updated_at = excluded.updated_at",
            )?;
            for path in &self.dirty_paths {
                let Some(record) = self.state.entries.get_mut(path) else {
                    continue;
                };
                record.updated_at = now;
                let piece_blob = self.pending_piece_hashes.get(path).map(|v| v.as_slice());
                let cipher_blob = self.pending_cipher_hashes.get(path).map(|v| v.as_slice());
                let wire_main_val: Option<&str> = self
                    .pending_wire_main
                    .get(path)
                    .and_then(|opt| opt.as_deref())
                    .or(record.wire_main.as_deref());
                upsert.execute(params![
                    path,
                    i64::from(record.entry_type),
                    i64::from(record.state),
                    record.metadata_hash,
                    record.owner,
                    record.otime,
                    record.write_times,
                    i64::from(record.perm),
                    record.size as i64,
                    record.npieces as i64,
                    record.mtime,
                    record.mtime_ns,
                    record.ctime_ns,
                    record.time,
                    record.file_hash,
                    record.signature,
                    record.local_fingerprint,
                    record.sync_file_hash,
                    record.sync_fingerprint,
                    record.sync_metadata_hash,
                    wire_main_val,
                    record.inode as i64,
                    record.change_cookie as i64,
                    i64::from(record.bversion_hi),
                    record.bversion_lo as i64,
                    piece_blob,
                    cipher_blob,
                    now,
                ])?;
                let (parent, name) = parent_and_name(path);
                upsert_tree.execute(params![
                    path,
                    parent,
                    name,
                    i64::from(record.entry_type),
                    i64::from(record.state),
                    record.size as i64,
                    record.mtime,
                    now,
                ])?;

                let old_contrib = self
                    .pre_dirty_summary
                    .remove(path)
                    .flatten()
                    .map(|(t, s, sz)| entry_contribution(t, s, sz))
                    .unwrap_or((0, 0, 0, 0));
                let new_contrib = entry_contribution(record.entry_type, record.state, record.size);
                let df = new_contrib.0 - old_contrib.0;
                let dd = new_contrib.1 - old_contrib.1;
                let ds = new_contrib.2 - old_contrib.2;
                let dt = new_contrib.3 - old_contrib.3;
                let is_active = record.state == EntryState::Active.wire_value() as u8;
                for anc in ancestors_of(path) {
                    let agg = ancestor_deltas.entry(anc).or_default();
                    agg.file_count += df;
                    agg.dir_count += dd;
                    agg.total_size += ds;
                    agg.tombstone_count += dt;
                    if is_active {
                        if record.mtime > agg.latest_mtime {
                            agg.latest_mtime = record.mtime;
                        }
                        if now > agg.latest_updated_at {
                            agg.latest_updated_at = now;
                        }
                    }
                }
                if record.entry_type == EntryType::Directory.wire_value() as u8 && is_active {
                    let self_agg = ancestor_deltas.entry(path.clone()).or_default();
                    if record.mtime > self_agg.latest_mtime {
                        self_agg.latest_mtime = record.mtime;
                    }
                    if now > self_agg.latest_updated_at {
                        self_agg.latest_updated_at = now;
                    }
                }
            }
        }

        if !ancestor_deltas.is_empty() {
            let mut upsert_stats = tx.prepare_cached(
                "INSERT INTO dir_stats (
                    path, file_count, dir_count, total_size, tombstone_count, latest_mtime, latest_updated_at
                 ) VALUES (
                    ?1, MAX(0, ?2), MAX(0, ?3), MAX(0, ?4), MAX(0, ?5), ?6, ?7
                 )
                 ON CONFLICT(path) DO UPDATE SET
                    file_count = MAX(0, dir_stats.file_count + ?2),
                    dir_count = MAX(0, dir_stats.dir_count + ?3),
                    total_size = MAX(0, dir_stats.total_size + ?4),
                    tombstone_count = MAX(0, dir_stats.tombstone_count + ?5),
                    latest_mtime = MAX(dir_stats.latest_mtime, ?6),
                    latest_updated_at = MAX(dir_stats.latest_updated_at, ?7)",
            )?;
            for (dir_path, delta) in &ancestor_deltas {
                upsert_stats.execute(params![
                    dir_path,
                    delta.file_count,
                    delta.dir_count,
                    delta.total_size,
                    delta.tombstone_count,
                    delta.latest_mtime,
                    delta.latest_updated_at,
                ])?;
            }
        }
        tx.execute(
            "INSERT INTO meta(key, value) VALUES('tree_index_version', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![TREE_INDEX_VERSION],
        )?;

        tx.commit()?;
        self.dirty_paths.clear();
        self.removed_paths.clear();
        self.pre_dirty_summary.clear();
        if self.pre_dirty_summary.capacity() > 4096 {
            self.pre_dirty_summary.shrink_to_fit();
        }
        self.pending_piece_hashes.clear();
        self.pending_cipher_hashes.clear();
        self.pending_wire_main.clear();
        if self.pending_piece_hashes.capacity() > 4096 {
            self.pending_piece_hashes.shrink_to_fit();
        }
        if self.pending_cipher_hashes.capacity() > 4096 {
            self.pending_cipher_hashes.shrink_to_fit();
        }
        if self.pending_wire_main.capacity() > 4096 {
            self.pending_wire_main.shrink_to_fit();
        }
        self.dirty_meta = false;
        Ok(())
    }

    pub fn last_journal_seq(&self) -> u64 {
        self.last_journal_seq
    }

    pub fn set_last_journal_seq(&mut self, seq: u64) {
        if seq != self.last_journal_seq {
            self.last_journal_seq = seq;
            self.dirty_meta = true;
        }
    }

    pub fn get(&self, path: &str) -> Option<&StateRecord> {
        self.state.entries.get(path)
    }

    pub fn entries(&self) -> impl Iterator<Item = (&String, &StateRecord)> {
        self.state.entries.iter()
    }

    pub fn metadata_values(&self) -> Vec<FileMetadata> {
        self.state
            .entries
            .keys()
            .filter_map(|path| self.metadata(path))
            .collect()
    }

    pub fn piece_hashes(&self, path: &str) -> Result<Vec<[u8; 20]>> {
        if let Some(blob) = self.pending_piece_hashes.get(path) {
            return Ok(decode_piece_blob(blob));
        }
        let blob: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT piece_hashes FROM entries WHERE path = ?1",
                params![path],
                |row| row.get(0),
            )
            .optional()?
            .flatten();
        Ok(blob.map(|b| decode_piece_blob(&b)).unwrap_or_default())
    }

    pub fn cipher_piece_hashes(&self, path: &str) -> Result<Vec<[u8; 20]>> {
        if let Some(blob) = self.pending_cipher_hashes.get(path) {
            return Ok(decode_piece_blob(blob));
        }
        let blob: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT cipher_piece_hashes FROM entries WHERE path = ?1",
                params![path],
                |row| row.get(0),
            )
            .optional()?
            .flatten();
        Ok(blob.map(|b| decode_piece_blob(&b)).unwrap_or_default())
    }

    /// Lazily load the stored hex-encoded encrypted `wire_main` from SQLite
    /// (kept out of RAM for multi-million-file trees to save several GiB RSS).
    pub fn wire_main(&self, path: &str) -> Result<Option<String>> {
        if let Some(pending) = self.pending_wire_main.get(path) {
            return Ok(pending.clone());
        }
        if let Some(rec) = self.state.entries.get(path) {
            if let Some(wm) = &rec.wire_main {
                return Ok(Some(wm.clone()));
            }
            if !rec.has_wire_main {
                return Ok(None);
            }
        }
        let wm: Option<String> = self
            .conn
            .query_row(
                "SELECT wire_main FROM entries WHERE path = ?1",
                params![path],
                |row| row.get(0),
            )
            .optional()?
            .flatten();
        Ok(wm)
    }

    /// Garbage-collect expired tombstones (`state = Deleted`) older than
    /// `max_age_seconds` relative to `now_seconds`.
    pub fn gc_tombstones(&mut self, max_age_seconds: i64, now_seconds: i64) -> Result<usize> {
        let cutoff = now_seconds.saturating_sub(max_age_seconds);
        let expired: Vec<String> = self
            .state
            .entries
            .iter()
            .filter(|(_, record)| {
                record.state == EntryState::Deleted.wire_value() as u8 && record.time < cutoff
            })
            .map(|(path, _)| path.clone())
            .collect();
        let count = expired.len();
        for path in expired {
            if let Some(old) = self.state.entries.remove(&path) {
                self.pre_dirty_summary
                    .entry(path.clone())
                    .or_insert(Some((old.entry_type, old.state, old.size)));
            }
            self.dirty_paths.remove(&path);
            self.pending_piece_hashes.remove(&path);
            self.pending_cipher_hashes.remove(&path);
            self.pending_wire_main.remove(&path);
            self.removed_paths.insert(path);
        }
        Ok(count)
    }

    pub fn insert_metadata(&mut self, metadata: &FileMetadata, local_fingerprint: &str) {
        self.insert(metadata, local_fingerprint);
    }

    pub fn insert(&mut self, metadata: &FileMetadata, local_fingerprint: &str) {
        self.insert_with_details(metadata, local_fingerprint, true, None, None);
    }

    pub fn insert_local(&mut self, metadata: &FileMetadata, local_fingerprint: &str) {
        self.insert_with_details(metadata, local_fingerprint, false, None, None);
    }

    pub fn insert_with_stat(
        &mut self,
        metadata: &FileMetadata,
        local_fingerprint: &str,
        update_sync: bool,
        disk_stat: Option<DiskStatCache>,
    ) {
        self.insert_with_details(metadata, local_fingerprint, update_sync, disk_stat, None);
    }

    pub fn insert_with_details(
        &mut self,
        metadata: &FileMetadata,
        local_fingerprint: &str,
        update_sync: bool,
        disk_stat: Option<DiskStatCache>,
        cipher_pieces: Option<&[[u8; 20]]>,
    ) {
        let path_key = metadata.wire_path_string();
        let previous = self.state.entries.get(&path_key);
        self.pre_dirty_summary
            .entry(path_key.clone())
            .or_insert_with(|| previous.map(|p| (p.entry_type, p.state, p.size)));
        let file_hash = hex::encode(metadata.file_hash);
        let (sync_file_hash, sync_fingerprint, sync_metadata_hash) = if update_sync {
            (
                file_hash.clone(),
                local_fingerprint.to_owned(),
                hex::encode(metadata.metadata_hash()),
            )
        } else if let Some(previous) = previous {
            (
                if previous.sync_file_hash.is_empty() {
                    previous.file_hash.clone()
                } else {
                    previous.sync_file_hash.clone()
                },
                if previous.sync_fingerprint.is_empty() {
                    previous.local_fingerprint.clone()
                } else {
                    previous.sync_fingerprint.clone()
                },
                if previous.sync_metadata_hash.is_empty() {
                    previous.metadata_hash.clone()
                } else {
                    previous.sync_metadata_hash.clone()
                },
            )
        } else {
            (
                file_hash.clone(),
                local_fingerprint.to_owned(),
                hex::encode(metadata.metadata_hash()),
            )
        };
        let stat = disk_stat.unwrap_or_else(|| {
            previous
                .map(|p| DiskStatCache {
                    inode: p.inode,
                    mtime_ns: p.mtime_ns,
                    ctime_ns: p.ctime_ns,
                    change_cookie: p.change_cookie,
                    bversion_hi: p.bversion_hi,
                    bversion_lo: p.bversion_lo,
                })
                .unwrap_or_default()
        });
        let encoded_wire_main = metadata
            .encrypted_main
            .as_ref()
            .map(|main| hex::encode(encode(main)));
        let has_wire_main = encoded_wire_main.is_some()
            || metadata.has_encrypted_wire
            || previous.is_some_and(|p| p.has_wire_main);
        let record = StateRecord {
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
            file_hash,
            signature: hex::encode(&metadata.signature),
            local_fingerprint: local_fingerprint.to_owned(),
            sync_file_hash,
            sync_fingerprint,
            sync_metadata_hash,
            wire_main: None,
            has_wire_main,
            inode: stat.inode,
            mtime_ns: stat.mtime_ns,
            ctime_ns: stat.ctime_ns,
            change_cookie: stat.change_cookie,
            bversion_hi: stat.bversion_hi,
            bversion_lo: stat.bversion_lo,
            updated_at: previous.map(|p| p.updated_at).unwrap_or(0),
        };
        if let Some(wm) = encoded_wire_main {
            self.pending_wire_main.insert(path_key.clone(), Some(wm));
        }
        if !metadata.piece_hashes.is_empty() {
            self.pending_piece_hashes
                .insert(path_key.clone(), encode_piece_blob(&metadata.piece_hashes));
        } else if metadata.size == 0 || metadata.state == EntryState::Deleted {
            self.pending_piece_hashes.insert(path_key.clone(), Vec::new());
        }
        if let Some(cipher) = cipher_pieces {
            self.pending_cipher_hashes
                .insert(path_key.clone(), encode_piece_blob(cipher));
        } else if metadata.size == 0 || metadata.state == EntryState::Deleted {
            self.pending_cipher_hashes.insert(path_key.clone(), Vec::new());
        }
        self.removed_paths.remove(&path_key);
        self.dirty_paths.insert(path_key.clone());
        if update_sync {
            if let Some(stat) = disk_stat {
                if stat.inode != 0 {
                    self.just_committed.insert(path_key.clone(), stat);
                }
            }
        } else {
            self.just_committed.remove(&path_key);
        }
        self.state.entries.insert(path_key, record);
    }

    /// Consume a one-shot self-commit stat marker if `stx` still matches the
    /// exact file just committed by `commit_staged_remote`, avoiding redundant
    /// re-hashing of newly downloaded multi-GiB files when `inotify` reports
    /// our own atomic rename.
    pub fn take_just_committed_if_matches(&mut self, path: &str, stx: &StatxMeta) -> bool {
        let matches = self.just_committed.get(path).is_some_and(|stat| {
            let ctime_ns = stx
                .ctime_sec
                .saturating_mul(1_000_000_000)
                .saturating_add(i64::from(stx.ctime_nsec));
            stat.inode == stx.inode
                && stat.mtime_ns == stx.mtime_ns_combined()
                && stat.ctime_ns == ctime_ns
        });
        if matches {
            self.just_committed.remove(path);
        }
        matches
    }

    pub fn metadata(&self, path: &str) -> Option<FileMetadata> {
        let record = self.state.entries.get(path)?;
        let relative_path = path.split('/').map(str::to_owned).collect();
        let entry_type = match record.entry_type {
            1 => EntryType::RegularFile,
            2 => EntryType::Directory,
            _ => return None,
        };
        let state = match record.state {
            1 => EntryState::Active,
            2 => EntryState::Deleted,
            _ => return None,
        };
        let mut metadata = FileMetadata {
            relative_path,
            entry_type,
            size: record.size,
            mode: record.perm,
            mtime_seconds: record.mtime,
            time_seconds: record.time,
            state,
            file_hash: decode_hash(&record.file_hash).unwrap_or([0; 20]),
            piece_count: record.npieces,
            piece_hashes: Vec::new(),
            random_prefix: Vec::new(),
            owner: decode_hash(&record.owner).unwrap_or([0; 20]),
            otime: record.otime,
            write_times: record.write_times,
            signature: hex::decode(&record.signature).unwrap_or_default(),
            encrypted_path: None,
            encrypted_epart: None,
            encrypted_main: None,
            cached_metadata_hash: decode_hash(&record.metadata_hash),
            has_encrypted_wire: record.has_wire_main,
        };
        if let Ok(Some(encoded)) = self.wire_main(path) {
            let bytes = hex::decode(&encoded).ok()?;
            let main = decode(&bytes).ok()?;
            metadata.restore_encrypted_main(main).ok()?;
        }
        Some(metadata)
    }

    /// The writer identity this folder relays, when one has been observed.
    pub fn writer_public_key(&self) -> Option<[u8; 32]> {
        hex::decode(self.state.writer_public_key.as_deref()?)
            .ok()?
            .try_into()
            .ok()
    }

    /// Remember the writer identity announced by a peer.
    pub fn remember_writer_public_key(&mut self, public_key: &[u8; 32]) -> bool {
        let encoded = hex::encode(public_key);
        if self.state.writer_public_key.as_deref() == Some(encoded.as_str()) {
            return false;
        }
        self.state.writer_public_key = Some(encoded);
        self.dirty_meta = true;
        true
    }

    pub fn local_fingerprint(&self, path: &str) -> Option<&str> {
        self.state
            .entries
            .get(path)
            .map(|record| record.local_fingerprint.as_str())
    }
}

/// Fast `O(1)` unchanged-file check combining `change_cookie` (when available)
/// with `(inode, size, mtime_ns, ctime_ns, mode)`.
pub fn is_unchanged_fast(
    record: &StateRecord,
    stx: &StatxMeta,
    bcachefs_version: Option<u64>,
) -> bool {
    is_unchanged_fast_opts(record, stx, bcachefs_version, false)
}

/// Fast `O(1)` unchanged-file check with optional `ignore_perms` support.
pub fn is_unchanged_fast_opts(
    record: &StateRecord,
    stx: &StatxMeta,
    bcachefs_version: Option<u64>,
    ignore_perms: bool,
) -> bool {
    if record.state != EntryState::Active.wire_value() as u8
        || record.entry_type != EntryType::RegularFile.wire_value() as u8
    {
        return false;
    }
    if record.inode == 0 || record.inode != stx.inode || record.size != stx.size {
        return false;
    }
    if !ignore_perms && record.perm != stx.permissions() {
        return false;
    }
    if let Some(version) = bcachefs_version.filter(|&v| v > 0) {
        if record.change_cookie > 0 {
            return record.change_cookie == version;
        }
    }
    if stx.has_change_cookie && record.change_cookie > 0 {
        return record.change_cookie == stx.change_cookie;
    }
    let ctime_ns = stx
        .ctime_sec
        .saturating_mul(1_000_000_000)
        .saturating_add(i64::from(stx.ctime_nsec));
    record.mtime == stx.mtime_sec
        && record.mtime_ns == stx.mtime_ns_combined()
        && (ignore_perms || record.ctime_ns == ctime_ns)
}

pub fn encode_piece_blob(pieces: &[[u8; 20]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(pieces.len() * 20);
    for hash in pieces {
        out.extend_from_slice(hash);
    }
    out
}

pub fn decode_piece_blob(blob: &[u8]) -> Vec<[u8; 20]> {
    blob.chunks_exact(20)
        .map(|chunk| chunk.try_into().unwrap())
        .collect()
}

fn configure_sqlite(conn: &Connection) -> Result<()> {
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    conn.pragma_update(None, "busy_timeout", 5000_i64)?;
    conn.pragma_update(None, "temp_store", "MEMORY")?;
    Ok(())
}

fn init_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS entries (
            path TEXT PRIMARY KEY,
            entry_type INTEGER NOT NULL,
            state INTEGER NOT NULL,
            metadata_hash TEXT NOT NULL,
            owner TEXT NOT NULL,
            otime INTEGER NOT NULL,
            write_times INTEGER NOT NULL,
            perm INTEGER NOT NULL,
            size INTEGER NOT NULL,
            npieces INTEGER NOT NULL,
            mtime INTEGER NOT NULL,
            mtime_ns INTEGER NOT NULL DEFAULT 0,
            ctime_ns INTEGER NOT NULL DEFAULT 0,
            time INTEGER NOT NULL,
            file_hash TEXT NOT NULL,
            signature TEXT NOT NULL,
            local_fingerprint TEXT NOT NULL,
            sync_file_hash TEXT NOT NULL DEFAULT '',
            sync_fingerprint TEXT NOT NULL DEFAULT '',
            sync_metadata_hash TEXT NOT NULL DEFAULT '',
            wire_main TEXT,
            inode INTEGER NOT NULL DEFAULT 0,
            change_cookie INTEGER NOT NULL DEFAULT 0,
            bversion_hi INTEGER NOT NULL DEFAULT 0,
            bversion_lo INTEGER NOT NULL DEFAULT 0,
            piece_hashes BLOB,
            cipher_piece_hashes BLOB,
            updated_at INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_entries_state ON entries(state);
        CREATE INDEX IF NOT EXISTS idx_entries_inode ON entries(inode);
        CREATE TABLE IF NOT EXISTS tree_index (
            path TEXT PRIMARY KEY,
            parent_dir TEXT NOT NULL,
            name TEXT NOT NULL,
            entry_type INTEGER NOT NULL,
            state INTEGER NOT NULL,
            size INTEGER NOT NULL,
            mtime INTEGER NOT NULL,
            updated_at INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_tree_parent_name ON tree_index(parent_dir, entry_type, name);
        CREATE INDEX IF NOT EXISTS idx_tree_parent_size ON tree_index(parent_dir, size DESC);
        CREATE INDEX IF NOT EXISTS idx_tree_parent_mtime ON tree_index(parent_dir, mtime DESC);
        CREATE TABLE IF NOT EXISTS dir_stats (
            path TEXT PRIMARY KEY,
            file_count INTEGER NOT NULL DEFAULT 0,
            dir_count INTEGER NOT NULL DEFAULT 0,
            total_size INTEGER NOT NULL DEFAULT 0,
            tombstone_count INTEGER NOT NULL DEFAULT 0,
            latest_mtime INTEGER NOT NULL DEFAULT 0,
            latest_updated_at INTEGER NOT NULL DEFAULT 0
        );",
    )?;
    Ok(())
}

fn entry_contribution(entry_type: u8, state: u8, size: u64) -> (i64, i64, i64, i64) {
    if state == EntryState::Deleted.wire_value() as u8 {
        (0, 0, 0, 1)
    } else if state == EntryState::Active.wire_value() as u8 {
        if entry_type == EntryType::RegularFile.wire_value() as u8 {
            (1, 0, size as i64, 0)
        } else if entry_type == EntryType::Directory.wire_value() as u8 {
            (0, 1, 0, 0)
        } else {
            (0, 0, 0, 0)
        }
    } else {
        (0, 0, 0, 0)
    }
}

fn current_unix_time() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

pub fn local_fingerprint(metadata: &FileMetadata) -> String {
    local_fingerprint_opts(metadata, false)
}

pub fn local_fingerprint_opts(metadata: &FileMetadata, ignore_perms: bool) -> String {
    let mut hasher = Sha256::new();
    hasher.update([metadata.entry_type.wire_value() as u8]);
    let effective_mode = if ignore_perms { 0_u32 } else { metadata.mode };
    hasher.update(effective_mode.to_le_bytes());
    if metadata.entry_type == EntryType::RegularFile {
        hasher.update(metadata.size.to_le_bytes());
        hasher.update(metadata.mtime_seconds.to_le_bytes());
        hasher.update(metadata.file_hash);
    }
    hex::encode(hasher.finalize())
}

fn decode_hash(value: &str) -> Option<[u8; 20]> {
    let decoded = hex::decode(value).ok()?;
    decoded.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use tempfile::tempdir;

    #[test]
    fn state_store_persists_metadata_tombstone_and_local_baseline() {
        let root = tempdir().unwrap();
        let path = root.path().join("state.txt");
        fs::write(&path, b"baseline").unwrap();
        let owner = [7_u8; 20];
        let mut metadata = FileMetadata::from_path(&path, "state.txt", owner).unwrap();
        metadata.sign(&SigningKey::from_bytes(&[9_u8; 32])).unwrap();
        let fingerprint = local_fingerprint(&metadata);
        let stx = bcachefs::statx_path(&path).unwrap();

        let mut store = SyncStateStore::load(root.path()).unwrap();
        store.insert_with_stat(
            &metadata,
            &fingerprint,
            false,
            Some(DiskStatCache::from_statx(&stx, Some(42), (0, 99))),
        );
        store.save().unwrap();
        drop(store);

        let mut store = SyncStateStore::load(root.path()).unwrap();
        assert_eq!(
            store.local_fingerprint("state.txt"),
            Some(fingerprint.as_str())
        );
        let rec = store.get("state.txt").unwrap();
        assert_eq!(rec.sync_fingerprint, fingerprint);
        assert_eq!(rec.inode, stx.inode);
        assert_eq!(rec.change_cookie, 42);
        assert_eq!(rec.bversion_lo, 99);
        assert!(is_unchanged_fast(rec, &stx, Some(42)));
        assert!(!is_unchanged_fast(rec, &stx, Some(43)));
        assert_eq!(store.piece_hashes("state.txt").unwrap(), metadata.piece_hashes);

        let mut tombstone = metadata.tombstone(1234);
        tombstone
            .sign(&SigningKey::from_bytes(&[9_u8; 32]))
            .unwrap();
        store.insert(&tombstone, &local_fingerprint(&tombstone));
        store.save().unwrap();
        drop(store);

        let mut store = SyncStateStore::load(root.path()).unwrap();
        let restored = store.metadata("state.txt").unwrap();
        assert_eq!(restored.state, EntryState::Deleted);
        assert_eq!(restored.time_seconds, 1234);

        // Tombstone GC purges expired tombstones cleanly.
        assert_eq!(store.gc_tombstones(100, 1300).unwrap(), 0);
        assert_eq!(store.gc_tombstones(100, 1400).unwrap(), 1);
        store.save().unwrap();
        drop(store);

        let store = SyncStateStore::load(root.path()).unwrap();
        assert!(store.get("state.txt").is_none());
    }

    #[test]
    fn migrates_legacy_json_state_into_sqlite_wal() {
        let root = tempdir().unwrap();
        let sync_dir = root.path().join(".sync");
        fs::create_dir_all(&sync_dir).unwrap();
        let path = root.path().join("legacy.txt");
        fs::write(&path, b"from-json").unwrap();
        let mut meta = FileMetadata::from_path(&path, "legacy.txt", [3_u8; 20]).unwrap();
        meta.sign(&SigningKey::from_bytes(&[5_u8; 32])).unwrap();
        let fp = local_fingerprint(&meta);
        let mut entries = BTreeMap::new();
        entries.insert(
            "legacy.txt".to_owned(),
            StateRecord {
                entry_type: 1,
                state: 1,
                metadata_hash: hex::encode(meta.metadata_hash()),
                owner: hex::encode(meta.owner),
                otime: meta.otime,
                write_times: meta.write_times,
                perm: meta.mode,
                size: meta.size,
                npieces: meta.piece_count,
                mtime: meta.mtime_seconds,
                time: meta.time_seconds,
                file_hash: hex::encode(meta.file_hash),
                signature: hex::encode(&meta.signature),
                local_fingerprint: fp.clone(),
                sync_file_hash: hex::encode(meta.file_hash),
                sync_fingerprint: fp.clone(),
                sync_metadata_hash: hex::encode(meta.metadata_hash()),
                wire_main: None,
                has_wire_main: false,
                inode: 0,
                mtime_ns: 0,
                ctime_ns: 0,
                change_cookie: 0,
                bversion_hi: 0,
                bversion_lo: 0,
                updated_at: 0,
            },
        );
        let legacy = SyncState {
            version: 1,
            entries,
            writer_public_key: Some(hex::encode([0xaa_u8; 32])),
        };
        fs::write(
            sync_dir.join("rustsync-state.json"),
            serde_json::to_vec_pretty(&legacy).unwrap(),
        )
        .unwrap();

        let store = SyncStateStore::load(root.path()).unwrap();
        assert_eq!(store.local_fingerprint("legacy.txt"), Some(fp.as_str()));
        assert_eq!(store.writer_public_key(), Some([0xaa_u8; 32]));
        assert!(sync_dir.join("rustsync-state.db").exists());
        assert!(sync_dir.join("rustsync-state.json.migrated").exists());
    }

    #[test]
    fn writer_public_key_round_trips_through_the_state_file() {
        let root = tempdir().unwrap();
        let mut store = SyncStateStore::load(root.path()).unwrap();
        assert_eq!(store.writer_public_key(), None);

        let key = [0x5a_u8; 32];
        assert!(store.remember_writer_public_key(&key));
        assert_eq!(store.writer_public_key(), Some(key));
        // Re-remembering the same key is a no-op so callers can skip a save.
        assert!(!store.remember_writer_public_key(&key));
        store.save().unwrap();
        drop(store);

        let store = SyncStateStore::load(root.path()).unwrap();
        assert_eq!(store.writer_public_key(), Some(key));
        // The store holds an exclusive lock while open, so it must be released
        // before the same state file is reopened.
        drop(store);

        // A different writer replaces the remembered one.
        let mut store = SyncStateStore::load(root.path()).unwrap();
        let replacement = [0x6b_u8; 32];
        assert!(store.remember_writer_public_key(&replacement));
        assert_eq!(store.writer_public_key(), Some(replacement));
    }

    #[test]
    fn state_store_holds_exclusive_lock_while_open() {
        let root = tempdir().unwrap();
        let store = SyncStateStore::load(root.path()).unwrap();
        let lock = File::open(root.path().join(".sync/rustsync-state.lock")).unwrap();
        assert!(lock.try_lock_exclusive().is_err());
        drop(store);
        lock.try_lock_exclusive().unwrap();
    }

    #[test]
    fn dir_stats_tracks_insert_resize_tombstone_gc_and_backfill() {
        let root = tempdir().unwrap();
        fs::create_dir_all(root.path().join("a/b")).unwrap();
        let f1 = root.path().join("a/b/one.bin");
        let f2 = root.path().join("a/two.bin");
        fs::write(&f1, vec![1_u8; 100]).unwrap();
        fs::write(&f2, vec![2_u8; 250]).unwrap();

        let sign = SigningKey::from_bytes(&[3_u8; 32]);
        let mut store = SyncStateStore::load(root.path()).unwrap();
        for rel in ["a", "a/b"] {
            let mut dm = FileMetadata::from_directory(&root.path().join(rel), rel, [1; 20], 1000).unwrap();
            dm.sign(&sign).unwrap();
            store.insert(&dm, &local_fingerprint(&dm));
        }
        let mut m1 = FileMetadata::from_path(&f1, "a/b/one.bin", [1; 20]).unwrap();
        m1.sign(&sign).unwrap();
        store.insert(&m1, &local_fingerprint(&m1));
        let mut m2 = FileMetadata::from_path(&f2, "a/two.bin", [1; 20]).unwrap();
        m2.sign(&sign).unwrap();
        store.insert(&m2, &local_fingerprint(&m2));
        store.save().unwrap();

        let query = |db: &Path, dir: &str| -> (i64, i64, i64, i64) {
            let c = open_readonly_connection(db).unwrap();
            c.query_row(
                "SELECT file_count, dir_count, total_size, tombstone_count FROM dir_stats WHERE path = ?1",
                params![dir],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap()
        };

        let db = store.db_path().to_path_buf();
        assert_eq!(query(&db, ""), (2, 2, 350, 0));
        assert_eq!(query(&db, "a"), (2, 1, 350, 0));
        assert_eq!(query(&db, "a/b"), (1, 0, 100, 0));

        // Resize `a/b/one.bin` from 100 -> 400 bytes.
        fs::write(&f1, vec![1_u8; 400]).unwrap();
        let mut m1b = FileMetadata::from_path(&f1, "a/b/one.bin", [1; 20]).unwrap();
        m1b.sign(&sign).unwrap();
        store.insert(&m1b, &local_fingerprint(&m1b));
        store.save().unwrap();
        assert_eq!(query(&db, ""), (2, 2, 650, 0));
        assert_eq!(query(&db, "a/b"), (1, 0, 400, 0));

        // Tombstone `a/b/one.bin`, then GC it.
        let mut tomb = m1b.tombstone(500);
        tomb.sign(&sign).unwrap();
        store.insert(&tomb, &local_fingerprint(&tomb));
        store.save().unwrap();
        assert_eq!(query(&db, ""), (1, 2, 250, 1));
        assert_eq!(query(&db, "a/b"), (0, 0, 0, 1));

        assert_eq!(store.gc_tombstones(100, 1000).unwrap(), 1);
        store.save().unwrap();
        assert_eq!(query(&db, ""), (1, 2, 250, 0));
        assert_eq!(query(&db, "a/b"), (0, 0, 0, 0));
        drop(store);

        // Simulate pre-WebUI existing DB (clear tree_index_version, tree_index, dir_stats)
        // and verify SyncStateStore::load automatically backfills exact stats!
        {
            let c = Connection::open(&db).unwrap();
            c.execute("DELETE FROM meta WHERE key = 'tree_index_version'", []).unwrap();
            c.execute("DELETE FROM tree_index", []).unwrap();
            c.execute("DELETE FROM dir_stats", []).unwrap();
        }
        let _reloaded = SyncStateStore::load(root.path()).unwrap();
        assert_eq!(query(&db, ""), (1, 2, 250, 0));
        assert_eq!(query(&db, "a"), (1, 1, 250, 0));
    }
}
