//! Event-driven filesystem change watcher supporting three tiers:
//!
//! 1. **bcachefs native (`0` inotify watches)**:
//!    - Uses `BCHFS_IOC_JOURNAL_CHANGES` (when available) / `BCHFS_IOC_SUBVOL_DIFF`
//!      (with optional read-only anchor snapshot `.sync/anchor-snap` for O(Δ)
//!      exact create/modify/delete tracking across offline windows).
//!    - Never calls `watch_tree()` to install hundreds of thousands of per-dir
//!      `inotify` watches on bcachefs!
//!    - Optionally attaches a single `fanotify` filesystem mark (if permitted)
//!      as a zero-overhead sub-second wake-up hint.
//! 2. **Linux single-mark `fanotify` (`1` mark, `0` inotify watches)**:
//!    - Uses `FAN_MARK_FILESYSTEM | FAN_REPORT_DFID_NAME` to monitor an entire
//!      ext4/XFS/btrfs mount with a single kernel mark (~few KB RAM) instead of
//!      400k+ `inotify` directory watches.
//!    - Resolves directory file handles via `open_by_handle_at` + `/proc/self/fd`
//!      with an internal handle cache and filters strictly to `self.root`.
//! 3. **Linux `inotify` fallback**:
//!    - Automatically engaged when `fanotify` returns `EPERM` (no `CAP_SYS_ADMIN`)
//!      or when `--watch-mode inotify` is explicitly selected, with graceful
//!      `ENOSPC` handling and configurable `--rescan-interval`.

use crate::bcachefs::{self, FsCapabilities};
use crate::selective::{is_builtin_ignored, SyncSelection};
use anyhow::{bail, Result};
use inotify::{EventMask, Inotify, WatchDescriptor, WatchMask};
use std::collections::{BTreeSet, HashMap};
use std::ffi::CString;
use std::fs::{self, File};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const DEFAULT_RESCAN_INTERVAL_SECS: u64 = 3600;
const BCACHEFS_POLL_INTERVAL: Duration = Duration::from_secs(2);
const FANOTIFY_HANDLE_CACHE_LIMIT: usize = 4096;

// Linux fanotify UAPI constants (verified against <linux/fanotify.h>).
const FAN_CLOEXEC: libc::c_uint = 0x0000_0001;
const FAN_NONBLOCK: libc::c_uint = 0x0000_0002;
const FAN_CLASS_NOTIF: libc::c_uint = 0x0000_0000;
const FAN_REPORT_DFID_NAME: libc::c_uint = 0x0000_0c00;

const FAN_MARK_ADD: libc::c_uint = 0x0000_0001;
const FAN_MARK_FILESYSTEM: libc::c_uint = 0x0000_0100;

const FAN_MODIFY: u64 = 0x0000_0002;
const FAN_ATTRIB: u64 = 0x0000_0004;
const FAN_CLOSE_WRITE: u64 = 0x0000_0008;
const FAN_MOVED_FROM: u64 = 0x0000_0040;
const FAN_MOVED_TO: u64 = 0x0000_0080;
const FAN_CREATE: u64 = 0x0000_0100;
const FAN_DELETE: u64 = 0x0000_0200;
const FAN_Q_OVERFLOW: u64 = 0x0000_4000;
const FAN_EVENT_ON_CHILD: u64 = 0x0800_0000;
const FAN_ONDIR: u64 = 0x4000_0000;

const FAN_EVENT_INFO_TYPE_DFID_NAME: u8 = 2;
const FAN_EVENT_INFO_TYPE_OLD_DFID_NAME: u8 = 10;
const FAN_EVENT_INFO_TYPE_NEW_DFID_NAME: u8 = 12;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct FanotifyEventMetadata {
    event_len: u32,
    vers: u8,
    reserved: u8,
    metadata_len: u16,
    mask: u64,
    fd: i32,
    pid: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct FanotifyEventInfoHeader {
    info_type: u8,
    pad: u8,
    len: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct FileHandleHeader {
    handle_bytes: u32,
    handle_type: i32,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum WatchMode {
    #[default]
    Auto,
    Bcachefs,
    Fanotify,
    Inotify,
}

impl WatchMode {
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "bcachefs" => Ok(Self::Bcachefs),
            "fanotify" => Ok(Self::Fanotify),
            "inotify" => Ok(Self::Inotify),
            other => bail!(
                "unsupported watch-mode '{other}' (expected 'auto', 'bcachefs', 'fanotify', or 'inotify')"
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActiveWatchMode {
    BcachefsJournal,
    BcachefsSubvolDiff,
    Fanotify,
    Inotify,
}

impl ActiveWatchMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::BcachefsJournal => "bcachefs-journal-changes",
            Self::BcachefsSubvolDiff => "bcachefs-subvol-diff",
            Self::Fanotify => "fanotify-filesystem",
            Self::Inotify => "inotify",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct WatchConfig {
    pub mode: WatchMode,
    /// Periodic full-tree safety reconcile interval (`Duration::ZERO` disables
    /// periodic full rescans completely).
    pub rescan_interval: Duration,
    /// Opt-in: automatically create/rotate a read-only bcachefs anchor snapshot
    /// at `.sync/anchor-snap` for `ESTALE` snapshot-diff recovery. Disabled by
    /// default to avoid creating snapshots unless explicitly enabled by operator.
    pub enable_anchor_snapshot: bool,
}

impl Default for WatchConfig {
    fn default() -> Self {
        Self {
            mode: WatchMode::Auto,
            rescan_interval: Duration::from_secs(DEFAULT_RESCAN_INTERVAL_SECS),
            enable_anchor_snapshot: false,
        }
    }
}

#[derive(Debug, Default)]
pub struct WatchBatch {
    /// Relative paths whose file contents may have changed (CREATE/MODIFY/CLOSE_WRITE/MOVE/DELETE).
    pub dirty_paths: BTreeSet<String>,
    /// Relative paths that only received `IN_ATTRIB`/`FAN_ATTRIB` (metadata-only change).
    pub attrib_only_paths: BTreeSet<String>,
    /// Directories requiring O(dir_entries) local reconciliation (e.g. from
    /// `BCHFS_IOC_JOURNAL_CHANGES` `SUBVOL_DIFF_CHANGE_DIR_HINT` when
    /// `journal_transaction_names=0`).
    pub dirty_dirs: BTreeSet<String>,
    /// Optional `bi_version` hints obtained from bcachefs ioctls.
    pub bcachefs_versions: HashMap<String, u64>,
    /// True if a full incremental reconcile is required (e.g. queue overflow,
    /// `ESTALE`, directory move/delete, or periodic safety rescan).
    pub needs_full_reconcile: bool,
    /// Updated bcachefs journal watermark if bcachefs polling ran.
    pub next_journal_seq: Option<u64>,
}

impl WatchBatch {
    pub fn is_empty(&self) -> bool {
        self.dirty_paths.is_empty()
            && self.attrib_only_paths.is_empty()
            && self.dirty_dirs.is_empty()
            && !self.needs_full_reconcile
    }
}

/// Single-mark Linux `fanotify(FAN_MARK_FILESYSTEM | FAN_REPORT_DFID_NAME)` watcher.
struct FanotifyWatcher {
    fan_fd: OwnedFd,
    mount_fd: File,
    canonical_root: PathBuf,
    handle_cache: HashMap<Vec<u8>, Option<PathBuf>>,
    buf: Vec<u8>,
}

impl FanotifyWatcher {
    fn new(root: &Path) -> io::Result<Self> {
        let canonical_root = fs::canonicalize(root)?;
        let mount_fd = File::open(&canonical_root)?;
        let init_flags = FAN_CLASS_NOTIF | FAN_REPORT_DFID_NAME | FAN_NONBLOCK | FAN_CLOEXEC;
        let event_f_flags = (libc::O_RDONLY | libc::O_CLOEXEC | libc::O_LARGEFILE) as libc::c_uint;
        let raw_fd = unsafe { libc::fanotify_init(init_flags, event_f_flags) };
        if raw_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fan_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        let mask = FAN_CREATE
            | FAN_DELETE
            | FAN_MODIFY
            | FAN_CLOSE_WRITE
            | FAN_MOVED_FROM
            | FAN_MOVED_TO
            | FAN_ATTRIB
            | FAN_ONDIR
            | FAN_EVENT_ON_CHILD;
        let c_root = CString::new(canonical_root.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "root contains NUL"))?;
        let rc = unsafe {
            libc::fanotify_mark(
                fan_fd.as_raw_fd(),
                FAN_MARK_ADD | FAN_MARK_FILESYSTEM,
                mask,
                libc::AT_FDCWD,
                c_root.as_ptr(),
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }

        Ok(Self {
            fan_fd,
            mount_fd,
            canonical_root,
            handle_cache: HashMap::new(),
            buf: vec![0_u8; 64 * 1024],
        })
    }

    fn resolve_dir_handle(&mut self, handle_bytes: &[u8]) -> Option<PathBuf> {
        if let Some(cached) = self.handle_cache.get(handle_bytes) {
            return cached.clone();
        }
        if handle_bytes.len() < std::mem::size_of::<FileHandleHeader>() {
            return None;
        }
        let fd = unsafe {
            libc::syscall(
                libc::SYS_open_by_handle_at,
                self.mount_fd.as_raw_fd(),
                handle_bytes.as_ptr(),
                libc::O_PATH | libc::O_CLOEXEC,
            ) as libc::c_int
        };
        let resolved = if fd >= 0 {
            let link = fs::read_link(format!("/proc/self/fd/{fd}")).ok();
            unsafe { libc::close(fd) };
            link
        } else {
            None
        };
        if self.handle_cache.len() >= FANOTIFY_HANDLE_CACHE_LIMIT {
            self.handle_cache.clear();
        }
        self.handle_cache
            .insert(handle_bytes.to_vec(), resolved.clone());
        resolved
    }

    fn poll(&mut self, selection: &SyncSelection, batch: &mut WatchBatch) {
        let meta_size = std::mem::size_of::<FanotifyEventMetadata>();
        let hdr_size = std::mem::size_of::<FanotifyEventInfoHeader>();
        let fid_hdr_size = hdr_size + 8; // header (4B) + __kernel_fsid_t (8B)

        loop {
            let n = unsafe {
                libc::read(
                    self.fan_fd.as_raw_fd(),
                    self.buf.as_mut_ptr().cast::<libc::c_void>(),
                    self.buf.len(),
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock
                    || err.kind() == io::ErrorKind::Interrupted
                {
                    break;
                }
                batch.needs_full_reconcile = true;
                break;
            }
            if n == 0 {
                break;
            }
            let total = n as usize;
            let mut offset = 0usize;
            while offset + meta_size <= total {
                let meta = unsafe {
                    std::ptr::read_unaligned(
                        self.buf.as_ptr().add(offset).cast::<FanotifyEventMetadata>(),
                    )
                };
                if meta.fd >= 0 {
                    unsafe { libc::close(meta.fd) };
                }
                let event_len = meta.event_len as usize;
                if event_len < meta_size || offset + event_len > total {
                    break;
                }
                if (meta.mask & FAN_Q_OVERFLOW) != 0 {
                    self.handle_cache.clear();
                    batch.needs_full_reconcile = true;
                    offset += event_len;
                    continue;
                }

                let is_dir_event = (meta.mask & FAN_ONDIR) != 0;
                if is_dir_event
                    && (meta.mask & (FAN_MOVED_FROM | FAN_MOVED_TO | FAN_DELETE)) != 0
                {
                    self.handle_cache.clear();
                }

                // Walk trailing info records starting after metadata_len.
                let mut info_off = offset + usize::from(meta.metadata_len);
                let event_end = offset + event_len;
                while info_off + hdr_size <= event_end {
                    let hdr = unsafe {
                        std::ptr::read_unaligned(
                            self.buf
                                .as_ptr()
                                .add(info_off)
                                .cast::<FanotifyEventInfoHeader>(),
                        )
                    };
                    let info_len = usize::from(hdr.len);
                    if info_len < hdr_size || info_off + info_len > event_end {
                        break;
                    }
                    if matches!(
                        hdr.info_type,
                        FAN_EVENT_INFO_TYPE_DFID_NAME
                            | FAN_EVENT_INFO_TYPE_OLD_DFID_NAME
                            | FAN_EVENT_INFO_TYPE_NEW_DFID_NAME
                    ) && info_len >= fid_hdr_size + std::mem::size_of::<FileHandleHeader>()
                    {
                        let fh_off = info_off + fid_hdr_size;
                        let fh = unsafe {
                            std::ptr::read_unaligned(
                                self.buf.as_ptr().add(fh_off).cast::<FileHandleHeader>(),
                            )
                        };
                        let fh_total = std::mem::size_of::<FileHandleHeader>()
                            .saturating_add(fh.handle_bytes as usize);
                        if fh_off + fh_total <= info_off + info_len {
                            let handle_slice = self.buf[fh_off..fh_off + fh_total].to_vec();
                            let name_slice = &self.buf[fh_off + fh_total..info_off + info_len];
                            let name_end = name_slice
                                .iter()
                                .position(|&b| b == 0)
                                .unwrap_or(name_slice.len());
                            let name = std::str::from_utf8(&name_slice[..name_end])
                                .ok()
                                .map(str::to_owned);

                            if let Some(dir_path) = self.resolve_dir_handle(&handle_slice) {
                                if let Ok(rel_dir) = dir_path.strip_prefix(&self.canonical_root) {
                                    let dir_str = rel_dir.to_string_lossy().replace('\\', "/");
                                    let rel = match name.as_deref() {
                                        Some(n) if !n.is_empty() && n != "." => {
                                            if dir_str.is_empty() {
                                                n.to_owned()
                                            } else {
                                                format!("{dir_str}/{n}")
                                            }
                                        }
                                        _ => dir_str,
                                    };
                                    if !rel.is_empty() && !is_builtin_ignored(&rel) {
                                        if is_dir_event
                                            && (meta.mask
                                                & (FAN_MOVED_FROM | FAN_MOVED_TO | FAN_DELETE))
                                                != 0
                                            && selection.allows_traversal(&rel, true)
                                        {
                                            batch.needs_full_reconcile = true;
                                        }
                                        if selection.allows_path(&rel) {
                                            let is_data_event = (meta.mask
                                                & (FAN_CREATE
                                                    | FAN_DELETE
                                                    | FAN_MODIFY
                                                    | FAN_CLOSE_WRITE
                                                    | FAN_MOVED_FROM
                                                    | FAN_MOVED_TO))
                                                != 0;
                                            if is_data_event {
                                                batch.attrib_only_paths.remove(&rel);
                                                batch.dirty_paths.insert(rel);
                                            } else if (meta.mask & FAN_ATTRIB) != 0
                                                && !batch.dirty_paths.contains(&rel)
                                            {
                                                batch.attrib_only_paths.insert(rel);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    info_off += info_len;
                }
                offset += event_len;
            }
        }
    }
}

pub struct ChangeWatcher {
    root: PathBuf,
    selection: SyncSelection,
    capabilities: FsCapabilities,
    active_mode: ActiveWatchMode,
    fanotify: Option<FanotifyWatcher>,
    inotify: Option<Inotify>,
    wd_to_rel: HashMap<WatchDescriptor, String>,
    rel_to_wd: HashMap<String, WatchDescriptor>,
    watch_overflow: bool,
    last_journal_seq: u64,
    anchor_subvol_id: Option<u32>,
    last_bcachefs_poll: Instant,
    last_full_reconcile: Instant,
    reconcile_interval: Duration,
    event_buf: Vec<u8>,
}

impl ChangeWatcher {
    pub fn new(
        root: &Path,
        selection: &SyncSelection,
        capabilities: FsCapabilities,
        last_journal_seq: u64,
    ) -> Self {
        Self::with_config(
            root,
            selection,
            capabilities,
            last_journal_seq,
            WatchConfig::default(),
        )
    }

    pub fn with_config(
        root: &Path,
        selection: &SyncSelection,
        capabilities: FsCapabilities,
        last_journal_seq: u64,
        config: WatchConfig,
    ) -> Self {
        let can_bcachefs =
            capabilities.supports_journal_changes || capabilities.supports_subvol_diff;
        let use_bcachefs = match config.mode {
            WatchMode::Bcachefs => can_bcachefs,
            WatchMode::Auto => can_bcachefs,
            WatchMode::Fanotify | WatchMode::Inotify => false,
        };

        let active_mode;
        let mut fanotify = None;
        let mut inotify = None;
        let mut watch_overflow = false;
        let mut anchor_subvol_id = None;

        if use_bcachefs {
            // bcachefs native path: ZERO per-directory inotify watches!
            active_mode = if capabilities.supports_journal_changes {
                ActiveWatchMode::BcachefsJournal
            } else {
                ActiveWatchMode::BcachefsSubvolDiff
            };
            // Best-effort single fanotify mark as a sub-second wake-up hint.
            fanotify = FanotifyWatcher::new(root).ok();
            // Opt-in read-only anchor snapshot for O(Δ) snapshot diff fallback.
            if config.enable_anchor_snapshot {
                anchor_subvol_id = init_or_load_anchor_snapshot(root);
            }
        } else if matches!(config.mode, WatchMode::Auto | WatchMode::Fanotify) {
            match FanotifyWatcher::new(root) {
                Ok(fan) => {
                    fanotify = Some(fan);
                    active_mode = ActiveWatchMode::Fanotify;
                }
                Err(err) => {
                    if config.mode == WatchMode::Fanotify {
                        eprintln!(
                            "[rustsync] fanotify requested but unavailable ({err}); falling back to inotify"
                        );
                    }
                    inotify = Inotify::init().ok();
                    if inotify.is_none() {
                        watch_overflow = true;
                    }
                    active_mode = ActiveWatchMode::Inotify;
                }
            }
        } else {
            inotify = Inotify::init().ok();
            if inotify.is_none() {
                watch_overflow = true;
            }
            active_mode = ActiveWatchMode::Inotify;
        }

        let mut watcher = Self {
            root: root.to_path_buf(),
            selection: selection.clone(),
            capabilities,
            active_mode,
            fanotify,
            inotify,
            wd_to_rel: HashMap::new(),
            rel_to_wd: HashMap::new(),
            watch_overflow,
            last_journal_seq,
            anchor_subvol_id,
            last_bcachefs_poll: Instant::now(),
            last_full_reconcile: Instant::now(),
            reconcile_interval: config.rescan_interval,
            event_buf: vec![0_u8; 64 * 1024],
        };

        // Only walk & install per-directory inotify watches in `Inotify` mode!
        if watcher.active_mode == ActiveWatchMode::Inotify && watcher.inotify.is_some() {
            watcher.watch_tree(&watcher.root.clone());
        }

        eprintln!(
            "[rustsync] watcher initialized: mode={}, inotify_watches={}, fanotify_mark={}, anchor_snap={:?}, rescan_interval={}s",
            watcher.active_mode.label(),
            watcher.wd_to_rel.len(),
            usize::from(watcher.fanotify.is_some()),
            watcher.anchor_subvol_id,
            watcher.reconcile_interval.as_secs(),
        );
        watcher
    }

    pub fn capabilities(&self) -> FsCapabilities {
        self.capabilities
    }

    pub fn active_mode(&self) -> ActiveWatchMode {
        self.active_mode
    }

    pub fn watch_count(&self) -> usize {
        self.wd_to_rel.len()
    }

    pub fn has_fanotify(&self) -> bool {
        self.fanotify.is_some()
    }

    pub fn is_partial_watch(&self) -> bool {
        self.watch_overflow
    }

    pub fn set_reconcile_interval(&mut self, interval: Duration) {
        self.reconcile_interval = interval;
    }

    pub fn set_selection(&mut self, selection: SyncSelection) {
        self.selection = selection;
        if self.active_mode == ActiveWatchMode::Inotify && self.inotify.is_some() {
            let root = self.root.clone();
            self.watch_tree(&root);
        }
    }

    fn watch_mask() -> WatchMask {
        WatchMask::CREATE
            | WatchMask::DELETE
            | WatchMask::MODIFY
            | WatchMask::CLOSE_WRITE
            | WatchMask::MOVED_FROM
            | WatchMask::MOVED_TO
            | WatchMask::ATTRIB
            | WatchMask::DELETE_SELF
            | WatchMask::MOVE_SELF
    }

    fn watch_tree(&mut self, dir: &Path) {
        self.add_watch(dir);
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() || !ft.is_dir() {
                continue;
            }
            let Ok(rel) = path.strip_prefix(&self.root) else {
                continue;
            };
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            if !self.selection.allows_traversal(&rel_str, true) {
                continue;
            }
            if !self.watch_overflow {
                self.watch_tree(&path);
            }
        }
    }

    fn add_watch(&mut self, dir: &Path) {
        let Some(inotify) = self.inotify.as_mut() else {
            return;
        };
        let rel = dir
            .strip_prefix(&self.root)
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();
        if self.rel_to_wd.contains_key(&rel) {
            return;
        }
        match inotify.watches().add(dir, Self::watch_mask()) {
            Ok(wd) => {
                self.wd_to_rel.insert(wd.clone(), rel.clone());
                self.rel_to_wd.insert(rel, wd);
            }
            Err(err) if err.raw_os_error() == Some(libc::ENOSPC) => {
                // Hit fs.inotify.max_user_watches limit: keep existing watches
                // and rely on periodic incremental reconcile.
                self.watch_overflow = true;
            }
            Err(_) => {}
        }
    }

    /// Non-blocking drain of pending filesystem change notifications.
    pub fn poll_changes(&mut self) -> WatchBatch {
        let mut batch = WatchBatch::default();

        // 1. Drain single-mark fanotify events (if active).
        if let Some(fan) = self.fanotify.as_mut() {
            fan.poll(&self.selection, &mut batch);
        }

        // 2. Drain Linux inotify events (only in Inotify mode; never active on bcachefs).
        let mut new_dirs = Vec::new();
        let mut removed_wds = Vec::new();
        if let Some(inotify) = self.inotify.as_mut() {
            loop {
                match inotify.read_events(&mut self.event_buf) {
                    Ok(events) => {
                        let mut saw_any = false;
                        for event in events {
                            saw_any = true;
                            if event.mask.contains(EventMask::Q_OVERFLOW) {
                                batch.needs_full_reconcile = true;
                                continue;
                            }
                            if event.mask.contains(EventMask::IGNORED) {
                                removed_wds.push(event.wd.clone());
                                continue;
                            }
                            let Some(parent_rel) = self.wd_to_rel.get(&event.wd).cloned() else {
                                continue;
                            };
                            let rel = match event.name.and_then(|n| n.to_str()) {
                                Some(name) if !name.is_empty() => {
                                    if is_builtin_ignored(name) {
                                        continue;
                                    }
                                    if parent_rel.is_empty() {
                                        name.to_owned()
                                    } else {
                                        format!("{parent_rel}/{name}")
                                    }
                                }
                                _ => parent_rel.clone(),
                            };
                            if is_builtin_ignored(&rel) {
                                continue;
                            }
                            if !rel.is_empty() {
                                if event.mask.contains(EventMask::ISDIR)
                                    && (event.mask.contains(EventMask::CREATE)
                                        || event.mask.contains(EventMask::MOVED_TO))
                                    && self.selection.allows_traversal(&rel, true)
                                {
                                    new_dirs.push(self.root.join(&rel));
                                }
                                if event.mask.contains(EventMask::ISDIR)
                                    && (event.mask.contains(EventMask::MOVED_FROM)
                                        || event.mask.contains(EventMask::MOVED_TO)
                                        || event.mask.contains(EventMask::DELETE))
                                {
                                    batch.needs_full_reconcile = true;
                                }
                                if self.selection.allows_path(&rel) {
                                    let is_data_event = event.mask.intersects(
                                        EventMask::CREATE
                                            | EventMask::DELETE
                                            | EventMask::MODIFY
                                            | EventMask::CLOSE_WRITE
                                            | EventMask::MOVED_FROM
                                            | EventMask::MOVED_TO
                                            | EventMask::DELETE_SELF
                                            | EventMask::MOVE_SELF,
                                    );
                                    if is_data_event {
                                        batch.attrib_only_paths.remove(&rel);
                                        batch.dirty_paths.insert(rel);
                                    } else if event.mask.contains(EventMask::ATTRIB)
                                        && !batch.dirty_paths.contains(&rel)
                                    {
                                        batch.attrib_only_paths.insert(rel);
                                    }
                                }
                            }
                        }
                        if !saw_any {
                            break;
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => {
                        batch.needs_full_reconcile = true;
                        break;
                    }
                }
            }
        }
        for wd in removed_wds {
            if let Some(rel) = self.wd_to_rel.remove(&wd) {
                self.rel_to_wd.remove(&rel);
            }
        }
        for dir in new_dirs {
            self.watch_tree(&dir);
        }

        // 3. On bcachefs, query native ioctls (`BCHFS_IOC_SUBVOL_DIFF`, and
        //    `BCHFS_IOC_JOURNAL_CHANGES` once wired to kernel ABI #77).
        if matches!(
            self.active_mode,
            ActiveWatchMode::BcachefsJournal | ActiveWatchMode::BcachefsSubvolDiff
        ) && (self.last_bcachefs_poll.elapsed() >= BCACHEFS_POLL_INTERVAL
            || !batch.dirty_paths.is_empty())
        {
            self.last_bcachefs_poll = Instant::now();
            self.poll_bcachefs(&mut batch);
        }

        // 4. Configurable periodic safety reconcile (default 3600s; disabled when 0
        //    or when bcachefs JOURNAL_CHANGES / anchor-snapshot mode tracks exact
        //    creates, modifies, and deletions).
        let skip_periodic_rescan = self.reconcile_interval.is_zero()
            || self.active_mode == ActiveWatchMode::BcachefsJournal
            || (self.active_mode == ActiveWatchMode::BcachefsSubvolDiff
                && self.anchor_subvol_id.is_some());
        if !skip_periodic_rescan && self.last_full_reconcile.elapsed() >= self.reconcile_interval {
            self.last_full_reconcile = Instant::now();
            batch.needs_full_reconcile = true;
        }

        batch
    }

    fn poll_bcachefs(&mut self, batch: &mut WatchBatch) {
        let Ok(dir) = File::open(&self.root) else {
            return;
        };

        // Fast path: strictly O(Δ) persistent journal scan (0 disk I/O when idle,
        // covers creates, modifies, renames, AND deletes!).
        if self.active_mode == ActiveWatchMode::BcachefsJournal {
            if self.last_journal_seq == 0 {
                if let Ok(seq) = bcachefs::current_journal_seq(&dir) {
                    if seq > 0 {
                        self.last_journal_seq = seq;
                        batch.next_journal_seq = Some(seq);
                    }
                }
                return;
            }
            match bcachefs::journal_changes(&dir, self.last_journal_seq, 0) {
                Ok(res) => {
                    if res.cur_journal_seq > self.last_journal_seq {
                        self.last_journal_seq = res.cur_journal_seq;
                        batch.next_journal_seq = Some(res.cur_journal_seq);
                    }
                    for entry in res.entries {
                        if (entry.change_mask & bcachefs::SUBVOL_DIFF_CHANGE_DIR_HINT) != 0 {
                            if entry.path.is_empty()
                                || (!is_builtin_ignored(&entry.path)
                                    && self.selection.allows_traversal(&entry.path, true))
                            {
                                batch.dirty_dirs.insert(entry.path);
                            }
                            continue;
                        }
                        if entry.path.is_empty() || is_builtin_ignored(&entry.path) {
                            continue;
                        }
                        if self.selection.allows_path(&entry.path) {
                            let is_deleted =
                                (entry.change_mask & bcachefs::SUBVOL_DIFF_CHANGE_DELETED) != 0;
                            batch.dirty_paths.insert(entry.path.clone());
                            if !is_deleted && entry.bi_version > 0 {
                                batch.bcachefs_versions.insert(entry.path, entry.bi_version);
                            }
                        }
                    }
                    return;
                }
                Err(err) if err.raw_os_error() == Some(libc::ESTALE) => {
                    // Offline longer than journal ring or delta cap exceeded:
                    // fall back to anchor-snapshot SUBVOL_DIFF (or full reconcile)
                    // to re-anchor `last_journal_seq`.
                    self.poll_bcachefs_subvol_diff(&dir, batch, true);
                    return;
                }
                Err(err) if bcachefs::is_unsupported_error(&err) => {
                    self.active_mode = ActiveWatchMode::BcachefsSubvolDiff;
                }
                Err(_) => return,
            }
        }

        self.poll_bcachefs_subvol_diff(&dir, batch, false);
    }

    fn poll_bcachefs_subvol_diff(&mut self, dir: &File, batch: &mut WatchBatch, from_estale: bool) {
        let (old_snap, flags) = match self.anchor_subvol_id {
            Some(id) if id > 0 => (id, bcachefs::SUBVOL_DIFF_FLAG_INCLUDE_DELETED),
            _ => (0, 0),
        };
        let since = if from_estale && old_snap > 0 {
            0
        } else {
            self.last_journal_seq
        };
        match bcachefs::subvol_diff(dir, since, old_snap, flags) {
            Ok(diff) => {
                let changed = !diff.entries.is_empty();
                if diff.cur_journal_seq > self.last_journal_seq {
                    self.last_journal_seq = diff.cur_journal_seq;
                    batch.next_journal_seq = Some(diff.cur_journal_seq);
                }
                for entry in diff.entries {
                    if entry.path.is_empty() || is_builtin_ignored(&entry.path) {
                        continue;
                    }
                    if self.selection.allows_path(&entry.path) {
                        let is_deleted =
                            (entry.change_mask & bcachefs::SUBVOL_DIFF_CHANGE_DELETED) != 0;
                        batch.dirty_paths.insert(entry.path.clone());
                        if !is_deleted && entry.bi_version > 0 {
                            batch.bcachefs_versions.insert(entry.path, entry.bi_version);
                        }
                    }
                }
                if (changed || from_estale) && self.anchor_subvol_id.is_some() {
                    if let Some(new_id) = rotate_anchor_snapshot(&self.root) {
                        self.anchor_subvol_id = Some(new_id);
                    }
                } else if from_estale && old_snap == 0 {
                    // Without an anchor snapshot, journal-seq SUBVOL_DIFF cannot
                    // see deletions that occurred while journal wrapped.
                    batch.needs_full_reconcile = true;
                }
            }
            Err(err)
                if matches!(
                    err.raw_os_error(),
                    Some(libc::ESTALE | libc::ENOENT | libc::EINVAL)
                ) =>
            {
                if old_snap > 0 {
                    self.anchor_subvol_id = rotate_anchor_snapshot(&self.root);
                }
                self.last_journal_seq = bcachefs::current_journal_seq(dir).unwrap_or(0);
                batch.next_journal_seq = Some(self.last_journal_seq);
                batch.needs_full_reconcile = true;
            }
            Err(_) => {}
        }
    }
}

fn anchor_snap_path(root: &Path) -> PathBuf {
    root.join(".sync").join("anchor-snap")
}

fn init_or_load_anchor_snapshot(root: &Path) -> Option<u32> {
    // Anchor snapshots only apply when `root` itself is a bcachefs subvolume
    // and caller has permission to create read-only snapshots.
    let root_stx = bcachefs::statx_path(root).ok()?;
    if root_stx.subvol == 0 {
        return None;
    }
    let snap_path = anchor_snap_path(root);
    if snap_path.exists() {
        if let Ok(stx) = bcachefs::statx_path(&snap_path) {
            if stx.subvol > 0 && stx.subvol != root_stx.subvol {
                return Some(stx.subvol as u32);
            }
        }
        let _ = bcachefs::destroy_subvolume(&snap_path);
    }
    bcachefs::create_ro_snapshot(root, &snap_path)
        .ok()
        .filter(|&id| id > 0)
}

fn rotate_anchor_snapshot(root: &Path) -> Option<u32> {
    let snap_path = anchor_snap_path(root);
    let next_path = root.join(".sync").join("anchor-snap-next");
    if next_path.exists() {
        let _ = bcachefs::destroy_subvolume(&next_path);
    }
    let new_id = bcachefs::create_ro_snapshot(root, &next_path).ok()?;
    if snap_path.exists() {
        let _ = bcachefs::destroy_subvolume(&snap_path);
    }
    if fs::rename(&next_path, &snap_path).is_err() {
        let _ = bcachefs::destroy_subvolume(&next_path);
        return None;
    }
    Some(new_id).filter(|&id| id > 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn inotify_detects_create_modify_and_delete() {
        let root = tempdir().unwrap();
        let caps = bcachefs::detect_fs_capabilities(root.path());
        let mut watcher = ChangeWatcher::with_config(
            root.path(),
            &SyncSelection::all(),
            caps,
            0,
            WatchConfig {
                mode: WatchMode::Inotify,
                rescan_interval: Duration::from_secs(3600),
                enable_anchor_snapshot: false,
            },
        );
        assert_eq!(watcher.active_mode(), ActiveWatchMode::Inotify);
        assert!(watcher.watch_count() >= 1);

        // Drain any initial state.
        let _ = watcher.poll_changes();

        fs::write(root.path().join("hello.txt"), b"v1").unwrap();
        let batch = watcher.poll_changes();
        assert!(batch.dirty_paths.contains("hello.txt"));

        fs::create_dir(root.path().join("sub")).unwrap();
        let _ = watcher.poll_changes();
        fs::write(root.path().join("sub/nested.bin"), b"abc").unwrap();
        let batch = watcher.poll_changes();
        assert!(batch.dirty_paths.contains("sub/nested.bin"));

        fs::remove_file(root.path().join("hello.txt")).unwrap();
        let batch = watcher.poll_changes();
        assert!(batch.dirty_paths.contains("hello.txt"));
    }

    #[test]
    fn bcachefs_capabilities_install_zero_inotify_watches() {
        let root = tempdir().unwrap();
        let fake_bch_caps = FsCapabilities {
            is_bcachefs: true,
            supports_journal_changes: false,
            supports_subvol_diff: true,
            supports_extent_diff: true,
            supports_commit_tmpfile: true,
            supports_change_cookie: true,
            supports_o_tmpfile: true,
            supports_reflink: true,
        };
        let watcher = ChangeWatcher::with_config(
            root.path(),
            &SyncSelection::all(),
            fake_bch_caps,
            0,
            WatchConfig::default(),
        );
        assert_eq!(watcher.active_mode(), ActiveWatchMode::BcachefsSubvolDiff);
        assert_eq!(
            watcher.watch_count(),
            0,
            "bcachefs watcher must install ZERO per-directory inotify watches"
        );
    }

    #[test]
    fn fanotify_or_graceful_fallback_works_in_auto_mode() {
        let root = tempdir().unwrap();
        let caps = FsCapabilities::default();
        let mut watcher = ChangeWatcher::with_config(
            root.path(),
            &SyncSelection::all(),
            caps,
            0,
            WatchConfig {
                mode: WatchMode::Auto,
                rescan_interval: Duration::from_secs(3600),
                enable_anchor_snapshot: false,
            },
        );
        // Drain initial events.
        let _ = watcher.poll_changes();
        fs::write(root.path().join("probe.txt"), b"hello-watch").unwrap();
        let batch = watcher.poll_changes();
        assert!(
            batch.dirty_paths.contains("probe.txt"),
            "active_mode={:?} missed probe.txt",
            watcher.active_mode()
        );
        if watcher.active_mode() == ActiveWatchMode::Fanotify {
            assert_eq!(watcher.watch_count(), 0);
            assert!(watcher.has_fanotify());
        }
    }
}
