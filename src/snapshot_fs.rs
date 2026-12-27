//! Copy-on-Write (CoW) snapshot filesystem backend abstraction with strict
//! fail-fast validation.
//!
//! Supported production backends:
//! - **bcachefs** (`BCACHEFS_SUPER_MAGIC = 0xca45_1a4e`): native
//!   `BCH_IOCTL_SUBVOLUME_CREATE` / `BCH_IOCTL_SUBVOLUME_DESTROY`, `FICLONERANGE`,
//!   `BCHFS_IOC_SUBVOL_DIFF`, `BCHFS_IOC_EXTENT_DIFF`, `BCHFS_IOC_COMMIT_TMPFILE`.
//! - **btrfs** (`BTRFS_SUPER_MAGIC = 0x9123_683e`): `btrfs subvolume` CLI +
//!   native `FICLONERANGE` + subvolume root `st_ino == 256` validation.
//! - **zfs** (`ZFS_SUPER_MAGIC = 0x2fc1_2fc1`): `zfs snapshot` / `clone` /
//!   `destroy` / `list` + dataset mountpoint root validation.
//!
//! Non-CoW filesystems (`ext4`, `tmpfs`, `xfs`, etc.) are strictly rejected
//! fail-fast on both publisher and subscriber sides — Snapshot Folder Mode
//! never silently degrades to inconsistent directory copies.

use crate::bcachefs::{self, BCACHEFS_SUPER_MAGIC};
use anyhow::{bail, Context, Result};
use std::fs::{self, File};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

pub const BTRFS_SUPER_MAGIC: i64 = 0x9123_683e;
pub const ZFS_SUPER_MAGIC: i64 = 0x2fc1_2fc1;
/// Every btrfs subvolume root directory has inode number 256.
const BTRFS_FIRST_FREE_OBJECTID: u64 = 256;

/// CLI-selectable production CoW filesystem backend choice.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum SnapshotFsBackendChoice {
    #[default]
    Auto,
    Bcachefs,
    Btrfs,
    Zfs,
}

impl SnapshotFsBackendChoice {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "bcachefs" => Ok(Self::Bcachefs),
            "btrfs" => Ok(Self::Btrfs),
            "zfs" => Ok(Self::Zfs),
            other => bail!(
                "invalid --snapshot-fs-backend '{other}': expected auto, bcachefs, btrfs, or zfs"
            ),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Bcachefs => "bcachefs",
            Self::Btrfs => "btrfs",
            Self::Zfs => "zfs",
        }
    }
}

/// Active resolved CoW filesystem backend type.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SnapshotFsKind {
    Bcachefs,
    Btrfs,
    Zfs,
    /// Strictly test-only backend (never selectable via CLI or `Auto`).
    TestMock,
}

impl SnapshotFsKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Bcachefs => "bcachefs",
            Self::Btrfs => "btrfs",
            Self::Zfs => "zfs",
            Self::TestMock => "test-mock",
        }
    }
}

/// Unified filesystem snapshot & CoW delta interface.
pub trait SnapshotFsBackend: Send + Sync {
    fn kind(&self) -> SnapshotFsKind;

    fn name(&self) -> &'static str {
        self.kind().as_str()
    }

    /// Strict fail-fast validation for publisher `root`:
    /// must reside on this CoW snapshot filesystem AND `root` itself must be
    /// an independent subvolume / ZFS dataset root (not an ordinary subdirectory).
    fn validate_publisher_root(&self, root: &Path) -> Result<()>;

    /// Strict fail-fast validation for subscriber `target`:
    /// must reside on this CoW snapshot filesystem capable of storing multiple
    /// snapshots and CoW delta updates efficiently.
    fn validate_subscriber_root(&self, target: &Path) -> Result<()>;

    /// Create a new empty writable subvolume/dataset at `dst`.
    fn create_empty_subvolume(&self, dst: &Path) -> Result<u32>;

    /// Atomically create a read-only CoW snapshot of `src` at `dst`.
    /// Returns the filesystem subvolume ID if applicable (0 otherwise).
    fn create_ro_snapshot(&self, src: &Path, dst: &Path) -> Result<u32>;

    /// Atomically create a writable CoW clone/snapshot of `src` at `dst`.
    /// Returns the filesystem subvolume ID if applicable (0 otherwise).
    fn create_rw_snapshot(&self, src: &Path, dst: &Path) -> Result<u32>;

    /// Destroy a previously created subvolume or snapshot at `path`.
    fn destroy_snapshot(&self, path: &Path) -> Result<()>;

    /// Zero-copy extent clone (`FICLONERANGE`) from `src` to `dst`.
    fn clone_file_range(
        &self,
        src: &File,
        src_offset: u64,
        dst: &File,
        dst_offset: u64,
        len: u64,
    ) -> io::Result<()>;

    /// Zero-copy whole-file clone (`FICLONERANGE` with `length=0` to EOF on real CoW FS).
    fn clone_whole_file(&self, src: &File, dst: &File, file_size: u64) -> io::Result<()> {
        if file_size == 0 {
            return Ok(());
        }
        self.clone_file_range(src, 0, dst, 0, file_size)
    }

    fn supports_reflink(&self) -> bool {
        true
    }

    fn is_bcachefs(&self) -> bool {
        self.kind() == SnapshotFsKind::Bcachefs
    }

    fn supports_bcachefs_subvol_diff(&self, _path: &Path) -> bool {
        false
    }

    fn supports_bcachefs_extent_diff(&self, _path: &Path) -> bool {
        false
    }

    fn subvol_id(&self, _path: &Path) -> Option<u32> {
        None
    }
}

/// Detect and construct a real CoW snapshot backend for `path`, failing fast
/// on unsupported filesystems (such as `ext4`, `tmpfs`, `xfs`, `overlayfs`).
pub fn detect_snapshot_backend(
    choice: SnapshotFsBackendChoice,
    path: &Path,
) -> Result<Arc<dyn SnapshotFsBackend>> {
    let probe_path = existing_ancestor(path)?;
    let magic = bcachefs::statfs_magic(&probe_path)
        .with_context(|| format!("statfs failed on {}", probe_path.display()))?;

    let detected_kind = match magic {
        BCACHEFS_SUPER_MAGIC => Some(SnapshotFsKind::Bcachefs),
        BTRFS_SUPER_MAGIC => Some(SnapshotFsKind::Btrfs),
        ZFS_SUPER_MAGIC => Some(SnapshotFsKind::Zfs),
        _ => None,
    };

    let selected = match choice {
        SnapshotFsBackendChoice::Auto => match detected_kind {
            Some(kind) => kind,
            None => bail!(
                "Snapshot Folder Mode requires a real CoW snapshot filesystem (bcachefs, btrfs, or zfs), \
                 but '{}' resides on unsupported filesystem magic 0x{:x} ({}). \
                 Refusing to degrade to non-atomic copy.",
                path.display(),
                magic as u64,
                fs_magic_name(magic)
            ),
        },
        SnapshotFsBackendChoice::Bcachefs => {
            if detected_kind != Some(SnapshotFsKind::Bcachefs) {
                bail!(
                    "--snapshot-fs-backend=bcachefs requested, but '{}' is on {} (magic 0x{:x}), not bcachefs",
                    path.display(),
                    fs_magic_name(magic),
                    magic as u64
                );
            }
            SnapshotFsKind::Bcachefs
        }
        SnapshotFsBackendChoice::Btrfs => {
            if detected_kind != Some(SnapshotFsKind::Btrfs) {
                bail!(
                    "--snapshot-fs-backend=btrfs requested, but '{}' is on {} (magic 0x{:x}), not btrfs",
                    path.display(),
                    fs_magic_name(magic),
                    magic as u64
                );
            }
            SnapshotFsKind::Btrfs
        }
        SnapshotFsBackendChoice::Zfs => {
            if detected_kind != Some(SnapshotFsKind::Zfs) {
                bail!(
                    "--snapshot-fs-backend=zfs requested, but '{}' is on {} (magic 0x{:x}), not zfs",
                    path.display(),
                    fs_magic_name(magic),
                    magic as u64
                );
            }
            SnapshotFsKind::Zfs
        }
    };

    match selected {
        SnapshotFsKind::Bcachefs => Ok(Arc::new(BcachefsSnapshotBackend::new(&probe_path))),
        SnapshotFsKind::Btrfs => Ok(Arc::new(BtrfsSnapshotBackend)),
        SnapshotFsKind::Zfs => Ok(Arc::new(ZfsSnapshotBackend)),
        SnapshotFsKind::TestMock => unreachable!(),
    }
}

fn existing_ancestor(path: &Path) -> Result<PathBuf> {
    let mut cur = path.to_path_buf();
    loop {
        if cur.exists() {
            return Ok(cur);
        }
        if !cur.pop() {
            bail!("no existing ancestor directory for {}", path.display());
        }
    }
}

pub fn fs_magic_name(magic: i64) -> &'static str {
    match magic {
        BCACHEFS_SUPER_MAGIC => "bcachefs",
        BTRFS_SUPER_MAGIC => "btrfs",
        ZFS_SUPER_MAGIC => "zfs",
        0xef53 => "ext2/ext3/ext4",
        0x0102_1994 => "tmpfs",
        0x5846_5342 => "xfs",
        0x794c_7630 => "overlayfs",
        0x6573_5546 => "fuse",
        0x0102_1997 => "9p",
        _ => "unknown",
    }
}

// ============================================================================
// bcachefs Backend
// ============================================================================

pub struct BcachefsSnapshotBackend {
    caps: bcachefs::FsCapabilities,
}

impl BcachefsSnapshotBackend {
    pub fn new(probe_path: &Path) -> Self {
        let caps = bcachefs::detect_fs_capabilities(probe_path);
        Self { caps }
    }
}

impl SnapshotFsBackend for BcachefsSnapshotBackend {
    fn kind(&self) -> SnapshotFsKind {
        SnapshotFsKind::Bcachefs
    }

    fn validate_publisher_root(&self, root: &Path) -> Result<()> {
        if !root.exists() || !root.is_dir() {
            bail!("publisher root '{}' does not exist or is not a directory", root.display());
        }
        if !bcachefs::is_bcachefs_path(root)? {
            bail!("publisher root '{}' is not on bcachefs", root.display());
        }
        let is_subvol = bcachefs::is_bcachefs_subvolume_root(root).with_context(|| {
            format!(
                "verify '{}' is a bcachefs subvolume root",
                root.display()
            )
        })?;
        if !is_subvol {
            bail!(
                "publisher root '{}' is an ordinary directory inside a parent bcachefs subvolume, \
                 NOT an independent subvolume root. Snapshotting it would capture the entire parent subvolume. \
                 Create an independent subvolume first with: `bcachefs subvolume create {}`",
                root.display(),
                root.display()
            );
        }
        Ok(())
    }

    fn validate_subscriber_root(&self, target: &Path) -> Result<()> {
        let ancestor = existing_ancestor(target)?;
        if !bcachefs::is_bcachefs_path(&ancestor)? {
            bail!(
                "subscriber target '{}' does not reside on bcachefs",
                target.display()
            );
        }
        Ok(())
    }

    fn create_empty_subvolume(&self, dst: &Path) -> Result<u32> {
        bcachefs::create_subvolume(dst)
            .with_context(|| format!("bcachefs create_subvolume({})", dst.display()))
    }

    fn create_ro_snapshot(&self, src: &Path, dst: &Path) -> Result<u32> {
        bcachefs::create_snapshot_of(src, dst, true).with_context(|| {
            format!(
                "bcachefs create_ro_snapshot({} -> {})",
                src.display(),
                dst.display()
            )
        })
    }

    fn create_rw_snapshot(&self, src: &Path, dst: &Path) -> Result<u32> {
        bcachefs::create_snapshot_of(src, dst, false).with_context(|| {
            format!(
                "bcachefs create_rw_snapshot({} -> {})",
                src.display(),
                dst.display()
            )
        })
    }

    fn destroy_snapshot(&self, path: &Path) -> Result<()> {
        if !path.exists() {
            return Ok(());
        }
        bcachefs::destroy_subvolume(path)
            .with_context(|| format!("bcachefs destroy_subvolume({})", path.display()))
    }

    fn clone_file_range(
        &self,
        src: &File,
        src_offset: u64,
        dst: &File,
        dst_offset: u64,
        len: u64,
    ) -> io::Result<()> {
        bcachefs::clone_file_range(src, src_offset, dst, dst_offset, len)
    }

    fn clone_whole_file(&self, src: &File, dst: &File, file_size: u64) -> io::Result<()> {
        if file_size == 0 {
            return Ok(());
        }
        bcachefs::clone_whole_file(src, dst)
    }

    fn supports_bcachefs_subvol_diff(&self, _path: &Path) -> bool {
        self.caps.supports_subvol_diff
    }

    fn supports_bcachefs_extent_diff(&self, _path: &Path) -> bool {
        self.caps.supports_extent_diff
    }

    fn subvol_id(&self, path: &Path) -> Option<u32> {
        bcachefs::statx_path(path)
            .ok()
            .and_then(|s| (s.subvol > 0).then_some(s.subvol as u32))
    }
}

// ============================================================================
// btrfs Backend
// ============================================================================

pub struct BtrfsSnapshotBackend;

impl BtrfsSnapshotBackend {
    fn run_btrfs(args: &[&str]) -> Result<()> {
        let out = Command::new("btrfs")
            .args(args)
            .output()
            .with_context(|| format!("failed to execute `btrfs {}`", args.join(" ")))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            bail!(
                "`btrfs {}` failed (exit {:?}): {}",
                args.join(" "),
                out.status.code(),
                stderr.trim()
            );
        }
        Ok(())
    }
}

impl SnapshotFsBackend for BtrfsSnapshotBackend {
    fn kind(&self) -> SnapshotFsKind {
        SnapshotFsKind::Btrfs
    }

    fn validate_publisher_root(&self, root: &Path) -> Result<()> {
        if !root.exists() || !root.is_dir() {
            bail!("publisher root '{}' does not exist or is not a directory", root.display());
        }
        let magic = bcachefs::statfs_magic(root)?;
        if magic != BTRFS_SUPER_MAGIC {
            bail!("publisher root '{}' is not on btrfs", root.display());
        }
        let meta = fs::symlink_metadata(root)?;
        if meta.ino() != BTRFS_FIRST_FREE_OBJECTID {
            bail!(
                "publisher root '{}' has inode {} != 256, so it is an ordinary btrfs directory \
                 rather than a subvolume root. Create a btrfs subvolume first with: `btrfs subvolume create {}`",
                root.display(),
                meta.ino(),
                root.display()
            );
        }
        Ok(())
    }

    fn validate_subscriber_root(&self, target: &Path) -> Result<()> {
        let ancestor = existing_ancestor(target)?;
        let magic = bcachefs::statfs_magic(&ancestor)?;
        if magic != BTRFS_SUPER_MAGIC {
            bail!("subscriber target '{}' is not on btrfs", target.display());
        }
        Ok(())
    }

    fn create_empty_subvolume(&self, dst: &Path) -> Result<u32> {
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        let dst_s = dst.to_str().context("non-UTF8 btrfs path")?;
        Self::run_btrfs(&["subvolume", "create", dst_s])?;
        Ok(0)
    }

    fn create_ro_snapshot(&self, src: &Path, dst: &Path) -> Result<u32> {
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        let src_s = src.to_str().context("non-UTF8 btrfs src path")?;
        let dst_s = dst.to_str().context("non-UTF8 btrfs dst path")?;
        Self::run_btrfs(&["subvolume", "snapshot", "-r", src_s, dst_s])?;
        Ok(0)
    }

    fn create_rw_snapshot(&self, src: &Path, dst: &Path) -> Result<u32> {
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        let src_s = src.to_str().context("non-UTF8 btrfs src path")?;
        let dst_s = dst.to_str().context("non-UTF8 btrfs dst path")?;
        Self::run_btrfs(&["subvolume", "snapshot", src_s, dst_s])?;
        Ok(0)
    }

    fn destroy_snapshot(&self, path: &Path) -> Result<()> {
        if !path.exists() {
            return Ok(());
        }
        let p_s = path.to_str().context("non-UTF8 btrfs path")?;
        Self::run_btrfs(&["subvolume", "delete", p_s])?;
        Ok(())
    }

    fn clone_file_range(
        &self,
        src: &File,
        src_offset: u64,
        dst: &File,
        dst_offset: u64,
        len: u64,
    ) -> io::Result<()> {
        bcachefs::clone_file_range(src, src_offset, dst, dst_offset, len)
    }

    fn clone_whole_file(&self, src: &File, dst: &File, file_size: u64) -> io::Result<()> {
        if file_size == 0 {
            return Ok(());
        }
        bcachefs::clone_whole_file(src, dst)
    }
}

// ============================================================================
// ZFS Backend
// ============================================================================

pub struct ZfsSnapshotBackend;

impl ZfsSnapshotBackend {
    fn dataset_for_mountpoint(path: &Path) -> Result<Option<(String, PathBuf)>> {
        let canon = fs::canonicalize(path)?;
        let out = Command::new("zfs")
            .args(["list", "-H", "-o", "name,mountpoint", "-t", "filesystem"])
            .output()
            .context("failed to execute `zfs list`")?;
        if !out.status.success() {
            bail!(
                "`zfs list` failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let mut best: Option<(String, PathBuf)> = None;
        for line in stdout.lines() {
            let Some((ds, mp)) = line.split_once('\t') else {
                continue;
            };
            let mp_path = PathBuf::from(mp);
            if canon == mp_path {
                return Ok(Some((ds.to_owned(), mp_path)));
            }
            if canon.starts_with(&mp_path) {
                let replace = best
                    .as_ref()
                    .is_none_or(|(_, prev)| mp_path.as_os_str().len() > prev.as_os_str().len());
                if replace {
                    best = Some((ds.to_owned(), mp_path));
                }
            }
        }
        Ok(best)
    }

    fn run_zfs(args: &[&str]) -> Result<()> {
        let out = Command::new("zfs")
            .args(args)
            .output()
            .with_context(|| format!("failed to execute `zfs {}`", args.join(" ")))?;
        if !out.status.success() {
            bail!(
                "`zfs {}` failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(())
    }

    fn snapshot_name_from_path(dst: &Path) -> Result<String> {
        let name = dst
            .file_name()
            .and_then(|s| s.to_str())
            .context("invalid ZFS snapshot path")?;
        Ok(format!("rustsync-{name}"))
    }
}

impl SnapshotFsBackend for ZfsSnapshotBackend {
    fn kind(&self) -> SnapshotFsKind {
        SnapshotFsKind::Zfs
    }

    fn validate_publisher_root(&self, root: &Path) -> Result<()> {
        if !root.exists() || !root.is_dir() {
            bail!("publisher root '{}' does not exist or is not a directory", root.display());
        }
        let magic = bcachefs::statfs_magic(root)?;
        if magic != ZFS_SUPER_MAGIC {
            bail!("publisher root '{}' is not on ZFS", root.display());
        }
        let canon = fs::canonicalize(root)?;
        let Some((ds, mp)) = Self::dataset_for_mountpoint(&canon)? else {
            bail!("could not locate ZFS dataset for '{}'", root.display());
        };
        if mp != canon {
            bail!(
                "publisher root '{}' is a subdirectory inside ZFS dataset '{}' (mounted at '{}'), \
                 NOT a dataset root. Create a dedicated ZFS dataset first.",
                root.display(),
                ds,
                mp.display()
            );
        }
        Ok(())
    }

    fn validate_subscriber_root(&self, target: &Path) -> Result<()> {
        let ancestor = existing_ancestor(target)?;
        let magic = bcachefs::statfs_magic(&ancestor)?;
        if magic != ZFS_SUPER_MAGIC {
            bail!("subscriber target '{}' is not on ZFS", target.display());
        }
        Ok(())
    }

    fn create_empty_subvolume(&self, dst: &Path) -> Result<u32> {
        let parent = dst.parent().context("ZFS dst has no parent")?;
        fs::create_dir_all(parent)?;
        let (parent_ds, parent_mp) = Self::dataset_for_mountpoint(parent)?
            .context("parent directory is not on a ZFS dataset")?;
        let rel = dst
            .strip_prefix(&parent_mp)
            .context("compute relative ZFS dataset path")?;
        let new_ds = format!("{parent_ds}/{}", rel.to_string_lossy());
        let dst_s = dst.to_str().context("non-UTF8 ZFS path")?;
        Self::run_zfs(&["create", "-o", &format!("mountpoint={dst_s}"), &new_ds])?;
        Ok(0)
    }

    fn create_ro_snapshot(&self, src: &Path, dst: &Path) -> Result<u32> {
        let (src_ds, src_mp) = Self::dataset_for_mountpoint(src)?
            .context("ZFS snapshot src is not a ZFS dataset")?;
        let snap_tag = Self::snapshot_name_from_path(dst)?;
        let full_snap = format!("{src_ds}@{snap_tag}");
        Self::run_zfs(&["snapshot", &full_snap])?;
        // Expose a stable symlink at `dst` pointing to `<src_mp>/.zfs/snapshot/<snap_tag>`
        // so callers can traverse `dst` uniformly like bcachefs/btrfs.
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        let zfs_snap_dir = src_mp.join(".zfs").join("snapshot").join(&snap_tag);
        if dst.exists() || dst.symlink_metadata().is_ok() {
            let _ = fs::remove_file(dst);
        }
        std::os::unix::fs::symlink(&zfs_snap_dir, dst)?;
        Ok(0)
    }

    fn create_rw_snapshot(&self, src: &Path, dst: &Path) -> Result<u32> {
        let real_src = fs::canonicalize(src)?;
        let (parent_ds, parent_mp) = Self::dataset_for_mountpoint(dst.parent().context("no parent")?)?
            .context("ZFS clone dst parent is not on ZFS")?;
        let rel = dst.strip_prefix(&parent_mp)?;
        let clone_ds = format!("{parent_ds}/{}", rel.to_string_lossy());
        // If `src` is a `.zfs/snapshot/<tag>` path, derive `<ds>@<tag>`.
        let src_str = real_src.to_string_lossy();
        if let Some((mp_part, tag)) = src_str.split_once("/.zfs/snapshot/") {
            let (src_ds, _) = Self::dataset_for_mountpoint(Path::new(mp_part))?
                .context("resolve ZFS snapshot source dataset")?;
            let full_snap = format!("{src_ds}@{tag}");
            let dst_s = dst.to_str().context("non-UTF8 ZFS path")?;
            Self::run_zfs(&["clone", "-o", &format!("mountpoint={dst_s}"), &full_snap, &clone_ds])?;
            return Ok(0);
        }
        // Otherwise create a temporary snapshot of `src` and clone it.
        let (src_ds, _) = Self::dataset_for_mountpoint(&real_src)?
            .context("ZFS rw snapshot src is not on ZFS")?;
        let tag = Self::snapshot_name_from_path(dst)?;
        let full_snap = format!("{src_ds}@{tag}");
        Self::run_zfs(&["snapshot", &full_snap])?;
        let dst_s = dst.to_str().context("non-UTF8 ZFS path")?;
        Self::run_zfs(&["clone", "-o", &format!("mountpoint={dst_s}"), &full_snap, &clone_ds])?;
        Ok(0)
    }

    fn destroy_snapshot(&self, path: &Path) -> Result<()> {
        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() {
                if let Ok(target) = fs::read_link(path) {
                    let target_str = target.to_string_lossy();
                    if let Some((mp_part, tag)) = target_str.split_once("/.zfs/snapshot/") {
                        if let Ok(Some((ds, _))) = Self::dataset_for_mountpoint(Path::new(mp_part)) {
                            let _ = Self::run_zfs(&["destroy", &format!("{ds}@{tag}")]);
                        }
                    }
                }
                let _ = fs::remove_file(path);
                return Ok(());
            }
        }
        if path.exists() {
            if let Ok(Some((ds, mp))) = Self::dataset_for_mountpoint(path) {
                if mp == fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf()) {
                    Self::run_zfs(&["destroy", "-r", &ds])?;
                }
            }
        }
        Ok(())
    }

    fn clone_file_range(
        &self,
        src: &File,
        src_offset: u64,
        dst: &File,
        dst_offset: u64,
        len: u64,
    ) -> io::Result<()> {
        // OpenZFS 2.2+ supports block cloning via FICLONERANGE / copy_file_range.
        bcachefs::clone_file_range(src, src_offset, dst, dst_offset, len)
    }
}

// ============================================================================
// Test-Only Simulated CoW Backend (NOT exposed to production CLI / Auto)
// ============================================================================

/// Test-only directory-backed snapshot backend for running unit and integration
/// tests on non-CoW host filesystems (`ext4`/`tmpfs`). Never selectable through
/// `SnapshotFsBackendChoice` or `detect_snapshot_backend`.
#[doc(hidden)]
#[derive(Default)]
pub struct MockSnapshotFsBackend {
    /// Optional counter tracking simulated `clone_file_range` bytes for assertions.
    pub cloned_bytes: std::sync::atomic::AtomicU64,
    pub snapshots_created: std::sync::atomic::AtomicU64,
    pub snapshots_destroyed: std::sync::atomic::AtomicU64,
}

impl MockSnapshotFsBackend {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn copy_tree_recursive(src: &Path, dst: &Path) -> io::Result<()> {
        fs::create_dir_all(dst)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            let ty = entry.file_type()?;
            let s = entry.path();
            let d = dst.join(entry.file_name());
            if ty.is_dir() {
                Self::copy_tree_recursive(&s, &d)?;
                if let Ok(meta) = fs::metadata(&s) {
                    let mtime = filetime::FileTime::from_last_modification_time(&meta);
                    let _ = filetime::set_file_mtime(&d, mtime);
                }
            } else if ty.is_file() {
                fs::copy(&s, &d)?;
                if let Ok(meta) = fs::metadata(&s) {
                    let _ = fs::set_permissions(&d, meta.permissions());
                    let mtime = filetime::FileTime::from_last_modification_time(&meta);
                    let _ = filetime::set_file_mtime(&d, mtime);
                }
            }
        }
        Ok(())
    }

    fn set_tree_readonly(path: &Path, ro: bool) {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                let p = entry.path();
                if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                    if !ro {
                        let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o755));
                    }
                    Self::set_tree_readonly(&p, ro);
                    if ro {
                        let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o555));
                    }
                }
            }
        }
        let mode = if ro { 0o555 } else { 0o755 };
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    }
}

impl SnapshotFsBackend for MockSnapshotFsBackend {
    fn kind(&self) -> SnapshotFsKind {
        SnapshotFsKind::TestMock
    }

    fn validate_publisher_root(&self, root: &Path) -> Result<()> {
        if !root.exists() || !root.is_dir() {
            bail!("mock publisher root '{}' missing", root.display());
        }
        Ok(())
    }

    fn validate_subscriber_root(&self, _target: &Path) -> Result<()> {
        Ok(())
    }

    fn create_empty_subvolume(&self, dst: &Path) -> Result<u32> {
        fs::create_dir_all(dst)?;
        Ok(0)
    }

    fn create_ro_snapshot(&self, src: &Path, dst: &Path) -> Result<u32> {
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        Self::copy_tree_recursive(src, dst)?;
        Self::set_tree_readonly(dst, true);
        self.snapshots_created
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(0)
    }

    fn create_rw_snapshot(&self, src: &Path, dst: &Path) -> Result<u32> {
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        Self::copy_tree_recursive(src, dst)?;
        Self::set_tree_readonly(dst, false);
        Ok(0)
    }

    fn destroy_snapshot(&self, path: &Path) -> Result<()> {
        if !path.exists() {
            return Ok(());
        }
        Self::set_tree_readonly(path, false);
        fs::remove_dir_all(path)?;
        self.snapshots_destroyed
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    fn clone_file_range(
        &self,
        src: &File,
        src_offset: u64,
        dst: &File,
        dst_offset: u64,
        len: u64,
    ) -> io::Result<()> {
        use std::os::unix::fs::FileExt;
        // Simulate FICLONERANGE by copying the exact byte range and accounting bytes.
        let mut remaining = len as usize;
        let mut s_off = src_offset;
        let mut d_off = dst_offset;
        let mut buf = vec![0_u8; remaining.min(256 * 1024)];
        while remaining > 0 {
            let chunk = remaining.min(buf.len());
            src.read_exact_at(&mut buf[..chunk], s_off)?;
            dst.write_all_at(&buf[..chunk], d_off)?;
            s_off += chunk as u64;
            d_off += chunk as u64;
            remaining -= chunk;
        }
        self.cloned_bytes
            .fetch_add(len, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn auto_backend_strictly_rejects_non_cow_filesystems() {
        let dir = tempdir().unwrap();
        let magic = bcachefs::statfs_magic(dir.path()).unwrap();
        if matches!(magic, BCACHEFS_SUPER_MAGIC | BTRFS_SUPER_MAGIC | ZFS_SUPER_MAGIC) {
            return;
        }
        let err = detect_snapshot_backend(SnapshotFsBackendChoice::Auto, dir.path())
            .err()
            .expect("Auto must reject ext4/tmpfs/non-CoW filesystems");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("real CoW snapshot filesystem"),
            "unexpected error: {msg}"
        );

        let err_bch = detect_snapshot_backend(SnapshotFsBackendChoice::Bcachefs, dir.path())
            .err()
            .expect("explicit bcachefs must reject non-bcachefs");
        assert!(format!("{err_bch:#}").contains("not bcachefs"));

        let err_btrfs = detect_snapshot_backend(SnapshotFsBackendChoice::Btrfs, dir.path())
            .err()
            .expect("explicit btrfs must reject non-btrfs");
        assert!(format!("{err_btrfs:#}").contains("not btrfs"));

        let err_zfs = detect_snapshot_backend(SnapshotFsBackendChoice::Zfs, dir.path())
            .err()
            .expect("explicit zfs must reject non-zfs");
        assert!(format!("{err_zfs:#}").contains("not zfs"));
    }

    #[test]
    fn cli_backend_parser_only_accepts_production_cow_backends() {
        assert_eq!(
            SnapshotFsBackendChoice::parse("auto").unwrap(),
            SnapshotFsBackendChoice::Auto
        );
        assert_eq!(
            SnapshotFsBackendChoice::parse("bcachefs").unwrap(),
            SnapshotFsBackendChoice::Bcachefs
        );
        assert_eq!(
            SnapshotFsBackendChoice::parse("btrfs").unwrap(),
            SnapshotFsBackendChoice::Btrfs
        );
        assert_eq!(
            SnapshotFsBackendChoice::parse("zfs").unwrap(),
            SnapshotFsBackendChoice::Zfs
        );
        assert!(SnapshotFsBackendChoice::parse("mock").is_err());
        assert!(SnapshotFsBackendChoice::parse("ext4").is_err());
    }
}
