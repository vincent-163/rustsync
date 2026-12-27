//! Native Linux & bcachefs synchronization primitives (Locked ABI v1.0).
//!
//! All bcachefs-specific ioctls match
//! `docs/08-bcachefs-sync-ioctl-abi.md` byte-for-byte and gracefully fall back
//! to standard POSIX semantics on ext4, tmpfs, or older kernels returning
//! `ENOTTY`, `EOPNOTSUPP`, `EXDEV`, or `ENOSYS`.

use crate::protocol::PIECE_LENGTH;
use anyhow::{bail, Context, Result};
use sha1::{Digest, Sha1};
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// `BCACHEFS_SUPER_MAGIC` from Linux `<uapi/linux/magic.h>`.
pub const BCACHEFS_SUPER_MAGIC: i64 = 0xca45_1a4e;

// Linux ioctl direction bits (asm-generic / x86_64 / aarch64).
const IOC_NRBITS: u32 = 8;
const IOC_TYPEBITS: u32 = 8;
const IOC_SIZEBITS: u32 = 14;
const IOC_NRSHIFT: u32 = 0;
const IOC_TYPESHIFT: u32 = IOC_NRSHIFT + IOC_NRBITS;
const IOC_SIZESHIFT: u32 = IOC_TYPESHIFT + IOC_TYPEBITS;
const IOC_DIRSHIFT: u32 = IOC_SIZESHIFT + IOC_SIZEBITS;
const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;

const fn ioc(dir: u32, ty: u32, nr: u32, size: usize) -> libc::c_ulong {
    (((dir) << IOC_DIRSHIFT)
        | ((ty) << IOC_TYPESHIFT)
        | ((nr) << IOC_NRSHIFT)
        | ((size as u32) << IOC_SIZESHIFT)) as libc::c_ulong
}

const fn ior<T>(ty: u32, nr: u32) -> libc::c_ulong {
    ioc(IOC_READ, ty, nr, std::mem::size_of::<T>())
}

const fn iow<T>(ty: u32, nr: u32) -> libc::c_ulong {
    ioc(IOC_WRITE, ty, nr, std::mem::size_of::<T>())
}

const fn iowr<T>(ty: u32, nr: u32) -> libc::c_ulong {
    ioc(IOC_READ | IOC_WRITE, ty, nr, std::mem::size_of::<T>())
}

/// `BCH_IOCTL_SUBVOLUME_CREATE = _IOW(0xbc, 16, IoctlSubvolume)` (32 B).
pub const BCH_IOCTL_SUBVOLUME_CREATE: libc::c_ulong = iow::<IoctlSubvolume>(0xbc, 16);

/// `BCH_IOCTL_SUBVOLUME_DESTROY = _IOW(0xbc, 17, IoctlSubvolume)` (32 B).
pub const BCH_IOCTL_SUBVOLUME_DESTROY: libc::c_ulong = iow::<IoctlSubvolume>(0xbc, 17);

pub const BCH_SUBVOL_SNAPSHOT_CREATE: u32 = 1 << 0;
pub const BCH_SUBVOL_SNAPSHOT_RO: u32 = 1 << 1;

/// `BCHFS_IOC_REINHERIT_ATTRS = _IOR(0xbc, 64, *const c_char)` (`0x8008_bc40` on 64-bit).
pub const BCHFS_IOC_REINHERIT_ATTRS: libc::c_ulong = ior::<*const libc::c_char>(0xbc, 64);

/// `BCHFS_IOC_SUBVOL_DIFF = _IOWR(0xbc, 73, IoctlSubvolDiff)` (`0xc030_bc49`).
pub const BCHFS_IOC_SUBVOL_DIFF: libc::c_ulong = iowr::<IoctlSubvolDiff>(0xbc, 73);

/// `BCHFS_IOC_EXTENT_DIFF = _IOWR(0xbc, 74, IoctlExtentDiff)` (`0xc040_bc4a`).
pub const BCHFS_IOC_EXTENT_DIFF: libc::c_ulong = iowr::<IoctlExtentDiff>(0xbc, 74);

/// `BCHFS_IOC_COMMIT_TMPFILE = _IOW(0xbc, 75, IoctlCommitTmpfile)` (`0x4018_bc4b`).
pub const BCHFS_IOC_COMMIT_TMPFILE: libc::c_ulong = iow::<IoctlCommitTmpfile>(0xbc, 75);

/// `BCHFS_IOC_GET_CHANGE_COOKIE = _IOR(0xbc, 76, u64)` (`0x8008_bc4c`).
pub const BCHFS_IOC_GET_CHANGE_COOKIE: libc::c_ulong = ior::<u64>(0xbc, 76);

/// `BCHFS_IOC_JOURNAL_CHANGES = _IOWR(0xbc, 77, IoctlJournalChanges)` (`0xc040_bc4d`).
pub const BCHFS_IOC_JOURNAL_CHANGES: libc::c_ulong = iowr::<IoctlJournalChanges>(0xbc, 77);

/// `FICLONERANGE = _IOW(0x94, 13, FileCloneRange)` (`0x4020_940d`).
pub const FICLONERANGE: libc::c_ulong = iow::<FileCloneRange>(0x94, 13);

/// Linux `F_SET_RW_HINT` (`F_LINUX_SPECIFIC_BASE + 12 = 1036`).
pub const F_SET_RW_HINT: libc::c_int = 1036;
pub const RWH_WRITE_LIFE_NOT_SET: u64 = 0;
pub const RWH_WRITE_LIFE_NONE: u64 = 1;
pub const RWH_WRITE_LIFE_SHORT: u64 = 2;
pub const RWH_WRITE_LIFE_MEDIUM: u64 = 3;
pub const RWH_WRITE_LIFE_LONG: u64 = 4;
pub const RWH_WRITE_LIFE_EXTREME: u64 = 5;

// Flags for `BCHFS_IOC_SUBVOL_DIFF`.
pub const SUBVOL_DIFF_FLAG_INCLUDE_DELETED: u32 = 1 << 0;
pub const SUBVOL_DIFF_FLAG_REGULAR_ONLY: u32 = 1 << 1;

// Change mask bits for `IoctlSubvolDiffEntryHead::change_mask`.
pub const SUBVOL_DIFF_CHANGE_CREATED: u32 = 1 << 0;
pub const SUBVOL_DIFF_CHANGE_MODIFIED: u32 = 1 << 1;
pub const SUBVOL_DIFF_CHANGE_META_CHANGED: u32 = 1 << 2;
pub const SUBVOL_DIFF_CHANGE_DELETED: u32 = 1 << 3;
pub const SUBVOL_DIFF_CHANGE_RENAMED: u32 = 1 << 4;
pub const SUBVOL_DIFF_CHANGE_DIR_HINT: u32 = 1 << 5;

// Flags for `BCHFS_IOC_JOURNAL_CHANGES`.
pub const JOURNAL_CHANGES_FLAG_REGULAR_ONLY: u32 = 1 << 0;
pub const JOURNAL_CHANGES_FLAG_NO_FLUSH: u32 = 1 << 1;

// Output flags for `IoctlJournalChanges::out_flags`.
pub const JOURNAL_CHANGES_OUT_MORE: u32 = 1 << 0;
pub const JOURNAL_CHANGES_OUT_TRUNCATED_PATHS: u32 = 1 << 1;

// Flags for `BCHFS_IOC_EXTENT_DIFF`.
pub const EXTENT_DIFF_FLAG_SYNC: u32 = 1 << 0;
pub const EXTENT_DIFF_FLAG_INCLUDE_CSUM: u32 = 1 << 1;
pub const EXTENT_DIFF_FLAG_COALESCE: u32 = 1 << 2;

// Kind values for `IoctlExtentDiffRange::kind`.
pub const EXTENT_DIFF_KIND_DATA: u8 = 0;
pub const EXTENT_DIFF_KIND_HOLE: u8 = 1;
pub const EXTENT_DIFF_KIND_INLINE: u8 = 2;
pub const EXTENT_DIFF_KIND_DELALLOC: u8 = 3;

// Flags for `BCHFS_IOC_COMMIT_TMPFILE`.
pub const COMMIT_TMPFILE_FLAG_REPLACE: u32 = 1 << 0;
pub const COMMIT_TMPFILE_FLAG_REINHERIT_OPTS: u32 = 1 << 1;
pub const COMMIT_TMPFILE_FLAG_SYNC_DATA: u32 = 1 << 2;

/// Request / response header for `BCHFS_IOC_SUBVOL_DIFF` (48 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IoctlSubvolDiff {
    pub since_journal_seq: u64,
    pub old_snapshot_subvol: u32,
    pub flags: u32,
    pub cursor_inum: u64,
    pub cur_journal_seq: u64,
    pub buf: u64,
    pub buf_size: u32,
    pub used: u32,
}

/// Fixed header of each packed entry returned by `BCHFS_IOC_SUBVOL_DIFF` (56 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IoctlSubvolDiffEntryHead {
    pub reclen: u32,
    pub change_mask: u32,
    pub inum: u64,
    pub bi_journal_seq: u64,
    pub bi_version: u64,
    pub bi_size: u64,
    pub bi_mtime_ns: i64,
    pub bi_mode: u32,
    pub d_type: u8,
    pub pad: [u8; 3],
}

/// Request / response header for `BCHFS_IOC_EXTENT_DIFF` (64 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IoctlExtentDiff {
    pub old_snapshot_subvol: u32,
    pub flags: u32,
    pub since_bversion_lo: u64,
    pub since_bversion_hi: u32,
    pub cur_bversion_hi: u32,
    pub cur_bversion_lo: u64,
    pub start_offset: u64,
    pub end_offset: u64,
    pub buf: u64,
    pub buf_size: u32,
    pub used: u32,
}

/// Element returned in `IoctlExtentDiff.buf` (48 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IoctlExtentDiffRange {
    pub offset: u64,
    pub len: u64,
    pub bversion_lo: u64,
    pub bversion_hi: u32,
    pub kind: u8,
    pub csum_type: u8,
    pub pad: u16,
    pub csum_lo: u64,
    pub csum_hi: u64,
}

/// Request / response header for `BCHFS_IOC_JOURNAL_CHANGES` (64 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IoctlJournalChanges {
    pub since_journal_seq: u64,
    pub cur_journal_seq: u64,
    pub cursor: u64,
    pub flags: u32,
    pub out_flags: u32,
    pub buf: u64,
    pub buf_size: u32,
    pub used: u32,
    pub nr_entries: u32,
    pub pad: u32,
    pub reserved: u64,
}

/// Request struct for `BCHFS_IOC_COMMIT_TMPFILE` (24 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IoctlCommitTmpfile {
    pub tmpfd: u32,
    pub flags: u32,
    pub name_ptr: u64,
    pub pad: u64,
}

/// Standard Linux `struct file_clone_range` for `FICLONERANGE` (32 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FileCloneRange {
    pub src_fd: i64,
    pub src_offset: u64,
    pub src_length: u64,
    pub dest_offset: u64,
}

/// Upstream bcachefs `bch_ioctl_subvolume` (32 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IoctlSubvolume {
    pub flags: u32,
    pub dirfd: u32,
    pub mode: u16,
    pub pad: [u16; 3],
    pub dst_ptr: u64,
    pub src_ptr: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FsCapabilities {
    pub is_bcachefs: bool,
    pub supports_journal_changes: bool,
    pub supports_subvol_diff: bool,
    pub supports_extent_diff: bool,
    pub supports_commit_tmpfile: bool,
    pub supports_change_cookie: bool,
    pub supports_o_tmpfile: bool,
    pub supports_reflink: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubvolDiffEntry {
    pub path: String,
    pub change_mask: u32,
    pub inum: u64,
    pub bi_journal_seq: u64,
    pub bi_version: u64,
    pub bi_size: u64,
    pub bi_mtime_ns: i64,
    pub bi_mode: u32,
    pub d_type: u8,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SubvolDiffResult {
    pub cur_journal_seq: u64,
    pub entries: Vec<SubvolDiffEntry>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct JournalChangesResult {
    pub cur_journal_seq: u64,
    pub out_flags: u32,
    pub entries: Vec<SubvolDiffEntry>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ExtentDiffResult {
    pub cur_bversion_hi: u32,
    pub cur_bversion_lo: u64,
    pub ranges: Vec<IoctlExtentDiffRange>,
}

/// Rich file metadata collected via Linux `statx(2)`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct StatxMeta {
    pub inode: u64,
    pub size: u64,
    pub mode: u32,
    pub mtime_sec: i64,
    pub mtime_nsec: u32,
    pub ctime_sec: i64,
    pub ctime_nsec: u32,
    pub change_cookie: u64,
    pub has_change_cookie: bool,
    pub subvol: u64,
}

impl StatxMeta {
    pub fn is_dir(&self) -> bool {
        (self.mode & (libc::S_IFMT as u32)) == (libc::S_IFDIR as u32)
    }

    pub fn is_file(&self) -> bool {
        (self.mode & (libc::S_IFMT as u32)) == (libc::S_IFREG as u32)
    }

    pub fn is_symlink(&self) -> bool {
        (self.mode & (libc::S_IFMT as u32)) == (libc::S_IFLNK as u32)
    }

    pub fn permissions(&self) -> u32 {
        self.mode & 0o7777
    }

    pub fn mtime_ns_combined(&self) -> i64 {
        self.mtime_sec
            .saturating_mul(1_000_000_000)
            .saturating_add(i64::from(self.mtime_nsec))
    }
}

/// Query the exact 64-bit `InodeV3.bi_version` change cookie on an open
/// bcachefs file/directory fd via `BCHFS_IOC_GET_CHANGE_COOKIE` (`0x8008_bc4c`).
pub fn get_change_cookie(file: &File) -> io::Result<u64> {
    let mut cookie: u64 = 0;
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), BCHFS_IOC_GET_CHANGE_COOKIE, &mut cookie) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(cookie)
}

/// Query file metadata using `statx(2)` and, when on bcachefs, populate
/// `change_cookie` from `BCHFS_IOC_GET_CHANGE_COOKIE` (gracefully ignoring
/// `ENOTTY` on older kernels).
pub fn statx_path_with_cookie(path: &Path, is_bcachefs: bool) -> io::Result<StatxMeta> {
    let mut stx = statx_path(path)?;
    if is_bcachefs && (stx.is_file() || stx.is_dir()) {
        if let Ok(file) = File::open(path) {
            if let Ok(cookie) = get_change_cookie(&file) {
                if cookie > 0 {
                    stx.change_cookie = cookie;
                    stx.has_change_cookie = true;
                }
            }
        }
    }
    Ok(stx)
}

/// Query file metadata using `statx(2)` without following symlinks.
pub fn statx_path(path: &Path) -> io::Result<StatxMeta> {
    let cpath = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains interior NUL"))?;
    let mut stx: libc::statx = unsafe { std::mem::zeroed() };
    const STATX_SUBVOL: libc::c_uint = 0x0000_8000;
    let mask = libc::STATX_TYPE
        | libc::STATX_MODE
        | libc::STATX_INO
        | libc::STATX_SIZE
        | libc::STATX_MTIME
        | libc::STATX_CTIME
        | STATX_SUBVOL;
    let rc = unsafe {
        libc::statx(
            libc::AT_FDCWD,
            cpath.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
            mask,
            &mut stx,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // Linux 6.10+ writes `stx_subvol` (u64) at byte offset 160 in `struct statx`
    // whenever `STATX_SUBVOL` (0x8000) is set in `stx_mask`.
    let subvol = if (stx.stx_mask & STATX_SUBVOL) != 0
        && std::mem::size_of::<libc::statx>() >= 168
    {
        unsafe {
            let base = (&stx as *const libc::statx).cast::<u8>();
            std::ptr::read_unaligned(base.add(160).cast::<u64>())
        }
    } else {
        0
    };
    Ok(StatxMeta {
        inode: stx.stx_ino,
        size: stx.stx_size,
        mode: u32::from(stx.stx_mode),
        mtime_sec: stx.stx_mtime.tv_sec,
        mtime_nsec: stx.stx_mtime.tv_nsec,
        ctime_sec: stx.stx_ctime.tv_sec,
        ctime_nsec: stx.stx_ctime.tv_nsec,
        // Linux 6.19 VFS keeps STATX_CHANGE_COOKIE kernel-internal; userspace
        // receives `bi_version` via `BCHFS_IOC_GET_CHANGE_COOKIE` or `SUBVOL_DIFF`.
        change_cookie: 0,
        has_change_cookie: false,
        subvol,
    })
}

/// Create an empty writable bcachefs subvolume at `dst_path` and return its
/// subvolume ID (if readable via `statx` `STATX_SUBVOL`).
pub fn create_subvolume(dst_path: &Path) -> io::Result<u32> {
    let parent = dst_path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "subvolume dst has no parent"))?;
    let name = dst_path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "subvolume dst has no name"))?;
    fs::create_dir_all(parent)?;
    let parent_fd = File::open(parent)?;
    let c_name = CString::new(name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "name contains NUL"))?;
    let req = IoctlSubvolume {
        flags: 0,
        dirfd: parent_fd.as_raw_fd() as u32,
        mode: 0o755,
        pad: [0; 3],
        dst_ptr: c_name.as_ptr() as u64,
        src_ptr: 0,
    };
    let rc = unsafe { libc::ioctl(parent_fd.as_raw_fd(), BCH_IOCTL_SUBVOLUME_CREATE, &req) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let stx = statx_path(dst_path)?;
    Ok(stx.subvol as u32)
}

/// Compute the relative path from `from_dir` to `to_path` (both canonicalized),
/// matching `bcachefs-tools` `SubvolPath::relative()` so kernel `UserPath::at`
/// stays strictly within the bcachefs mount without traversing `/` (`EXDEV`).
fn relative_path_between(from_dir: &Path, to_path: &Path) -> PathBuf {
    use std::path::Component;
    let from: Vec<Component<'_>> = from_dir.components().collect();
    let to: Vec<Component<'_>> = to_path.components().collect();
    let common = from.iter().zip(&to).take_while(|(a, b)| a == b).count();
    let mut rel = PathBuf::new();
    for _ in 0..(from.len() - common) {
        rel.push(Component::ParentDir);
    }
    for comp in &to[common..] {
        rel.push(comp.as_os_str());
    }
    if rel.as_os_str().is_empty() {
        rel.push(".");
    }
    rel
}

/// Create a bcachefs snapshot (read-only if `read_only`, writable otherwise) of
/// `src_subvol` at `dst_path` and return the new snapshot's subvolume ID.
///
/// Computes `src_ptr` relative to `dst_path`'s parent directory (matching
/// `bcachefs-tools` `SubvolPath::relative`) so kernel `UserPath::at` never
/// crosses `/` and avoids `EXDEV_create_subvol_src`.
pub fn create_snapshot_of(src_subvol: &Path, dst_path: &Path, read_only: bool) -> io::Result<u32> {
    let parent = dst_path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "snapshot dst has no parent"))?;
    let name = dst_path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "snapshot dst has no name"))?;
    fs::create_dir_all(parent)?;
    let canon_parent = fs::canonicalize(parent)?;
    let canon_src = fs::canonicalize(src_subvol)?;
    let rel_src = relative_path_between(&canon_parent, &canon_src);
    let parent_fd = File::open(&canon_parent)?;
    let c_name = CString::new(name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "name contains NUL"))?;
    let c_src = CString::new(rel_src.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "src path contains NUL"))?;
    let mut flags = BCH_SUBVOL_SNAPSHOT_CREATE;
    if read_only {
        flags |= BCH_SUBVOL_SNAPSHOT_RO;
    }
    let req = IoctlSubvolume {
        flags,
        dirfd: parent_fd.as_raw_fd() as u32,
        mode: 0o755,
        pad: [0; 3],
        dst_ptr: c_name.as_ptr() as u64,
        src_ptr: c_src.as_ptr() as u64,
    };
    let rc = unsafe { libc::ioctl(parent_fd.as_raw_fd(), BCH_IOCTL_SUBVOLUME_CREATE, &req) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let stx = statx_path(dst_path)?;
    Ok(stx.subvol as u32)
}

/// Create a read-only bcachefs snapshot of the subvolume containing `dst_path`
/// at `dst_path` and return its subvolume ID (if readable via `statx` `STATX_SUBVOL`).
pub fn create_ro_snapshot(_src_subvol: &Path, dst_path: &Path) -> io::Result<u32> {
    let parent = dst_path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "snapshot dst has no parent"))?;
    let name = dst_path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "snapshot dst has no name"))?;
    fs::create_dir_all(parent)?;
    let parent_fd = File::open(parent)?;
    let c_name = CString::new(name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "name contains NUL"))?;
    // Passing `src_ptr = 0` snapshots the subvolume that `parent_fd` resides in,
    // avoiding cross-mount path lookup mismatches (`EXDEV_create_subvol_src`).
    let req = IoctlSubvolume {
        flags: BCH_SUBVOL_SNAPSHOT_CREATE | BCH_SUBVOL_SNAPSHOT_RO,
        dirfd: parent_fd.as_raw_fd() as u32,
        mode: 0o755,
        pad: [0; 3],
        dst_ptr: c_name.as_ptr() as u64,
        src_ptr: 0,
    };
    let rc = unsafe { libc::ioctl(parent_fd.as_raw_fd(), BCH_IOCTL_SUBVOLUME_CREATE, &req) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let stx = statx_path(dst_path)?;
    Ok(stx.subvol as u32)
}

/// Query filesystem magic number via Linux `statfs(2)`.
pub fn statfs_magic(path: &Path) -> io::Result<i64> {
    let cpath = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains interior NUL"))?;
    let mut sfs: libc::statfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statfs(cpath.as_ptr(), &mut sfs) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(sfs.f_type as i64)
}

/// Return `true` iff `path` is the root directory of a bcachefs subvolume
/// (either the mount-point root subvolume or an independently created
/// subvolume whose `stx_subvol` differs from its parent directory's `stx_subvol`).
pub fn is_bcachefs_subvolume_root(path: &Path) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    if !is_bcachefs_path(path)? {
        return Ok(false);
    }
    let canon = fs::canonicalize(path)?;
    let meta = fs::symlink_metadata(&canon)?;
    if !meta.is_dir() {
        return Ok(false);
    }
    let Some(parent) = canon.parent() else {
        return Ok(true);
    };
    if parent == canon {
        return Ok(true);
    }
    let parent_meta = fs::symlink_metadata(parent)?;
    // Mount point root of a bcachefs filesystem is always subvolume 1 root.
    if meta.dev() != parent_meta.dev() {
        return Ok(true);
    }
    let stx = statx_path(&canon)?;
    let parent_stx = statx_path(parent)?;
    if stx.subvol == 0 || parent_stx.subvol == 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "kernel statx(2) did not report STATX_SUBVOL; cannot verify bcachefs subvolume root",
        ));
    }
    Ok(stx.subvol != parent_stx.subvol)
}

/// Destroy a bcachefs subvolume / snapshot at `subvol_path`.
pub fn destroy_subvolume(subvol_path: &Path) -> io::Result<()> {
    let parent = subvol_path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "subvol has no parent"))?;
    let name = subvol_path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "subvol has no filename"))?;
    let dir_fd = File::open(parent)?;
    let c_name = CString::new(name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "name contains NUL"))?;
    let req = IoctlSubvolume {
        flags: 0,
        dirfd: dir_fd.as_raw_fd() as u32,
        mode: 0,
        pad: [0; 3],
        dst_ptr: c_name.as_ptr() as u64,
        src_ptr: 0,
    };
    let rc = unsafe { libc::ioctl(dir_fd.as_raw_fd(), BCH_IOCTL_SUBVOLUME_DESTROY, &req) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Hint the kernel to drop page-cache pages for a cold-read file (`> 1 MiB`)
/// immediately after hashing so multi-TiB initial scans do not bloat cgroup memory.
pub fn advise_dontneed(file: &File) {
    let _ = unsafe { libc::posix_fadvise(file.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED) };
}

pub fn advise_dontneed_range(file: &File, offset: u64, len: u64) {
    if len == 0 {
        return;
    }
    let _ = unsafe {
        libc::posix_fadvise(
            file.as_raw_fd(),
            offset as libc::off_t,
            len as libc::off_t,
            libc::POSIX_FADV_DONTNEED,
        )
    };
}

pub fn advise_sequential(file: &File) {
    let _ = unsafe { libc::posix_fadvise(file.as_raw_fd(), 0, 0, libc::POSIX_FADV_SEQUENTIAL) };
}

/// Detect whether `root` resides on bcachefs and which optional features are live.
pub fn detect_fs_capabilities(root: &Path) -> FsCapabilities {
    let is_bcachefs = is_bcachefs_path(root).unwrap_or(false);
    let supports_o_tmpfile = probe_o_tmpfile(root);
    let mut caps = FsCapabilities {
        is_bcachefs,
        supports_journal_changes: false,
        supports_subvol_diff: false,
        supports_extent_diff: false,
        supports_commit_tmpfile: false,
        supports_change_cookie: false,
        supports_o_tmpfile,
        supports_reflink: is_bcachefs,
    };
    if is_bcachefs {
        if let Ok(dir) = File::open(root) {
            if get_change_cookie(&dir).is_ok() {
                caps.supports_change_cookie = true;
            }
            // Probe SUBVOL_DIFF with `cursor_inum = u64::MAX` + `since = u64::MAX`
            // so the kernel starts past the last inode and confirms support in ~0.1 ms
            // with zero btree walk even on 3M+ inode filesystems.
            let mut req = IoctlSubvolDiff {
                since_journal_seq: u64::MAX,
                old_snapshot_subvol: 0,
                flags: 0,
                cursor_inum: u64::MAX,
                cur_journal_seq: 0,
                buf: 0,
                buf_size: 0,
                used: 0,
            };
            let rc = unsafe { libc::ioctl(dir.as_raw_fd(), BCHFS_IOC_SUBVOL_DIFF, &mut req) };
            if rc == 0 {
                caps.supports_subvol_diff = true;
                caps.supports_extent_diff = true;
                caps.supports_commit_tmpfile = true;
            } else {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ERANGE) {
                    caps.supports_subvol_diff = true;
                    caps.supports_extent_diff = true;
                    caps.supports_commit_tmpfile = true;
                }
            }
            // Probe BCHFS_IOC_JOURNAL_CHANGES (#77): passing since_journal_seq=0
            // immediately returns -ESTALE on supporting kernels with zero disk I/O!
            let mut jreq = IoctlJournalChanges::default();
            let jrc = unsafe { libc::ioctl(dir.as_raw_fd(), BCHFS_IOC_JOURNAL_CHANGES, &mut jreq) };
            if jrc == 0
                || io::Error::last_os_error().raw_os_error() == Some(libc::ESTALE)
            {
                caps.supports_journal_changes = true;
            }
        }
    }
    caps
}

/// Query current bcachefs journal watermark without scanning any inodes.
pub fn current_journal_seq(dir: &File) -> io::Result<u64> {
    let mut req = IoctlSubvolDiff {
        since_journal_seq: u64::MAX,
        old_snapshot_subvol: 0,
        flags: 0,
        cursor_inum: u64::MAX,
        cur_journal_seq: 0,
        buf: 0,
        buf_size: 0,
        used: 0,
    };
    let rc = unsafe { libc::ioctl(dir.as_raw_fd(), BCHFS_IOC_SUBVOL_DIFF, &mut req) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(req.cur_journal_seq)
}

/// Paginated, strictly `O(Δ)` wrapper for `BCHFS_IOC_JOURNAL_CHANGES` (#77).
///
/// Returns `-ESTALE` when `since_journal_seq == 0`, when the journal ring has
/// wrapped past `since_journal_seq`, or when the delta exceeds kernel caps.
pub fn journal_changes(
    dir: &File,
    since_journal_seq: u64,
    flags: u32,
) -> io::Result<JournalChangesResult> {
    let mut buf = vec![0_u8; 64 * 1024];
    let mut cur_journal_seq = 0_u64;
    let mut cursor = 0_u64;
    let mut combined_out_flags = 0_u32;
    let mut entries = Vec::new();

    loop {
        let mut req = IoctlJournalChanges {
            since_journal_seq,
            cur_journal_seq,
            cursor,
            flags,
            out_flags: 0,
            buf: buf.as_mut_ptr() as u64,
            buf_size: buf.len() as u32,
            used: 0,
            nr_entries: 0,
            pad: 0,
            reserved: 0,
        };
        let rc = unsafe { libc::ioctl(dir.as_raw_fd(), BCHFS_IOC_JOURNAL_CHANGES, &mut req) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ERANGE) && buf.len() < 4 * 1024 * 1024 {
                buf.resize(buf.len() * 2, 0);
                continue;
            }
            return Err(err);
        }
        if cur_journal_seq == 0 {
            cur_journal_seq = req.cur_journal_seq;
        }
        combined_out_flags |= req.out_flags & !JOURNAL_CHANGES_OUT_MORE;
        if req.used > 0 {
            let used = (req.used as usize).min(buf.len());
            parse_subvol_diff_buffer(&buf[..used], &mut entries)?;
        }
        if (req.out_flags & JOURNAL_CHANGES_OUT_MORE) == 0 {
            break;
        }
        cursor = req.cursor;
    }

    Ok(JournalChangesResult {
        cur_journal_seq,
        out_flags: combined_out_flags,
        entries,
    })
}

pub fn is_bcachefs_path(path: &Path) -> io::Result<bool> {
    let cpath = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains interior NUL"))?;
    let mut sfs: libc::statfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statfs(cpath.as_ptr(), &mut sfs) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(sfs.f_type as i64 == BCACHEFS_SUPER_MAGIC)
}

pub fn is_unsupported_error(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::ENOTTY | libc::EOPNOTSUPP | libc::ENOSYS | libc::EXDEV | libc::EINVAL)
    )
}

/// Paginated wrapper for `BCHFS_IOC_SUBVOL_DIFF`.
pub fn subvol_diff(
    dir: &File,
    since_journal_seq: u64,
    old_snapshot_subvol: u32,
    flags: u32,
) -> io::Result<SubvolDiffResult> {
    let mut buf = vec![0_u8; 64 * 1024];
    let mut cursor_inum = 0_u64;
    let mut cur_journal_seq = 0_u64;
    let mut first_call = true;
    let mut entries = Vec::new();

    loop {
        let mut req = IoctlSubvolDiff {
            since_journal_seq,
            old_snapshot_subvol,
            flags,
            cursor_inum,
            cur_journal_seq: 0,
            buf: buf.as_mut_ptr() as u64,
            buf_size: buf.len() as u32,
            used: 0,
        };
        let rc = unsafe { libc::ioctl(dir.as_raw_fd(), BCHFS_IOC_SUBVOL_DIFF, &mut req) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ERANGE) && buf.len() < 4 * 1024 * 1024 {
                buf.resize(buf.len() * 2, 0);
                continue;
            }
            return Err(err);
        }
        if first_call {
            cur_journal_seq = req.cur_journal_seq;
            first_call = false;
        }
        if req.used == 0 {
            break;
        }
        let used = (req.used as usize).min(buf.len());
        parse_subvol_diff_buffer(&buf[..used], &mut entries)?;
        cursor_inum = req.cursor_inum;
    }

    Ok(SubvolDiffResult {
        cur_journal_seq,
        entries,
    })
}

/// Parse packed `IoctlSubvolDiffEntryHead + NUL-terminated path` records.
pub fn parse_subvol_diff_buffer(buf: &[u8], out: &mut Vec<SubvolDiffEntry>) -> io::Result<()> {
    const HEAD_SIZE: usize = std::mem::size_of::<IoctlSubvolDiffEntryHead>();
    let mut offset = 0_usize;
    while offset + HEAD_SIZE <= buf.len() {
        let head = unsafe {
            std::ptr::read_unaligned(buf.as_ptr().add(offset) as *const IoctlSubvolDiffEntryHead)
        };
        let reclen = head.reclen as usize;
        if reclen < HEAD_SIZE || offset + reclen > buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("corrupt SUBVOL_DIFF reclen={reclen} at offset={offset}"),
            ));
        }
        let path_bytes = &buf[offset + HEAD_SIZE..offset + reclen];
        let nul_pos = path_bytes
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(path_bytes.len());
        let path = String::from_utf8_lossy(&path_bytes[..nul_pos]).into_owned();
        out.push(SubvolDiffEntry {
            path,
            change_mask: head.change_mask,
            inum: head.inum,
            bi_journal_seq: head.bi_journal_seq,
            bi_version: head.bi_version,
            bi_size: head.bi_size,
            bi_mtime_ns: head.bi_mtime_ns,
            bi_mode: head.bi_mode,
            d_type: head.d_type,
        });
        offset += reclen;
    }
    Ok(())
}

/// Paginated wrapper for `BCHFS_IOC_EXTENT_DIFF`.
pub fn extent_diff(
    file: &File,
    since_bversion: (u32, u64),
    old_snapshot_subvol: u32,
    flags: u32,
) -> io::Result<ExtentDiffResult> {
    const RANGE_SIZE: usize = std::mem::size_of::<IoctlExtentDiffRange>();
    let mut ranges_buf = vec![IoctlExtentDiffRange::default(); 256];
    let mut start_offset = 0_u64;
    let mut cur_bversion_hi = 0_u32;
    let mut cur_bversion_lo = 0_u64;
    let mut first_call = true;
    let mut ranges = Vec::new();

    loop {
        let mut req = IoctlExtentDiff {
            old_snapshot_subvol,
            flags,
            since_bversion_lo: since_bversion.1,
            since_bversion_hi: since_bversion.0,
            cur_bversion_hi: 0,
            cur_bversion_lo: 0,
            start_offset,
            end_offset: u64::MAX,
            buf: ranges_buf.as_mut_ptr() as u64,
            buf_size: (ranges_buf.len() * RANGE_SIZE) as u32,
            used: 0,
        };
        let rc = unsafe { libc::ioctl(file.as_raw_fd(), BCHFS_IOC_EXTENT_DIFF, &mut req) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        if first_call {
            cur_bversion_hi = req.cur_bversion_hi;
            cur_bversion_lo = req.cur_bversion_lo;
            first_call = false;
        }
        if req.used == 0 {
            break;
        }
        let count = (req.used as usize) / RANGE_SIZE;
        ranges.extend_from_slice(&ranges_buf[..count.min(ranges_buf.len())]);
        if req.start_offset <= start_offset {
            break;
        }
        start_offset = req.start_offset;
    }

    Ok(ExtentDiffResult {
        cur_bversion_hi,
        cur_bversion_lo,
        ranges,
    })
}

/// Wrapper for `BCHFS_IOC_COMMIT_TMPFILE`.
pub fn commit_tmpfile(dir: &File, tmp: &File, name: &str, flags: u32) -> io::Result<()> {
    let cname = CString::new(name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "name contains interior NUL"))?;
    let req = IoctlCommitTmpfile {
        tmpfd: tmp.as_raw_fd() as u32,
        flags,
        name_ptr: cname.as_ptr() as u64,
        pad: 0,
    };
    let rc = unsafe { libc::ioctl(dir.as_raw_fd(), BCHFS_IOC_COMMIT_TMPFILE, &req) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Wrapper for `BCHFS_IOC_REINHERIT_ATTRS`.
pub fn reinherit_attrs(dir: &File, name: &str) -> io::Result<()> {
    let cname = CString::new(name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "name contains interior NUL"))?;
    let rc = unsafe { libc::ioctl(dir.as_raw_fd(), BCHFS_IOC_REINHERIT_ATTRS, cname.as_ptr()) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Wrapper for `FICLONERANGE` (4 KiB-aligned zero-copy extent clone).
pub fn clone_file_range(
    src: &File,
    src_offset: u64,
    dst: &File,
    dest_offset: u64,
    length: u64,
) -> io::Result<()> {
    if length == 0 {
        return Ok(());
    }
    let req = FileCloneRange {
        src_fd: i64::from(src.as_raw_fd()),
        src_offset,
        src_length: length,
        dest_offset,
    };
    let rc = unsafe { libc::ioctl(dst.as_raw_fd(), FICLONERANGE, &req) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Zero-copy clone an entire file from `src` to `dst` using `FICLONERANGE` with
/// `src_length = 0` (kernel clones from offset 0 to exact EOF, even when the
/// file size is not 4 KiB-aligned).
pub fn clone_whole_file(src: &File, dst: &File) -> io::Result<()> {
    let req = FileCloneRange {
        src_fd: i64::from(src.as_raw_fd()),
        src_offset: 0,
        src_length: 0,
        dest_offset: 0,
    };
    let rc = unsafe { libc::ioctl(dst.as_raw_fd(), FICLONERANGE, &req) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Apply Linux `F_SET_RW_HINT` write lifetime hint (best-effort, ignores unsupported errors).
pub fn set_write_life_hint(file: &File, hint: u64) -> io::Result<()> {
    let rc = unsafe { libc::fcntl(file.as_raw_fd(), F_SET_RW_HINT, &hint as *const u64) };
    if rc != 0 {
        let err = io::Error::last_os_error();
        if is_unsupported_error(&err) {
            return Ok(());
        }
        return Err(err);
    }
    Ok(())
}

/// Choose a write lifetime hint based on file role & size for HM-SMR / zoned separation.
pub fn write_life_hint_for_size(size: u64) -> u64 {
    if size >= 16 * 1024 * 1024 {
        RWH_WRITE_LIFE_LONG
    } else if size >= 256 * 1024 {
        RWH_WRITE_LIFE_MEDIUM
    } else {
        RWH_WRITE_LIFE_SHORT
    }
}

fn probe_o_tmpfile(dir: &Path) -> bool {
    open_o_tmpfile(dir).is_ok()
}

/// Try opening an anonymous unlinked `O_TMPFILE` regular file inside `dir`.
pub fn open_o_tmpfile(dir: &Path) -> io::Result<File> {
    let cdir = CString::new(dir.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "dir contains interior NUL"))?;
    let fd = unsafe {
        libc::open(
            cdir.as_ptr(),
            libc::O_TMPFILE | libc::O_RDWR | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// Disk-backed staging file that prefers anonymous `O_TMPFILE` (zero crash
/// orphans) and seamlessly falls back to `.sync/staging/<id>.!sync`.
#[derive(Debug)]
pub struct StagedFile {
    file: File,
    fallback_path: Option<PathBuf>,
    committed: bool,
}

impl StagedFile {
    pub fn create(root: &Path, expected_size: u64) -> Result<Self> {
        let staging_dir = root.join(".sync").join("staging");
        fs::create_dir_all(&staging_dir)
            .with_context(|| format!("create {}", staging_dir.display()))?;

        // Prefer O_TMPFILE in `.sync/staging` (same mount & subvolume as root).
        let (file, fallback_path) = match open_o_tmpfile(&staging_dir) {
            Ok(file) => (file, None),
            Err(_) => {
                use rand::RngCore;
                let mut rand_id = [0_u8; 8];
                rand::thread_rng().fill_bytes(&mut rand_id);
                let path = staging_dir.join(format!(
                    "{}-{}.!sync",
                    std::process::id(),
                    hex::encode(rand_id)
                ));
                let file = OpenOptions::new()
                    .create_new(true)
                    .read(true)
                    .write(true)
                    .mode(0o600)
                    .open(&path)
                    .with_context(|| format!("create staging {}", path.display()))?;
                (file, Some(path))
            }
        };

        let _ = set_write_life_hint(&file, write_life_hint_for_size(expected_size));
        if expected_size > 0 {
            file.set_len(expected_size)
                .context("pre-size staged download file")?;
        }
        Ok(Self {
            file,
            fallback_path,
            committed: false,
        })
    }

    pub fn file(&self) -> &File {
        &self.file
    }

    pub fn is_o_tmpfile(&self) -> bool {
        self.fallback_path.is_none()
    }

    pub fn write_all_at(&self, offset: u64, data: &[u8]) -> Result<()> {
        self.file
            .write_all_at(data, offset)
            .with_context(|| format!("pwrite {} bytes at offset {offset}", data.len()))
    }

    /// Atomically commit the staged file to `target`, applying `mode` and
    /// `mtime_seconds` before it becomes visible.
    ///
    /// On bcachefs + `O_TMPFILE`, attempts `BCHFS_IOC_COMMIT_TMPFILE`
    /// (`REPLACE | REINHERIT_OPTS | SYNC_DATA`) in a single B-tree transaction.
    /// Falls back transparently on `ENOTTY`/`EOPNOTSUPP`/`EXDEV` to
    /// `fsync` + `linkat`/staging `rename` + best-effort `BCHFS_IOC_REINHERIT_ATTRS`
    /// + parent dir `fsync`.
    pub fn commit(
        self,
        target: &Path,
        mode: u32,
        mtime_seconds: i64,
        is_bcachefs: bool,
    ) -> Result<()> {
        self.commit_with_options(target, mode, mtime_seconds, is_bcachefs, false)
    }

    pub fn commit_with_options(
        mut self,
        target: &Path,
        mode: u32,
        mtime_seconds: i64,
        is_bcachefs: bool,
        ignore_perms: bool,
    ) -> Result<()> {
        let parent = target.parent().context("target path has no parent")?;
        let file_name = target
            .file_name()
            .and_then(|n| n.to_str())
            .context("target filename is not valid UTF-8")?;
        fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;

        // Apply permissions and mtime on the open fd BEFORE making visible.
        // When `ignore_perms` is set, use standard `0o644` (preserving default
        // readability since `O_TMPFILE` is created `0o600`) and ignore chmod errors.
        let effective_mode = if ignore_perms { 0o644 } else { mode };
        if ignore_perms {
            let _ = self
                .file
                .set_permissions(fs::Permissions::from_mode(effective_mode));
        } else {
            self.file
                .set_permissions(fs::Permissions::from_mode(effective_mode))
                .with_context(|| format!("fchmod {}", target.display()))?;
        }
        set_fd_mtime(&self.file, mtime_seconds)?;
        self.file
            .sync_all()
            .with_context(|| format!("fsync staged file for {}", target.display()))?;

        let parent_dir = File::open(parent).with_context(|| format!("open {}", parent.display()))?;

        if self.fallback_path.is_none() {
            // Fast path: bcachefs single-transaction O_TMPFILE commit + reinherit.
            if is_bcachefs {
                let flags = COMMIT_TMPFILE_FLAG_REPLACE
                    | COMMIT_TMPFILE_FLAG_REINHERIT_OPTS
                    | COMMIT_TMPFILE_FLAG_SYNC_DATA;
                match commit_tmpfile(&parent_dir, &self.file, file_name, flags) {
                    Ok(()) => {
                        self.committed = true;
                        let _ = parent_dir.sync_all();
                        return Ok(());
                    }
                    Err(err) if is_unsupported_error(&err) => {
                        // Fall through to linkat + rename fallback.
                    }
                    Err(err) => {
                        return Err(err).with_context(|| {
                            format!("BCHFS_IOC_COMMIT_TMPFILE {}", target.display())
                        });
                    }
                }
            }

            // Standard Linux O_TMPFILE commit: linkat(/proc/self/fd/N -> temp name in parent)
            // then atomic rename(temp name -> target).
            let link_tmp_name = unique_temp_name(file_name);
            let link_tmp_path = parent.join(&link_tmp_name);
            let proc_fd = format!("/proc/self/fd/{}", self.file.as_raw_fd());
            let c_proc = CString::new(proc_fd).unwrap();
            let c_tmp = CString::new(link_tmp_name.as_bytes()).unwrap();
            let rc = unsafe {
                libc::linkat(
                    libc::AT_FDCWD,
                    c_proc.as_ptr(),
                    parent_dir.as_raw_fd(),
                    c_tmp.as_ptr(),
                    libc::AT_SYMLINK_FOLLOW,
                )
            };
            if rc != 0 {
                let err = io::Error::last_os_error();
                // Cross-dir/subvolume or procfs unavailable: copy-fallback into parent temp file.
                if matches!(
                    err.raw_os_error(),
                    Some(libc::EXDEV | libc::ENOENT | libc::EPERM | libc::EACCES)
                ) {
                    copy_fd_to_target(&self.file, target, effective_mode, mtime_seconds)?;
                    self.committed = true;
                    if is_bcachefs {
                        let _ = reinherit_attrs(&parent_dir, file_name);
                    }
                    let _ = parent_dir.sync_all();
                    return Ok(());
                }
                return Err(err)
                    .with_context(|| format!("linkat O_TMPFILE for {}", target.display()));
            }
            if let Err(err) = fs::rename(&link_tmp_path, target) {
                let _ = fs::remove_file(&link_tmp_path);
                return Err(err).with_context(|| format!("rename {}", target.display()));
            }
            self.committed = true;
            if is_bcachefs {
                let _ = reinherit_attrs(&parent_dir, file_name);
            }
            let _ = parent_dir.sync_all();
            return Ok(());
        }

        // Named staging file fallback (`.sync/staging/<id>.!sync`).
        let src_path = self.fallback_path.as_ref().unwrap();
        match fs::rename(src_path, target) {
            Ok(()) => {
                self.committed = true;
                if is_bcachefs {
                    let _ = reinherit_attrs(&parent_dir, file_name);
                }
                let _ = parent_dir.sync_all();
                Ok(())
            }
            Err(err) if err.raw_os_error() == Some(libc::EXDEV) => {
                copy_fd_to_target(&self.file, target, effective_mode, mtime_seconds)?;
                self.committed = true;
                let _ = fs::remove_file(src_path);
                if is_bcachefs {
                    let _ = reinherit_attrs(&parent_dir, file_name);
                }
                let _ = parent_dir.sync_all();
                Ok(())
            }
            Err(err) => Err(err).with_context(|| {
                format!(
                    "commit staged {} -> {}",
                    src_path.display(),
                    target.display()
                )
            }),
        }
    }
}

impl Drop for StagedFile {
    fn drop(&mut self) {
        if !self.committed {
            if let Some(path) = &self.fallback_path {
                let _ = fs::remove_file(path);
            }
        }
    }
}

/// Remove any leftover `*.!sync` files inside `<root>/.sync/staging/` left by a
/// prior hard crash.
pub fn cleanup_stale_staging(root: &Path) -> usize {
    let staging_dir = root.join(".sync").join("staging");
    let Ok(entries) = fs::read_dir(&staging_dir) else {
        return 0;
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) == Some("!sync")
            && fs::remove_file(&path).is_ok()
        {
            removed += 1;
        }
    }
    removed
}

fn unique_temp_name(file_name: &str) -> String {
    use rand::RngCore;
    let mut bytes = [0_u8; 4];
    rand::thread_rng().fill_bytes(&mut bytes);
    format!(
        ".{file_name}.rustsync-tmp-{}-{}",
        std::process::id(),
        hex::encode(bytes)
    )
}

fn set_fd_mtime(file: &File, mtime_seconds: i64) -> Result<()> {
    let times = [
        libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT,
        },
        libc::timespec {
            tv_sec: mtime_seconds,
            tv_nsec: 0,
        },
    ];
    let rc = unsafe { libc::futimens(file.as_raw_fd(), times.as_ptr()) };
    if rc != 0 {
        return Err(io::Error::last_os_error()).context("futimens on staged file");
    }
    Ok(())
}

fn copy_fd_to_target(src: &File, target: &Path, mode: u32, mtime_seconds: i64) -> Result<()> {
    let parent = target.parent().context("target has no parent")?;
    let name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let tmp = parent.join(unique_temp_name(name));
    let dst = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(mode)
        .open(&tmp)
        .with_context(|| format!("create {}", tmp.display()))?;
    let mut buf = vec![0_u8; 256 * 1024];
    let mut offset = 0_u64;
    loop {
        let n = src.read_at(&mut buf, offset)?;
        if n == 0 {
            break;
        }
        dst.write_all_at(&buf[..n], offset)?;
        offset += n as u64;
    }
    dst.set_permissions(fs::Permissions::from_mode(mode))?;
    set_fd_mtime(&dst, mtime_seconds)?;
    dst.sync_all()?;
    if let Err(err) = fs::rename(&tmp, target) {
        let _ = fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("rename {}", target.display()));
    }
    Ok(())
}

/// Incrementally re-hash only the 32 KiB pieces overlapping `dirty_ranges`
/// (plus any appended tail if `file_size > old_size`).
///
/// Returns `(new_piece_hashes, pieces_rehashed)` where `pieces_rehashed` is the
/// exact number of 32 KiB pieces actually read from disk.
pub fn rehash_dirty_ranges(
    file: &File,
    file_size: u64,
    old_size: u64,
    old_pieces: &[[u8; 20]],
    dirty_ranges: &[(u64, u64)],
) -> Result<(Vec<[u8; 20]>, usize)> {
    let total_pieces = file_size.div_ceil(PIECE_LENGTH) as usize;
    if total_pieces == 0 {
        return Ok((Vec::new(), 0));
    }

    let mut pieces = Vec::with_capacity(total_pieces);
    let reusable = old_pieces.len().min(total_pieces);
    pieces.extend_from_slice(&old_pieces[..reusable]);
    pieces.resize(total_pieces, [0_u8; 20]);

    let mut dirty_piece_flags = vec![false; total_pieces];

    // Any newly extended pieces (and the previous last partial piece if the file
    // grew or shrank across it) must be rehashed.
    if file_size > old_size {
        let first_new = (old_size / PIECE_LENGTH) as usize;
        for flag in dirty_piece_flags
            .iter_mut()
            .skip(first_new.min(total_pieces))
        {
            *flag = true;
        }
    } else if file_size < old_size {
        // The new tail piece may now be shorter than before.
        if let Some(last) = dirty_piece_flags.last_mut() {
            *last = true;
        }
    }

    // Mark any piece missing from old_pieces.
    for flag in dirty_piece_flags.iter_mut().skip(reusable) {
        *flag = true;
    }

    for &(off, len) in dirty_ranges {
        if len == 0 || off >= file_size {
            continue;
        }
        let end = off.saturating_add(len).min(file_size);
        let first_piece = (off / PIECE_LENGTH) as usize;
        let last_piece = ((end - 1) / PIECE_LENGTH) as usize;
        for idx in first_piece..=last_piece.min(total_pieces - 1) {
            dirty_piece_flags[idx] = true;
        }
    }

    let mut buf = vec![0_u8; PIECE_LENGTH as usize];
    let mut rehashed = 0_usize;
    for (idx, is_dirty) in dirty_piece_flags.into_iter().enumerate() {
        if !is_dirty {
            continue;
        }
        let offset = (idx as u64) * PIECE_LENGTH;
        let expected_len = (file_size - offset).min(PIECE_LENGTH) as usize;
        let mut filled = 0;
        while filled < expected_len {
            let n = file
                .read_at(&mut buf[filled..expected_len], offset + filled as u64)
                .with_context(|| format!("pread piece {idx} at offset {offset}"))?;
            if n == 0 {
                bail!("unexpected EOF reading piece {idx} at offset {offset}");
            }
            filled += n;
        }
        pieces[idx] = Sha1::digest(&buf[..expected_len]).into();
        rehashed += 1;
    }

    Ok((pieces, rehashed))
}

/// Re-hash only the dirty pieces for both plaintext and (when `content_key` and
/// matching `old_cipher_pieces` are provided) ciphertext in a single disk pass.
pub fn rehash_dirty_ranges_with_cipher(
    file: &File,
    file_size: u64,
    old_size: u64,
    old_pieces: &[[u8; 20]],
    old_cipher_pieces: Option<&[[u8; 20]]>,
    dirty_ranges: &[(u64, u64)],
    content_key: Option<&[u8; 16]>,
) -> Result<(Vec<[u8; 20]>, Option<Vec<[u8; 20]>>, usize)> {
    let total_pieces = file_size.div_ceil(PIECE_LENGTH) as usize;
    if total_pieces == 0 {
        return Ok((Vec::new(), content_key.map(|_| Vec::new()), 0));
    }

    let mut pieces = Vec::with_capacity(total_pieces);
    let reusable = old_pieces.len().min(total_pieces);
    pieces.extend_from_slice(&old_pieces[..reusable]);
    pieces.resize(total_pieces, [0_u8; 20]);

    let can_reuse_cipher = content_key.is_some()
        && old_cipher_pieces.is_some_and(|c| c.len() == old_pieces.len());
    let mut cipher_pieces = if can_reuse_cipher {
        let old_c = old_cipher_pieces.unwrap();
        let mut c = Vec::with_capacity(total_pieces);
        c.extend_from_slice(&old_c[..reusable]);
        c.resize(total_pieces, [0_u8; 20]);
        Some(c)
    } else {
        None
    };

    let mut dirty_piece_flags = vec![false; total_pieces];
    if file_size > old_size {
        let first_new = (old_size / PIECE_LENGTH) as usize;
        for flag in dirty_piece_flags
            .iter_mut()
            .skip(first_new.min(total_pieces))
        {
            *flag = true;
        }
    } else if file_size < old_size {
        if let Some(last) = dirty_piece_flags.last_mut() {
            *last = true;
        }
    }
    for flag in dirty_piece_flags.iter_mut().skip(reusable) {
        *flag = true;
    }
    for &(off, len) in dirty_ranges {
        if len == 0 || off >= file_size {
            continue;
        }
        let end = off.saturating_add(len).min(file_size);
        let first_piece = (off / PIECE_LENGTH) as usize;
        let last_piece = ((end - 1) / PIECE_LENGTH) as usize;
        for idx in first_piece..=last_piece.min(total_pieces - 1) {
            dirty_piece_flags[idx] = true;
        }
    }

    let mut transformer = if cipher_pieces.is_some() {
        content_key
            .map(crate::encrypted_folder::PieceTransformer::new)
            .transpose()?
    } else {
        None
    };

    let mut buf = vec![0_u8; PIECE_LENGTH as usize];
    let mut rehashed = 0_usize;
    for (idx, is_dirty) in dirty_piece_flags.into_iter().enumerate() {
        if !is_dirty {
            continue;
        }
        let offset = (idx as u64) * PIECE_LENGTH;
        let expected_len = (file_size - offset).min(PIECE_LENGTH) as usize;
        let mut filled = 0;
        while filled < expected_len {
            let n = file
                .read_at(&mut buf[filled..expected_len], offset + filled as u64)
                .with_context(|| format!("pread piece {idx} at offset {offset}"))?;
            if n == 0 {
                bail!("unexpected EOF reading piece {idx} at offset {offset}");
            }
            filled += n;
        }
        let plain_hash: [u8; 20] = Sha1::digest(&buf[..expected_len]).into();
        pieces[idx] = plain_hash;
        if let (Some(tr), Some(c_vec)) = (transformer.as_mut(), cipher_pieces.as_mut()) {
            tr.transform_piece(&plain_hash, offset, &mut buf[..expected_len])?;
            c_vec[idx] = Sha1::digest(&buf[..expected_len]).into();
        }
        rehashed += 1;
    }

    Ok((pieces, cipher_pieces, rehashed))
}

/// Stream-hash all 32 KiB pieces of `file` (and optionally their encrypted
/// wire-piece SHA-1 hashes for Type `D` shares) in a **single** sequential
/// pass using a 1 MiB read buffer and periodic 64 MiB `POSIX_FADV_DONTNEED`
/// page-cache eviction so multi-100 GiB files never exhaust page cache or
/// incur double disk I/O.
pub fn stream_hash_file_pieces_with_cipher(
    file: &File,
    file_size: u64,
    content_key: Option<&[u8; 16]>,
) -> Result<(Vec<[u8; 20]>, Option<Vec<[u8; 20]>>)> {
    stream_hash_file_pieces_with_cipher_progress(file, file_size, content_key, None)
}

/// Streaming single-pass piece hasher with an optional 64 MiB chunk progress
/// callback (`delta_bytes_hashed`) so WebUI progress bars update smoothly even
/// while hashing 100+ GiB single files.
pub fn stream_hash_file_pieces_with_cipher_progress(
    file: &File,
    file_size: u64,
    content_key: Option<&[u8; 16]>,
    mut on_progress: Option<&mut dyn FnMut(u64)>,
) -> Result<(Vec<[u8; 20]>, Option<Vec<[u8; 20]>>)> {
    const STREAM_READ_BYTES: usize = 32 * PIECE_LENGTH as usize; // 1 MiB (32 pieces)
    const STREAM_EVICT_INTERVAL: u64 = 64 * 1024 * 1024; // 64 MiB
    const SEQUENTIAL_HINT_MIN: u64 = 1024 * 1024; // 1 MiB

    let total_pieces = file_size.div_ceil(PIECE_LENGTH) as usize;
    let mut pieces = Vec::with_capacity(total_pieces);
    let mut cipher_pieces = content_key.map(|_| Vec::with_capacity(total_pieces));
    if total_pieces == 0 {
        return Ok((pieces, cipher_pieces));
    }

    if file_size >= SEQUENTIAL_HINT_MIN {
        advise_sequential(file);
    }

    let mut transformer = content_key
        .map(crate::encrypted_folder::PieceTransformer::new)
        .transpose()?;
    let buf_cap = (file_size as usize).min(STREAM_READ_BYTES);
    let mut buf = vec![0_u8; buf_cap];
    let mut offset = 0_u64;
    let mut last_evicted = 0_u64;

    while offset < file_size {
        let want = (file_size - offset).min(buf.len() as u64) as usize;
        let mut filled = 0;
        while filled < want {
            let n = file.read_at(&mut buf[filled..want], offset + filled as u64)?;
            if n == 0 {
                bail!("unexpected EOF while streaming hash at offset {}", offset + filled as u64);
            }
            filled += n;
        }
        let mut chunk_off = 0_usize;
        while chunk_off < want {
            let piece_len = (want - chunk_off).min(PIECE_LENGTH as usize);
            let piece_slice = &mut buf[chunk_off..chunk_off + piece_len];
            let plain_hash: [u8; 20] = Sha1::digest(&*piece_slice).into();
            pieces.push(plain_hash);
            if let (Some(tr), Some(c_vec)) = (transformer.as_mut(), cipher_pieces.as_mut()) {
                tr.transform_piece(&plain_hash, offset + chunk_off as u64, piece_slice)?;
                c_vec.push(Sha1::digest(&*piece_slice).into());
            }
            chunk_off += piece_len;
        }
        offset += want as u64;
        if offset - last_evicted >= STREAM_EVICT_INTERVAL {
            let delta = offset - last_evicted;
            advise_dontneed_range(file, last_evicted, delta);
            last_evicted = offset;
            if let Some(cb) = on_progress.as_deref_mut() {
                cb(delta);
            }
        }
    }
    if last_evicted < file_size {
        let rem = file_size - last_evicted;
        if file_size > SEQUENTIAL_HINT_MIN {
            advise_dontneed_range(file, last_evicted, rem);
        }
        if let Some(cb) = on_progress.as_deref_mut() {
            cb(rem);
        }
    }
    Ok((pieces, cipher_pieces))
}

/// Stream-hash all 32 KiB pieces of `file` using a bounded sequential buffer.
pub fn stream_hash_file_pieces(file: &File, file_size: u64) -> Result<Vec<[u8; 20]>> {
    Ok(stream_hash_file_pieces_with_cipher(file, file_size, None)?.0)
}

/// Attempt incremental bcachefs `BCHFS_IOC_EXTENT_DIFF` re-hashing when cached
/// piece hashes and a valid `since_bversion` exist; otherwise stream-hash all
/// 32 KiB pieces from disk without loading the file into RAM.
pub fn hash_file_incremental(
    file: &File,
    file_size: u64,
    old_size: u64,
    old_pieces: Option<&[[u8; 20]]>,
    since_bversion: Option<(u32, u64)>,
    is_bcachefs: bool,
) -> Result<(Vec<[u8; 20]>, (u32, u64), usize)> {
    let (pieces, _cipher, bv, rehashed) = hash_file_incremental_with_cipher(
        file,
        file_size,
        old_size,
        old_pieces,
        None,
        since_bversion,
        is_bcachefs,
        None,
    )?;
    Ok((pieces, bv, rehashed))
}

/// Single-pass variant of `hash_file_incremental` that simultaneously computes
/// both plaintext piece SHA-1s and encrypted wire-piece SHA-1s when `content_key`
/// is provided, halving disk I/O during initial indexing of Type `D` shares.
#[allow(clippy::too_many_arguments)]
pub fn hash_file_incremental_with_cipher(
    file: &File,
    file_size: u64,
    old_size: u64,
    old_pieces: Option<&[[u8; 20]]>,
    old_cipher_pieces: Option<&[[u8; 20]]>,
    since_bversion: Option<(u32, u64)>,
    is_bcachefs: bool,
    content_key: Option<&[u8; 16]>,
) -> Result<(Vec<[u8; 20]>, Option<Vec<[u8; 20]>>, (u32, u64), usize)> {
    hash_file_incremental_with_cipher_progress(
        file,
        file_size,
        old_size,
        old_pieces,
        old_cipher_pieces,
        since_bversion,
        is_bcachefs,
        content_key,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn hash_file_incremental_with_cipher_progress(
    file: &File,
    file_size: u64,
    old_size: u64,
    old_pieces: Option<&[[u8; 20]]>,
    old_cipher_pieces: Option<&[[u8; 20]]>,
    since_bversion: Option<(u32, u64)>,
    is_bcachefs: bool,
    content_key: Option<&[u8; 16]>,
    mut on_progress: Option<&mut dyn FnMut(u64)>,
) -> Result<(Vec<[u8; 20]>, Option<Vec<[u8; 20]>>, (u32, u64), usize)> {
    if is_bcachefs {
        if let (Some(prev_pieces), Some(since_bv)) = (old_pieces, since_bversion) {
            if since_bv != (0, 0) && !prev_pieces.is_empty() {
                match extent_diff(
                    file,
                    since_bv,
                    0,
                    EXTENT_DIFF_FLAG_SYNC | EXTENT_DIFF_FLAG_COALESCE,
                ) {
                    Ok(diff) => {
                        let dirty: Vec<(u64, u64)> =
                            diff.ranges.iter().map(|r| (r.offset, r.len)).collect();
                        let (pieces, cipher_pieces, rehashed) = rehash_dirty_ranges_with_cipher(
                            file,
                            file_size,
                            old_size,
                            prev_pieces,
                            old_cipher_pieces,
                            &dirty,
                            content_key,
                        )?;
                        if let Some(cb) = on_progress.as_deref_mut() {
                            cb((rehashed as u64) * PIECE_LENGTH);
                        }
                        return Ok((
                            pieces,
                            cipher_pieces,
                            (diff.cur_bversion_hi, diff.cur_bversion_lo),
                            rehashed,
                        ));
                    }
                    Err(err) if is_unsupported_error(&err) => {
                        // Older bcachefs kernel without EXTENT_DIFF; fall back below.
                    }
                    Err(_) => {
                        // Any transient error falls back cleanly to full streaming hash.
                    }
                }
            }
        }
    }

    // Fallback: single-pass full streaming 32 KiB hash (bounded O(1) RAM +
    // periodic 64 MiB page-cache eviction), plus capture current bversion
    // watermark on bcachefs so the *next* edit can use EXTENT_DIFF.
    let (pieces, cipher_pieces) = stream_hash_file_pieces_with_cipher_progress(
        file,
        file_size,
        content_key,
        on_progress,
    )?;
    let count = pieces.len();
    let cur_bv = if is_bcachefs {
        extent_diff(file, (u32::MAX, u64::MAX), 0, EXTENT_DIFF_FLAG_SYNC)
            .map(|d| (d.cur_bversion_hi, d.cur_bversion_lo))
            .unwrap_or((0, 0))
    } else {
        (0, 0)
    };
    Ok((pieces, cipher_pieces, cur_bv, count))
}

/// Attempt zero-copy `FICLONERANGE` reuse of unchanged 32 KiB pieces from an
/// existing local file into `staged` before downloading modified pieces.
///
/// Returns the set of piece indices successfully cloned. On ext4/tmpfs where
/// `FICLONERANGE` returns `EOPNOTSUPP`/`EXDEV`/`EINVAL`, returns an empty set
/// immediately on the first attempt without overhead.
pub fn try_reflink_matching_pieces(
    existing_target: &Path,
    existing_pieces: &[[u8; 20]],
    desired_pieces: &[[u8; 20]],
    desired_size: u64,
    staged: &StagedFile,
) -> Vec<u32> {
    if existing_pieces.is_empty() || desired_pieces.is_empty() || desired_size < PIECE_LENGTH {
        return Vec::new();
    }
    let Ok(src) = File::open(existing_target) else {
        return Vec::new();
    };
    let Ok(src_meta) = src.metadata() else {
        return Vec::new();
    };
    let src_len = src_meta.len();

    // Only clone whole 32 KiB aligned pieces (which are always 4 KiB aligned).
    let full_pieces = (desired_size / PIECE_LENGTH) as usize;
    let common_limit = full_pieces
        .min(existing_pieces.len())
        .min(desired_pieces.len())
        .min((src_len / PIECE_LENGTH) as usize);

    let mut cloned = Vec::new();
    let mut idx = 0_usize;
    while idx < common_limit {
        if existing_pieces[idx] != desired_pieces[idx] {
            idx += 1;
            continue;
        }
        let run_start = idx;
        while idx < common_limit && existing_pieces[idx] == desired_pieces[idx] {
            idx += 1;
        }
        let byte_off = (run_start as u64) * PIECE_LENGTH;
        let byte_len = ((idx - run_start) as u64) * PIECE_LENGTH;
        match clone_file_range(&src, byte_off, staged.file(), byte_off, byte_len) {
            Ok(()) => {
                for p in run_start..idx {
                    cloned.push(p as u32);
                }
            }
            Err(_) => {
                // Filesystem does not support FICLONERANGE (e.g. ext4); abort early.
                return cloned;
            }
        }
    }
    cloned
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};
    use tempfile::tempdir;

    #[test]
    fn ioctl_abi_sizes_offsets_and_opcodes_match_locked_spec() {
        // Exact opcodes from docs/08-bcachefs-sync-ioctl-abi.md on x86_64/aarch64
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            assert_eq!(BCHFS_IOC_SUBVOL_DIFF, 0xc030_bc49);
            assert_eq!(BCHFS_IOC_EXTENT_DIFF, 0xc040_bc4a);
            assert_eq!(BCHFS_IOC_COMMIT_TMPFILE, 0x4018_bc4b);
            assert_eq!(BCHFS_IOC_GET_CHANGE_COOKIE, 0x8008_bc4c);
            assert_eq!(BCHFS_IOC_JOURNAL_CHANGES, 0xc040_bc4d);
            assert_eq!(BCHFS_IOC_REINHERIT_ATTRS, 0x8008_bc40);
            assert_eq!(FICLONERANGE, 0x4020_940d);
        }

        // IoctlJournalChanges (64 bytes, ABI v1.1)
        assert_eq!(size_of::<IoctlJournalChanges>(), 64);
        assert_eq!(offset_of!(IoctlJournalChanges, since_journal_seq), 0);
        assert_eq!(offset_of!(IoctlJournalChanges, cur_journal_seq), 8);
        assert_eq!(offset_of!(IoctlJournalChanges, cursor), 16);
        assert_eq!(offset_of!(IoctlJournalChanges, flags), 24);
        assert_eq!(offset_of!(IoctlJournalChanges, out_flags), 28);
        assert_eq!(offset_of!(IoctlJournalChanges, buf), 32);
        assert_eq!(offset_of!(IoctlJournalChanges, buf_size), 40);
        assert_eq!(offset_of!(IoctlJournalChanges, used), 44);
        assert_eq!(offset_of!(IoctlJournalChanges, nr_entries), 48);
        assert_eq!(offset_of!(IoctlJournalChanges, pad), 52);
        assert_eq!(offset_of!(IoctlJournalChanges, reserved), 56);

        // IoctlSubvolume (32 bytes)
        assert_eq!(size_of::<IoctlSubvolume>(), 32);

        // IoctlSubvolDiff (48 bytes)
        assert_eq!(size_of::<IoctlSubvolDiff>(), 48);
        assert_eq!(offset_of!(IoctlSubvolDiff, since_journal_seq), 0);
        assert_eq!(offset_of!(IoctlSubvolDiff, old_snapshot_subvol), 8);
        assert_eq!(offset_of!(IoctlSubvolDiff, flags), 12);
        assert_eq!(offset_of!(IoctlSubvolDiff, cursor_inum), 16);
        assert_eq!(offset_of!(IoctlSubvolDiff, cur_journal_seq), 24);
        assert_eq!(offset_of!(IoctlSubvolDiff, buf), 32);
        assert_eq!(offset_of!(IoctlSubvolDiff, buf_size), 40);
        assert_eq!(offset_of!(IoctlSubvolDiff, used), 44);

        // IoctlSubvolDiffEntryHead (56 bytes)
        assert_eq!(size_of::<IoctlSubvolDiffEntryHead>(), 56);
        assert_eq!(offset_of!(IoctlSubvolDiffEntryHead, reclen), 0);
        assert_eq!(offset_of!(IoctlSubvolDiffEntryHead, change_mask), 4);
        assert_eq!(offset_of!(IoctlSubvolDiffEntryHead, inum), 8);
        assert_eq!(offset_of!(IoctlSubvolDiffEntryHead, bi_journal_seq), 16);
        assert_eq!(offset_of!(IoctlSubvolDiffEntryHead, bi_version), 24);
        assert_eq!(offset_of!(IoctlSubvolDiffEntryHead, bi_size), 32);
        assert_eq!(offset_of!(IoctlSubvolDiffEntryHead, bi_mtime_ns), 40);
        assert_eq!(offset_of!(IoctlSubvolDiffEntryHead, bi_mode), 48);
        assert_eq!(offset_of!(IoctlSubvolDiffEntryHead, d_type), 52);
        assert_eq!(offset_of!(IoctlSubvolDiffEntryHead, pad), 53);

        // IoctlExtentDiff (64 bytes)
        assert_eq!(size_of::<IoctlExtentDiff>(), 64);
        assert_eq!(offset_of!(IoctlExtentDiff, old_snapshot_subvol), 0);
        assert_eq!(offset_of!(IoctlExtentDiff, flags), 4);
        assert_eq!(offset_of!(IoctlExtentDiff, since_bversion_lo), 8);
        assert_eq!(offset_of!(IoctlExtentDiff, since_bversion_hi), 16);
        assert_eq!(offset_of!(IoctlExtentDiff, cur_bversion_hi), 20);
        assert_eq!(offset_of!(IoctlExtentDiff, cur_bversion_lo), 24);
        assert_eq!(offset_of!(IoctlExtentDiff, start_offset), 32);
        assert_eq!(offset_of!(IoctlExtentDiff, end_offset), 40);
        assert_eq!(offset_of!(IoctlExtentDiff, buf), 48);
        assert_eq!(offset_of!(IoctlExtentDiff, buf_size), 56);
        assert_eq!(offset_of!(IoctlExtentDiff, used), 60);

        // IoctlExtentDiffRange (48 bytes)
        assert_eq!(size_of::<IoctlExtentDiffRange>(), 48);
        assert_eq!(offset_of!(IoctlExtentDiffRange, offset), 0);
        assert_eq!(offset_of!(IoctlExtentDiffRange, len), 8);
        assert_eq!(offset_of!(IoctlExtentDiffRange, bversion_lo), 16);
        assert_eq!(offset_of!(IoctlExtentDiffRange, bversion_hi), 24);
        assert_eq!(offset_of!(IoctlExtentDiffRange, kind), 28);
        assert_eq!(offset_of!(IoctlExtentDiffRange, csum_type), 29);
        assert_eq!(offset_of!(IoctlExtentDiffRange, pad), 30);
        assert_eq!(offset_of!(IoctlExtentDiffRange, csum_lo), 32);
        assert_eq!(offset_of!(IoctlExtentDiffRange, csum_hi), 40);

        // IoctlCommitTmpfile (24 bytes)
        assert_eq!(size_of::<IoctlCommitTmpfile>(), 24);
        assert_eq!(offset_of!(IoctlCommitTmpfile, tmpfd), 0);
        assert_eq!(offset_of!(IoctlCommitTmpfile, flags), 4);
        assert_eq!(offset_of!(IoctlCommitTmpfile, name_ptr), 8);
        assert_eq!(offset_of!(IoctlCommitTmpfile, pad), 16);
    }

    #[test]
    fn parses_packed_subvol_diff_records() {
        let mut raw = Vec::new();
        for (idx, path) in ["alpha/beta.bin", "gamma.txt"].iter().enumerate() {
            let reclen = (56 + path.len() + 1).next_multiple_of(8);
            let head = IoctlSubvolDiffEntryHead {
                reclen: reclen as u32,
                change_mask: SUBVOL_DIFF_CHANGE_MODIFIED,
                inum: 100 + idx as u64,
                bi_journal_seq: 500 + idx as u64,
                bi_version: 7 + idx as u64,
                bi_size: 4096,
                bi_mtime_ns: 1_700_000_000_000_000_000,
                bi_mode: 0o100644,
                d_type: libc::DT_REG,
                pad: [0; 3],
            };
            let head_bytes = unsafe {
                std::slice::from_raw_parts(
                    &head as *const IoctlSubvolDiffEntryHead as *const u8,
                    size_of::<IoctlSubvolDiffEntryHead>(),
                )
            };
            raw.extend_from_slice(head_bytes);
            raw.extend_from_slice(path.as_bytes());
            raw.push(0);
            while raw.len() % 8 != 0 {
                raw.push(0);
            }
        }
        let mut parsed = Vec::new();
        parse_subvol_diff_buffer(&raw, &mut parsed).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].path, "alpha/beta.bin");
        assert_eq!(parsed[0].bi_version, 7);
        assert_eq!(parsed[1].path, "gamma.txt");
        assert_eq!(parsed[1].inum, 101);
    }

    #[test]
    fn incremental_rehash_only_touches_dirty_pieces() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("large.bin");
        let size = 4 * 1024 * 1024_usize; // 4 MiB = 128 pieces of 32 KiB
        let mut data = vec![0x42_u8; size];
        fs::write(&path, &data).unwrap();
        let file = File::open(&path).unwrap();
        let baseline = stream_hash_file_pieces(&file, size as u64).unwrap();
        assert_eq!(baseline.len(), 128);

        // Mutate 16 bytes inside piece #47.
        let edit_offset = 47 * (PIECE_LENGTH as usize) + 123;
        data[edit_offset..edit_offset + 16].fill(0x99);
        fs::write(&path, &data).unwrap();

        let file = File::open(&path).unwrap();
        let (incremental, rehashed) = rehash_dirty_ranges(
            &file,
            size as u64,
            size as u64,
            &baseline,
            &[(edit_offset as u64, 16)],
        )
        .unwrap();
        assert_eq!(rehashed, 1);
        let full = stream_hash_file_pieces(&file, size as u64).unwrap();
        assert_eq!(incremental, full);
    }

    #[test]
    fn single_pass_cipher_streaming_and_dirty_rehash_match_reference() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("multi-mib.bin");
        // 2.5 MiB + 137 bytes (crosses multiple 1 MiB read buffers + partial tail)
        let size = 2 * 1024 * 1024 + 512 * 1024 + 137;
        let mut data: Vec<u8> = (0..size).map(|i| ((i * 31 + 7) & 0xff) as u8).collect();
        fs::write(&path, &data).unwrap();
        let content_key = [0x5a_u8; 16];

        let file = File::open(&path).unwrap();
        let (plain_fused, cipher_fused) =
            stream_hash_file_pieces_with_cipher(&file, size as u64, Some(&content_key)).unwrap();
        let cipher_fused = cipher_fused.unwrap();

        // Compute reference via independent per-piece transform_piece.
        let mut expected_plain: Vec<[u8; 20]> = Vec::new();
        let mut expected_cipher: Vec<[u8; 20]> = Vec::new();
        for (idx, chunk) in data.chunks(PIECE_LENGTH as usize).enumerate() {
            let ph: [u8; 20] = Sha1::digest(chunk).into();
            expected_plain.push(ph);
            let mut enc = chunk.to_vec();
            crate::encrypted_folder::transform_piece(
                &content_key,
                &ph,
                (idx as u64) * PIECE_LENGTH,
                &mut enc,
            )
            .unwrap();
            expected_cipher.push(Sha1::digest(&enc).into());
        }
        assert_eq!(plain_fused, expected_plain);
        assert_eq!(cipher_fused, expected_cipher);

        // Now mutate piece #40 and verify rehash_dirty_ranges_with_cipher matches full single-pass.
        let edit_off = 40 * (PIECE_LENGTH as usize) + 55;
        data[edit_off..edit_off + 24].fill(0xee);
        fs::write(&path, &data).unwrap();
        let file = File::open(&path).unwrap();
        let (inc_plain, inc_cipher, rehashed) = rehash_dirty_ranges_with_cipher(
            &file,
            size as u64,
            size as u64,
            &plain_fused,
            Some(&cipher_fused),
            &[(edit_off as u64, 24)],
            Some(&content_key),
        )
        .unwrap();
        assert_eq!(rehashed, 1);
        let (full_plain, full_cipher) =
            stream_hash_file_pieces_with_cipher(&file, size as u64, Some(&content_key)).unwrap();
        assert_eq!(inc_plain, full_plain);
        assert_eq!(inc_cipher.unwrap(), full_cipher.unwrap());
    }

    #[test]
    fn staged_file_commits_atomically_and_cleans_up_on_drop() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("sub/file.bin");

        // Uncommitted drop leaves no target and no stale !sync file.
        {
            let staged = StagedFile::create(dir.path(), 12).unwrap();
            staged.write_all_at(0, b"partial-data").unwrap();
        }
        assert!(!target.exists());
        assert_eq!(cleanup_stale_staging(dir.path()), 0);

        // Committed file atomically appears with expected content and mode.
        let staged = StagedFile::create(dir.path(), 11).unwrap();
        staged.write_all_at(0, b"hello world").unwrap();
        staged.commit(&target, 0o640, 1_700_000_000, false).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"hello world");
        let stx = statx_path(&target).unwrap();
        assert_eq!(stx.size, 11);
        assert_eq!(stx.permissions(), 0o640);
        assert_eq!(stx.mtime_sec, 1_700_000_000);
    }
}
