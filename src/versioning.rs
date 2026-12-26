//! Syncthing-compatible Staggered file versioning engine.
//!
//! When a remote update overwrites or deletes a local file/directory, the old
//! version is moved atomically (O(1) `rename` on same filesystem, zero-copy on
//! ext4 and bcachefs) into `<archive_dir>/<rel_parent>/<stem>~YYYYMMDD-HHMMSS[.ext]`.
//!
//! When combined with bcachefs `FICLONERANGE`, unchanged 32 KiB pieces are
//! cloned from the existing target into the staged `O_TMPFILE` **before** the
//! original target is renamed into the archive, so the archived historical copy
//! and the newly committed file share underlying extents with zero extra disk
//! usage for unchanged blocks.
//!
//! Cleanup applies Syncthing's 5-tier Staggered retention schedule:
//! - `< 1 hour`: keep 1 version every 30 seconds
//! - `1 hour .. 1 day`: keep 1 version every 1 hour
//! - `1 day .. 30 days`: keep 1 version every 1 day
//! - `30 days .. max_age` (default 365 days): keep 1 version every 1 week
//! - `> max_age`: delete and prune empty archive subdirectories

use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_ARCHIVE_DIR: &str = ".sync/Archive";
pub const DEFAULT_MAX_AGE_SECS: u64 = 365 * 24 * 3600; // 31_536_000
pub const DEFAULT_CLEANUP_INTERVAL_SECS: u64 = 3600;

const HOUR_SECS: u64 = 3600;
const DAY_SECS: u64 = 24 * 3600;
const MONTH_SECS: u64 = 30 * DAY_SECS;
const WEEK_SECS: u64 = 7 * DAY_SECS;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VersioningMode {
    None,
    Staggered,
}

impl VersioningMode {
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "none" | "off" | "disabled" => Ok(Self::None),
            "staggered" => Ok(Self::Staggered),
            other => bail!("unsupported versioning mode '{other}' (expected 'none' or 'staggered')"),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VersioningConfig {
    pub mode: VersioningMode,
    pub archive_dir: PathBuf,
    pub max_age_secs: u64,
    pub cleanup_interval_secs: u64,
}

impl Default for VersioningConfig {
    fn default() -> Self {
        Self {
            mode: VersioningMode::Staggered,
            archive_dir: PathBuf::from(DEFAULT_ARCHIVE_DIR),
            max_age_secs: DEFAULT_MAX_AGE_SECS,
            cleanup_interval_secs: DEFAULT_CLEANUP_INTERVAL_SECS,
        }
    }
}

impl VersioningConfig {
    pub fn disabled() -> Self {
        Self {
            mode: VersioningMode::None,
            ..Self::default()
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.mode == VersioningMode::Staggered
    }

    pub fn archive_root(&self, sync_root: &Path) -> PathBuf {
        if self.archive_dir.is_absolute() {
            self.archive_dir.clone()
        } else {
            sync_root.join(&self.archive_dir)
        }
    }

    /// Relative path inside `sync_root` if `archive_dir` lives inside `sync_root`,
    /// used so scanners and watchers never synchronize the archive directory.
    pub fn relative_archive_prefix(&self, sync_root: &Path) -> Option<String> {
        let abs = self.archive_root(sync_root);
        abs.strip_prefix(sync_root)
            .ok()
            .map(|p| p.to_string_lossy().replace('\\', "/").trim_matches('/').to_owned())
            .filter(|s| !s.is_empty())
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CleanupStats {
    pub scanned_files: usize,
    pub kept_files: usize,
    pub deleted_files: usize,
    pub removed_dirs: usize,
    pub reclaimed_bytes: u64,
}

/// Archive a single file or directory located at `source` (whose sync-relative
/// path is `relative`) into `<archive_root>/<rel_parent>/<stem>~YYYYMMDD-HHMMSS[.ext]`.
///
/// Returns the archived destination path when a single regular file was moved
/// (so callers can roll back on commit error), or `None` when `source` did not
/// exist or was a directory archived recursively.
pub fn archive_path(
    sync_root: &Path,
    config: &VersioningConfig,
    source: &Path,
    relative: &str,
) -> Result<Option<PathBuf>> {
    archive_path_at(sync_root, config, source, relative, current_unix_time())
}

pub fn archive_path_at(
    sync_root: &Path,
    config: &VersioningConfig,
    source: &Path,
    relative: &str,
    timestamp_secs: i64,
) -> Result<Option<PathBuf>> {
    let meta = match fs::symlink_metadata(source) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err).with_context(|| format!("stat {}", source.display())),
    };

    let archive_root = config.archive_root(sync_root);
    let clean_rel = relative.trim_matches('/').replace('\\', "/");
    if clean_rel.is_empty() {
        bail!("cannot archive empty relative path");
    }

    if meta.is_symlink() {
        // Never follow symlinks when archiving; simply unlink them.
        let _ = fs::remove_file(source);
        return Ok(None);
    }

    if meta.is_dir() {
        archive_dir_recursive(&archive_root, source, &clean_rel, timestamp_secs)?;
        return Ok(None);
    }

    if !meta.is_file() {
        let _ = fs::remove_file(source);
        return Ok(None);
    }

    let dest = next_archive_destination(&archive_root, &clean_rel, timestamp_secs)?;
    move_to_archive(source, &dest)?;
    Ok(Some(dest))
}

fn archive_dir_recursive(
    archive_root: &Path,
    dir: &Path,
    rel_prefix: &str,
    timestamp_secs: i64,
) -> Result<()> {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err).with_context(|| format!("read_dir {}", dir.display())),
    };
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        let child_rel = format!("{rel_prefix}/{name_str}");
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            let _ = fs::remove_file(&path);
        } else if ft.is_dir() {
            archive_dir_recursive(archive_root, &path, &child_rel, timestamp_secs)?;
        } else if ft.is_file() {
            let dest = next_archive_destination(archive_root, &child_rel, timestamp_secs)?;
            move_to_archive(&path, &dest)?;
        } else {
            let _ = fs::remove_file(&path);
        }
    }
    let _ = fs::remove_dir_all(dir);
    Ok(())
}

/// Move `source` into `dest` using O(1) `fs::rename`, falling back to
/// copy + unlink only on `EXDEV` (cross-filesystem `--versioning-dir`).
fn move_to_archive(source: &Path, dest: &Path) -> Result<()> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    }
    match fs::rename(source, dest) {
        Ok(()) => Ok(()),
        Err(err) if err.raw_os_error() == Some(libc::EXDEV) => {
            let meta = fs::metadata(source)
                .with_context(|| format!("stat {}", source.display()))?;
            fs::copy(source, dest).with_context(|| {
                format!(
                    "cross-device archive copy {} -> {}",
                    source.display(),
                    dest.display()
                )
            })?;
            let _ = filetime::set_file_mtime(
                dest,
                filetime::FileTime::from_unix_time(meta.mtime(), meta.mtime_nsec() as u32),
            );
            fs::remove_file(source)
                .with_context(|| format!("remove archived source {}", source.display()))?;
            Ok(())
        }
        Err(err) => Err(err).with_context(|| {
            format!("archive rename {} -> {}", source.display(), dest.display())
        }),
    }
}

/// Build the timestamped archive path `<archive_root>/<parent>/<stem>~YYYYMMDD-HHMMSS[.ext]`,
/// appending `-1`, `-2`, ... on same-second collisions.
pub fn next_archive_destination(
    archive_root: &Path,
    relative: &str,
    timestamp_secs: i64,
) -> Result<PathBuf> {
    let rel_path = Path::new(relative);
    let file_name = rel_path
        .file_name()
        .and_then(|n| n.to_str())
        .context("archive relative path has no UTF-8 filename")?;
    let parent_rel = rel_path.parent().unwrap_or_else(|| Path::new(""));
    let target_dir = if parent_rel.as_os_str().is_empty() {
        archive_root.to_path_buf()
    } else {
        archive_root.join(parent_rel)
    };

    let (stem, ext) = split_stem_ext(file_name);
    let stamp = format_timestamp_utc(timestamp_secs);

    let mut candidate = target_dir.join(format!("{stem}~{stamp}{ext}"));
    let mut collision = 1_u32;
    while candidate.exists() {
        candidate = target_dir.join(format!("{stem}~{stamp}-{collision}{ext}"));
        collision += 1;
    }
    Ok(candidate)
}

/// Split filename into `(stem, ext_with_dot)` matching Syncthing / Go `filepath.Ext`:
/// - `"photo.jpg"` -> `("photo", ".jpg")`
/// - `"archive.tar.gz"` -> `("archive.tar", ".gz")`
/// - `"Makefile"` -> `("Makefile", "")`
/// - `".bashrc"` -> `(".bashrc", "")`
/// - `".config.toml"` -> `(".config", ".toml")`
pub fn split_stem_ext(file_name: &str) -> (&str, &str) {
    match file_name.rfind('.') {
        Some(idx) if idx > 0 => (&file_name[..idx], &file_name[idx..]),
        _ => (file_name, ""),
    }
}

/// Parse an archived filename `<stem>~YYYYMMDD-HHMMSS(-N)?<ext>` back into
/// `(original_file_name, timestamp_secs)`.
pub fn parse_archived_name(file_name: &str) -> Option<(String, i64)> {
    let (before_ext, ext) = split_stem_ext(file_name);
    // Find the last '~' inside `before_ext`.
    let tilde = before_ext.rfind('~')?;
    let stem = &before_ext[..tilde];
    if stem.is_empty() {
        return None;
    }
    let suffix = &before_ext[tilde + 1..];
    // Expected: YYYYMMDD-HHMMSS or YYYYMMDD-HHMMSS-<digits>
    if suffix.len() < 15 {
        return None;
    }
    let stamp = &suffix[..15];
    let rest = &suffix[15..];
    if !rest.is_empty() {
        let collision = rest.strip_prefix('-')?;
        if collision.is_empty() || !collision.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
    }
    let ts = parse_timestamp_utc(stamp)?;
    Some((format!("{stem}{ext}"), ts))
}

/// Run Staggered thinning cleanup over `<archive_root>` using the current wall clock.
pub fn cleanup_archive(sync_root: &Path, config: &VersioningConfig) -> Result<CleanupStats> {
    cleanup_archive_at(sync_root, config, current_unix_time())
}

/// Run Staggered thinning cleanup over `<archive_root>` evaluated at `now_secs`.
pub fn cleanup_archive_at(
    sync_root: &Path,
    config: &VersioningConfig,
    now_secs: i64,
) -> Result<CleanupStats> {
    if !config.is_enabled() {
        return Ok(CleanupStats::default());
    }
    let archive_root = config.archive_root(sync_root);
    if !archive_root.is_dir() {
        return Ok(CleanupStats::default());
    }

    #[derive(Debug)]
    struct ArchivedVersion {
        path: PathBuf,
        timestamp: i64,
        size: u64,
    }

    let mut groups: HashMap<String, Vec<ArchivedVersion>> = HashMap::new();
    let mut stats = CleanupStats::default();

    collect_archived_versions(&archive_root, &archive_root, &mut |rel_parent, file_name, path, size| {
        if let Some((orig_name, ts)) = parse_archived_name(file_name) {
            stats.scanned_files += 1;
            let key = if rel_parent.is_empty() {
                orig_name
            } else {
                format!("{rel_parent}/{orig_name}")
            };
            groups.entry(key).or_default().push(ArchivedVersion {
                path,
                timestamp: ts,
                size,
            });
        }
    })?;

    for versions in groups.values_mut() {
        // Sort newest-first so we always prefer keeping the freshest version
        // within each retention window (and tie-break deterministically by path).
        versions.sort_by(|a, b| b.timestamp.cmp(&a.timestamp).then_with(|| b.path.cmp(&a.path)));

        let mut last_kept_per_tier: [Option<i64>; 4] = [None; 4];

        for ver in versions.iter() {
            let age = now_secs.saturating_sub(ver.timestamp).max(0) as u64;
            if config.max_age_secs > 0 && age > config.max_age_secs {
                if fs::remove_file(&ver.path).is_ok() {
                    stats.deleted_files += 1;
                    stats.reclaimed_bytes += ver.size;
                }
                continue;
            }

            let (tier, step): (usize, i64) = if age < HOUR_SECS {
                (0, 30)
            } else if age < DAY_SECS {
                (1, HOUR_SECS as i64)
            } else if age < MONTH_SECS {
                (2, DAY_SECS as i64)
            } else {
                (3, WEEK_SECS as i64)
            };

            let keep = match last_kept_per_tier[tier] {
                None => true,
                Some(prev_kept_ts) => prev_kept_ts.saturating_sub(ver.timestamp) >= step,
            };

            if keep {
                last_kept_per_tier[tier] = Some(ver.timestamp);
                stats.kept_files += 1;
            } else if fs::remove_file(&ver.path).is_ok() {
                stats.deleted_files += 1;
                stats.reclaimed_bytes += ver.size;
            }
        }
    }

    stats.removed_dirs = prune_empty_dirs(&archive_root, &archive_root);
    Ok(stats)
}

fn collect_archived_versions<F>(
    archive_root: &Path,
    current: &Path,
    visitor: &mut F,
) -> Result<()>
where
    F: FnMut(&str, &str, PathBuf, u64),
{
    let Ok(entries) = fs::read_dir(current) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            collect_archived_versions(archive_root, &path, visitor)?;
        } else if ft.is_file() {
            let Some(file_name) = path.file_name().and_then(|n| n.to_str()).map(str::to_owned) else {
                continue;
            };
            let rel_parent = current
                .strip_prefix(archive_root)
                .ok()
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
            visitor(&rel_parent, &file_name, path, size);
        }
    }
    Ok(())
}

fn prune_empty_dirs(archive_root: &Path, current: &Path) -> usize {
    let mut removed = 0;
    let Ok(entries) = fs::read_dir(current) else {
        return 0;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if entry.file_type().is_ok_and(|ft| ft.is_dir() && !ft.is_symlink()) {
            removed += prune_empty_dirs(archive_root, &path);
        }
    }
    if current != archive_root {
        let is_empty = fs::read_dir(current)
            .map(|mut it| it.next().is_none())
            .unwrap_or(false);
        if is_empty && fs::remove_dir(current).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Format a UNIX timestamp (seconds since 1970-01-01T00:00:00Z) as `YYYYMMDD-HHMMSS` (UTC).
pub fn format_timestamp_utc(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(86_400);
    let secs_of_day = unix_secs.rem_euclid(86_400) as u32;
    let (year, month, day) = civil_from_days(days);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    format!("{year:04}{month:02}{day:02}-{hour:02}{minute:02}{second:02}")
}

/// Parse `YYYYMMDD-HHMMSS` (UTC) into a UNIX timestamp.
pub fn parse_timestamp_utc(stamp: &str) -> Option<i64> {
    let bytes = stamp.as_bytes();
    if bytes.len() != 15 || bytes[8] != b'-' {
        return None;
    }
    let year: i64 = stamp[0..4].parse().ok()?;
    let month: u32 = stamp[4..6].parse().ok()?;
    let day: u32 = stamp[6..8].parse().ok()?;
    let hour: u32 = stamp[9..11].parse().ok()?;
    let minute: u32 = stamp[11..13].parse().ok()?;
    let second: u32 = stamp[13..15].parse().ok()?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    Some(days * 86_400 + i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second))
}

/// Howard Hinnant's civil-from-days algorithm (Gregorian calendar, proleptic).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}

/// Inverse of `civil_from_days`.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64; // [0, 399]
    let m_u64 = u64::from(m);
    let d_u64 = u64::from(d);
    let doy = (153 * (if m_u64 > 2 { m_u64 - 3 } else { m_u64 + 9 }) + 2) / 5 + d_u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

fn current_unix_time() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn utc_timestamp_round_trips_across_leap_years() {
        let samples = [
            0_i64,
            951_782_400,   // 2000-02-29 00:00:00
            1_709_251_199, // 2024-02-29 23:59:59
            1_766_707_200, // 2025-12-26 00:00:00
            1_798_243_200, // 2026-12-26 00:00:00
        ];
        for ts in samples {
            let formatted = format_timestamp_utc(ts);
            assert_eq!(parse_timestamp_utc(&formatted), Some(ts), "ts={ts} fmt={formatted}");
        }
    }

    #[test]
    fn split_and_parse_archived_names_handle_extensions_and_collisions() {
        assert_eq!(split_stem_ext("photo.jpg"), ("photo", ".jpg"));
        assert_eq!(split_stem_ext("archive.tar.gz"), ("archive.tar", ".gz"));
        assert_eq!(split_stem_ext("Makefile"), ("Makefile", ""));
        assert_eq!(split_stem_ext(".bashrc"), (".bashrc", ""));

        let ts = parse_timestamp_utc("20261226-123045").unwrap();
        assert_eq!(
            parse_archived_name("photo~20261226-123045.jpg"),
            Some(("photo.jpg".to_owned(), ts))
        );
        assert_eq!(
            parse_archived_name("photo~20261226-123045-2.jpg"),
            Some(("photo.jpg".to_owned(), ts))
        );
        assert_eq!(
            parse_archived_name("Makefile~20261226-123045"),
            Some(("Makefile".to_owned(), ts))
        );
        assert_eq!(
            parse_archived_name(".bashrc~20261226-123045-1"),
            Some((".bashrc".to_owned(), ts))
        );
        assert_eq!(parse_archived_name("unrelated-file.txt"), None);
    }

    #[test]
    fn archive_preserves_hierarchy_and_handles_same_second_collision() {
        let root = tempdir().unwrap();
        let cfg = VersioningConfig::default();
        let ts = parse_timestamp_utc("20261226-080000").unwrap();

        let sub = root.path().join("docs/reports");
        fs::create_dir_all(&sub).unwrap();
        let file = sub.join("q4.pdf");

        fs::write(&file, b"v1").unwrap();
        let dest1 = archive_path_at(root.path(), &cfg, &file, "docs/reports/q4.pdf", ts)
            .unwrap()
            .unwrap();
        assert!(dest1.ends_with(".sync/Archive/docs/reports/q4~20261226-080000.pdf"));
        assert_eq!(fs::read(&dest1).unwrap(), b"v1");
        assert!(!file.exists());

        fs::write(&file, b"v2").unwrap();
        let dest2 = archive_path_at(root.path(), &cfg, &file, "docs/reports/q4.pdf", ts)
            .unwrap()
            .unwrap();
        assert!(dest2.ends_with(".sync/Archive/docs/reports/q4~20261226-080000-1.pdf"));
        assert_eq!(fs::read(&dest2).unwrap(), b"v2");
    }

    #[test]
    fn staggered_five_tier_thinning_and_empty_dir_pruning() {
        let root = tempdir().unwrap();
        let cfg = VersioningConfig::default(); // max_age = 365d
        let now = parse_timestamp_utc("20261226-120000").unwrap();
        let archive_root = cfg.archive_root(root.path());

        let write_ver = |rel: &str, age_secs: i64, body: &[u8]| {
            let dest = next_archive_destination(&archive_root, rel, now - age_secs).unwrap();
            fs::create_dir_all(dest.parent().unwrap()).unwrap();
            fs::write(&dest, body).unwrap();
            dest
        };

        // Tier 0 (< 1h, step 30s): ages 10s, 20s (drop), 45s (keep), 55s (drop), 90s (keep)
        let t0_keep1 = write_ver("a/doc.txt", 10, b"t0-10");
        let t0_drop1 = write_ver("a/doc.txt", 20, b"t0-20");
        let t0_keep2 = write_ver("a/doc.txt", 45, b"t0-45");
        let t0_drop2 = write_ver("a/doc.txt", 55, b"t0-55");
        let t0_keep3 = write_ver("a/doc.txt", 90, b"t0-90");

        // Tier 1 (1h..1d, step 1h): ages 2h (keep), 2h20m (drop), 3h10m (keep), 3h40m (drop), 5h (keep)
        let t1_keep1 = write_ver("a/doc.txt", 2 * 3600, b"t1-2h");
        let t1_drop1 = write_ver("a/doc.txt", 2 * 3600 + 1200, b"t1-2h20m");
        let t1_keep2 = write_ver("a/doc.txt", 3 * 3600 + 600, b"t1-3h10m");
        let t1_drop2 = write_ver("a/doc.txt", 3 * 3600 + 2400, b"t1-3h40m");
        let t1_keep3 = write_ver("a/doc.txt", 5 * 3600, b"t1-5h");

        // Tier 2 (1d..30d, step 1d): ages 2d (keep), 2d+6h (drop), 4d (keep)
        let t2_keep1 = write_ver("a/doc.txt", 2 * 86_400, b"t2-2d");
        let t2_drop1 = write_ver("a/doc.txt", 2 * 86_400 + 6 * 3600, b"t2-2d6h");
        let t2_keep2 = write_ver("a/doc.txt", 4 * 86_400, b"t2-4d");

        // Tier 3 (30d..365d, step 1w): ages 40d (keep), 43d (drop), 50d (keep)
        let t3_keep1 = write_ver("a/doc.txt", 40 * 86_400, b"t3-40d");
        let t3_drop1 = write_ver("a/doc.txt", 43 * 86_400, b"t3-43d");
        let t3_keep2 = write_ver("a/doc.txt", 50 * 86_400, b"t3-50d");

        // Tier 4 (> 365d): expired -> deleted, and its exclusive subdir pruned!
        let t4_drop1 = write_ver("old/only/expired.bin", 366 * 86_400, b"expired");

        let stats = cleanup_archive_at(root.path(), &cfg, now).unwrap();
        assert_eq!(stats.scanned_files, 17);
        assert_eq!(stats.kept_files, 10);
        assert_eq!(stats.deleted_files, 7);
        assert_eq!(stats.removed_dirs, 2); // old/only and old

        for kept in [
            &t0_keep1, &t0_keep2, &t0_keep3, &t1_keep1, &t1_keep2, &t1_keep3, &t2_keep1,
            &t2_keep2, &t3_keep1, &t3_keep2,
        ] {
            assert!(kept.exists(), "expected kept version {}", kept.display());
        }
        for dropped in [
            &t0_drop1, &t0_drop2, &t1_drop1, &t1_drop2, &t2_drop1, &t3_drop1, &t4_drop1,
        ] {
            assert!(!dropped.exists(), "expected pruned version {}", dropped.display());
        }
        assert!(!archive_root.join("old").exists());
        assert!(archive_root.exists());

        // Second pass at the same timestamp is 100% idempotent.
        let stats2 = cleanup_archive_at(root.path(), &cfg, now).unwrap();
        assert_eq!(stats2.deleted_files, 0);
        assert_eq!(stats2.kept_files, 10);
    }
}
