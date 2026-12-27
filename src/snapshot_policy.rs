//! Mathematical scheduling, heavy-tailed logarithmic TTL sampling, subscriber
//! snapshot selection, and GC retention logic for Snapshot Folder Mode.
//!
//! # Mathematical Model
//!
//! 1. **Triggering (Memoryless Homogeneous Poisson Process)**:
//!    Given mean interval $\Delta > 0$ (`interval_secs`), inter-snapshot wait
//!    times are drawn as:
//!    $$T_{\text{next}} = -\Delta \cdot \ln(U_1), \quad U_1 \sim \text{Uniform}(0, 1)$$
//!    using a cryptographically secure RNG (`OsRng` in production), strictly
//!    excluding $0$ and $1$.
//!
//! 2. **Expiration (Heavy-Tailed Logarithmic Retention)**:
//!    Immediately after creating a snapshot at `created_at`, draw an independent
//!    $U_2 \sim \text{Uniform}(0, 1)$ and set:
//!    $$\text{TTL} = \frac{\Delta}{U_2 \cdot \ln(b)}, \quad b > 1$$
//!    For default $b = e$, $\ln(b) = 1$, so $P(\text{TTL} \ge t \Delta) = 1/t$
//!    for all $t \ge 1$. For general $b > 1$, surviving snapshots form a rate-1
//!    homogeneous Poisson process in $\log_b(\text{age})$, yielding
//!    $\Theta(\log_b(T/\Delta))$ retained snapshots over history span $T$.

use anyhow::{bail, Result};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

pub const DEFAULT_SNAPSHOT_INTERVAL_SECS: f64 = 60.0;
pub const DEFAULT_EXP_FACTOR: f64 = std::f64::consts::E;
pub const DEFAULT_MIN_RETAIN: usize = 1;
pub const DEFAULT_GC_GRACE_SECS: u64 = 300;
/// Safety cap (1,000 Julian years in seconds) to prevent `i64` millisecond
/// timestamp overflow when `U_2` is astronomically small.
pub const MAX_SAFE_TTL_SECS: f64 = 1000.0 * 365.25 * 86_400.0;

/// Configuration for publisher Poisson snapshot triggering, Pareto/logarithmic
/// TTL assignment, and expiration garbage collection.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SnapshotScheduleConfig {
    /// Mean inter-snapshot interval $\Delta > 0$ in seconds (default 60.0).
    pub interval_secs: f64,
    /// Exponential retention base $b > 1.0$ (default $e \approx 2.718281828$).
    pub exp_factor: f64,
    /// Optional hard TTL upper bound in seconds (`None` or `Some(0.0)` = unlimited,
    /// still clamped internally to `MAX_SAFE_TTL_SECS`).
    pub max_ttl_secs: Option<f64>,
    /// Minimum number of newest snapshots always retained regardless of TTL (default 1).
    pub min_retain: usize,
    /// Grace window in seconds protecting snapshots that have active transfer leases.
    pub gc_grace_secs: u64,
    /// Whether to publish an initial snapshot immediately upon startup (default true).
    pub publish_immediately: bool,
}

impl Default for SnapshotScheduleConfig {
    fn default() -> Self {
        Self {
            interval_secs: DEFAULT_SNAPSHOT_INTERVAL_SECS,
            exp_factor: DEFAULT_EXP_FACTOR,
            max_ttl_secs: None,
            min_retain: DEFAULT_MIN_RETAIN,
            gc_grace_secs: DEFAULT_GC_GRACE_SECS,
            publish_immediately: true,
        }
    }
}

impl SnapshotScheduleConfig {
    pub fn validate(&self) -> Result<()> {
        if !self.interval_secs.is_finite() || self.interval_secs <= 0.0 {
            bail!(
                "--snapshot-interval must be a finite number > 0 (got {})",
                self.interval_secs
            );
        }
        if !self.exp_factor.is_finite() || self.exp_factor <= 1.0 {
            bail!(
                "--exp-factor must be a finite number > 1.0 (got {})",
                self.exp_factor
            );
        }
        if let Some(cap) = self.max_ttl_secs {
            if !cap.is_finite() || cap < 0.0 {
                bail!(
                    "--snapshot-max-ttl must be finite and >= 0 (got {})",
                    cap
                );
            }
        }
        Ok(())
    }

    pub fn effective_max_ttl_secs(&self) -> f64 {
        match self.max_ttl_secs {
            Some(v) if v > 0.0 => v.min(MAX_SAFE_TTL_SECS),
            _ => MAX_SAFE_TTL_SECS,
        }
    }
}

/// Parse a duration string into seconds. Supports plain floats (`"60"`, `"2.5"`)
/// as well as unit suffixes (`"500ms"`, `"60s"`, `"1m"`, `"1.5h"`, `"7d"`).
pub fn parse_duration_secs(raw: &str) -> Result<f64> {
    let s = raw.trim();
    if s.is_empty() {
        bail!("duration must not be empty");
    }
    let (num_str, mult) = if let Some(v) = s.strip_suffix("ms") {
        (v, 0.001)
    } else if let Some(v) = s.strip_suffix('s') {
        (v, 1.0)
    } else if let Some(v) = s.strip_suffix('m') {
        (v, 60.0)
    } else if let Some(v) = s.strip_suffix('h') {
        (v, 3600.0)
    } else if let Some(v) = s.strip_suffix('d') {
        (v, 86_400.0)
    } else {
        (s, 1.0)
    };
    let val: f64 = num_str
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid duration '{raw}'"))?;
    let secs = val * mult;
    if !secs.is_finite() || secs < 0.0 {
        bail!("invalid duration '{raw}'");
    }
    Ok(secs)
}

/// Sample a uniform random float strictly in the open interval `(0.0, 1.0)`
/// with full 53-bit IEEE-754 mantissa resolution, never returning `0.0` or `1.0`.
pub fn sample_open_unit_f64<R: RngCore>(rng: &mut R) -> f64 {
    const SCALE: f64 = 1.0 / ((1_u64 << 53) as f64);
    let mantissa = rng.next_u64() >> 11; // uniform in [0, 2^53 - 1]
    ((mantissa as f64) + 0.5) * SCALE
}

/// Sample the next Poisson inter-arrival delay $T_{\text{next}} = -\Delta \ln(U_1)$
/// using the OS cryptographic RNG.
pub fn sample_next_interval_secs_os(cfg: &SnapshotScheduleConfig) -> f64 {
    let mut rng = OsRng;
    sample_next_interval_secs(cfg, &mut rng)
}

/// Sample the next Poisson inter-arrival delay $T_{\text{next}} = -\Delta \ln(U_1)$.
pub fn sample_next_interval_secs<R: RngCore>(cfg: &SnapshotScheduleConfig, rng: &mut R) -> f64 {
    let u1 = sample_open_unit_f64(rng);
    let delay = -cfg.interval_secs * u1.ln();
    delay.max(0.0)
}

/// Sample snapshot TTL $\text{TTL} = \frac{\Delta}{U_2 \cdot \ln(b)}$ using the
/// OS cryptographic RNG.
pub fn sample_ttl_secs_os(cfg: &SnapshotScheduleConfig) -> f64 {
    let mut rng = OsRng;
    sample_ttl_secs(cfg, &mut rng)
}

/// Sample snapshot TTL $\text{TTL} = \frac{\Delta}{U_2 \cdot \ln(b)}$ with
/// overflow protection.
pub fn sample_ttl_secs<R: RngCore>(cfg: &SnapshotScheduleConfig, rng: &mut R) -> f64 {
    let u2 = sample_open_unit_f64(rng);
    let ln_b = cfg.exp_factor.ln();
    let raw = cfg.interval_secs / (u2 * ln_b);
    let cap = cfg.effective_max_ttl_secs();
    raw.clamp(0.001, cap)
}

/// Compute `expires_at_ms` safely from `created_at_ms` and `ttl_secs`.
pub fn compute_expires_at_ms(created_at_ms: i64, ttl_secs: f64) -> i64 {
    let clamped = ttl_secs.clamp(0.001, MAX_SAFE_TTL_SECS);
    let ttl_ms = (clamped * 1000.0).round() as i64;
    created_at_ms.saturating_add(ttl_ms)
}

/// Cold-start TTL anchoring: when the initial cold-start snapshot took longer
/// than 10 seconds to build (e.g., first full hash of multi-TiB tree), anchor
/// its expiration to `publish_ready_ms + ttl_secs` so it does not publish
/// already expired.
pub const COLD_START_ANCHOR_THRESHOLD_MS: i64 = 10_000;

pub fn anchor_cold_start_expiry(
    is_cold_start: bool,
    created_at_ms: i64,
    publish_ready_ms: i64,
    ttl_secs: f64,
) -> i64 {
    if is_cold_start && publish_ready_ms.saturating_sub(created_at_ms) > COLD_START_ANCHOR_THRESHOLD_MS
    {
        compute_expires_at_ms(publish_ready_ms, ttl_secs)
    } else {
        compute_expires_at_ms(created_at_ms, ttl_secs)
    }
}

/// Metadata summary of a published or locally sealed snapshot.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct SnapshotSummary {
    pub snapshot_id: String,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
    pub ttl_secs: f64,
    pub root_hash: String,
    pub piece_size: u32,
    pub file_count: u64,
    pub dir_count: u64,
    pub total_bytes: u64,
    #[serde(default)]
    pub subvol_id: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_snapshot_id: Option<String>,
    #[serde(default)]
    pub stream_digest: String,
}

/// Subscriber target snapshot selection policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum SnapshotPickPolicy {
    /// Default: among unexpired remote snapshots strictly newer than
    /// `local_latest_created_at_ms` (`created_at > local_latest`), pick the one
    /// with the longest `expires_at` (tie-breaking by `created_at DESC`,
    /// `snapshot_id DESC`).
    ///
    /// Guarantees both:
    /// 1. Cold start downloads the snapshot with the longest remaining TTL.
    /// 2. Each subsequent download advances strictly forward in time to the
    ///    longest-lived newer snapshot, yielding a monotonically decreasing TTL
    ///    chain converging directly to the latest snapshot.
    NewerLongestTtl,
    /// Among all unexpired remote snapshots not yet owned locally, pick the one
    /// with the longest `expires_at` regardless of creation order.
    LongestTtlAll,
    /// Among all unexpired remote snapshots not yet owned locally, always pick
    /// the newest (`created_at DESC`).
    NewestFirst,
}

impl Default for SnapshotPickPolicy {
    fn default() -> Self {
        Self::NewerLongestTtl
    }
}

impl SnapshotPickPolicy {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "newer-longest-ttl" | "newer_longest_ttl" => Ok(Self::NewerLongestTtl),
            "longest-ttl-all" | "longest_ttl_all" => Ok(Self::LongestTtlAll),
            "newest-first" | "newest_first" => Ok(Self::NewestFirst),
            other => bail!(
                "invalid --snapshot-pick-policy '{other}': expected newer-longest-ttl, longest-ttl-all, or newest-first"
            ),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::NewerLongestTtl => "newer-longest-ttl",
            Self::LongestTtlAll => "longest-ttl-all",
            Self::NewestFirst => "newest-first",
        }
    }
}

/// Choose the next snapshot for a subscriber to download.
pub fn pick_next_snapshot(
    policy: SnapshotPickPolicy,
    remote_snapshots: &[SnapshotSummary],
    local_owned_ids: &HashSet<String>,
    local_latest_created_at_ms: i64,
    server_now_ms: i64,
    skip_ids: &HashSet<String>,
) -> Option<SnapshotSummary> {
    let candidates = remote_snapshots.iter().filter(|s| {
        s.expires_at_ms > server_now_ms
            && !local_owned_ids.contains(&s.snapshot_id)
            && !skip_ids.contains(&s.snapshot_id)
            && match policy {
                SnapshotPickPolicy::NewerLongestTtl => s.created_at_ms > local_latest_created_at_ms,
                SnapshotPickPolicy::LongestTtlAll | SnapshotPickPolicy::NewestFirst => true,
            }
    });

    let picked = match policy {
        SnapshotPickPolicy::NewerLongestTtl | SnapshotPickPolicy::LongestTtlAll => {
            candidates.max_by(|a, b| {
                (a.expires_at_ms, a.created_at_ms, a.snapshot_id.as_str()).cmp(&(
                    b.expires_at_ms,
                    b.created_at_ms,
                    b.snapshot_id.as_str(),
                ))
            })
        }
        SnapshotPickPolicy::NewestFirst => candidates.max_by(|a, b| {
            (a.created_at_ms, a.expires_at_ms, a.snapshot_id.as_str()).cmp(&(
                b.created_at_ms,
                b.expires_at_ms,
                b.snapshot_id.as_str(),
            ))
        }),
    };
    if let Some(found) = picked {
        return Some(found.clone());
    }

    // Anti-starvation fallback: when no unexpired candidate exists (e.g., cold
    // start or long initial transfer where the newest snapshot is kept alive on
    // the publisher solely by `min_retain`), allow falling back to the single
    // newest retained snapshot strictly newer than `local_latest_created_at_ms`.
    remote_snapshots
        .iter()
        .filter(|s| {
            !local_owned_ids.contains(&s.snapshot_id)
                && !skip_ids.contains(&s.snapshot_id)
                && s.created_at_ms > local_latest_created_at_ms
        })
        .max_by(|a, b| {
            (a.created_at_ms, a.expires_at_ms, a.snapshot_id.as_str()).cmp(&(
                b.created_at_ms,
                b.expires_at_ms,
                b.snapshot_id.as_str(),
            ))
        })
        .cloned()
}

/// Select the optimal common base snapshot from `published ∩ owned_ids`
/// (excluding `target.snapshot_id` itself):
///
/// 1. Prefer the closest predecessor (`created_at_ms <= target.created_at_ms`),
///    maximizing `created_at_ms` (tie-breaking by `snapshot_id DESC`).
/// 2. If no predecessor exists in the intersection (e.g., out-of-order fetch),
///    pick the closest successor minimizing `|created_at_ms - target.created_at_ms|`
///    (tie-breaking by `created_at_ms ASC`, `snapshot_id ASC`), since
///    `BCHFS_IOC_SUBVOL_DIFF` symmetrically diffs any pair of snapshots.
pub fn select_common_base_snapshot<'a>(
    published: &'a [SnapshotSummary],
    owned_ids: &HashSet<String>,
    target: &SnapshotSummary,
) -> Option<&'a SnapshotSummary> {
    let common: Vec<&SnapshotSummary> = published
        .iter()
        .filter(|s| s.snapshot_id != target.snapshot_id && owned_ids.contains(&s.snapshot_id))
        .collect();
    if common.is_empty() {
        return None;
    }

    if let Some(best_pred) = common
        .iter()
        .copied()
        .filter(|s| s.created_at_ms <= target.created_at_ms)
        .max_by(|a, b| {
            (a.created_at_ms, a.snapshot_id.as_str()).cmp(&(b.created_at_ms, b.snapshot_id.as_str()))
        })
    {
        return Some(best_pred);
    }

    common.into_iter().min_by(|a, b| {
        let da = a.created_at_ms.abs_diff(target.created_at_ms);
        let db = b.created_at_ms.abs_diff(target.created_at_ms);
        (da, a.created_at_ms, a.snapshot_id.as_str()).cmp(&(
            db,
            b.created_at_ms,
            b.snapshot_id.as_str(),
        ))
    })
}

/// Select expired snapshot IDs eligible for garbage collection.
///
/// Safety guarantees:
/// - Always protects the newest `min_retain` snapshots (sorted by
///   `(created_at_ms DESC, snapshot_id DESC)`).
/// - Always protects any ID in `protected_ids` (e.g. subscriber's `local_latest`).
/// - Extends lifetime by `grace_ms` for any snapshot present in `active_leases`.
pub fn select_expired_for_gc(
    snapshots: &[SnapshotSummary],
    now_ms: i64,
    min_retain: usize,
    protected_ids: &HashSet<String>,
    active_leases: &HashSet<String>,
    grace_ms: i64,
) -> Vec<String> {
    if snapshots.len() <= min_retain {
        return Vec::new();
    }

    let mut ordered: Vec<&SnapshotSummary> = snapshots.iter().collect();
    ordered.sort_by(|a, b| {
        (b.created_at_ms, b.snapshot_id.as_str()).cmp(&(a.created_at_ms, a.snapshot_id.as_str()))
    });

    let retained: HashSet<&str> = ordered
        .iter()
        .take(min_retain)
        .map(|s| s.snapshot_id.as_str())
        .collect();

    let mut expired = Vec::new();
    for snap in ordered.into_iter().skip(min_retain) {
        if retained.contains(snap.snapshot_id.as_str())
            || protected_ids.contains(&snap.snapshot_id)
        {
            continue;
        }
        let effective_expiry = if active_leases.contains(&snap.snapshot_id) {
            snap.expires_at_ms.saturating_add(grace_ms.max(0))
        } else {
            snap.expires_at_ms
        };
        if now_ms >= effective_expiry {
            expired.push(snap.snapshot_id.clone());
        }
    }
    expired
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    #[test]
    fn open_unit_sampler_never_hits_zero_or_one() {
        let mut rng = StdRng::seed_from_u64(0x1234_5678_9abc_def0);
        for _ in 0..100_000 {
            let u = sample_open_unit_f64(&mut rng);
            assert!(u > 0.0 && u < 1.0, "out of (0,1): {u}");
        }
    }

    #[test]
    fn poisson_interarrival_mean_variance_and_memorylessness() {
        let cfg = SnapshotScheduleConfig {
            interval_secs: 60.0,
            ..Default::default()
        };
        let mut rng = StdRng::seed_from_u64(42);
        let n = 100_000;
        let samples: Vec<f64> = (0..n)
            .map(|_| sample_next_interval_secs(&cfg, &mut rng))
            .collect();

        let mean = samples.iter().sum::<f64>() / (n as f64);
        let var = samples
            .iter()
            .map(|x| (x - mean).powi(2))
            .sum::<f64>()
            / (n as f64);
        // For Exp(1/60): E[T] = 60, Var[T] = 3600.
        assert!((mean - 60.0).abs() < 1.0, "mean={mean}");
        assert!((var - 3600.0).abs() < 150.0, "var={var}");

        // Memorylessness: E[T - s | T > s] == 60 for s = 30 and s = 120.
        for s in [30.0, 120.0] {
            let tail: Vec<f64> = samples.iter().copied().filter(|&x| x > s).map(|x| x - s).collect();
            let cond_mean = tail.iter().sum::<f64>() / (tail.len() as f64);
            assert!(
                (cond_mean - 60.0).abs() < 2.5,
                "memoryless residual mean at s={s} was {cond_mean}"
            );
        }
    }

    #[test]
    fn heavy_tail_ttl_survival_for_b_equals_e() {
        // Default b = e => ln(b) = 1 => P(TTL >= t * Delta) = 1 / t for all t >= 1.
        let cfg = SnapshotScheduleConfig {
            interval_secs: 60.0,
            exp_factor: std::f64::consts::E,
            max_ttl_secs: None,
            ..Default::default()
        };
        let mut rng = StdRng::seed_from_u64(2026);
        let n = 200_000;
        let ttls: Vec<f64> = (0..n).map(|_| sample_ttl_secs(&cfg, &mut rng)).collect();

        for &t in &[1.0_f64, 2.0, 5.0, 10.0, 50.0, 100.0] {
            let threshold = t * cfg.interval_secs;
            let emp = ttls.iter().filter(|&&x| x >= threshold).count() as f64 / (n as f64);
            let expected = 1.0 / t;
            let tol = (expected * 0.08).max(0.002);
            assert!(
                (emp - expected).abs() < tol,
                "t={t}: empirical={emp:.5}, expected={expected:.5}"
            );
        }
    }

    #[test]
    fn logarithmic_steady_state_snapshot_count_for_various_bases() {
        // Simulate T = 100,000 * Delta with Poisson arrivals and TTL = Delta / (U * ln(b)).
        // Expected surviving snapshots at horizon T is:
        //   E[N(T)] = integral_0^T P(TTL >= a) da / Delta
        //           = 1/ln(b) + (1/ln(b)) * ln(T * ln(b) / Delta)
        //           = (1 + ln(T / Delta) + ln(ln(b))) / ln(b)
        //           = log_b(T / Delta) + O(1).
        for (seed, b) in [(101, 2.0_f64), (202, std::f64::consts::E), (303, 10.0)] {
            let cfg = SnapshotScheduleConfig {
                interval_secs: 1.0,
                exp_factor: b,
                max_ttl_secs: None,
                ..Default::default()
            };
            let mut rng = StdRng::seed_from_u64(seed);
            let horizon = 20_000.0_f64;
            let trials = 40;
            let mut total_alive = 0_usize;
            for _ in 0..trials {
                let mut t = 0.0_f64;
                let mut alive = 0_usize;
                while t < horizon {
                    let ttl = sample_ttl_secs(&cfg, &mut rng);
                    if t + ttl > horizon {
                        alive += 1;
                    }
                    t += sample_next_interval_secs(&cfg, &mut rng);
                }
                total_alive += alive;
            }
            let emp_mean = (total_alive as f64) / (trials as f64);
            let ln_b = b.ln();
            let theoretical = (1.0 + (horizon * ln_b).ln()) / ln_b;
            assert!(
                (emp_mean - theoretical).abs() < 2.0,
                "b={b}: empirical={emp_mean:.2}, theoretical={theoretical:.2}"
            );
        }
    }

    fn mk_snap(id: &str, created: i64, expires: i64) -> SnapshotSummary {
        SnapshotSummary {
            snapshot_id: id.to_owned(),
            created_at_ms: created,
            expires_at_ms: expires,
            ttl_secs: ((expires - created) as f64) / 1000.0,
            root_hash: format!("hash-{id}"),
            piece_size: 262_144,
            file_count: 1,
            dir_count: 0,
            total_bytes: 100,
            subvol_id: 0,
            base_snapshot_id: None,
            stream_digest: String::new(),
        }
    }

    #[test]
    fn picker_newer_longest_ttl_all_scenarios() {
        let now = 10_000;
        let snaps = vec![
            mk_snap("s1", 1000, 90_000),  // oldest, longest TTL
            mk_snap("s2", 2000, 30_000),  // dominated older
            mk_snap("s3", 3000, 60_000),  // newer than s1, longest among >s1
            mk_snap("s4", 4000, 20_000),  // dominated
            mk_snap("s5", 5000, 45_000),  // newer than s3, longest among >s3
            mk_snap("s6", 6000, 15_000),  // newest, shortest TTL
            mk_snap("sexp", 5500, 9_000), // already expired older than s6
        ];
        let mut owned = HashSet::new();
        let mut skip = HashSet::new();
        let mut local_latest = 0_i64;

        // 1. Cold start: picks global longest-TTL unexpired snapshot (s1).
        let p1 = pick_next_snapshot(
            SnapshotPickPolicy::NewerLongestTtl,
            &snaps,
            &owned,
            local_latest,
            now,
            &skip,
        )
        .unwrap();
        assert_eq!(p1.snapshot_id, "s1");
        owned.insert(p1.snapshot_id);
        local_latest = p1.created_at_ms;

        // 2. Next: strictly newer than s1 with longest TTL => s3 (skips dominated s2!).
        let p2 = pick_next_snapshot(
            SnapshotPickPolicy::NewerLongestTtl,
            &snaps,
            &owned,
            local_latest,
            now,
            &skip,
        )
        .unwrap();
        assert_eq!(p2.snapshot_id, "s3");
        owned.insert(p2.snapshot_id);
        local_latest = p2.created_at_ms;

        // 3. Simulate mid-transfer expiration of s5 => skip s5, picks s4 (expires 20_000 > s6's 15_000), then s6!
        skip.insert("s5".to_owned());
        let p3 = pick_next_snapshot(
            SnapshotPickPolicy::NewerLongestTtl,
            &snaps,
            &owned,
            local_latest,
            now,
            &skip,
        )
        .unwrap();
        assert_eq!(p3.snapshot_id, "s4");
        owned.insert(p3.snapshot_id);
        local_latest = p3.created_at_ms;

        let p3b = pick_next_snapshot(
            SnapshotPickPolicy::NewerLongestTtl,
            &snaps,
            &owned,
            local_latest,
            now,
            &skip,
        )
        .unwrap();
        assert_eq!(p3b.snapshot_id, "s6");
        owned.insert(p3b.snapshot_id);
        local_latest = p3b.created_at_ms;

        // 4. Caught up: no unexpired snapshots newer than s6 (sexp is expired & older than s6).
        let p4 = pick_next_snapshot(
            SnapshotPickPolicy::NewerLongestTtl,
            &snaps,
            &owned,
            local_latest,
            now,
            &skip,
        );
        assert!(p4.is_none());
    }

    #[test]
    fn picker_anti_starvation_fallback_and_cold_start_ttl_anchoring() {
        let now = 100_000;
        // All remote snapshots are nominally expired (e.g. kept alive by min_retain=1).
        let snaps = vec![
            mk_snap("old-exp", 10_000, 50_000),
            mk_snap("newest-retained", 20_000, 60_000),
        ];
        let mut owned = HashSet::new();
        let skip = HashSet::new();

        // Cold start (local_latest=0): must NOT starve, picks newest retained snapshot.
        let picked = pick_next_snapshot(
            SnapshotPickPolicy::NewerLongestTtl,
            &snaps,
            &owned,
            0,
            now,
            &skip,
        )
        .unwrap();
        assert_eq!(picked.snapshot_id, "newest-retained");

        // Once owned, does not re-pick older expired snapshots.
        owned.insert(picked.snapshot_id);
        let none_left = pick_next_snapshot(
            SnapshotPickPolicy::NewerLongestTtl,
            &snaps,
            &owned,
            picked.created_at_ms,
            now,
            &skip,
        );
        assert!(none_left.is_none());

        // Cold-start TTL anchoring: build <= 10s keeps created_at; build > 10s anchors to publish_ready.
        assert_eq!(
            anchor_cold_start_expiry(true, 1_000, 5_000, 60.0),
            61_000
        );
        assert_eq!(
            anchor_cold_start_expiry(true, 1_000, 500_000, 60.0),
            560_000
        );
        assert_eq!(
            anchor_cold_start_expiry(false, 1_000, 500_000, 60.0),
            61_000
        );
    }

    #[test]
    fn picker_tie_breaking_and_alternative_policies() {
        let now = 5_000;
        let snaps = vec![
            mk_snap("a", 1000, 50_000),
            mk_snap("b", 2000, 50_000), // same expires_at, newer created_at => wins
            mk_snap("c", 2000, 50_000), // same expires_at & created_at, higher id => wins
        ];
        let owned = HashSet::new();
        let skip = HashSet::new();
        let picked = pick_next_snapshot(
            SnapshotPickPolicy::NewerLongestTtl,
            &snaps,
            &owned,
            0,
            now,
            &skip,
        )
        .unwrap();
        assert_eq!(picked.snapshot_id, "c");

        // LongestTtlAll still picks older unowned snapshots even if local_latest > created_at.
        let mut owned2 = HashSet::new();
        owned2.insert("c".to_owned());
        let picked_all = pick_next_snapshot(
            SnapshotPickPolicy::LongestTtlAll,
            &snaps,
            &owned2,
            2000,
            now,
            &skip,
        )
        .unwrap();
        assert_eq!(picked_all.snapshot_id, "b");

        // NewestFirst prefers highest created_at even if shorter TTL.
        let snaps_nf = vec![
            mk_snap("old-long", 1000, 999_000),
            mk_snap("new-short", 9000, 10_000),
        ];
        let picked_nf = pick_next_snapshot(
            SnapshotPickPolicy::NewestFirst,
            &snaps_nf,
            &HashSet::new(),
            0,
            now,
            &skip,
        )
        .unwrap();
        assert_eq!(picked_nf.snapshot_id, "new-short");
    }

    #[test]
    fn gc_protects_min_retain_local_latest_and_active_leases() {
        let snaps = vec![
            mk_snap("s1", 1000, 2000), // expired
            mk_snap("s2", 2000, 3000), // expired but leased
            mk_snap("s3", 3000, 4000), // expired but protected latest
        ];
        let mut protected = HashSet::new();
        protected.insert("s3".to_owned());
        let mut leases = HashSet::new();
        leases.insert("s2".to_owned());

        // At now=5000 with grace=3000: s1 expired, s2 within grace (3000+3000=6000), s3 protected & min_retain=1.
        let exp1 = select_expired_for_gc(&snaps, 5000, 1, &protected, &leases, 3000);
        assert_eq!(exp1, vec!["s1"]);

        // At now=6500: s2 exceeds grace => expired; s3 still protected!
        let exp2 = select_expired_for_gc(&snaps, 6500, 1, &protected, &leases, 3000);
        assert_eq!(exp2, vec!["s2", "s1"]);

        // Even with min_retain=0, protected local_latest is NEVER deleted!
        let exp3 = select_expired_for_gc(&snaps, 99_999, 0, &protected, &HashSet::new(), 0);
        assert!(!exp3.contains(&"s3".to_owned()));
        assert_eq!(exp3.len(), 2);
    }

    #[test]
    fn common_base_selection_prefers_closest_predecessor_and_falls_back_to_older_or_successor() {
        let s1 = mk_snap("s1", 1_000, 999_000);
        let s2 = mk_snap("s2", 2_000, 50_000);
        let s4 = mk_snap("s4", 4_000, 100_000);
        let s5 = mk_snap("s5", 5_000, 999_000);

        // Publisher has {s1, s2, s4, s5}; subscriber owns {s1, s2}. Target s4 -> picks closest pred s2.
        let published = vec![s1.clone(), s2.clone(), s4.clone(), s5.clone()];
        let owned: HashSet<String> = ["s1", "s2"].into_iter().map(str::to_owned).collect();
        assert_eq!(
            select_common_base_snapshot(&published, &owned, &s4)
                .unwrap()
                .snapshot_id,
            "s2"
        );

        // Suppose subscriber's local_latest s3 expired & was GC'd on publisher, while older long-TTL s1 remains on both.
        let published_after_gc = vec![s1.clone(), s4.clone()];
        let owned_with_expired_latest: HashSet<String> =
            ["s1", "s3"].into_iter().map(str::to_owned).collect();
        assert_eq!(
            select_common_base_snapshot(&published_after_gc, &owned_with_expired_latest, &s4)
                .unwrap()
                .snapshot_id,
            "s1"
        );

        // Out-of-order fetch: subscriber only owns s5 (t=5000) and s6 (t=9000), fetches s4 (t=4000) -> picks closest successor s5.
        let s6 = mk_snap("s6", 9_000, 999_000);
        let pub_succ = vec![s4.clone(), s5.clone(), s6.clone()];
        let owned_succ: HashSet<String> = ["s5", "s6"].into_iter().map(str::to_owned).collect();
        assert_eq!(
            select_common_base_snapshot(&pub_succ, &owned_succ, &s4)
                .unwrap()
                .snapshot_id,
            "s5"
        );

        // Disjoint sets -> None (cold full-streaming).
        let owned_disjoint: HashSet<String> = ["sx"].into_iter().map(str::to_owned).collect();
        assert!(select_common_base_snapshot(&published, &owned_disjoint, &s4).is_none());
    }

    #[test]
    fn duration_parser_handles_units() {
        assert!((parse_duration_secs("60").unwrap() - 60.0).abs() < 1e-9);
        assert!((parse_duration_secs("2.5s").unwrap() - 2.5).abs() < 1e-9);
        assert!((parse_duration_secs("1m").unwrap() - 60.0).abs() < 1e-9);
        assert!((parse_duration_secs("1.5h").unwrap() - 5400.0).abs() < 1e-9);
        assert!((parse_duration_secs("7d").unwrap() - 604_800.0).abs() < 1e-9);
        assert!((parse_duration_secs("250ms").unwrap() - 0.25).abs() < 1e-9);
        assert!(parse_duration_secs("-5s").is_err());
    }
}
