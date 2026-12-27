use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const WEBUI_SELECTION_REL_PATH: &str = ".sync/webui-selection.json";

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum WebRuleAction {
    Include,
    Exclude,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub struct WebSelectionRule {
    pub path: String,
    pub action: WebRuleAction,
    #[serde(default)]
    pub is_dir: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub struct WebSelectionConfig {
    #[serde(default = "default_web_selection_version")]
    pub version: u32,
    #[serde(default)]
    pub updated_at: i64,
    #[serde(default)]
    pub rules: Vec<WebSelectionRule>,
}

fn default_web_selection_version() -> u32 {
    1
}

impl Default for WebSelectionConfig {
    fn default() -> Self {
        Self {
            version: 1,
            updated_at: 0,
            rules: Vec::new(),
        }
    }
}

impl WebSelectionConfig {
    pub fn file_path(root: &Path) -> PathBuf {
        root.join(WEBUI_SELECTION_REL_PATH)
    }

    pub fn load(root: &Path) -> Result<Self> {
        let path = Self::file_path(root);
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read(&path).with_context(|| format!("read {}", path.display()))?;
        let mut cfg: Self =
            serde_json::from_slice(&raw).with_context(|| format!("parse {}", path.display()))?;
        cfg.normalize()?;
        Ok(cfg)
    }

    pub fn save_atomic(&self, root: &Path) -> Result<()> {
        let target = Self::file_path(root);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("create {}", parent.display()))?;
        }
        let tmp = target.with_extension(format!("json.tmp-{}", std::process::id()));
        let bytes = serde_json::to_vec_pretty(self)?;
        let mut f = File::create(&tmp).with_context(|| format!("create {}", tmp.display()))?;
        f.write_all(&bytes)
            .with_context(|| format!("write {}", tmp.display()))?;
        f.sync_all()
            .with_context(|| format!("fsync {}", tmp.display()))?;
        drop(f);
        fs::rename(&tmp, &target)
            .with_context(|| format!("rename {} -> {}", tmp.display(), target.display()))?;
        Ok(())
    }

    pub fn normalize(&mut self) -> Result<()> {
        let mut clean = Vec::with_capacity(self.rules.len());
        for mut rule in self.rules.drain(..) {
            rule.path = normalize_path(&rule.path);
            if rule.path.is_empty() {
                continue;
            }
            if rule.path.split('/').any(|part| part == "..") {
                bail!("selection rule cannot contain '..': {}", rule.path);
            }
            clean.push(rule);
        }
        clean.sort_by(|a, b| a.path.cmp(&b.path));
        clean.dedup_by(|a, b| a.path == b.path);
        self.rules = clean;
        Ok(())
    }

    /// Apply one or more UI toggle operations cleanly:
    /// - Removes any existing rule on `path` and (if `is_dir`) any descendant
    ///   rules under `path/`.
    /// - Only stores an explicit rule when the desired `action` differs from
    ///   the inherited state from ancestor rules (root default is `Include`).
    pub fn apply_changes(&mut self, changes: &[WebSelectionRule]) -> Result<()> {
        for change in changes {
            let norm = normalize_path(&change.path);
            if norm.is_empty() {
                continue;
            }
            if norm.split('/').any(|part| part == "..") {
                bail!("selection rule cannot contain '..': {}", change.path);
            }
            // Remove exact match and any strict descendants under `norm/`.
            self.rules
                .retain(|r| r.path != norm && !is_strict_descendant(&r.path, &norm));

            // Determine inherited action from remaining ancestor rules.
            let inherited = most_specific_web_rule(&self.rules, &norm)
                .map(|r| r.action)
                .unwrap_or(WebRuleAction::Include);
            if change.action != inherited {
                self.rules.push(WebSelectionRule {
                    path: norm,
                    action: change.action,
                    is_dir: change.is_dir,
                });
            }
        }
        self.rules.sort_by(|a, b| a.path.cmp(&b.path));
        self.updated_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum SelectionReason {
    Included,
    UiExcluded,
    UiReIncluded,
    Stignore,
    BuiltinIgnored,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub struct SelectionExplanation {
    pub path: String,
    pub allowed: bool,
    pub reason: SelectionReason,
    pub matched_rule: Option<String>,
    pub matched_line: Option<usize>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum CheckTriState {
    Checked,
    Indeterminate,
    Unchecked,
    Ignored,
}

fn is_strict_descendant(candidate: &str, dir: &str) -> bool {
    candidate.len() > dir.len()
        && candidate.starts_with(dir)
        && candidate.as_bytes()[dir.len()] == b'/'
}

fn web_rule_matches(rule: &WebSelectionRule, path: &str) -> bool {
    if path == rule.path {
        return true;
    }
    rule.is_dir && is_strict_descendant(path, &rule.path)
}

fn most_specific_web_rule<'a>(
    rules: &'a [WebSelectionRule],
    path: &str,
) -> Option<&'a WebSelectionRule> {
    rules
        .iter()
        .filter(|rule| web_rule_matches(rule, path))
        .max_by_key(|rule| rule.path.len())
}

/// A single parsed `.stignore` / `.sync/IgnoreList` rule.
///
/// Rules are evaluated in file order with **last-match-wins** semantics so
/// trailing `!` exception rules (such as the 4 `!` exceptions at the end of
/// `/data/Sync/all/.stignore`) override earlier ignore patterns.
#[derive(Clone, Debug, Eq, PartialEq)]
struct IgnoreRule {
    negated: bool,
    case_insensitive: bool,
    basename_only: bool,
    segments: Vec<PatternSegment>,
    raw_line: String,
    line_number: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum PatternSegment {
    DoubleStar,
    Exact(String),
    Glob(String),
}

impl IgnoreRule {
    fn parse(raw_line: &str, line_number: usize) -> Option<Self> {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") {
            return None;
        }

        let mut rest = trimmed;
        let mut negated = false;
        let mut case_insensitive = false;

        // Parse leading modifiers in any order: `!`, `(?i)`, `(?d)`.
        loop {
            if let Some(after) = rest.strip_prefix('!') {
                negated = true;
                rest = after;
            } else if let Some(after) = rest.strip_prefix("(?i)") {
                case_insensitive = true;
                rest = after;
            } else if let Some(after) = rest.strip_prefix("(?d)") {
                // Deleteable modifier (Syncthing); parsed and accepted.
                rest = after;
            } else {
                break;
            }
        }

        let pattern = rest.trim().replace('\\', "/");
        // Strip leading `/` (root-anchored) and trailing `/` (directory marker).
        let anchored = pattern.starts_with('/');
        let pattern = pattern.trim_matches('/');
        if pattern.is_empty() {
            return None;
        }

        let normalized = if case_insensitive {
            pattern.to_ascii_lowercase()
        } else {
            pattern.to_owned()
        };

        let basename_only = !anchored && !normalized.contains('/');
        let mut segments = Vec::new();
        for part in normalized.split('/').filter(|p| !p.is_empty()) {
            let seg = if part == "**" {
                // Collapse consecutive `**` segments.
                if matches!(segments.last(), Some(PatternSegment::DoubleStar)) {
                    continue;
                }
                PatternSegment::DoubleStar
            } else if part.contains('*') || part.contains('?') {
                PatternSegment::Glob(part.to_owned())
            } else {
                PatternSegment::Exact(part.to_owned())
            };
            segments.push(seg);
        }

        if segments.is_empty() {
            return None;
        }

        Some(Self {
            negated,
            case_insensitive,
            basename_only,
            segments,
            raw_line: trimmed.to_owned(),
            line_number,
        })
    }

    /// True if this rule matches `parts` itself OR any ancestor directory of `parts`.
    fn matches_parts(&self, parts: &[&str]) -> bool {
        if self.basename_only {
            let seg = &self.segments[0];
            return parts
                .iter()
                .any(|part| segment_matches(seg, part, self.case_insensitive));
        }
        // Fast-path: if the rule has no `**` segments, compare linearly without
        // allocating a backtracking stack!
        if let Some(PatternSegment::Exact(first)) = self.segments.first() {
            if parts.is_empty()
                || (if self.case_insensitive {
                    !parts[0].eq_ignore_ascii_case(first)
                } else {
                    parts[0] != first
                })
            {
                return false;
            }
        }
        match_segments_or_descendant(&self.segments, parts, self.case_insensitive)
    }

    /// True if this rule could possibly match a strict descendant of `dir_parts`.
    fn may_match_descendant_parts(&self, dir_parts: &[&str]) -> bool {
        if self.basename_only {
            return true;
        }
        if let Some(PatternSegment::Exact(first)) = self.segments.first() {
            if !dir_parts.is_empty()
                && (if self.case_insensitive {
                    !dir_parts[0].eq_ignore_ascii_case(first)
                } else {
                    dir_parts[0] != first
                })
            {
                return false;
            }
        }
        may_match_prefix(&self.segments, dir_parts, self.case_insensitive)
    }
}

fn segment_matches(seg: &PatternSegment, part: &str, case_insensitive: bool) -> bool {
    match seg {
        PatternSegment::DoubleStar => true,
        PatternSegment::Exact(expected) => {
            if case_insensitive {
                part.eq_ignore_ascii_case(expected)
            } else {
                part == expected
            }
        }
        PatternSegment::Glob(pat) => glob_segment_match(pat.as_bytes(), part.as_bytes(), case_insensitive),
    }
}

/// Linear-time single-segment glob matcher supporting `*` and `?` with optional
/// ASCII case-insensitivity (no exponential backtracking).
fn glob_segment_match(pat: &[u8], val: &[u8], ci: bool) -> bool {
    let mut pi = 0usize;
    let mut vi = 0usize;
    let mut star_pi: Option<usize> = None;
    let mut star_vi: usize = 0;

    while vi < val.len() {
        if pi < pat.len() && (pat[pi] == b'?' || byte_eq(pat[pi], val[vi], ci)) {
            pi += 1;
            vi += 1;
        } else if pi < pat.len() && pat[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_vi = vi;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_vi += 1;
            vi = star_vi;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == b'*' {
        pi += 1;
    }
    pi == pat.len()
}

#[inline]
fn byte_eq(p: u8, v: u8, ci: bool) -> bool {
    if ci {
        p == v.to_ascii_lowercase()
    } else {
        p == v
    }
}

/// Match `pattern` segments against `path` segments, succeeding if `pattern`
/// matches the entire path OR matches a directory prefix of `path` (so a rule
/// like `foo/build` or `**/node_modules` matches both the directory and all
/// files inside it).
fn match_segments_or_descendant(
    pattern: &[PatternSegment],
    path: &[&str],
    ci: bool,
) -> bool {
    // Fast-path for patterns with a single leading `**/` (the most common
    // `.stignore` form, e.g. `(?i)**/node_modules` or `(?i)**/target/debug`)
    // and no further `**` segments: zero heap allocations!
    if matches!(pattern.first(), Some(PatternSegment::DoubleStar))
        && !pattern[1..]
            .iter()
            .any(|s| matches!(s, PatternSegment::DoubleStar))
    {
        let tail = &pattern[1..];
        if tail.is_empty() {
            return true;
        }
        if path.len() < tail.len() {
            return false;
        }
        for start in 0..=(path.len() - tail.len()) {
            let mut matched = true;
            for (offset, seg) in tail.iter().enumerate() {
                if !segment_matches(seg, path[start + offset], ci) {
                    matched = false;
                    break;
                }
            }
            if matched {
                return true;
            }
        }
        return false;
    }

    // Fast-path for patterns with NO `**` segments at all: zero heap allocations!
    if !pattern.iter().any(|s| matches!(s, PatternSegment::DoubleStar)) {
        if path.len() < pattern.len() {
            return false;
        }
        return pattern
            .iter()
            .zip(path.iter())
            .all(|(seg, part)| segment_matches(seg, part, ci));
    }

    let mut memo_stack: Vec<(usize, usize)> = Vec::with_capacity(8);
    memo_stack.push((0, 0));
    while let Some((mut pi, mut vi)) = memo_stack.pop() {
        loop {
            if pi == pattern.len() {
                // Matched exact path OR a directory prefix of path!
                return true;
            }
            match &pattern[pi] {
                PatternSegment::DoubleStar => {
                    if pi + 1 == pattern.len() {
                        return true;
                    }
                    // Branch 1: `**` consumes one path component (if available).
                    if vi < path.len() {
                        memo_stack.push((pi, vi + 1));
                    }
                    // Branch 2: `**` matches zero components.
                    pi += 1;
                }
                seg => {
                    if vi < path.len() && segment_matches(seg, path[vi], ci) {
                        pi += 1;
                        vi += 1;
                    } else {
                        break;
                    }
                }
            }
        }
    }
    false
}

/// True if `pattern` can match some path that begins with `dir_parts/...`.
fn may_match_prefix(pattern: &[PatternSegment], dir_parts: &[&str], ci: bool) -> bool {
    let mut stack: Vec<(usize, usize)> = Vec::with_capacity(8);
    stack.push((0, 0));
    while let Some((mut pi, mut di)) = stack.pop() {
        loop {
            if di == dir_parts.len() {
                // Directory is a prefix of (or equals) the pattern -> can match descendants.
                return true;
            }
            if pi == pattern.len() {
                // Pattern already matched an ancestor of `dir_parts` -> covers all descendants.
                return true;
            }
            match &pattern[pi] {
                PatternSegment::DoubleStar => {
                    // `**` can absorb the rest of `dir_parts` and still match deeper descendants.
                    return true;
                }
                seg => {
                    if segment_matches(seg, dir_parts[di], ci) {
                        pi += 1;
                        di += 1;
                    } else {
                        break;
                    }
                }
            }
        }
    }
    false
}

/// Built-in hard excludes that are never synchronized regardless of user rules.
pub fn is_builtin_ignored(path: &str) -> bool {
    let normalized = path.trim_matches('/');
    if normalized.is_empty() {
        return false;
    }
    for part in normalized.split('/') {
        if matches!(
            part,
            ".sync" | ".stversions" | ".stfolder" | ".rustsync-snapshots"
        ) {
            return true;
        }
        if part.starts_with(".stignore") {
            return true;
        }
        if part.starts_with(".syncthing.") && part.ends_with(".tmp") {
            return true;
        }
        if part.contains(".rustsync-tmp-") || part.ends_with(".!sync") {
            return true;
        }
    }
    false
}

/// Rules for selecting paths in a sync tree.
///
/// Supports:
/// - CLI `--include` / `--exclude` globs (`*`, `?`, `**`, basename-only if no `/`);
/// - Syncthing `.stignore` / `.sync/IgnoreList` rule files via
///   [`SyncSelection::with_ignore_file`] / [`SyncSelection::with_ignore_lines`]
///   (`//` comments, `(?i)`, `*`, `?`, `**`, `!` exceptions with last-match-wins);
/// - Built-in hard excludes (`.sync`, `.stversions`, `.stfolder`, `.stignore*`,
///   `.syncthing.*.tmp`, `.rustsync-tmp-*`, `*.!sync`) plus optional custom
///   archive directory prefix.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SyncSelection {
    include: Vec<String>,
    exclude: Vec<String>,
    ignore_rules: Vec<IgnoreRule>,
    extra_excluded_prefixes: Vec<String>,
    web_rules: Vec<WebSelectionRule>,
}

impl SyncSelection {
    pub fn all() -> Self {
        Self::default()
    }

    pub fn new(
        include: impl IntoIterator<Item = impl Into<String>>,
        exclude: impl IntoIterator<Item = impl Into<String>>,
    ) -> Result<Self> {
        let include = normalize_patterns(include.into_iter().map(Into::into).collect())?;
        let exclude = normalize_patterns(exclude.into_iter().map(Into::into).collect())?;
        Ok(Self {
            include,
            exclude,
            ignore_rules: Vec::new(),
            extra_excluded_prefixes: Vec::new(),
            web_rules: Vec::new(),
        })
    }

    pub fn from_csv(include: Option<&str>, exclude: Option<&str>) -> Result<Self> {
        let parse = |value: Option<&str>| -> Result<Vec<String>> {
            Ok(value
                .unwrap_or_default()
                .split(',')
                .map(str::trim)
                .filter(|part| !part.is_empty())
                .map(str::to_owned)
                .collect())
        };
        Self::new(parse(include)?, parse(exclude)?)
    }

    /// Parse rules from a `.stignore` / `.sync/IgnoreList` file on disk.
    pub fn with_ignore_file(mut self, path: &Path) -> Result<Self> {
        self.load_ignore_file(path, 0)?;
        Ok(self)
    }

    fn load_ignore_file(&mut self, path: &Path, depth: usize) -> Result<()> {
        if depth > 8 {
            bail!("ignore file #include recursion limit exceeded at {}", path.display());
        }
        let content = fs::read_to_string(path)
            .with_context(|| format!("read ignore file {}", path.display()))?;
        let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
        for (idx, line) in content.lines().enumerate() {
            let trimmed = line.trim();
            if let Some(inc) = trimmed.strip_prefix("#include ") {
                let inc_path = base_dir.join(inc.trim());
                if inc_path.exists() {
                    self.load_ignore_file(&inc_path, depth + 1)?;
                }
                continue;
            }
            if let Some(rule) = IgnoreRule::parse(line, idx + 1) {
                self.ignore_rules.push(rule);
            }
        }
        Ok(())
    }

    /// Parse `.stignore`-format rules directly from in-memory text.
    pub fn with_ignore_lines(mut self, content: &str) -> Self {
        for (idx, line) in content.lines().enumerate() {
            if let Some(rule) = IgnoreRule::parse(line, idx + 1) {
                self.ignore_rules.push(rule);
            }
        }
        self
    }

    /// Replace all `.stignore` rules with newly parsed lines (used for hot reload).
    pub fn replace_ignore_lines(&mut self, content: &str) {
        self.ignore_rules.clear();
        for (idx, line) in content.lines().enumerate() {
            if let Some(rule) = IgnoreRule::parse(line, idx + 1) {
                self.ignore_rules.push(rule);
            }
        }
    }

    /// Attach WebUI selective-sync rules (persisted in `.sync/webui-selection.json`).
    pub fn with_web_rules(mut self, mut rules: Vec<WebSelectionRule>) -> Self {
        for rule in &mut rules {
            rule.path = normalize_path(&rule.path);
        }
        rules.retain(|r| !r.path.is_empty());
        self.web_rules = rules;
        self
    }

    pub fn set_web_rules(&mut self, mut rules: Vec<WebSelectionRule>) {
        for rule in &mut rules {
            rule.path = normalize_path(&rule.path);
        }
        rules.retain(|r| !r.path.is_empty());
        self.web_rules = rules;
    }

    pub fn web_rules(&self) -> &[WebSelectionRule] {
        &self.web_rules
    }

    /// Add an internal relative directory prefix (e.g. a custom `--versioning-dir`
    /// placed inside the sync root) that must always be excluded.
    pub fn with_excluded_prefix(mut self, prefix: impl Into<String>) -> Self {
        let p = normalize_path(&prefix.into());
        if !p.is_empty() && !self.extra_excluded_prefixes.contains(&p) {
            self.extra_excluded_prefixes.push(p);
        }
        self
    }

    pub fn is_all(&self) -> bool {
        self.include.is_empty()
            && self.exclude.is_empty()
            && self.ignore_rules.is_empty()
            && self.extra_excluded_prefixes.is_empty()
            && self.web_rules.is_empty()
    }

    pub fn ignore_rule_count(&self) -> usize {
        self.ignore_rules.len()
    }

    pub fn includes(&self) -> &[String] {
        &self.include
    }

    pub fn excludes(&self) -> &[String] {
        &self.exclude
    }

    fn matches_extra_prefix(&self, path: &str) -> bool {
        self.extra_excluded_prefixes.iter().any(|prefix| {
            path == prefix
                || (path.len() > prefix.len()
                    && path.starts_with(prefix.as_str())
                    && path.as_bytes()[prefix.len()] == b'/')
        })
    }

    /// Explain exactly why `path` is included or excluded.
    pub fn explain_path(&self, raw_path: &str) -> SelectionExplanation {
        let path = normalize_path(raw_path);
        if path.is_empty() {
            return SelectionExplanation {
                path,
                allowed: true,
                reason: SelectionReason::Included,
                matched_rule: None,
                matched_line: None,
            };
        }
        if is_builtin_ignored(&path) {
            return SelectionExplanation {
                path,
                allowed: false,
                reason: SelectionReason::BuiltinIgnored,
                matched_rule: Some("builtin".to_owned()),
                matched_line: None,
            };
        }
        if self.matches_extra_prefix(&path) {
            return SelectionExplanation {
                path,
                allowed: false,
                reason: SelectionReason::BuiltinIgnored,
                matched_rule: Some("archive-dir".to_owned()),
                matched_line: None,
            };
        }
        if let Some(pat) = self.find_matching_pattern(&self.exclude, &path) {
            return SelectionExplanation {
                path,
                allowed: false,
                reason: SelectionReason::Stignore,
                matched_rule: Some(format!("--exclude {pat}")),
                matched_line: None,
            };
        }
        if !self.ignore_rules.is_empty() {
            let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
            let mut last_rule: Option<&IgnoreRule> = None;
            for rule in &self.ignore_rules {
                if rule.matches_parts(&parts) {
                    last_rule = Some(rule);
                }
            }
            if let Some(rule) = last_rule {
                if !rule.negated {
                    return SelectionExplanation {
                        path,
                        allowed: false,
                        reason: SelectionReason::Stignore,
                        matched_rule: Some(rule.raw_line.clone()),
                        matched_line: Some(rule.line_number),
                    };
                }
            }
        }
        if !self.include.is_empty() && !self.matches_list(&self.include, &path) {
            return SelectionExplanation {
                path,
                allowed: false,
                reason: SelectionReason::Stignore,
                matched_rule: Some("--include mismatch".to_owned()),
                matched_line: None,
            };
        }
        if let Some(rule) = most_specific_web_rule(&self.web_rules, &path) {
            return match rule.action {
                WebRuleAction::Exclude => SelectionExplanation {
                    path,
                    allowed: false,
                    reason: SelectionReason::UiExcluded,
                    matched_rule: Some(format!("exclude:{}", rule.path)),
                    matched_line: None,
                },
                WebRuleAction::Include => SelectionExplanation {
                    path,
                    allowed: true,
                    reason: SelectionReason::UiReIncluded,
                    matched_rule: Some(format!("include:{}", rule.path)),
                    matched_line: None,
                },
            };
        }
        SelectionExplanation {
            path,
            allowed: true,
            reason: SelectionReason::Included,
            matched_rule: None,
            matched_line: None,
        }
    }

    /// Compute the tri-state checkbox status for a file or directory row in WebUI.
    pub fn tri_state(&self, raw_path: &str, is_dir: bool) -> CheckTriState {
        let path = normalize_path(raw_path);
        let exp = self.explain_path(&path);
        match exp.reason {
            SelectionReason::BuiltinIgnored => return CheckTriState::Ignored,
            SelectionReason::Stignore => {
                if is_dir && self.allows_traversal(&path, true) {
                    return CheckTriState::Indeterminate;
                }
                return CheckTriState::Ignored;
            }
            _ => {}
        }
        if !is_dir {
            return if exp.allowed {
                CheckTriState::Checked
            } else {
                CheckTriState::Unchecked
            };
        }
        if exp.allowed {
            let has_child_exclude = self.web_rules.iter().any(|r| {
                r.action == WebRuleAction::Exclude && is_strict_descendant(&r.path, &path)
            });
            if has_child_exclude {
                CheckTriState::Indeterminate
            } else {
                CheckTriState::Checked
            }
        } else {
            let has_child_include = self.web_rules.iter().any(|r| {
                r.action == WebRuleAction::Include && is_strict_descendant(&r.path, &path)
            });
            if has_child_include {
                CheckTriState::Indeterminate
            } else {
                CheckTriState::Unchecked
            }
        }
    }

    pub fn allows_path(&self, path: &str) -> bool {
        let path = normalize_path(path);
        if path.is_empty() || is_builtin_ignored(&path) || self.matches_extra_prefix(&path) {
            return false;
        }
        if self.matches_list(&self.exclude, &path) {
            return false;
        }
        if !self.ignore_rules.is_empty() {
            let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
            let mut ignored = false;
            for rule in &self.ignore_rules {
                if rule.matches_parts(&parts) {
                    ignored = !rule.negated;
                }
            }
            if ignored {
                return false;
            }
        }
        if !self.include.is_empty() && !self.matches_list(&self.include, &path) {
            return false;
        }
        if let Some(rule) = most_specific_web_rule(&self.web_rules, &path) {
            return rule.action == WebRuleAction::Include;
        }
        true
    }

    /// Whether a directory should be traversed.
    ///
    /// A directory is pruned only when it is excluded AND no later `!`
    /// negation rule or WebUI `include` override could match any descendant.
    pub fn allows_traversal(&self, path: &str, is_dir: bool) -> bool {
        let path = normalize_path(path);
        if path.is_empty() {
            return true;
        }
        if is_builtin_ignored(&path) || self.matches_extra_prefix(&path) {
            return false;
        }
        if self.matches_list(&self.exclude, &path) {
            return false;
        }
        if !is_dir {
            return self.allows_path(&path);
        }
        if !self.ignore_rules.is_empty() {
            let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
            let mut last_match: Option<usize> = None;
            for (idx, rule) in self.ignore_rules.iter().enumerate() {
                if rule.matches_parts(&parts) {
                    last_match = Some(idx);
                }
            }
            if let Some(idx) = last_match {
                if !self.ignore_rules[idx].negated {
                    let has_descendant_exception = self.ignore_rules[idx + 1..]
                        .iter()
                        .any(|rule| rule.negated && rule.may_match_descendant_parts(&parts));
                    if !has_descendant_exception {
                        return false;
                    }
                }
            }
        }
        if !self.include.is_empty()
            && !self.matches_list(&self.include, &path)
            && !self
                .include
                .iter()
                .any(|pattern| pattern_may_have_descendant(pattern, &path))
        {
            return false;
        }
        if let Some(rule) = most_specific_web_rule(&self.web_rules, &path) {
            if rule.action == WebRuleAction::Exclude {
                let has_child_include = self.web_rules.iter().any(|r| {
                    r.action == WebRuleAction::Include && is_strict_descendant(&r.path, &path)
                });
                if !has_child_include {
                    return false;
                }
            }
        }
        true
    }

    fn find_matching_pattern<'a>(&self, patterns: &'a [String], path: &str) -> Option<&'a str> {
        patterns.iter().find_map(|pattern| {
            let basename_only = !pattern.contains('/');
            let candidate = if basename_only {
                path.rsplit('/').next().unwrap_or(path)
            } else {
                path
            };
            wildcard_match(pattern, candidate).then_some(pattern.as_str())
        })
    }

    fn matches_list(&self, patterns: &[String], path: &str) -> bool {
        self.find_matching_pattern(patterns, path).is_some()
    }
}

fn normalize_patterns(mut patterns: Vec<String>) -> Result<Vec<String>> {
    patterns.sort();
    patterns.dedup();
    for pattern in &patterns {
        if pattern.starts_with('/') || pattern.split('/').any(|part| part == "..") {
            bail!(
                "selection pattern must be relative and cannot contain a '..' component: {pattern}"
            );
        }
    }
    Ok(patterns)
}

fn normalize_path(path: &str) -> String {
    path.trim_matches('/').replace('\\', "/")
}

fn pattern_may_have_descendant(pattern: &str, directory: &str) -> bool {
    if !pattern.contains('/') {
        return true;
    }
    if pattern == "**" || pattern.starts_with("**/") {
        return true;
    }
    if let Some(prefix) = pattern.split('/').next() {
        if prefix == "**" {
            return true;
        }
        if wildcard_match(prefix, directory.split('/').next().unwrap_or_default()) {
            return true;
        }
    }
    directory.is_empty() || pattern.starts_with(&format!("{directory}/"))
}

fn wildcard_match(pattern: &str, value: &str) -> bool {
    if let Some(prefix) = pattern.strip_suffix("/**") {
        if value == prefix {
            return true;
        }
    }
    fn matches(pattern: &[u8], value: &[u8]) -> bool {
        if pattern.is_empty() {
            return value.is_empty();
        }
        if pattern == b"**" {
            return true;
        }
        if pattern.starts_with(b"**/") {
            return matches(&pattern[3..], value)
                || value
                    .iter()
                    .position(|byte| *byte == b'/')
                    .map(|separator| matches(pattern, &value[separator + 1..]))
                    .unwrap_or(false);
        }
        if value.is_empty() {
            return pattern.iter().all(|byte| *byte == b'*');
        }
        match pattern[0] {
            b'?' if value[0] != b'/' => matches(&pattern[1..], &value[1..]),
            b'*' if pattern.get(1) != Some(&b'*') => {
                (value[0] != b'/' && matches(&pattern[1..], value))
                    || (value[0] != b'/' && matches(pattern, &value[1..]))
            }
            byte if byte == value[0] => matches(&pattern[1..], &value[1..]),
            _ => false,
        }
    }

    matches(pattern.as_bytes(), value.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn includes_excludes_and_descendant_rules() {
        let selection = SyncSelection::new(["docs/**", "*.txt"], ["private/**", "*.tmp"]).unwrap();
        assert!(selection.allows_path("docs/readme.md"));
        assert!(selection.allows_path("notes.txt"));
        assert!(!selection.allows_path("notes.tmp"));
        assert!(!selection.allows_path("private/key.txt"));
        assert!(selection.allows_traversal("docs", true));
        assert!(selection.allows_traversal("src", true));
    }

    #[test]
    fn double_star_matches_slashes() {
        assert!(wildcard_match("a/**/b", "a/x/y/b"));
        assert!(wildcard_match("a/**/b", "a/b"));
        assert!(!wildcard_match("a/*/b", "a/x/y/b"));
    }

    #[test]
    fn builtin_excludes_always_ignored() {
        let sel = SyncSelection::all();
        assert!(!sel.allows_path(".sync/rustsync-state.db"));
        assert!(!sel.allows_path(".stversions/a/b.txt"));
        assert!(!sel.allows_path(".stfolder"));
        assert!(!sel.allows_path(".stignore"));
        assert!(!sel.allows_path(".stignore.bak-20261029"));
        assert!(!sel.allows_path("dir/.syncthing.foo.tmp"));
        assert!(!sel.allows_path("dir/.foo.rustsync-tmp-123"));
        assert!(!sel.allows_path("dir/partial.!sync"));
        assert!(sel.allows_path("dir/normal.txt"));
    }

    #[test]
    fn stignore_negation_and_descendant_traversal() {
        let rules = r#"
// comments and blank lines
(?i)**/node_modules
(?i)**/__pycache__
projects/foo/build

// exceptions (last match wins)
!(?i)projects/2025-08-18-miniapp/**/node_modules
!projects/foo/build/keep
"#;
        let sel = SyncSelection::all().with_ignore_lines(rules);
        // Normal node_modules is ignored and pruned.
        assert!(!sel.allows_path("projects/other/node_modules"));
        assert!(!sel.allows_path("projects/other/NODE_MODULES/pkg/index.js"));
        assert!(!sel.allows_traversal("projects/other/node_modules", true));

        // Exception node_modules and its children are allowed and traversed.
        assert!(sel.allows_path("projects/2025-08-18-miniapp/app/node_modules"));
        assert!(sel.allows_path("projects/2025-08-18-miniapp/app/Node_Modules/pkg/index.js"));
        assert!(sel.allows_traversal("projects/2025-08-18-miniapp/app/node_modules", true));

        // Ignored parent dir with deeper `!` exception must still allow traversal!
        assert!(!sel.allows_path("projects/foo/build"));
        assert!(sel.allows_traversal("projects/foo/build", true));
        assert!(!sel.allows_path("projects/foo/build/junk.o"));
        assert!(sel.allows_path("projects/foo/build/keep/out.bin"));
    }
}
