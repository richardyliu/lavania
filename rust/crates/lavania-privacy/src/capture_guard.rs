//! Capture-time privacy guardrails (`CaptureGuard`).
//!
//! Parity with Lavania Wave 3 Python guardrails:
//! - Default-ON private/incognito browsing exclusion across Safari, Chrome,
//!   Chromium, Brave, Arc, Edge, Vivaldi, Firefox, Zen, and Tor Browser.
//! - Default-ON password manager presets (9 built-in macOS/desktop managers).
//! - Default-ON banking & finance domain/subdomain/path presets (15+ domains
//!   plus heuristic title/URL detection, keeping `stripe.com/docs` allowed).
//! - Custom excluded app globs and wildcard domains (e.g., `*.internal.corp`).
//! - Thread-safe [`parking_lot::Mutex`] skip statistics.

use std::fmt;
use std::path::Path;
use std::sync::OnceLock;

use parking_lot::Mutex;
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::types::{GuardDecision, PrivacyError, PrivacyGuardConfig};

/// Built-in preset counts exposed for UI and CLI transparency.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresetCounts {
    pub password_managers: usize,
    pub banking_finance: usize,
    pub private_browsing_patterns: usize,
}

/// Thread-safe skipped-capture counters maintained by [`CaptureGuard`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkipStats {
    pub skipped_private_browsing: u64,
    pub skipped_category: u64,
    pub skipped_custom: u64,
    pub total_skipped: u64,
}

struct PasswordManagerPreset {
    label: &'static str,
    bundle_globs: &'static [&'static str],
    app_globs: &'static [&'static str],
}

const PRIVATE_BROWSER_BUNDLES: &[&str] = &["org.torproject.torbrowser"];
const PRIVATE_BROWSER_APP_NAMES: &[&str] = &["tor browser"];

const PASSWORD_MANAGER_PRESETS: &[PasswordManagerPreset] = &[
    PasswordManagerPreset {
        label: "1Password",
        bundle_globs: &["com.1password.*", "com.agilebits.onepassword*"],
        app_globs: &["1password", "1password *"],
    },
    PasswordManagerPreset {
        label: "Bitwarden",
        bundle_globs: &["com.bitwarden.desktop", "com.bitwarden.*"],
        app_globs: &["bitwarden"],
    },
    PasswordManagerPreset {
        label: "Apple Passwords",
        bundle_globs: &["com.apple.passwords"],
        app_globs: &["passwords"],
    },
    PasswordManagerPreset {
        label: "Keychain Access",
        bundle_globs: &["com.apple.keychainaccess"],
        app_globs: &["keychain access"],
    },
    PasswordManagerPreset {
        label: "KeePassXC",
        bundle_globs: &["org.keepassxc.keepassxc", "org.keepassxc.*"],
        app_globs: &["keepassxc", "keepass"],
    },
    PasswordManagerPreset {
        label: "Dashlane",
        bundle_globs: &["com.dashlane.*"],
        app_globs: &["dashlane"],
    },
    PasswordManagerPreset {
        label: "LastPass",
        bundle_globs: &["com.lastpass.*"],
        app_globs: &["lastpass"],
    },
    PasswordManagerPreset {
        label: "Enpass",
        bundle_globs: &["in.sinew.enpass*", "com.enpass.*"],
        app_globs: &["enpass"],
    },
    PasswordManagerPreset {
        label: "Proton Pass",
        bundle_globs: &["me.proton.pass*", "ch.protonmail.pass*"],
        app_globs: &["proton pass"],
    },
];

/// Built-in banking & finance exclusion list (15 core domains + Stripe dashboard alias).
pub const BANKING_FINANCE_DOMAINS: &[&str] = &[
    "chase.com",
    "bankofamerica.com",
    "wellsfargo.com",
    "citibank.com",
    "americanexpress.com",
    "schwab.com",
    "fidelity.com",
    "vanguard.com",
    "mercury.com",
    "stripe.com/dashboard",
    "paypal.com",
    "venmo.com",
    "coinbase.com",
    "robinhood.com",
    "wise.com",
];

const BANKING_EXTRA_HOSTS: &[&str] = &["dashboard.stripe.com"];

struct CompiledGuardPatterns {
    private_titles: Vec<(&'static str, Regex)>,
    banking_heuristic: Regex,
}

static GUARD_PATTERNS: OnceLock<CompiledGuardPatterns> = OnceLock::new();

fn guard_patterns() -> &'static CompiledGuardPatterns {
    GUARD_PATTERNS.get_or_init(|| CompiledGuardPatterns {
        private_titles: vec![
            (
                "private browsing",
                Regex::new(r"(?i)\bprivate\s+browsing\b").expect("valid regex"),
            ),
            (
                "private window",
                Regex::new(r"(?i)\bprivate\s+window\b").expect("valid regex"),
            ),
            (
                "safari private",
                Regex::new(r"(?i)(?:\u{2014}|\u{2013}|-)\s*private\b").expect("valid regex"),
            ),
            (
                "incognito",
                Regex::new(r"(?i)\bincognito\b").expect("valid regex"),
            ),
            (
                "inprivate",
                Regex::new(r"(?i)\binprivate\b").expect("valid regex"),
            ),
            (
                "little arc incognito",
                Regex::new(r"(?i)little\s+arc\s*(?:\u{2014}|\u{2013}|-)\s*incognito")
                    .expect("valid regex"),
            ),
            (
                "private tab",
                Regex::new(r"(?i)\bprivate\s+tab\b").expect("valid regex"),
            ),
        ],
        banking_heuristic: Regex::new(
            r"(?i)\b(online[- ]?banking|netbanking|wire[- ]?transfer|account[- ]?balance)\b",
        )
        .expect("valid regex"),
    })
}

/// Evaluates incoming window/capture metadata against privacy-by-default rules.
pub struct CaptureGuard {
    pub config: PrivacyGuardConfig,
    stats: Mutex<SkipStats>,
}

impl Default for CaptureGuard {
    fn default() -> Self {
        Self::new(PrivacyGuardConfig::default())
    }
}

impl Clone for CaptureGuard {
    fn clone(&self) -> Self {
        let snapshot = self.stats.lock().clone();
        Self {
            config: self.config.clone(),
            stats: Mutex::new(snapshot),
        }
    }
}

impl fmt::Debug for CaptureGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CaptureGuard")
            .field("config", &self.config)
            .field("stats", &*self.stats.lock())
            .finish()
    }
}

impl CaptureGuard {
    /// Construct a [`CaptureGuard`] from a [`PrivacyGuardConfig`].
    pub fn new(config: PrivacyGuardConfig) -> Self {
        Self {
            config,
            stats: Mutex::new(SkipStats::default()),
        }
    }

    /// Return counts of built-in exclusion presets.
    pub fn preset_counts() -> PresetCounts {
        let patterns = guard_patterns();
        PresetCounts {
            password_managers: PASSWORD_MANAGER_PRESETS.len(),
            banking_finance: BANKING_FINANCE_DOMAINS.len(),
            private_browsing_patterns: patterns.private_titles.len()
                + PRIVATE_BROWSER_BUNDLES.len(),
        }
    }

    /// Return a thread-safe snapshot of skipped-capture statistics.
    pub fn get_skip_stats(&self) -> SkipStats {
        self.stats.lock().clone()
    }

    /// Reset in-memory skip counters to zero.
    pub fn reset_skip_stats(&self) {
        *self.stats.lock() = SkipStats::default();
    }

    /// Persist current skip statistics to a JSON file (atomic `0600` on Unix).
    pub fn save_skip_stats_to(&self, path: &Path) -> Result<(), PrivacyError> {
        let snapshot = self.get_skip_stats();
        let json = serde_json::to_string_pretty(&snapshot)
            .map_err(|e| PrivacyError::InvalidInput(format!("failed to serialize stats: {e}")))?;
        crate::portable_vault::atomic_write_private(path, format!("{json}\n").as_bytes())
    }

    /// Load previously saved skip statistics from `path` into this guard.
    pub fn load_skip_stats_from(&self, path: &Path) -> Result<SkipStats, PrivacyError> {
        let raw = std::fs::read_to_string(path)?;
        let loaded: SkipStats = serde_json::from_str(&raw)
            .map_err(|e| PrivacyError::InvalidInput(format!("invalid stats JSON: {e}")))?;
        *self.stats.lock() = loaded.clone();
        Ok(loaded)
    }

    /// Evaluate whether a window capture is allowed, recording skip counters on block.
    pub fn evaluate(
        &self,
        app_name: &str,
        bundle_id: &str,
        window_title: &str,
        url_domain: &str,
        is_private_window: bool,
    ) -> GuardDecision {
        self.evaluate_with_recording(
            app_name,
            bundle_id,
            window_title,
            url_domain,
            is_private_window,
            true,
        )
    }

    /// Evaluate whether a window capture is allowed, optionally suppressing stat increments.
    pub fn evaluate_with_recording(
        &self,
        app_name: &str,
        bundle_id: &str,
        window_title: &str,
        url_domain: &str,
        is_private_window: bool,
        record_skip: bool,
    ) -> GuardDecision {
        if self.config.exclude_private_browsing {
            if let Some(reason) =
                match_private_browsing(app_name, bundle_id, window_title, is_private_window)
            {
                if record_skip {
                    self.record_private_browsing_skip();
                }
                return GuardDecision {
                    allowed: false,
                    reason,
                    category: Some("private_browsing".to_string()),
                };
            }
        }

        if self.config.exclude_password_managers {
            if let Some(reason) = match_password_manager(app_name, bundle_id) {
                if record_skip {
                    self.record_category_skip();
                }
                return GuardDecision {
                    allowed: false,
                    reason,
                    category: Some("password_manager".to_string()),
                };
            }
        }

        if self.config.exclude_banking_finance {
            if let Some(reason) = match_banking_finance(window_title, url_domain) {
                if record_skip {
                    self.record_category_skip();
                }
                return GuardDecision {
                    allowed: false,
                    reason,
                    category: Some("banking_finance".to_string()),
                };
            }
        }

        if let Some(reason) = self.match_custom_app(app_name, bundle_id) {
            if record_skip {
                self.record_custom_skip();
            }
            return GuardDecision {
                allowed: false,
                reason,
                category: Some("custom_app".to_string()),
            };
        }

        if let Some(reason) = self.match_custom_domain(url_domain) {
            if record_skip {
                self.record_custom_skip();
            }
            return GuardDecision {
                allowed: false,
                reason,
                category: Some("custom_domain".to_string()),
            };
        }

        GuardDecision {
            allowed: true,
            reason: "allowed".to_string(),
            category: None,
        }
    }

    fn record_private_browsing_skip(&self) {
        let mut s = self.stats.lock();
        s.skipped_private_browsing += 1;
        s.total_skipped = s.skipped_private_browsing + s.skipped_category + s.skipped_custom;
    }

    fn record_category_skip(&self) {
        let mut s = self.stats.lock();
        s.skipped_category += 1;
        s.total_skipped = s.skipped_private_browsing + s.skipped_category + s.skipped_custom;
    }

    fn record_custom_skip(&self) {
        let mut s = self.stats.lock();
        s.skipped_custom += 1;
        s.total_skipped = s.skipped_private_browsing + s.skipped_category + s.skipped_custom;
    }

    fn match_custom_app(&self, app_name: &str, bundle_id: &str) -> Option<String> {
        for pattern in &self.config.excluded_apps {
            if matches_app_pattern(app_name, bundle_id, pattern) {
                return Some(format!("Custom excluded app matched ({pattern})"));
            }
        }
        None
    }

    fn match_custom_domain(&self, url_domain: &str) -> Option<String> {
        let (host, path) = parse_url_target(url_domain);
        if host.is_empty() {
            return None;
        }
        for pattern in &self.config.excluded_domains {
            if url_matches_pattern(&host, &path, pattern) {
                return Some(format!("Custom excluded domain matched ({pattern})"));
            }
        }
        None
    }
}

fn match_private_browsing(
    app_name: &str,
    bundle_id: &str,
    window_title: &str,
    is_private_window: bool,
) -> Option<String> {
    if is_private_window {
        return Some("Private browsing window flag detected".to_string());
    }
    let bundle_l = bundle_id.trim().to_ascii_lowercase();
    let app_l = app_name.trim().to_ascii_lowercase();
    if PRIVATE_BROWSER_BUNDLES.iter().any(|&b| b == bundle_l)
        || PRIVATE_BROWSER_APP_NAMES.iter().any(|&a| a == app_l)
    {
        let label = if !bundle_id.trim().is_empty() {
            bundle_id.trim()
        } else {
            app_name.trim()
        };
        return Some(format!("Private browser excluded ({label})"));
    }
    let title = window_title.trim();
    if !title.is_empty() {
        for (label, rx) in &guard_patterns().private_titles {
            if rx.is_match(title) {
                return Some(format!("Private browsing window excluded ({label})"));
            }
        }
    }
    None
}

fn match_password_manager(app_name: &str, bundle_id: &str) -> Option<String> {
    let app_l = app_name.trim().to_ascii_lowercase();
    let bundle_l = bundle_id.trim().to_ascii_lowercase();
    if app_l.is_empty() && bundle_l.is_empty() {
        return None;
    }
    for preset in PASSWORD_MANAGER_PRESETS {
        if !bundle_l.is_empty()
            && preset
                .bundle_globs
                .iter()
                .any(|glob| glob_match(&bundle_l, glob))
        {
            return Some(format!("Password manager excluded ({})", preset.label));
        }
        if !app_l.is_empty() && preset.app_globs.iter().any(|glob| glob_match(&app_l, glob)) {
            return Some(format!("Password manager excluded ({})", preset.label));
        }
    }
    None
}

fn match_banking_finance(window_title: &str, url_domain: &str) -> Option<String> {
    let (host, path) = parse_url_target(url_domain);
    if !host.is_empty() {
        for &pattern in BANKING_FINANCE_DOMAINS {
            if url_matches_pattern(&host, &path, pattern) {
                return Some(format!("Banking/finance domain excluded ({pattern})"));
            }
        }
        for &extra in BANKING_EXTRA_HOSTS {
            if host_matches_pattern(&host, extra) {
                return Some(format!("Banking/finance domain excluded ({extra})"));
            }
        }
    }
    let heuristic = &guard_patterns().banking_heuristic;
    if (!window_title.is_empty() && heuristic.is_match(window_title))
        || (!url_domain.is_empty() && heuristic.is_match(url_domain))
    {
        return Some("Banking/finance activity excluded (heuristic match)".to_string());
    }
    None
}

fn matches_app_pattern(app_name: &str, bundle_id: &str, pattern: &str) -> bool {
    let pat = pattern.trim().to_ascii_lowercase();
    if pat.is_empty() {
        return false;
    }
    let app_l = app_name.trim().to_ascii_lowercase();
    let bundle_l = bundle_id.trim().to_ascii_lowercase();
    if pat.contains('*') || pat.contains('?') {
        (!app_l.is_empty() && glob_match(&app_l, &pat))
            || (!bundle_l.is_empty() && glob_match(&bundle_l, &pat))
    } else {
        (!app_l.is_empty() && app_l == pat) || (!bundle_l.is_empty() && bundle_l == pat)
    }
}

fn parse_url_target(raw: &str) -> (String, String) {
    let mut text = raw.trim().to_ascii_lowercase();
    if text.is_empty() {
        return (String::new(), String::new());
    }
    if let Some((_, rest)) = text.split_once("://") {
        text = rest.to_string();
    }
    if let Some((before_frag, _)) = text.split_once('#') {
        text = before_frag.to_string();
    }
    if let Some((before_query, _)) = text.split_once('?') {
        text = before_query.to_string();
    }

    let (authority, path) = match text.split_once('/') {
        Some((h, p)) => (h, format!("/{}", p.trim_start_matches('/'))),
        None => (text.as_str(), String::new()),
    };

    // Strip optional userinfo (`user@host`).
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, right)| right);

    // Strip optional `:port` (preserving bracketed IPv6 if present).
    let host = if let Some(stripped) = host_port.strip_prefix('[') {
        stripped.split_once(']').map_or(host_port, |(ipv6, _)| ipv6)
    } else {
        host_port.split_once(':').map_or(host_port, |(h, _)| h)
    };

    (host.trim().trim_end_matches('.').to_string(), path)
}

fn normalize_domain_pattern(pattern: &str) -> (String, String) {
    let mut text = pattern.trim().to_ascii_lowercase();
    if text.is_empty() {
        return (String::new(), String::new());
    }
    if let Some((_, rest)) = text.split_once("://") {
        text = rest.to_string();
    }
    if let Some((before_frag, _)) = text.split_once('#') {
        text = before_frag.to_string();
    }
    if let Some((before_query, _)) = text.split_once('?') {
        text = before_query.to_string();
    }

    let (host_part, path_norm) = match text.split_once('/') {
        Some((h, p)) => {
            let trimmed = p.trim_matches('/');
            if trimmed.is_empty() {
                (h, String::new())
            } else {
                (h, format!("/{trimmed}"))
            }
        }
        None => (text.as_str(), String::new()),
    };

    let host_no_port = host_part.split_once(':').map_or(host_part, |(h, _)| h);
    let host_norm = host_no_port.trim().trim_end_matches('.').to_string();
    (host_norm, path_norm)
}

fn host_matches_pattern(host: &str, host_pattern: &str) -> bool {
    if host.is_empty() || host_pattern.is_empty() {
        return false;
    }
    if host_pattern.contains('*') || host_pattern.contains('?') {
        return glob_match(host, host_pattern);
    }
    if host == host_pattern {
        return true;
    }
    host.len() > host_pattern.len()
        && host.ends_with(host_pattern)
        && host.as_bytes()[host.len() - host_pattern.len() - 1] == b'.'
}

fn url_matches_pattern(host: &str, path: &str, pattern: &str) -> bool {
    let (host_pat, path_pat) = normalize_domain_pattern(pattern);
    if host_pat.is_empty() {
        return false;
    }
    if !host_matches_pattern(host, &host_pat) {
        return false;
    }
    if path_pat.is_empty() {
        return true;
    }
    let normalized_path = {
        let trimmed = path.trim_end_matches('/');
        if trimmed.is_empty() {
            "/"
        } else {
            trimmed
        }
    };
    normalized_path == path_pat
        || (normalized_path.len() > path_pat.len()
            && normalized_path.starts_with(&path_pat)
            && normalized_path.as_bytes()[path_pat.len()] == b'/')
}

/// Linear-time wildcard glob matcher supporting `*` and `?`.
pub(crate) fn glob_match(text: &str, pattern: &str) -> bool {
    let t: Vec<char> = text.chars().collect();
    let p: Vec<char> = pattern.chars().collect();
    let (mut ti, mut pi) = (0usize, 0usize);
    let (mut star_idx, mut match_idx) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            ti += 1;
            pi += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}
