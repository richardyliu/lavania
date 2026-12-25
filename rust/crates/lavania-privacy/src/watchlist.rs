//! Deterministic Enterprise Controlled Watchlist (`MNPI`, `MATTER`, `ITAR`, codenames).
//!
//! Uses `aho_corasick::AhoCorasick` (`MatchKind::LeftmostLongest`) for linear-time
//! multi-pattern scanning over thousands of regulated terms before L1 local LFM
//! extraction. Supports whole-word boundary matching, case sensitivity control,
//! and per-term `Pseudonymize` vs. `IrreversibleRedact` actions.

use std::collections::HashSet;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use serde::{Deserialize, Serialize};

use crate::types::{PiiSpan, PrivacyError};

/// Action executed when a controlled watchlist term matches outbound text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum WatchlistAction {
    /// Route the matched span to L2 reversible pseudonymization (`[CATEGORY_N]`).
    #[default]
    Pseudonymize,
    /// Irreversibly redact the matched term as `[SECRET_REDACTED]` (never enters L2 vault).
    IrreversibleRedact,
}

/// Single enterprise controlled watchlist rule (e.g., MNPI deal codename, restricted ticker,
/// law-firm matter number, or ITAR/USML technical identifier).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchlistEntry {
    /// Exact phrase or identifier to match.
    pub term: String,
    /// Entity category label (e.g. `MNPI`, `MATTER`, `ITAR`, `DEAL`, `CLIENT`).
    pub category: String,
    /// Enforcement action when matched.
    #[serde(default)]
    pub action: WatchlistAction,
    /// Whether matching is case-sensitive (default `false` for phrases/codenames;
    /// set `true` for short uppercase stock tickers).
    #[serde(default)]
    pub case_sensitive: bool,
    /// Require word boundaries around ASCII alphanumeric matches (default `true`).
    #[serde(default = "default_true")]
    pub whole_word: bool,
}

fn default_true() -> bool {
    true
}

/// Result of scanning text against a [`ControlledWatchlist`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WatchlistMatchResult {
    /// Spans to route through L2 pseudonymization.
    pub pseudonymize_spans: Vec<PiiSpan>,
    /// Spans that must be irreversibly masked as `[SECRET_REDACTED]`.
    pub irreversible_spans: Vec<PiiSpan>,
}

/// Compiled linear-time enterprise watchlist scanner.
#[derive(Debug, Clone)]
pub struct ControlledWatchlist {
    entries: Vec<WatchlistEntry>,
    case_sensitive_entries: Vec<WatchlistEntry>,
    case_insensitive_entries: Vec<WatchlistEntry>,
    ac_sensitive: Option<AhoCorasick>,
    ac_insensitive: Option<AhoCorasick>,
}

impl Default for ControlledWatchlist {
    fn default() -> Self {
        Self::empty()
    }
}

impl ControlledWatchlist {
    /// Create an empty watchlist with zero rules.
    pub fn empty() -> Self {
        Self {
            entries: Vec::new(),
            case_sensitive_entries: Vec::new(),
            case_insensitive_entries: Vec::new(),
            ac_sensitive: None,
            ac_insensitive: None,
        }
    }

    /// Compile a [`ControlledWatchlist`] from a list of [`WatchlistEntry`] definitions.
    pub fn compile(raw_entries: Vec<WatchlistEntry>) -> Result<Self, PrivacyError> {
        let mut entries = Vec::with_capacity(raw_entries.len());
        let mut cs_entries = Vec::new();
        let mut ci_entries = Vec::new();
        let mut seen = HashSet::new();

        for mut entry in raw_entries {
            entry.term = entry.term.trim().to_string();
            entry.category = normalize_category(&entry.category);
            if entry.term.is_empty() || entry.category.is_empty() {
                return Err(PrivacyError::InvalidInput(
                    "watchlist entry term and category must be non-empty".to_string(),
                ));
            }
            let dedup_key = (
                if entry.case_sensitive {
                    entry.term.clone()
                } else {
                    entry.term.to_ascii_lowercase()
                },
                entry.case_sensitive,
            );
            if !seen.insert(dedup_key) {
                continue;
            }
            if entry.case_sensitive {
                cs_entries.push(entry.clone());
            } else {
                ci_entries.push(entry.clone());
            }
            entries.push(entry);
        }

        let ac_sensitive = if cs_entries.is_empty() {
            None
        } else {
            let patterns: Vec<&str> = cs_entries.iter().map(|e| e.term.as_str()).collect();
            Some(
                AhoCorasickBuilder::new()
                    .match_kind(MatchKind::LeftmostLongest)
                    .ascii_case_insensitive(false)
                    .build(patterns)
                    .map_err(|e| {
                        PrivacyError::InvalidInput(format!("watchlist compile failed: {e}"))
                    })?,
            )
        };

        let ac_insensitive = if ci_entries.is_empty() {
            None
        } else {
            let patterns: Vec<&str> = ci_entries.iter().map(|e| e.term.as_str()).collect();
            Some(
                AhoCorasickBuilder::new()
                    .match_kind(MatchKind::LeftmostLongest)
                    .ascii_case_insensitive(true)
                    .build(patterns)
                    .map_err(|e| {
                        PrivacyError::InvalidInput(format!("watchlist compile failed: {e}"))
                    })?,
            )
        };

        Ok(Self {
            entries,
            case_sensitive_entries: cs_entries,
            case_insensitive_entries: ci_entries,
            ac_sensitive,
            ac_insensitive,
        })
    }

    /// Return all compiled entries.
    pub fn entries(&self) -> &[WatchlistEntry] {
        &self.entries
    }

    /// Return `true` when no watchlist entries are configured.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Scan `text` in linear time and return verified exact-offset matches.
    pub fn scan(&self, text: &str) -> WatchlistMatchResult {
        if text.is_empty() || self.entries.is_empty() {
            return WatchlistMatchResult::default();
        }

        let mut result = WatchlistMatchResult::default();
        let mut seen_ranges: HashSet<(usize, usize)> = HashSet::new();

        if let Some(ref ac) = self.ac_sensitive {
            for mat in ac.find_iter(text) {
                let entry = &self.case_sensitive_entries[mat.pattern().as_usize()];
                record_match(
                    text,
                    mat.start(),
                    mat.end(),
                    entry,
                    &mut seen_ranges,
                    &mut result,
                );
            }
        }
        if let Some(ref ac) = self.ac_insensitive {
            for mat in ac.find_iter(text) {
                let entry = &self.case_insensitive_entries[mat.pattern().as_usize()];
                record_match(
                    text,
                    mat.start(),
                    mat.end(),
                    entry,
                    &mut seen_ranges,
                    &mut result,
                );
            }
        }

        result
    }
}

fn record_match(
    text: &str,
    start: usize,
    end: usize,
    entry: &WatchlistEntry,
    seen_ranges: &mut HashSet<(usize, usize)>,
    result: &mut WatchlistMatchResult,
) {
    if entry.whole_word && !has_word_boundaries(text, start, end) {
        return;
    }
    if !seen_ranges.insert((start, end)) {
        return;
    }
    let span = PiiSpan {
        start,
        end,
        entity_type: entry.category.clone(),
        value: text[start..end].to_string(),
    };
    match entry.action {
        WatchlistAction::Pseudonymize => result.pseudonymize_spans.push(span),
        WatchlistAction::IrreversibleRedact => result.irreversible_spans.push(span),
    }
}

fn has_word_boundaries(text: &str, start: usize, end: usize) -> bool {
    let matched = &text[start..end];
    let starts_word = matched
        .chars()
        .next()
        .is_some_and(|c| c.is_alphanumeric() || c == '_');
    let ends_word = matched
        .chars()
        .next_back()
        .is_some_and(|c| c.is_alphanumeric() || c == '_');

    let left_ok = if starts_word {
        text[..start]
            .chars()
            .next_back()
            .is_none_or(|c| !(c.is_alphanumeric() || c == '_'))
    } else {
        true
    };
    let right_ok = if ends_word {
        text[end..]
            .chars()
            .next()
            .is_none_or(|c| !(c.is_alphanumeric() || c == '_'))
    } else {
        true
    };

    left_ok && right_ok
}

fn normalize_category(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if cleaned.is_empty() {
        "RESTRICTED".to_string()
    } else {
        cleaned
    }
}
