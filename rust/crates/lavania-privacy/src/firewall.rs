//! Three-layer Fail-Closed `PrivacyFirewall` (L0 -> L1 -> L2).
//!
//! This module is the ONLY place in the entire workspace that invokes
//! [`ScrubbedPayload::new_verified`], guaranteeing at compile time that no
//! outbound cloud payload can bypass L0 deterministic scrubbing, L1 local
//! semantic PII extraction, and L2 pseudonymization / redaction.

use std::collections::HashMap;

use regex::Regex;
use serde::{Deserialize, Serialize};
use tracing::{debug, warn};

use crate::scrub::{is_l0_hard_secret, scrub_l0, SECRET_REDACTED_MASK};
pub use crate::types::LocalPiiExtractor;
use crate::types::{PiiSpan, PrivacyError, RawText, ScrubbedPayload};
use crate::vault::{
    placeholder_regex, redact_placeholders_irreversible, PseudonymVault, IRREVERSIBLE_REDACTED_MASK,
};

/// Configuration for the 3-layer [`PrivacyFirewall`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallConfig {
    /// When `true` (default), any L1/L2 error or missing L1 extractor blocks egress.
    pub fail_closed: bool,
    /// Run Layer 1 local semantic PII extraction.
    pub enable_l1: bool,
    /// Run Layer 2 reversible pseudonymization (when `false`, L1 spans are irreversibly masked).
    pub enable_l2: bool,
}

impl Default for FirewallConfig {
    fn default() -> Self {
        Self {
            fail_closed: true,
            enable_l1: true,
            enable_l2: true,
        }
    }
}

/// Fail-closed 3-layer outbound privacy firewall (`L0 -> L1 -> L2`).
#[derive(Debug)]
pub struct PrivacyFirewall {
    config: FirewallConfig,
    vault: PseudonymVault,
}

impl PrivacyFirewall {
    /// Create a [`PrivacyFirewall`] with the given configuration and [`PseudonymVault`].
    pub fn new(config: FirewallConfig, vault: PseudonymVault) -> Self {
        Self { config, vault }
    }

    /// Convenience constructor using a fresh in-memory [`PseudonymVault`].
    pub fn with_in_memory_vault(config: FirewallConfig) -> Result<Self, PrivacyError> {
        let vault = PseudonymVault::in_memory()?;
        Ok(Self::new(config, vault))
    }

    /// Return the active [`FirewallConfig`].
    pub fn config(&self) -> FirewallConfig {
        self.config
    }

    /// Access the underlying L2 [`PseudonymVault`].
    pub fn vault(&self) -> &PseudonymVault {
        &self.vault
    }

    /// Prepare untrusted [`RawText`] for outbound cloud egress.
    ///
    /// Executes:
    /// 1. **L0**: Deterministic hard-secret scrubbing (`[SECRET_REDACTED]`).
    /// 2. **L1**: Local semantic PII extraction via `extractor` (failing closed
    ///    with [`PrivacyError::FailClosedBlocked`] on error, missing extractor,
    ///    or malformed spans whenever `fail_closed` is `true`).
    /// 3. **L2**: Reversible AES-256-GCM pseudonymization via [`PseudonymVault`]
    ///    (or irreversible `[REDACTED]` masking if `enable_l2` is `false`).
    ///
    /// NEVER constructs [`ScrubbedPayload`] on any failure path.
    pub fn prepare_outbound(
        &self,
        raw: &RawText,
        extractor: Option<&dyn LocalPiiExtractor>,
    ) -> Result<ScrubbedPayload, PrivacyError> {
        let input = raw.expose();

        // Layer 0: Deterministic hard-secret scrubbing BEFORE L1/L2 see the text.
        let l0_result = scrub_l0(input);
        let l0_text = l0_result.scrubbed_text;
        let mut l0_hits = l0_result.hit_count;

        // Layer 1: Local semantic PII span extraction (Fail-Closed by default).
        let verified_spans = if self.config.enable_l1 {
            match extractor {
                None => {
                    if self.config.fail_closed {
                        warn!("privacy firewall blocked outbound payload: missing L1 extractor");
                        return Err(PrivacyError::FailClosedBlocked(
                            "L1 local PII extractor is required when fail_closed is enabled"
                                .to_string(),
                        ));
                    }
                    Vec::new()
                }
                Some(ext) => {
                    if l0_text.is_empty() {
                        Vec::new()
                    } else {
                        match ext.extract_spans(&l0_text) {
                            Ok(spans) => {
                                validate_l1_spans(&l0_text, spans, self.config.fail_closed)?
                            }
                            Err(err) => {
                                if self.config.fail_closed {
                                    warn!("privacy firewall blocked outbound payload: L1 extractor error");
                                    return Err(PrivacyError::FailClosedBlocked(format!(
                                        "L1 extractor failed: {err}"
                                    )));
                                }
                                warn!("L1 extractor failed while fail_closed=false; continuing with L0 only");
                                Vec::new()
                            }
                        }
                    }
                }
            }
        } else {
            Vec::new()
        };

        // Layer 2: Reversible pseudonymization or irreversible redaction of L1 spans.
        let (mut protected_text, l1_hits, rejected_l0_hits) =
            self.apply_l2_spans(&l0_text, &verified_spans)?;
        l0_hits += rejected_l0_hits;

        // Defense-in-depth final L0 sweep to guarantee no hard secret survived.
        let final_sweep = scrub_l0(&protected_text);
        if final_sweep.hit_count > 0 {
            protected_text = final_sweep.scrubbed_text;
            l0_hits += final_sweep.hit_count;
        }

        let redaction_count = l0_hits + l1_hits;
        let placeholder_map_id = if self.config.enable_l2 {
            Some(self.vault.map_id().to_string())
        } else {
            None
        };

        debug!(
            l0_hits,
            l1_hits,
            redaction_count,
            enable_l1 = self.config.enable_l1,
            enable_l2 = self.config.enable_l2,
            "outbound payload verified by privacy firewall"
        );

        Ok(ScrubbedPayload::new_verified(
            protected_text,
            redaction_count,
            l0_hits,
            l1_hits,
            placeholder_map_id,
        ))
    }

    /// Rehydrate pseudonymized cloud output locally using the vault.
    pub fn rehydrate(&self, text: &str) -> Result<String, PrivacyError> {
        self.vault.rehydrate(text)
    }

    /// Irreversibly mask all vault placeholders as `[REDACTED]` for exports.
    pub fn redact_irreversible(&self, text: &str) -> String {
        redact_placeholders_irreversible(text)
    }

    fn apply_l2_spans(
        &self,
        l0_text: &str,
        spans: &[PiiSpan],
    ) -> Result<(String, usize, usize), PrivacyError> {
        if spans.is_empty() || l0_text.is_empty() {
            return Ok((l0_text.to_string(), 0, 0));
        }

        // Sort spans by descending value length so longer values take precedence over substrings.
        let mut sorted: Vec<&PiiSpan> = spans.iter().collect();
        sorted.sort_by(|a, b| {
            b.value
                .len()
                .cmp(&a.value.len())
                .then_with(|| a.value.cmp(&b.value))
                .then_with(|| a.entity_type.cmp(&b.entity_type))
        });

        let mut replacements: HashMap<String, String> = HashMap::new();
        let mut rejected_l0_hits: usize = 0;

        for span in sorted {
            let val = span.value.as_str();
            if val.is_empty() || !l0_text.contains(val) {
                continue;
            }
            if is_protected_token(val.trim()) {
                continue;
            }
            if replacements.contains_key(val) {
                continue;
            }

            // Hard invariant: L0 secrets never enter the reversible vault.
            if is_l0_hard_secret(val) {
                rejected_l0_hits += 1;
                replacements.insert(val.to_string(), SECRET_REDACTED_MASK.to_string());
                continue;
            }

            let replacement = if self.config.enable_l2 {
                match self.vault.pseudonymize(val, &span.entity_type) {
                    Ok(token) => token,
                    Err(err) => {
                        if self.config.fail_closed {
                            return Err(PrivacyError::FailClosedBlocked(format!(
                                "L2 vault failed: {err}"
                            )));
                        }
                        return Err(err);
                    }
                }
            } else {
                IRREVERSIBLE_REDACTED_MASK.to_string()
            };

            replacements.insert(val.to_string(), replacement);
        }

        if replacements.is_empty() {
            return Ok((l0_text.to_string(), 0, rejected_l0_hits));
        }

        // Single-pass replacement preserving existing [SECRET_REDACTED] / [REDACTED] / [CAT_N] tokens.
        let mut ordered_keys: Vec<&String> = replacements.keys().collect();
        ordered_keys.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));

        let mut pattern = String::from(r"\[(?:SECRET_REDACTED|REDACTED|[A-Z][A-Z0-9]*_\d+)\]");
        for key in &ordered_keys {
            pattern.push('|');
            pattern.push_str(&regex::escape(key));
        }

        let rx = Regex::new(&pattern).map_err(|e| {
            PrivacyError::FailClosedBlocked(format!("failed to compile L2 span regex: {e}"))
        })?;

        let mut out = String::with_capacity(l0_text.len());
        let mut last_end = 0usize;
        let mut l1_hits = 0usize;

        for m in rx.find_iter(l0_text) {
            out.push_str(&l0_text[last_end..m.start()]);
            let matched = m.as_str();
            if is_protected_token(matched) {
                out.push_str(matched);
            } else if let Some(rep) = replacements.get(matched) {
                out.push_str(rep);
                if rep != SECRET_REDACTED_MASK {
                    l1_hits += 1;
                }
            } else {
                out.push_str(matched);
            }
            last_end = m.end();
        }
        out.push_str(&l0_text[last_end..]);

        Ok((out, l1_hits, rejected_l0_hits))
    }
}

fn validate_l1_spans(
    l0_text: &str,
    spans: Vec<PiiSpan>,
    fail_closed: bool,
) -> Result<Vec<PiiSpan>, PrivacyError> {
    let mut valid = Vec::with_capacity(spans.len());

    for span in spans {
        if span.value.is_empty() || span.entity_type.trim().is_empty() {
            if fail_closed {
                return Err(PrivacyError::FailClosedBlocked(
                    "L1 extractor returned empty span value or entity_type".to_string(),
                ));
            }
            continue;
        }

        // When explicit byte offsets are provided (end > 0 or start > 0), validate strictly.
        if span.start > 0 || span.end > 0 {
            let bounds_ok = span.start <= span.end
                && span.end <= l0_text.len()
                && l0_text.is_char_boundary(span.start)
                && l0_text.is_char_boundary(span.end);
            if !bounds_ok {
                if fail_closed {
                    return Err(PrivacyError::FailClosedBlocked(
                        "L1 extractor returned out-of-bounds or non-UTF8 span offsets".to_string(),
                    ));
                }
                continue;
            }
            if l0_text[span.start..span.end] != span.value {
                if fail_closed {
                    return Err(PrivacyError::FailClosedBlocked(
                        "L1 extractor span offsets do not match span value".to_string(),
                    ));
                }
                continue;
            }
        }

        valid.push(span);
    }

    Ok(valid)
}

fn is_protected_token(s: &str) -> bool {
    s == SECRET_REDACTED_MASK
        || s == IRREVERSIBLE_REDACTED_MASK
        || placeholder_regex()
            .find(s)
            .is_some_and(|m| m.start() == 0 && m.end() == s.len())
}
