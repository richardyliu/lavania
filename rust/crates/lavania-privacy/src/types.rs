//! Core type-state privacy primitives and shared DTOs for `lavania-privacy`.

use std::fmt;
use std::path::PathBuf;

use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors returned by the Lavania Guard privacy subsystem.
#[derive(Debug, Error)]
pub enum PrivacyError {
    /// L1 local PII extraction failed while `fail_closed` was enabled.
    #[error("fail-closed privacy block: {0}")]
    FailClosedBlocked(String),
    /// Cryptographic or vault operation failed.
    #[error("vault error: {0}")]
    VaultError(String),
    /// Portable vault export/verify/restore failed.
    #[error("portable vault error: {0}")]
    PortableVaultError(String),
    /// Filesystem or I/O operation failed.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// Invalid configuration or input.
    #[error("invalid input: {0}")]
    InvalidInput(String),
}

/// Untrusted plaintext that MUST NOT cross any cloud egress boundary.
///
/// Wraps [`SecretString`] so inner memory is zeroized on drop and [`fmt::Debug`]
/// never exposes raw content.
pub struct RawText(SecretString);

impl RawText {
    /// Wrap untrusted plaintext in a zeroizing secret container.
    pub fn new(text: impl Into<String>) -> Self {
        Self(SecretString::from(text.into()))
    }

    /// Expose the inner secret string strictly inside trusted local privacy logic.
    pub fn expose(&self) -> &str {
        self.0.expose_secret()
    }

    /// Return byte length of the contained plaintext.
    pub fn len(&self) -> usize {
        self.expose().len()
    }

    /// Return `true` if the contained plaintext is empty.
    pub fn is_empty(&self) -> bool {
        self.expose().is_empty()
    }
}

impl From<String> for RawText {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for RawText {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl fmt::Debug for RawText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RawText([REDACTED])")
    }
}

/// Verified scrubbed payload safe for outbound cloud egress.
///
/// The constructor is strictly crate-private (`pub(crate)`) and `Deserialize`
/// is intentionally NOT implemented so external crates can never forge a
/// `ScrubbedPayload` without passing through [`crate::firewall::PrivacyFirewall`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScrubbedPayload {
    scrubbed_text: String,
    redaction_count: usize,
    l0_hits: usize,
    l1_hits: usize,
    placeholder_map_id: Option<String>,
}

impl ScrubbedPayload {
    /// Crate-private constructor accessible only inside `lavania_privacy::firewall`.
    pub(crate) fn new_verified(
        scrubbed_text: String,
        redaction_count: usize,
        l0_hits: usize,
        l1_hits: usize,
        placeholder_map_id: Option<String>,
    ) -> Self {
        Self {
            scrubbed_text,
            redaction_count,
            l0_hits,
            l1_hits,
            placeholder_map_id,
        }
    }

    /// Return the verified scrubbed text safe for outbound cloud transmission.
    pub fn as_str(&self) -> &str {
        &self.scrubbed_text
    }

    /// Total number of redactions/pseudonymizations applied.
    pub fn redaction_count(&self) -> usize {
        self.redaction_count
    }

    /// Number of L0 deterministic scrubber hits.
    pub fn l0_hits(&self) -> usize {
        self.l0_hits
    }

    /// Number of L1 semantic PII / watchlist extractor hits.
    pub fn l1_hits(&self) -> usize {
        self.l1_hits
    }

    /// Optional vault session or map identifier for L2 rehydration.
    pub fn placeholder_map_id(&self) -> Option<&str> {
        self.placeholder_map_id.as_deref()
    }
}

/// A single sensitive entity span detected by an L1 local extractor or watchlist.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PiiSpan {
    /// Byte start offset in the input string (or 0 if matched by value).
    pub start: usize,
    /// Byte end offset in the input string (or 0 if matched by value).
    pub end: usize,
    /// Entity category (e.g., `PERSON`, `ORG`, `EMAIL`, `MNPI`, `MATTER`, `ITAR`).
    pub entity_type: String,
    /// Exact matched substring.
    pub value: String,
}

/// Local L1 semantic PII/MNPI extractor trait (e.g., fine-tuned Liquid AI LFM2-350M).
pub trait LocalPiiExtractor: Send + Sync {
    /// Extract sensitive entity spans from local text. Errors trigger fail-closed blocking.
    fn extract_spans(&self, text: &str) -> Result<Vec<PiiSpan>, PrivacyError>;
}

/// Result of L0 deterministic scrubbing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScrubResult {
    pub scrubbed_text: String,
    pub hit_count: usize,
    pub matched_rules: Vec<String>,
}

/// Portable encrypted `.lavania-vault` verification/export/restore summary.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultArchiveReport {
    pub archive_path: PathBuf,
    pub file_count: usize,
    pub total_bytes: u64,
    pub verified: bool,
    pub excluded_secrets: Vec<String>,
}
