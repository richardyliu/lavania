//! Lavania Rust Core — Type-safe zero-leak privacy boundary (`lavania-privacy`).
//!
//! Provides:
//! - Type-state zero-leak wrappers ([`RawText`], [`ScrubbedPayload`])
//! - Layer 0 deterministic secret & PII scrubber ([`scrub`])
//! - Layer 2 AES-256-GCM + HMAC-SHA256 reversible [`PseudonymVault`] ([`vault`])
//! - Three-layer fail-closed [`PrivacyFirewall`] ([`firewall`])
//! - Capture-time privacy guardrails ([`capture_guard`])
//! - Local storage quota inspection and hard-protected pruning ([`quota`])
//! - Portable encrypted `.lavania-vault` (`LVVAULT1`) export/verify/restore ([`portable_vault`])

pub mod capture_guard;
pub mod firewall;
pub mod portable_vault;
pub mod quota;
pub mod scrub;
pub mod types;
pub mod vault;

// Step-0 frozen public re-exports (preserved verbatim for workspace compatibility).
pub use capture_guard::{CaptureGuard, PresetCounts, SkipStats};
pub use firewall::{FirewallConfig, PrivacyFirewall};
pub use quota::StorageQuotaManager;
pub use scrub::{
    is_l0_hard_secret, scrub_l0, scrub_l0_with_options, L0ScrubOptions, SECRET_REDACTED_MASK,
};
pub use types::{
    GuardDecision, LocalPiiExtractor, PiiSpan, PrivacyError, PrivacyGuardConfig, PruneResult,
    RawText, ScrubResult, ScrubbedPayload, StorageUsageReport, VaultArchiveReport,
};
pub use vault::{
    EncryptedVaultRow, InMemoryKeyProvider, KeyProvider, MacOsKeychainProvider, PseudonymVault,
    IRREVERSIBLE_REDACTED_MASK, VAULT_ENC_KEY_PURPOSE, VAULT_HMAC_KEY_PURPOSE,
};
