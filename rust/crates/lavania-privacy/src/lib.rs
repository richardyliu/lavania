//! Lavania Guard — Type-safe zero-leak privacy & DLP core (`lavania-privacy`).
//!
//! Provides:
//! - Type-state zero-leak wrappers ([`RawText`], [`ScrubbedPayload`])
//! - Layer 0 deterministic secret & credential scrubber ([`scrub`])
//! - Deterministic enterprise controlled watchlist (`MNPI`, `MATTER`, `ITAR`) ([`watchlist`])
//! - Layer 2 AES-256-GCM + HMAC-SHA256 reversible [`PseudonymVault`] ([`vault`])
//! - Streaming SSE token-chunk rehydration buffer ([`stream_rehydrate`])
//! - Three-layer fail-closed [`PrivacyFirewall`] ([`firewall`])
//! - Portable encrypted `.lavania-vault` (`LVVAULT1`) export/verify/restore ([`portable_vault`])

pub mod firewall;
pub mod portable_vault;
pub mod scrub;
pub mod stream_rehydrate;
pub mod types;
pub mod vault;
pub mod watchlist;

pub use firewall::{FirewallConfig, PrivacyFirewall};
pub use scrub::{
    is_l0_hard_secret, scrub_l0, scrub_l0_with_options, L0ScrubOptions, SECRET_REDACTED_MASK,
};
pub use stream_rehydrate::StreamingRehydrator;
pub use types::{
    LocalPiiExtractor, PiiSpan, PrivacyError, RawText, ScrubResult, ScrubbedPayload,
    VaultArchiveReport,
};
pub use vault::{
    EncryptedVaultRow, InMemoryKeyProvider, KeyProvider, MacOsKeychainProvider, PseudonymVault,
    IRREVERSIBLE_REDACTED_MASK, VAULT_ENC_KEY_PURPOSE, VAULT_HMAC_KEY_PURPOSE,
};
pub use watchlist::{ControlledWatchlist, WatchlistAction, WatchlistEntry, WatchlistMatchResult};
