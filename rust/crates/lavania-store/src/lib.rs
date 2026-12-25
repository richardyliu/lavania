//! Lavania Guard Storage Layer — Security Policy Store & Cryptographic Signed Audit Ledger.

pub mod access_store;
pub mod audit_ledger;
pub mod sqlite;

use std::path::Path;

use chrono::{DateTime, NaiveDateTime, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use access_store::{
    hash_token, verify_token_hash, AccessAuditEntry, AccessStore, TOKEN_PREFIX,
};
pub use audit_ledger::{
    genesis_prev_hash, AuditChainVerification, AuditEventInput, SignedAuditLedger,
    SignedAuditReceipt,
};
pub use sqlite::SqliteStore;

/// Errors returned by the Lavania Guard storage subsystem.
#[derive(Debug, Error)]
pub enum StoreError {
    /// SQLite error.
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// Access policy denied the operation.
    #[error("access denied: {0}")]
    AccessDenied(String),
    /// Cryptographic signing or verification error.
    #[error("crypto error: {0}")]
    Crypto(String),
    /// I/O error.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// Serialization error.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    /// Record not found.
    #[error("not found: {0}")]
    NotFound(String),
}

/// Scoped agent access policy persisted in `agent_access_policies`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentAccessPolicy {
    pub agent_id: String,
    pub display_name: String,
    pub status: String,
    pub allowed_domains: Vec<String>,
    pub allow_receipts: bool,
    pub allow_writes: bool,
    pub max_lookback_days: Option<i64>,
}

/// Result of enforcing an agent access request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessDecision {
    pub allowed: bool,
    pub reason: String,
    pub policy: Option<AgentAccessPolicy>,
    pub clamped_lookback_days: Option<i64>,
}

/// Enforce `0600` permissions on a file on Unix platforms.
pub fn enforce_unix_mode_0600(path: &Path) -> Result<(), StoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if path.exists() {
            let perms = std::fs::Permissions::from_mode(0o600);
            std::fs::set_permissions(path, perms)?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Parse an ISO-8601 / RFC-3339 / SQLite timestamp string into UTC Unix epoch seconds.
pub fn parse_timestamp_epoch(ts: &str) -> Option<i64> {
    let trimmed = ts.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.timestamp());
    }
    for fmt in [
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
    ] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(trimmed, fmt) {
            return Some(Utc.from_utc_datetime(&naive).timestamp());
        }
    }
    trimmed.parse::<i64>().ok()
}
