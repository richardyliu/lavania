//! Lavania Rust Core — Scoped Policy Engine, Sub-Millisecond Async `KnockBroker`,
//! and `AccessEnforcer` (`lavania-access`).

pub mod enforcer;
pub mod knocks;
pub mod policies;

use std::fmt;
use std::str::FromStr;

use lavania_store::AgentAccessPolicy;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use enforcer::{clamp_lookback_days, infer_domain, AccessEnforcer};
pub use knocks::{
    scrub_preview, KnockBroker, KnocksSnapshot, DEFAULT_KNOCK_TTL_SECS, MAX_QUERY_PREVIEW_CHARS,
};
pub use lavania_store::AccessAuditEntry;
pub use policies::{
    is_scoped_visitor_token, sha256_hex, PolicyRecord, PolicyStore, PolicyUpsert,
    MAX_AUDIT_DETAIL_CHARS, TOKEN_PREFIX, VALID_DOMAINS, VALID_KNOCK_POLICIES, VALID_STATUSES,
};

/// Errors returned by the Lavania access control subsystem.
#[derive(Debug, Error)]
pub enum AccessError {
    /// Missing or invalid bearer token.
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    /// Caller lacks permission for the target route or resource.
    #[error("forbidden: {0}")]
    Forbidden(String),
    /// Requested policy or knock record was not found.
    #[error("not found: {0}")]
    NotFound(String),
    /// Invalid policy or request payload.
    #[error("invalid input: {0}")]
    InvalidInput(String),
    /// Underlying store failure.
    #[error("store error: {0}")]
    Store(#[from] lavania_store::StoreError),
    /// Underlying SQLite failure.
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

/// Authenticated caller identity distinguishing owner vs scoped visitor.
#[derive(Debug, Clone)]
pub enum AuthIdentity {
    /// Local owner possessing the master bearer token.
    Owner,
    /// External agent authenticated via a scoped `lv_agt_*` visitor token.
    Visitor(AgentAccessPolicy),
}

/// Newly issued one-time scoped visitor token.
pub struct IssuedToken {
    pub agent_id: String,
    pub raw_token: SecretString,
    pub token_prefix: String,
    pub created_at: String,
}

impl IssuedToken {
    /// Expose the raw token strictly for one-time response serialization.
    pub fn expose_raw(&self) -> &str {
        self.raw_token.expose_secret()
    }
}

impl fmt::Debug for IssuedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedToken")
            .field("agent_id", &self.agent_id)
            .field("raw_token", &"[REDACTED]")
            .field("token_prefix", &self.token_prefix)
            .field("created_at", &self.created_at)
            .finish()
    }
}

/// Human decision action for a pending knock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolveAction {
    ApprovedOnce,
    ApprovedDomain,
    Denied,
}

impl ResolveAction {
    /// Returns the canonical snake_case SQLite/JSON representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ApprovedOnce => "approved_once",
            Self::ApprovedDomain => "approved_domain",
            Self::Denied => "denied",
        }
    }
}

impl FromStr for ResolveAction {
    type Err = AccessError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "approved_once" => Ok(Self::ApprovedOnce),
            "approved_domain" => Ok(Self::ApprovedDomain),
            "denied" => Ok(Self::Denied),
            other => Err(AccessError::InvalidInput(format!(
                "invalid knock decision '{other}'; expected approved_once, approved_domain, or denied"
            ))),
        }
    }
}

/// Outcome of a knock wait.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum KnockDecision {
    ApprovedOnce,
    ApprovedDomain,
    Denied(String),
}

impl KnockDecision {
    /// Returns `true` when the knock was approved (`ApprovedOnce` or `ApprovedDomain`).
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::ApprovedOnce | Self::ApprovedDomain)
    }
}

/// Public view of a knock request record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnockRequestRecord {
    pub id: String,
    pub agent_id: String,
    pub display_name: String,
    pub requested_domain: String,
    pub tool_name: String,
    pub query_preview: String,
    pub status: String,
    pub created_at: String,
    pub expires_at: String,
    pub remaining_ttl_seconds: i64,
    pub resolved_at: Option<String>,
}

/// Access check request passed to `AccessEnforcer::enforce`.
#[derive(Debug, Clone)]
pub struct AccessRequest {
    pub domain: String,
    pub tool_name: String,
    pub query_preview: String,
    pub is_write: bool,
    pub wants_receipts: bool,
    pub requested_lookback_days: Option<i64>,
    pub knock_ttl_seconds: u64,
}

/// Access enforcement outcome.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnforcementOutcome {
    pub allowed: bool,
    pub reason: String,
    pub allow_receipts: bool,
    pub effective_lookback_days: Option<i64>,
    pub knock_id: Option<String>,
}
