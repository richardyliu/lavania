//! Scoped visitor access control, constant-time `lv_agt_*` SHA-256 token verification,
//! and mandatory `agent_access_audit` trail.

use chrono::Utc;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::sqlite::SqliteStore;
use crate::{parse_timestamp_epoch, AccessDecision, AgentAccessPolicy, StoreError};

/// Mandatory prefix for Lavania scoped agent access tokens.
pub const TOKEN_PREFIX: &str = "lv_agt_";

/// Persisted audit record from `agent_access_audit`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessAuditEntry {
    pub id: i64,
    pub timestamp: String,
    pub agent_id: String,
    pub tool_name: String,
    pub domain: String,
    pub decision: String,
    pub knock_id: Option<String>,
    pub detail: Option<String>,
}

#[derive(Debug, Clone)]
struct PolicyRow {
    policy: AgentAccessPolicy,
    token_hash: Option<String>,
    expires_at: Option<String>,
}

/// Computes the lowercase hex SHA-256 hash of a raw `lv_agt_*` token string.
pub fn hash_token(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hex::encode(hasher.finalize())
}

/// Verifies a raw candidate token against an expected SHA-256 hex digest in constant time.
pub fn verify_token_hash(candidate_token: &str, expected_hash_hex: &str) -> bool {
    let computed = hash_token(candidate_token);
    constant_time_hash_eq(&computed, expected_hash_hex)
}

/// Compares two hex-encoded digests in constant time using `subtle::ConstantTimeEq`.
pub(crate) fn constant_time_hash_eq(left: &str, right: &str) -> bool {
    let a = left.trim().to_ascii_lowercase();
    let b = right.trim().to_ascii_lowercase();
    if a.len() != b.len() || a.is_empty() {
        return false;
    }
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

/// Scoped visitor policy & token verification store backed by [`SqliteStore`].
#[derive(Clone, Debug)]
pub struct AccessStore {
    sqlite: SqliteStore,
}

impl AccessStore {
    /// Creates an `AccessStore` backed by a clean Guard [`SqliteStore`].
    pub fn new(sqlite: SqliteStore) -> Self {
        Self { sqlite }
    }

    /// Creates or updates an `AgentAccessPolicy` in `agent_access_policies`.
    pub fn upsert_policy(&self, policy: &AgentAccessPolicy) -> Result<(), StoreError> {
        let now = Utc::now().to_rfc3339();
        let domains_json = serde_json::to_string(&policy.allowed_domains)?;
        self.sqlite.with_conn(|conn| {
            conn.execute(
                r#"
                INSERT INTO agent_access_policies (
                    agent_id, display_name, status, allowed_domains_json,
                    allow_receipts, allow_writes, max_lookback_days, created_at, updated_at
                )
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)
                ON CONFLICT(agent_id) DO UPDATE SET
                    display_name = excluded.display_name,
                    status = excluded.status,
                    allowed_domains_json = excluded.allowed_domains_json,
                    allow_receipts = excluded.allow_receipts,
                    allow_writes = excluded.allow_writes,
                    max_lookback_days = excluded.max_lookback_days,
                    updated_at = excluded.updated_at
                "#,
                params![
                    policy.agent_id,
                    policy.display_name,
                    policy.status,
                    domains_json,
                    if policy.allow_receipts { 1 } else { 0 },
                    if policy.allow_writes { 1 } else { 0 },
                    policy.max_lookback_days,
                    now,
                ],
            )?;
            Ok(())
        })
    }

    /// Stores the SHA-256 hash and safe prefix of a `lv_agt_*` token for `agent_id`.
    pub fn set_policy_token(&self, agent_id: &str, raw_token: &str) -> Result<String, StoreError> {
        if !raw_token.starts_with(TOKEN_PREFIX) {
            return Err(StoreError::AccessDenied(format!(
                "agent token must start with '{TOKEN_PREFIX}'"
            )));
        }
        let digest = hash_token(raw_token);
        let prefix: String = raw_token.chars().take(12).collect();
        let now = Utc::now().to_rfc3339();
        self.sqlite.with_conn(|conn| {
            let changed = conn.execute(
                "UPDATE agent_access_policies SET token_hash = ?2, token_prefix = ?3, updated_at = ?4 WHERE agent_id = ?1",
                params![agent_id, digest, prefix, now],
            )?;
            if changed == 0 {
                return Err(StoreError::NotFound(format!("agent policy '{agent_id}' not found")));
            }
            Ok(digest)
        })
    }

    /// Verifies a raw `lv_agt_*` token in constant time and returns its policy if active & unexpired.
    pub fn verify_token(&self, raw_token: &str) -> Result<Option<AgentAccessPolicy>, StoreError> {
        if !raw_token.starts_with(TOKEN_PREFIX) {
            return Ok(None);
        }
        let candidate_hash = hash_token(raw_token);
        let rows = self.load_all_policy_rows()?;
        let now_epoch = Utc::now().timestamp();
        for row in rows {
            if let Some(ref stored_hash) = row.token_hash {
                if constant_time_hash_eq(&candidate_hash, stored_hash) {
                    if row.policy.status != "active" {
                        return Ok(None);
                    }
                    if let Some(ref exp) = row.expires_at {
                        if let Some(exp_epoch) = parse_timestamp_epoch(exp) {
                            if exp_epoch < now_epoch {
                                return Ok(None);
                            }
                        }
                    }
                    return Ok(Some(row.policy));
                }
            }
        }
        Ok(None)
    }

    /// Enforces domain, receipts, writes, and lookback constraints for a token, recording audit.
    pub fn enforce_request(
        &self,
        raw_token: &str,
        tool_name: &str,
        domain: &str,
        requires_receipts: bool,
        is_write: bool,
        requested_lookback_days: Option<i64>,
    ) -> Result<AccessDecision, StoreError> {
        let Some(policy) = self.verify_token(raw_token)? else {
            self.record_audit(
                "unknown",
                tool_name,
                domain,
                "denied",
                None,
                Some("invalid_or_inactive_token"),
            )?;
            return Ok(AccessDecision {
                allowed: false,
                reason: "invalid_or_inactive_token".to_string(),
                policy: None,
                clamped_lookback_days: None,
            });
        };

        if is_write && !policy.allow_writes {
            self.record_audit(
                &policy.agent_id,
                tool_name,
                domain,
                "denied",
                None,
                Some("writes_not_allowed"),
            )?;
            return Ok(AccessDecision {
                allowed: false,
                reason: "writes_not_allowed".to_string(),
                policy: Some(policy),
                clamped_lookback_days: None,
            });
        }
        if requires_receipts && !policy.allow_receipts {
            self.record_audit(
                &policy.agent_id,
                tool_name,
                domain,
                "denied",
                None,
                Some("receipts_not_allowed"),
            )?;
            return Ok(AccessDecision {
                allowed: false,
                reason: "receipts_not_allowed".to_string(),
                policy: Some(policy),
                clamped_lookback_days: None,
            });
        }
        let domain_ok = policy
            .allowed_domains
            .iter()
            .any(|d| d == "*" || d.eq_ignore_ascii_case(domain));
        if !domain_ok {
            self.record_audit(
                &policy.agent_id,
                tool_name,
                domain,
                "denied",
                None,
                Some("domain_not_allowed"),
            )?;
            return Ok(AccessDecision {
                allowed: false,
                reason: "domain_not_allowed".to_string(),
                policy: Some(policy),
                clamped_lookback_days: None,
            });
        }

        let clamped = match (requested_lookback_days, policy.max_lookback_days) {
            (Some(r), Some(m)) => Some(r.max(1).min(m.max(1))),
            (None, Some(m)) => Some(m.max(1)),
            (Some(r), None) => Some(r.max(1)),
            (None, None) => None,
        };
        self.record_audit(&policy.agent_id, tool_name, domain, "allowed", None, None)?;
        Ok(AccessDecision {
            allowed: true,
            reason: "allowed".to_string(),
            policy: Some(policy),
            clamped_lookback_days: clamped,
        })
    }

    /// Inserts a row into `agent_access_audit`.
    pub fn record_audit(
        &self,
        agent_id: &str,
        tool_name: &str,
        domain: &str,
        decision: &str,
        knock_id: Option<&str>,
        detail: Option<&str>,
    ) -> Result<i64, StoreError> {
        let now = Utc::now().to_rfc3339();
        self.sqlite.with_conn(|conn| {
            conn.execute(
                "INSERT INTO agent_access_audit (timestamp, agent_id, tool_name, domain, decision, knock_id, detail)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![now, agent_id, tool_name, domain, decision, knock_id, detail],
            )?;
            Ok(conn.last_insert_rowid())
        })
    }

    /// Lists recent audit records (newest first).
    pub fn list_audit(&self, limit: usize) -> Result<Vec<AccessAuditEntry>, StoreError> {
        let limit = limit.clamp(1, 500) as i64;
        self.sqlite.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, timestamp, agent_id, tool_name, domain, decision, knock_id, detail
                 FROM agent_access_audit
                 ORDER BY id DESC
                 LIMIT ?1",
            )?;
            let rows = stmt.query_map(params![limit], |row| {
                Ok(AccessAuditEntry {
                    id: row.get(0)?,
                    timestamp: row.get(1)?,
                    agent_id: row.get(2)?,
                    tool_name: row.get(3)?,
                    domain: row.get(4)?,
                    decision: row.get(5)?,
                    knock_id: row.get(6)?,
                    detail: row.get(7)?,
                })
            })?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })
    }

    fn load_all_policy_rows(&self) -> Result<Vec<PolicyRow>, StoreError> {
        self.sqlite.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT agent_id, display_name, token_hash, status, allowed_domains_json,
                        allow_receipts, allow_writes, max_lookback_days, expires_at
                 FROM agent_access_policies",
            )?;
            let rows = stmt.query_map([], |row| {
                let domains_json: String = row.get(4)?;
                let allowed_domains: Vec<String> =
                    serde_json::from_str(&domains_json).unwrap_or_default();
                Ok(PolicyRow {
                    policy: AgentAccessPolicy {
                        agent_id: row.get(0)?,
                        display_name: row.get(1)?,
                        status: row.get(3)?,
                        allowed_domains,
                        allow_receipts: row.get::<_, i64>(5)? != 0,
                        allow_writes: row.get::<_, i64>(6)? != 0,
                        max_lookback_days: row.get(7)?,
                    },
                    token_hash: row.get(2)?,
                    expires_at: row.get(8)?,
                })
            })?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })
    }

    /// Fetch a single policy by `agent_id`.
    pub fn get_policy(&self, agent_id: &str) -> Result<Option<AgentAccessPolicy>, StoreError> {
        self.sqlite.with_conn(|conn| {
            conn.query_row(
                "SELECT agent_id, display_name, status, allowed_domains_json,
                        allow_receipts, allow_writes, max_lookback_days
                 FROM agent_access_policies
                 WHERE agent_id = ?1",
                params![agent_id],
                |row| {
                    let domains_json: String = row.get(3)?;
                    let allowed_domains: Vec<String> =
                        serde_json::from_str(&domains_json).unwrap_or_default();
                    Ok(AgentAccessPolicy {
                        agent_id: row.get(0)?,
                        display_name: row.get(1)?,
                        status: row.get(2)?,
                        allowed_domains,
                        allow_receipts: row.get::<_, i64>(4)? != 0,
                        allow_writes: row.get::<_, i64>(5)? != 0,
                        max_lookback_days: row.get(6)?,
                    })
                },
            )
            .optional()
            .map_err(StoreError::from)
        })
    }
}
