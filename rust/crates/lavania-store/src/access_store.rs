//! Scoped visitor access control, constant-time `lv_agt_*` SHA-256 token verification,
//! and mandatory `agent_access_audit` trail.

use chrono::Utc;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use ulid::Ulid;

use crate::legacy_reader::{LegacyIndexReader, LegacyPolicyRecord};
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
    from_legacy: bool,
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

/// Scoped visitor policy & token verification store backed by `SqliteStore`
/// with optional read fallback to `LegacyIndexReader`.
#[derive(Clone, Debug)]
pub struct AccessStore {
    sqlite: SqliteStore,
    legacy: Option<LegacyIndexReader>,
}

impl AccessStore {
    /// Creates an `AccessStore` backed by a clean v1 `SqliteStore`.
    pub fn new(sqlite: SqliteStore) -> Self {
        Self {
            sqlite,
            legacy: None,
        }
    }

    /// Creates an `AccessStore` with a read-only fallback to a legacy Python `index.db`.
    pub fn with_legacy_reader(sqlite: SqliteStore, legacy: LegacyIndexReader) -> Self {
        Self {
            sqlite,
            legacy: Some(legacy),
        }
    }

    /// Creates or updates an `AgentAccessPolicy` in `agent_access_policies` (preserving any existing `token_hash`).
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
                    if policy.allow_receipts { 1i64 } else { 0i64 },
                    if policy.allow_writes { 1i64 } else { 0i64 },
                    policy.max_lookback_days,
                    now,
                ],
            )?;
            Ok(())
        })
    }

    /// Loads an `AgentAccessPolicy` by `agent_id` (checks v1 SQLite first, then optional legacy DB).
    pub fn get_policy(&self, agent_id: &str) -> Result<Option<AgentAccessPolicy>, StoreError> {
        Ok(self.load_policy_row(agent_id)?.map(|r| r.policy))
    }

    /// Lists all `AgentAccessPolicy` records stored in v1 SQLite.
    pub fn list_policies(&self) -> Result<Vec<AgentAccessPolicy>, StoreError> {
        self.sqlite.with_conn(|conn| {
            let mut stmt = conn.prepare(
                r#"
                SELECT agent_id, display_name, token_hash, status, allowed_domains_json,
                       allow_receipts, allow_writes, max_lookback_days, expires_at
                FROM agent_access_policies
                ORDER BY agent_id ASC
                "#,
            )?;
            let rows = stmt
                .query_map([], parse_sqlite_policy_row)?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows.into_iter().map(|r| r.policy).collect())
        })
    }

    /// Generates a new `lv_agt_*` scoped token for an existing `agent_id`, stores ONLY its
    /// SHA-256 hex digest in `agent_access_policies.token_hash`, and returns the raw token once.
    pub fn issue_token(&self, agent_id: &str) -> Result<String, StoreError> {
        let raw_token = generate_scoped_token();
        let token_hash = hash_token(&raw_token);
        let now = Utc::now().to_rfc3339();

        let updated = self.sqlite.with_conn(|conn| {
            let rows = conn.execute(
                r#"
                UPDATE agent_access_policies
                SET token_hash = ?1, updated_at = ?2
                WHERE agent_id = ?3
                "#,
                params![token_hash, now, agent_id],
            )?;
            Ok(rows)
        })?;

        if updated == 0 {
            return Err(StoreError::NotFound(format!(
                "agent policy '{agent_id}' does not exist"
            )));
        }
        Ok(raw_token)
    }

    /// Revokes an agent's policy (`status = 'revoked'`) and clears its stored `token_hash`.
    pub fn revoke_policy(&self, agent_id: &str) -> Result<bool, StoreError> {
        let now = Utc::now().to_rfc3339();
        self.sqlite.with_conn(|conn| {
            let updated = conn.execute(
                r#"
                UPDATE agent_access_policies
                SET status = 'revoked', token_hash = NULL, updated_at = ?1
                WHERE agent_id = ?2
                "#,
                params![now, agent_id],
            )?;
            Ok(updated > 0)
        })
    }

    /// Authenticates an optional `lv_agt_*` token / `agent_id`, enforces active status,
    /// domain scopes, `max_lookback_days`, `allow_receipts`, and `allow_writes`, and writes
    /// EVERY allow/deny decision to `agent_access_audit`.
    pub fn authenticate_and_check(
        &self,
        token: Option<&str>,
        agent_id: Option<&str>,
        requested_domains: &[String],
        requested_since_epoch: Option<i64>,
        action: &str,
    ) -> Result<AccessDecision, StoreError> {
        let cleaned_token = token.map(str::trim).filter(|s| !s.is_empty());
        let cleaned_agent = agent_id.map(str::trim).filter(|s| !s.is_empty());
        let audit_domain = if requested_domains.is_empty() {
            "*".to_string()
        } else {
            requested_domains.join(",")
        };

        // Unscoped local owner call (neither token nor agent_id supplied).
        if cleaned_token.is_none() && cleaned_agent.is_none() {
            self.record_audit(
                "owner",
                action,
                &audit_domain,
                "allowed",
                None,
                Some("local owner access"),
            )?;
            return Ok(AccessDecision {
                allowed: true,
                agent_id: None,
                reason: "owner".to_string(),
                allowed_domains: None,
                allow_receipts: true,
                max_lookback_days: None,
            });
        }

        let resolved: PolicyRow = if let Some(raw_token) = cleaned_token {
            if !raw_token.starts_with(TOKEN_PREFIX) {
                let who = cleaned_agent.unwrap_or("unknown");
                self.record_audit(
                    who,
                    action,
                    &audit_domain,
                    "denied",
                    None,
                    Some("scoped token must start with lv_agt_"),
                )?;
                return Ok(deny_decision(
                    cleaned_agent.map(ToString::to_string),
                    "invalid_token_format",
                ));
            }
            let Some(row) = self.find_policy_by_token(raw_token)? else {
                let who = cleaned_agent.unwrap_or("unknown");
                self.record_audit(
                    who,
                    action,
                    &audit_domain,
                    "denied",
                    None,
                    Some("invalid or unrecognized scoped token"),
                )?;
                return Ok(deny_decision(
                    cleaned_agent.map(ToString::to_string),
                    "invalid_token",
                ));
            };
            if let Some(req_agent) = cleaned_agent {
                if req_agent != row.policy.agent_id {
                    self.record_audit(
                        &row.policy.agent_id,
                        action,
                        &audit_domain,
                        "denied",
                        None,
                        Some(&format!(
                            "requested agent_id '{req_agent}' does not match token owner '{}'",
                            row.policy.agent_id
                        )),
                    )?;
                    return Ok(deny_decision(
                        Some(row.policy.agent_id),
                        "agent_id_mismatch",
                    ));
                }
            }
            row
        } else {
            let req_agent = cleaned_agent.unwrap_or("unknown");
            let Some(row) = self.load_policy_row(req_agent)? else {
                self.record_audit(
                    req_agent,
                    action,
                    &audit_domain,
                    "denied",
                    None,
                    Some("unknown agent policy"),
                )?;
                return Ok(deny_decision(Some(req_agent.to_string()), "unknown_agent"));
            };
            if row.token_hash.is_some() {
                self.record_audit(
                    &row.policy.agent_id,
                    action,
                    &audit_domain,
                    "denied",
                    None,
                    Some("scoped token required for this agent policy"),
                )?;
                return Ok(deny_decision(Some(row.policy.agent_id), "token_required"));
            }
            row
        };

        let policy = &resolved.policy;

        // 1. Policy status check.
        if !policy.status.eq_ignore_ascii_case("active") {
            let reason = format!("policy_status_{}", policy.status.to_ascii_lowercase());
            self.record_audit(
                &policy.agent_id,
                action,
                &audit_domain,
                "denied",
                None,
                Some(&format!("policy is not active (status={})", policy.status)),
            )?;
            return Ok(deny_with_policy(policy, &reason));
        }

        // 2. Expiration check if `expires_at` is present.
        if let Some(ref exp_raw) = resolved.expires_at {
            if let Some(exp_epoch) = parse_timestamp_epoch(exp_raw) {
                if Utc::now().timestamp() > exp_epoch {
                    self.record_audit(
                        &policy.agent_id,
                        action,
                        &audit_domain,
                        "denied",
                        None,
                        Some("policy has expired"),
                    )?;
                    return Ok(deny_with_policy(policy, "policy_expired"));
                }
            }
        }

        // 3. Receipt / evidence access check.
        if requires_receipts(action) && !policy.allow_receipts {
            self.record_audit(
                &policy.agent_id,
                action,
                &audit_domain,
                "denied",
                None,
                Some("receipt/evidence inspection is disallowed by policy"),
            )?;
            return Ok(deny_with_policy(policy, "receipts_not_allowed"));
        }

        // 4. Write / mutation check.
        if requires_writes(action) && !policy.allow_writes {
            self.record_audit(
                &policy.agent_id,
                action,
                &audit_domain,
                "denied",
                None,
                Some("write action is disallowed by policy"),
            )?;
            return Ok(deny_with_policy(policy, "writes_not_allowed"));
        }

        // 5. Domain scope check.
        let has_wildcard = policy.allowed_domains.iter().any(|d| d == "*");
        if !has_wildcard {
            if policy.allowed_domains.is_empty() {
                self.record_audit(
                    &policy.agent_id,
                    action,
                    &audit_domain,
                    "denied",
                    None,
                    Some("policy grants zero allowed domains"),
                )?;
                return Ok(deny_with_policy(policy, "no_allowed_domains"));
            }
            for req_dom in requested_domains {
                let allowed = policy
                    .allowed_domains
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(req_dom));
                if !allowed {
                    let detail = format!("domain '{req_dom}' is outside allowed scopes");
                    self.record_audit(
                        &policy.agent_id,
                        action,
                        req_dom,
                        "denied",
                        None,
                        Some(&detail),
                    )?;
                    return Ok(deny_with_policy(
                        policy,
                        &format!("domain_not_allowed:{req_dom}"),
                    ));
                }
            }
        }

        // 6. Lookback window enforcement (`max_lookback_days`).
        if let Some(max_days) = policy.max_lookback_days {
            if let Some(req_since) = requested_since_epoch {
                let lookback_secs = max_days.max(0).saturating_mul(86_400);
                let min_allowed_epoch = Utc::now().timestamp().saturating_sub(lookback_secs);
                if req_since < min_allowed_epoch {
                    let detail = format!(
                        "requested since_epoch {req_since} exceeds max_lookback_days={max_days}"
                    );
                    self.record_audit(
                        &policy.agent_id,
                        action,
                        &audit_domain,
                        "denied",
                        None,
                        Some(&detail),
                    )?;
                    return Ok(deny_with_policy(policy, "lookback_exceeds_policy"));
                }
            }
        }

        // Allowed: update `last_used_at` (when policy lives in v1 SQLite) and write audit entry.
        if !resolved.from_legacy {
            let now = Utc::now().to_rfc3339();
            let _ = self.sqlite.with_conn(|conn| {
                conn.execute(
                    "UPDATE agent_access_policies SET last_used_at = ?1 WHERE agent_id = ?2",
                    params![now, policy.agent_id],
                )?;
                Ok(())
            });
        }
        self.record_audit(
            &policy.agent_id,
            action,
            &audit_domain,
            "allowed",
            None,
            Some("policy check passed"),
        )?;

        Ok(AccessDecision {
            allowed: true,
            agent_id: Some(policy.agent_id.clone()),
            reason: "allowed".to_string(),
            allowed_domains: Some(policy.allowed_domains.clone()),
            allow_receipts: policy.allow_receipts,
            max_lookback_days: policy.max_lookback_days,
        })
    }

    /// Lists recent entries from `agent_access_audit` ordered newest-first.
    pub fn list_audit_entries(&self, limit: usize) -> Result<Vec<AccessAuditEntry>, StoreError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        self.sqlite.with_conn(|conn| {
            let mut stmt = conn.prepare(
                r#"
                SELECT id, timestamp, agent_id, tool_name, domain, decision, knock_id, detail
                FROM agent_access_audit
                ORDER BY id DESC
                LIMIT ?1
                "#,
            )?;
            let rows = stmt
                .query_map(params![limit as i64], |row| {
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
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    fn record_audit(
        &self,
        agent_id: &str,
        tool_name: &str,
        domain: &str,
        decision: &str,
        knock_id: Option<&str>,
        detail: Option<&str>,
    ) -> Result<(), StoreError> {
        let ts = Utc::now().to_rfc3339();
        self.sqlite.with_conn(|conn| {
            conn.execute(
                r#"
                INSERT INTO agent_access_audit (
                    timestamp, agent_id, tool_name, domain, decision, knock_id, detail
                )
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                "#,
                params![ts, agent_id, tool_name, domain, decision, knock_id, detail],
            )?;
            Ok(())
        })
    }

    fn load_policy_row(&self, agent_id: &str) -> Result<Option<PolicyRow>, StoreError> {
        let local = self.sqlite.with_conn(|conn| {
            conn.query_row(
                r#"
                SELECT agent_id, display_name, token_hash, status, allowed_domains_json,
                       allow_receipts, allow_writes, max_lookback_days, expires_at
                FROM agent_access_policies
                WHERE agent_id = ?1
                "#,
                params![agent_id],
                parse_sqlite_policy_row,
            )
            .optional()
            .map_err(StoreError::from)
        })?;
        if local.is_some() {
            return Ok(local);
        }
        if let Some(ref legacy) = self.legacy {
            if let Some(rec) = legacy.load_policy_record(agent_id)? {
                return Ok(Some(policy_row_from_legacy(rec)));
            }
        }
        Ok(None)
    }

    fn find_policy_by_token(&self, raw_token: &str) -> Result<Option<PolicyRow>, StoreError> {
        let candidate_hash = hash_token(raw_token);
        let local = self.sqlite.with_conn(|conn| {
            let mut stmt = conn.prepare(
                r#"
                SELECT agent_id, display_name, token_hash, status, allowed_domains_json,
                       allow_receipts, allow_writes, max_lookback_days, expires_at
                FROM agent_access_policies
                WHERE token_hash IS NOT NULL
                "#,
            )?;
            let rows = stmt.query_map([], parse_sqlite_policy_row)?;
            let mut matched = None;
            for row in rows {
                let rec = row?;
                if let Some(ref stored_hash) = rec.token_hash {
                    if verify_token_hash(raw_token, stored_hash) {
                        matched = Some(rec);
                    }
                }
            }
            Ok(matched)
        })?;
        if local.is_some() {
            return Ok(local);
        }
        if let Some(ref legacy) = self.legacy {
            if let Some(rec) = legacy.find_policy_record_by_token_hash(&candidate_hash)? {
                return Ok(Some(policy_row_from_legacy(rec)));
            }
        }
        Ok(None)
    }
}

fn generate_scoped_token() -> String {
    // Combine three CSPRNG-backed ULIDs (240 bits of random entropy) through SHA-256.
    let mut hasher = Sha256::new();
    for _ in 0..3 {
        hasher.update(Ulid::generate().to_bytes());
    }
    let digest = hex::encode(hasher.finalize());
    format!("{TOKEN_PREFIX}{digest}")
}

fn parse_sqlite_policy_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<PolicyRow> {
    let agent_id: String = row.get(0)?;
    let display_name: String = row.get(1)?;
    let token_hash: Option<String> = row.get(2)?;
    let status: String = row.get(3)?;
    let domains_json: String = row.get(4)?;
    let allow_receipts: i64 = row.get(5)?;
    let allow_writes: i64 = row.get(6)?;
    let max_lookback_days: Option<i64> = row.get(7)?;
    let expires_at: Option<String> = row.get(8)?;

    let allowed_domains: Vec<String> = serde_json::from_str(&domains_json).unwrap_or_default();
    Ok(PolicyRow {
        policy: AgentAccessPolicy {
            agent_id,
            display_name,
            allowed_domains,
            allow_receipts: allow_receipts != 0,
            allow_writes: allow_writes != 0,
            max_lookback_days,
            status,
        },
        token_hash,
        expires_at,
        from_legacy: false,
    })
}

fn policy_row_from_legacy(rec: LegacyPolicyRecord) -> PolicyRow {
    PolicyRow {
        policy: rec.policy,
        token_hash: rec.token_hash,
        expires_at: rec.expires_at,
        from_legacy: true,
    }
}

fn requires_receipts(action: &str) -> bool {
    let lower = action.trim().to_ascii_lowercase();
    lower == "evidence"
        || lower == "receipt"
        || lower == "get_evidence"
        || lower == "read_receipt"
        || lower.starts_with("evidence:")
        || lower.starts_with("receipt:")
}

fn requires_writes(action: &str) -> bool {
    let lower = action.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "write" | "upsert" | "delete" | "branch" | "compact" | "mutate"
    ) || lower.starts_with("write:")
        || lower.starts_with("mutate:")
}

fn deny_decision(agent_id: Option<String>, reason: &str) -> AccessDecision {
    AccessDecision {
        allowed: false,
        agent_id,
        reason: reason.to_string(),
        allowed_domains: None,
        allow_receipts: false,
        max_lookback_days: None,
    }
}

fn deny_with_policy(policy: &AgentAccessPolicy, reason: &str) -> AccessDecision {
    AccessDecision {
        allowed: false,
        agent_id: Some(policy.agent_id.clone()),
        reason: reason.to_string(),
        allowed_domains: Some(policy.allowed_domains.clone()),
        allow_receipts: policy.allow_receipts,
        max_lookback_days: policy.max_lookback_days,
    }
}
