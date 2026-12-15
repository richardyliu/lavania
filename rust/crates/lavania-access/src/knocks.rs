//! Sub-millisecond async Knock-to-Ask broker backed by `tokio::sync::oneshot`
//! and SQLite `knock_requests` with fail-closed TTL expiration and atomic
//! `approved_domain` policy expansion.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use parking_lot::Mutex;
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;
use tokio::time::{interval_at, sleep, Instant, MissedTickBehavior};
use tracing::{debug, info};
use ulid::Ulid;

use crate::policies::{
    parse_iso_timestamp, preset_display_name, scrub_and_clip_text, validate_agent_id,
    validate_domain_token, PolicyStore,
};
use crate::{AccessError, KnockDecision, KnockRequestRecord, ResolveAction};

/// Maximum characters stored in `knock_requests.query_preview` after L0 scrubbing.
pub const MAX_QUERY_PREVIEW_CHARS: usize = 200;

/// Default TTL in seconds for demo or unspecified knocks.
pub const DEFAULT_KNOCK_TTL_SECS: u64 = 60;

/// Interval for cross-process DB fallback polling (in-process wakeups use oneshot in <1 ms).
const CROSS_PROCESS_POLL_INTERVAL: Duration = Duration::from_millis(200);

const KNOCK_SELECT_COLUMNS: &str = "id, agent_id, agent_name, tool_name, requested_domain, \
    query_preview, status, created_at, expires_at, decided_at";

/// Snapshot of active pending knocks and recent resolved knocks.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnocksSnapshot {
    pub pending: Vec<KnockRequestRecord>,
    pub recent: Vec<KnockRequestRecord>,
}

struct PendingKnockSlot {
    sender: oneshot::Sender<KnockDecision>,
}

/// Guard that guarantees removal of a waiter slot if an awaiting knock future is cancelled.
struct WaiterCleanupGuard {
    waiters: Arc<Mutex<HashMap<String, PendingKnockSlot>>>,
    knock_id: String,
}

impl Drop for WaiterCleanupGuard {
    fn drop(&mut self) {
        self.waiters.lock().remove(&self.knock_id);
    }
}

/// Scrubs hard secrets via `lavania_privacy::scrub_l0()` and clips to `max_chars`.
pub fn scrub_preview(raw_preview: &str, max_chars: usize) -> String {
    scrub_and_clip_text(raw_preview, max_chars)
}

/// Thread-safe async coordinator for live Knock-to-Ask approvals.
#[derive(Clone)]
pub struct KnockBroker {
    policies: PolicyStore,
    waiters: Arc<Mutex<HashMap<String, PendingKnockSlot>>>,
}

impl std::fmt::Debug for KnockBroker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KnockBroker")
            .field("active_waiters", &self.waiters.lock().len())
            .finish()
    }
}

impl KnockBroker {
    /// Creates a new [`KnockBroker`] backed by `policies`.
    pub fn new(policies: PolicyStore) -> Self {
        Self {
            policies,
            waiters: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Persists an L0-scrubbed pending knock request and awaits human approval or fail-closed
    /// TTL expiration.
    pub async fn request_knock(
        &self,
        agent_id: &str,
        requested_domain: &str,
        tool_name: &str,
        raw_preview: &str,
        ttl_secs: u64,
    ) -> Result<KnockDecision, AccessError> {
        let (_, decision) = self
            .request_knock_with_id(agent_id, requested_domain, tool_name, raw_preview, ttl_secs)
            .await?;
        Ok(decision)
    }

    /// Like [`KnockBroker::request_knock`], also returning the persisted `knock_id` for auditing.
    pub async fn request_knock_with_id(
        &self,
        agent_id: &str,
        requested_domain: &str,
        tool_name: &str,
        raw_preview: &str,
        ttl_secs: u64,
    ) -> Result<(String, KnockDecision), AccessError> {
        let cleaned_agent = validate_agent_id(agent_id)?;
        let cleaned_domain = validate_domain_token(requested_domain, false)?;
        if ttl_secs == 0 {
            return Err(AccessError::InvalidInput(
                "ttl_secs must be positive".to_string(),
            ));
        }

        let display_name = self.resolve_display_name(&cleaned_agent)?;
        let safe_preview = scrub_preview(raw_preview, MAX_QUERY_PREVIEW_CHARS);
        let knock_id = format!("knk_{}", Ulid::generate().to_string().to_ascii_lowercase());
        let now = Utc::now();
        let expires_at = now + chrono::Duration::seconds(ttl_secs as i64);
        let created_iso = now.to_rfc3339();
        let expires_iso = expires_at.to_rfc3339();
        let tool_clean = tool_name.trim();
        let tool_label = if tool_clean.is_empty() {
            "unknown_tool"
        } else {
            tool_clean
        };

        let (tx, mut rx) = oneshot::channel::<KnockDecision>();

        // Register in-process waiter BEFORE inserting into SQLite so any immediate
        // resolver that reads the newly inserted row can signal the oneshot right away.
        self.waiters
            .lock()
            .insert(knock_id.clone(), PendingKnockSlot { sender: tx });
        let _cleanup = WaiterCleanupGuard {
            waiters: Arc::clone(&self.waiters),
            knock_id: knock_id.clone(),
        };

        self.policies.with_conn(|conn| {
            conn.execute(
                r#"
                INSERT INTO knock_requests (
                    id, agent_id, agent_name, tool_name, requested_domain,
                    query_preview, status, created_at, expires_at, decided_at
                )
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'pending', ?7, ?8, NULL)
                "#,
                params![
                    knock_id,
                    cleaned_agent,
                    display_name,
                    tool_label,
                    cleaned_domain,
                    safe_preview,
                    created_iso,
                    expires_iso,
                ],
            )?;
            Ok(())
        })?;

        debug!(
            knock_id = %knock_id,
            agent_id = %cleaned_agent,
            domain = %cleaned_domain,
            ttl_secs,
            "registered pending knock request"
        );

        let deadline = sleep(Duration::from_secs(ttl_secs));
        tokio::pin!(deadline);

        let is_file_backed = self.policies.is_file_backed();
        let mut poll = interval_at(
            Instant::now() + CROSS_PROCESS_POLL_INTERVAL,
            CROSS_PROCESS_POLL_INTERVAL,
        );
        poll.set_missed_tick_behavior(MissedTickBehavior::Delay);

        let decision = loop {
            tokio::select! {
                biased;
                res = &mut rx => {
                    match res {
                        Ok(dec) => break dec,
                        Err(_) => {
                            // Channel dropped without a resolution -> fail closed.
                            break self.expire_or_read_final(&knock_id)?;
                        }
                    }
                }
                _ = &mut deadline => {
                    // Fail-closed TTL expiration.
                    break self.expire_or_read_final(&knock_id)?;
                }
                _ = poll.tick(), if is_file_backed => {
                    // Cross-process resolution detection (e.g., stdio MCP waiting on daemon).
                    if let Some(dec) = self.check_resolved_in_db(&knock_id)? {
                        break dec;
                    }
                }
            }
        };

        Ok((knock_id, decision))
    }

    /// Expires any past-TTL pending knocks and returns all active pending knocks with
    /// live `remaining_ttl_seconds`.
    pub fn list_pending_knocks(&self) -> Result<Vec<KnockRequestRecord>, AccessError> {
        Ok(self.list_knocks(false, 500)?.pending)
    }

    /// Expires overdue pending knocks and returns both active pending and (optionally) recent
    /// resolved knock records.
    pub fn list_knocks(
        &self,
        include_resolved: bool,
        limit: usize,
    ) -> Result<KnocksSnapshot, AccessError> {
        let bounded_limit = limit.clamp(1, 500);
        let now = Utc::now();
        let now_iso = now.to_rfc3339();

        let (active_pending, expired_ids, recent) = self.policies.with_conn(|conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

            let pending_sql = format!(
                "SELECT {KNOCK_SELECT_COLUMNS} FROM knock_requests \
                 WHERE status = 'pending' ORDER BY created_at DESC"
            );
            let candidates: Vec<KnockRequestRecord> = {
                let mut stmt = tx.prepare(&pending_sql)?;
                let rows = stmt
                    .query_map([], |row| parse_knock_row(row, now))?
                    .collect::<Result<Vec<_>, _>>()?;
                rows
            };

            let mut expired_ids = Vec::new();
            let mut active = Vec::new();
            for rec in candidates {
                let is_overdue = parse_iso_timestamp(&rec.expires_at)
                    .map(|exp| exp <= now)
                    .unwrap_or(true);
                if is_overdue {
                    expired_ids.push(rec.id);
                } else {
                    active.push(rec);
                }
            }

            for knock_id in &expired_ids {
                tx.execute(
                    r#"
                    UPDATE knock_requests
                       SET status = 'expired',
                           decided_at = ?1
                     WHERE id = ?2 AND status = 'pending'
                    "#,
                    params![now_iso, knock_id],
                )?;
            }

            let recent = if include_resolved {
                let recent_sql = format!(
                    "SELECT {KNOCK_SELECT_COLUMNS} FROM knock_requests \
                     WHERE status != 'pending' \
                     ORDER BY COALESCE(decided_at, created_at) DESC LIMIT ?1"
                );
                let mut stmt = tx.prepare(&recent_sql)?;
                let rows = stmt
                    .query_map(params![bounded_limit as i64], |row| {
                        parse_knock_row(row, now)
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                rows
            } else {
                Vec::new()
            };

            tx.commit()?;
            active.truncate(bounded_limit);
            Ok((active, expired_ids, recent))
        })?;

        for knock_id in expired_ids {
            self.signal_waiter(
                &knock_id,
                KnockDecision::Denied("knock_expired".to_string()),
            );
        }

        Ok(KnocksSnapshot {
            pending: active_pending,
            recent,
        })
    }

    /// Resolves a pending knock (`approved_once`, `approved_domain`, or `denied`),
    /// atomically expanding `agent_access_policies.allowed_domains_json` on
    /// `ResolveAction::ApprovedDomain`, and wakes any awaiting caller in `< 2 ms`.
    pub fn resolve_knock(
        &self,
        knock_id: &str,
        action: ResolveAction,
    ) -> Result<KnockRequestRecord, AccessError> {
        let cleaned_id = knock_id.trim();
        if cleaned_id.is_empty() {
            return Err(AccessError::InvalidInput(
                "knock_id must not be empty".to_string(),
            ));
        }

        let now = Utc::now();
        let now_iso = now.to_rfc3339();
        let select_sql = format!("SELECT {KNOCK_SELECT_COLUMNS} FROM knock_requests WHERE id = ?1");

        let (record, signal_decision) = self.policies.with_conn(|conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let Some(existing) = tx
                .query_row(&select_sql, params![cleaned_id], |row| {
                    parse_knock_row(row, now)
                })
                .optional()?
            else {
                return Err(AccessError::NotFound(format!(
                    "knock request '{cleaned_id}' not found"
                )));
            };

            if existing.status != "pending" {
                tx.commit()?;
                return Ok((existing, None));
            }

            let is_overdue = parse_iso_timestamp(&existing.expires_at)
                .map(|exp| exp <= now)
                .unwrap_or(true);

            if is_overdue {
                tx.execute(
                    r#"
                    UPDATE knock_requests
                       SET status = 'expired',
                           decided_at = ?1
                     WHERE id = ?2 AND status = 'pending'
                    "#,
                    params![now_iso, cleaned_id],
                )?;
                let updated = tx.query_row(&select_sql, params![cleaned_id], |row| {
                    parse_knock_row(row, now)
                })?;
                tx.commit()?;
                return Ok((
                    updated,
                    Some(KnockDecision::Denied("knock_expired".to_string())),
                ));
            }

            tx.execute(
                r#"
                UPDATE knock_requests
                   SET status = ?1,
                       decided_at = ?2
                 WHERE id = ?3 AND status = 'pending'
                "#,
                params![action.as_str(), now_iso, cleaned_id],
            )?;

            if action == ResolveAction::ApprovedDomain {
                let policy_domains_raw: Option<String> = tx
                    .query_row(
                        "SELECT allowed_domains_json FROM agent_access_policies WHERE agent_id = ?1",
                        params![existing.agent_id],
                        |row| row.get(0),
                    )
                    .optional()?;

                if let Some(domains_json) = policy_domains_raw {
                    let mut domains: Vec<String> =
                        serde_json::from_str(&domains_json).unwrap_or_default();
                    let already_allowed = domains
                        .iter()
                        .any(|d| d == "*" || d.eq_ignore_ascii_case(&existing.requested_domain));
                    if !already_allowed {
                        domains.push(existing.requested_domain.clone());
                        let updated_json = serde_json::to_string(&domains)
                            .map_err(|e| AccessError::InvalidInput(e.to_string()))?;
                        tx.execute(
                            r#"
                            UPDATE agent_access_policies
                               SET allowed_domains_json = ?1,
                                   updated_at = ?2
                             WHERE agent_id = ?3
                            "#,
                            params![updated_json, now_iso, existing.agent_id],
                        )?;
                    }
                }
            }

            let updated = tx.query_row(&select_sql, params![cleaned_id], |row| {
                parse_knock_row(row, now)
            })?;
            tx.commit()?;

            let decision = match action {
                ResolveAction::ApprovedOnce => KnockDecision::ApprovedOnce,
                ResolveAction::ApprovedDomain => KnockDecision::ApprovedDomain,
                ResolveAction::Denied => KnockDecision::Denied("knock_denied".to_string()),
            };
            Ok((updated, Some(decision)))
        })?;

        if let Some(decision) = signal_decision {
            self.signal_waiter(cleaned_id, decision);
            info!(
                knock_id = %cleaned_id,
                action = %action.as_str(),
                "resolved knock request"
            );
        }

        Ok(record)
    }

    /// Creates a non-blocking live pending knock (default 60s TTL) visible to SwiftUI Menu Bar
    /// and `AgentsMCPView`.
    pub fn trigger_demo_knock(
        &self,
        agent_id: &str,
        domain: &str,
        preview: &str,
    ) -> Result<KnockRequestRecord, AccessError> {
        self.trigger_demo_knock_with_options(
            agent_id,
            domain,
            "lavania_search",
            preview,
            DEFAULT_KNOCK_TTL_SECS,
        )
    }

    /// Creates a non-blocking live pending knock with explicit `tool_name` and `ttl_secs`.
    pub fn trigger_demo_knock_with_options(
        &self,
        agent_id: &str,
        domain: &str,
        tool_name: &str,
        preview: &str,
        ttl_secs: u64,
    ) -> Result<KnockRequestRecord, AccessError> {
        let cleaned_agent = validate_agent_id(agent_id)?;
        let cleaned_domain = validate_domain_token(domain, false)?;
        if ttl_secs == 0 {
            return Err(AccessError::InvalidInput(
                "ttl_secs must be positive".to_string(),
            ));
        }

        let display_name = self.resolve_display_name(&cleaned_agent)?;
        let safe_preview = scrub_preview(preview, MAX_QUERY_PREVIEW_CHARS);
        let knock_id = format!("knk_{}", Ulid::generate().to_string().to_ascii_lowercase());
        let now = Utc::now();
        let expires_at = now + chrono::Duration::seconds(ttl_secs as i64);
        let created_iso = now.to_rfc3339();
        let expires_iso = expires_at.to_rfc3339();
        let tool_label = if tool_name.trim().is_empty() {
            "lavania_search"
        } else {
            tool_name.trim()
        };

        let select_sql = format!("SELECT {KNOCK_SELECT_COLUMNS} FROM knock_requests WHERE id = ?1");

        self.policies.with_conn(|conn| {
            conn.execute(
                r#"
                INSERT INTO knock_requests (
                    id, agent_id, agent_name, tool_name, requested_domain,
                    query_preview, status, created_at, expires_at, decided_at
                )
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'pending', ?7, ?8, NULL)
                "#,
                params![
                    knock_id,
                    cleaned_agent,
                    display_name,
                    tool_label,
                    cleaned_domain,
                    safe_preview,
                    created_iso,
                    expires_iso,
                ],
            )?;
            let rec = conn.query_row(&select_sql, params![knock_id], |row| {
                parse_knock_row(row, now)
            })?;
            Ok(rec)
        })
    }

    fn signal_waiter(&self, knock_id: &str, decision: KnockDecision) {
        let slot = self.waiters.lock().remove(knock_id);
        if let Some(slot) = slot {
            let _ = slot.sender.send(decision);
        }
    }

    fn resolve_display_name(&self, agent_id: &str) -> Result<String, AccessError> {
        if let Some(policy) = self.policies.get_policy(agent_id)? {
            return Ok(policy.display_name);
        }
        if let Some(preset_name) = preset_display_name(agent_id) {
            return Ok(preset_name.to_string());
        }
        Ok(agent_id.to_string())
    }

    fn check_resolved_in_db(&self, knock_id: &str) -> Result<Option<KnockDecision>, AccessError> {
        self.policies.with_conn(|conn| {
            let status: Option<String> = conn
                .query_row(
                    "SELECT status FROM knock_requests WHERE id = ?1",
                    params![knock_id],
                    |row| row.get(0),
                )
                .optional()?;
            Ok(status.and_then(|s| status_to_decision(&s)))
        })
    }

    fn expire_or_read_final(&self, knock_id: &str) -> Result<KnockDecision, AccessError> {
        let now_iso = Utc::now().to_rfc3339();
        self.policies.with_conn(|conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute(
                r#"
                UPDATE knock_requests
                   SET status = 'expired',
                       decided_at = ?1
                 WHERE id = ?2 AND status = 'pending'
                "#,
                params![now_iso, knock_id],
            )?;
            let final_status: Option<String> = tx
                .query_row(
                    "SELECT status FROM knock_requests WHERE id = ?1",
                    params![knock_id],
                    |row| row.get(0),
                )
                .optional()?;
            tx.commit()?;
            Ok(final_status
                .as_deref()
                .and_then(status_to_decision)
                .unwrap_or_else(|| KnockDecision::Denied("knock_expired".to_string())))
        })
    }
}

fn status_to_decision(status: &str) -> Option<KnockDecision> {
    match status {
        "pending" => None,
        "approved_once" => Some(KnockDecision::ApprovedOnce),
        "approved_domain" => Some(KnockDecision::ApprovedDomain),
        "denied" => Some(KnockDecision::Denied("knock_denied".to_string())),
        "expired" => Some(KnockDecision::Denied("knock_expired".to_string())),
        _ => Some(KnockDecision::Denied("knock_expired".to_string())),
    }
}

fn parse_knock_row(
    row: &rusqlite::Row<'_>,
    now: DateTime<Utc>,
) -> rusqlite::Result<KnockRequestRecord> {
    let id: String = row.get(0)?;
    let agent_id: String = row.get(1)?;
    let display_name: String = row.get(2)?;
    let tool_name: String = row.get(3)?;
    let requested_domain: String = row.get(4)?;
    let query_preview: String = row.get(5)?;
    let status: String = row.get(6)?;
    let created_at: String = row.get(7)?;
    let expires_at: String = row.get(8)?;
    let resolved_at: Option<String> = row.get(9)?;

    let remaining_ttl_seconds = if status == "pending" {
        parse_iso_timestamp(&expires_at)
            .map(|exp| (exp - now).num_seconds().max(0))
            .unwrap_or(0)
    } else {
        0
    };

    Ok(KnockRequestRecord {
        id,
        agent_id,
        display_name,
        requested_domain,
        tool_name,
        query_preview,
        status,
        created_at,
        expires_at,
        remaining_ttl_seconds,
        resolved_at,
    })
}
