//! Scoped MCP/CLI [`AccessEnforcer`] enforcing status/expiry, write & receipt
//! gates, temporal lookback clamping, domain allowlists, live Knock-to-Ask
//! approvals, and mandatory `agent_access_audit` logging.

use chrono::Utc;

use crate::knocks::{KnockBroker, DEFAULT_KNOCK_TTL_SECS};
use crate::policies::{validate_domain_token, PolicyRecord, PolicyStore};
use crate::{AccessError, AccessRequest, AuthIdentity, EnforcementOutcome, KnockDecision};

/// Clamps an optional requested lookback window against an optional policy ceiling.
pub fn clamp_lookback_days(requested: Option<i64>, max_lookback: Option<i64>) -> Option<i64> {
    match (requested, max_lookback) {
        (Some(req), Some(max)) => Some(req.max(1).min(max.max(1))),
        (None, Some(max)) => Some(max.max(1)),
        (Some(req), None) => Some(req.max(1)),
        (None, None) => None,
    }
}

/// Infers a canonical access-control domain from a tool name and query text.
pub fn infer_domain(tool_name: &str, query_preview: &str) -> &'static str {
    let tool = tool_name.trim().to_ascii_lowercase();
    match tool.as_str() {
        "query_health_metrics" => return "health",
        "behavior_patterns" => return "playbooks",
        "search_captures" | "read_recent_capture" | "current_context" | "related_events" => {
            return "raw_captures"
        }
        _ => {}
    }

    let q = query_preview.to_ascii_lowercase();
    if [
        "health",
        "sleep",
        "heart rate",
        "hrv",
        "workout",
        "medical",
        "doctor",
        "symptom",
        "medication",
    ]
    .iter()
    .any(|kw| q.contains(kw))
    {
        return "health";
    }
    if [
        "calendar",
        "schedule",
        "meeting",
        "appointment",
        "flight",
        "itinerary",
        "standup",
    ]
    .iter()
    .any(|kw| q.contains(kw))
    {
        return "calendar";
    }
    if ["playbook", "workflow", "routine", "habit"]
        .iter()
        .any(|kw| q.contains(kw))
    {
        return "playbooks";
    }
    if [
        "personal", "family", "home", "vacation", "hobby", "birthday", "finance", "bank",
    ]
    .iter()
    .any(|kw| q.contains(kw))
    {
        return "personal";
    }

    "work"
}

/// Policy enforcement point combining [`PolicyStore`] and [`KnockBroker`].
#[derive(Clone, Debug)]
pub struct AccessEnforcer {
    policies: PolicyStore,
    knocks: KnockBroker,
}

impl AccessEnforcer {
    /// Creates a new [`AccessEnforcer`].
    pub fn new(policies: PolicyStore, knocks: KnockBroker) -> Self {
        Self { policies, knocks }
    }

    /// Returns a reference to the underlying [`PolicyStore`].
    pub fn policies(&self) -> &PolicyStore {
        &self.policies
    }

    /// Returns a reference to the underlying [`KnockBroker`].
    pub fn knocks(&self) -> &KnockBroker {
        &self.knocks
    }

    /// Enforces access control for `identity` against `req`, invoking [`KnockBroker`]
    /// when a visitor requests an out-of-scope domain under `knock_policy == "knock"`,
    /// and persisting EVERY visitor allow/deny/knock outcome to `agent_access_audit`.
    pub async fn enforce(
        &self,
        identity: &AuthIdentity,
        req: &AccessRequest,
    ) -> Result<EnforcementOutcome, AccessError> {
        let domain = validate_domain_token(&req.domain, false)?;
        let tool_name = if req.tool_name.trim().is_empty() {
            "unknown_tool"
        } else {
            req.tool_name.trim()
        };

        match identity {
            AuthIdentity::Owner => Ok(EnforcementOutcome {
                allowed: true,
                reason: "owner".to_string(),
                allow_receipts: true,
                effective_lookback_days: req.requested_lookback_days,
                knock_id: None,
            }),
            AuthIdentity::Visitor(visitor_policy) => {
                // Reload live policy from SQLite so revocations, status changes, and
                // approved_domain expansions take effect immediately.
                let effective = match self.policies.get_policy(&visitor_policy.agent_id)? {
                    Some(live) => live,
                    None => PolicyRecord {
                        agent_id: visitor_policy.agent_id.clone(),
                        display_name: visitor_policy.display_name.clone(),
                        has_token: false,
                        token_prefix: None,
                        status: visitor_policy.status.clone(),
                        allowed_domains: visitor_policy.allowed_domains.clone(),
                        allow_receipts: visitor_policy.allow_receipts,
                        allow_writes: visitor_policy.allow_writes,
                        max_lookback_days: visitor_policy.max_lookback_days,
                        knock_policy: "knock".to_string(),
                        expires_at: None,
                        last_used_at: None,
                        created_at: Utc::now().to_rfc3339(),
                        updated_at: Utc::now().to_rfc3339(),
                    },
                };

                // 1. Reject if status != "active" (revoked/paused) or expired.
                if !effective.status.eq_ignore_ascii_case("active") {
                    let detail = format!("policy status is '{}'", effective.status);
                    self.policies.record_audit(
                        &effective.agent_id,
                        tool_name,
                        &domain,
                        "denied",
                        None,
                        Some(&detail),
                    )?;
                    return Ok(EnforcementOutcome {
                        allowed: false,
                        reason: format!("policy_{}", effective.status.to_ascii_lowercase()),
                        allow_receipts: false,
                        effective_lookback_days: None,
                        knock_id: None,
                    });
                }

                if effective.is_expired() {
                    self.policies.record_audit(
                        &effective.agent_id,
                        tool_name,
                        &domain,
                        "denied",
                        None,
                        Some("policy has expired"),
                    )?;
                    return Ok(EnforcementOutcome {
                        allowed: false,
                        reason: "policy_expired".to_string(),
                        allow_receipts: false,
                        effective_lookback_days: None,
                        knock_id: None,
                    });
                }

                // 2. Reject if write requested and writes are disabled.
                if req.is_write && !effective.allow_writes {
                    self.policies.record_audit(
                        &effective.agent_id,
                        tool_name,
                        &domain,
                        "denied",
                        None,
                        Some("write access is disabled for this agent"),
                    )?;
                    return Ok(EnforcementOutcome {
                        allowed: false,
                        reason: "writes_not_allowed".to_string(),
                        allow_receipts: false,
                        effective_lookback_days: None,
                        knock_id: None,
                    });
                }

                // 2b. Reject if raw receipts/evidence are strictly required and disabled.
                if req.wants_receipts && !effective.allow_receipts {
                    self.policies.record_audit(
                        &effective.agent_id,
                        tool_name,
                        &domain,
                        "denied",
                        None,
                        Some("receipt/evidence access is disabled for this agent"),
                    )?;
                    return Ok(EnforcementOutcome {
                        allowed: false,
                        reason: "receipts_not_allowed".to_string(),
                        allow_receipts: false,
                        effective_lookback_days: None,
                        knock_id: None,
                    });
                }

                // 3. Clamp lookback window to policy ceiling.
                let effective_lookback =
                    clamp_lookback_days(req.requested_lookback_days, effective.max_lookback_days);

                // 4. Check domain allowlist (`allowed_domains` contains `req.domain` or `*`).
                let domain_allowed = effective
                    .allowed_domains
                    .iter()
                    .any(|d| d == "*" || d.eq_ignore_ascii_case(&domain));

                let preview_detail =
                    (!req.query_preview.trim().is_empty()).then_some(req.query_preview.as_str());

                if domain_allowed {
                    self.policies.record_audit(
                        &effective.agent_id,
                        tool_name,
                        &domain,
                        "allowed",
                        None,
                        preview_detail,
                    )?;
                    return Ok(EnforcementOutcome {
                        allowed: true,
                        reason: "allowed".to_string(),
                        allow_receipts: effective.allow_receipts,
                        effective_lookback_days: effective_lookback,
                        knock_id: None,
                    });
                }

                // 5. Domain not in allowlist: apply knock_policy.
                match effective.knock_policy.as_str() {
                    "auto_allow" => {
                        self.policies.record_audit(
                            &effective.agent_id,
                            tool_name,
                            &domain,
                            "allowed",
                            None,
                            Some("allowed by auto_allow knock policy"),
                        )?;
                        Ok(EnforcementOutcome {
                            allowed: true,
                            reason: "auto_allow".to_string(),
                            allow_receipts: effective.allow_receipts,
                            effective_lookback_days: effective_lookback,
                            knock_id: None,
                        })
                    }
                    "auto_deny" => {
                        let detail =
                            format!("domain '{domain}' is outside allowed scope (auto_deny)");
                        self.policies.record_audit(
                            &effective.agent_id,
                            tool_name,
                            &domain,
                            "denied",
                            None,
                            Some(&detail),
                        )?;
                        Ok(EnforcementOutcome {
                            allowed: false,
                            reason: "domain_not_allowed".to_string(),
                            allow_receipts: false,
                            effective_lookback_days: effective_lookback,
                            knock_id: None,
                        })
                    }
                    _ => {
                        // Default / "knock": invoke live KnockBroker (fail-closed on timeout).
                        let ttl = if req.knock_ttl_seconds == 0 {
                            DEFAULT_KNOCK_TTL_SECS
                        } else {
                            req.knock_ttl_seconds
                        };
                        let (knock_id, decision) = self
                            .knocks
                            .request_knock_with_id(
                                &effective.agent_id,
                                &domain,
                                tool_name,
                                &req.query_preview,
                                ttl,
                            )
                            .await?;

                        match decision {
                            KnockDecision::ApprovedOnce => {
                                self.policies.record_audit(
                                    &effective.agent_id,
                                    tool_name,
                                    &domain,
                                    "knock_approved_once",
                                    Some(&knock_id),
                                    preview_detail,
                                )?;
                                Ok(EnforcementOutcome {
                                    allowed: true,
                                    reason: "knock_approved_once".to_string(),
                                    allow_receipts: effective.allow_receipts,
                                    effective_lookback_days: effective_lookback,
                                    knock_id: Some(knock_id),
                                })
                            }
                            KnockDecision::ApprovedDomain => {
                                self.policies.record_audit(
                                    &effective.agent_id,
                                    tool_name,
                                    &domain,
                                    "knock_approved_domain",
                                    Some(&knock_id),
                                    preview_detail,
                                )?;
                                Ok(EnforcementOutcome {
                                    allowed: true,
                                    reason: "knock_approved_domain".to_string(),
                                    allow_receipts: effective.allow_receipts,
                                    effective_lookback_days: effective_lookback,
                                    knock_id: Some(knock_id),
                                })
                            }
                            KnockDecision::Denied(reason) => {
                                let audit_decision = if reason == "knock_expired" {
                                    "knock_expired"
                                } else {
                                    "knock_denied"
                                };
                                self.policies.record_audit(
                                    &effective.agent_id,
                                    tool_name,
                                    &domain,
                                    audit_decision,
                                    Some(&knock_id),
                                    Some(&reason),
                                )?;
                                Ok(EnforcementOutcome {
                                    allowed: false,
                                    reason,
                                    allow_receipts: false,
                                    effective_lookback_days: effective_lookback,
                                    knock_id: Some(knock_id),
                                })
                            }
                        }
                    }
                }
            }
        }
    }
}
