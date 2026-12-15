//! Integration tests for `lavania-access`: policy CRUD & default presets,
//! CSPRNG `lv_agt_*` token lifecycle, constant-time bearer auth, sub-10ms live
//! async `KnockBroker` wakeups, atomic `ApprovedDomain` policy expansion,
//! fail-closed TTL expiration, L0 scrubbing, and `agent_access_audit`.

use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use lavania_access::{
    is_scoped_visitor_token, sha256_hex, AccessEnforcer, AccessError, AccessRequest, AuthIdentity,
    KnockBroker, KnockDecision, PolicyStore, PolicyUpsert, ResolveAction, MAX_QUERY_PREVIEW_CHARS,
    TOKEN_PREFIX,
};
use lavania_store::SqliteStore;
use rusqlite::Connection;
use tempfile::TempDir;

fn setup_file_backed() -> (
    TempDir,
    std::path::PathBuf,
    PolicyStore,
    KnockBroker,
    AccessEnforcer,
) {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("lavania.db");
    let sqlite = Arc::new(SqliteStore::open(&db_path).expect("open SqliteStore"));
    let policies = PolicyStore::new(sqlite);
    let knocks = KnockBroker::new(policies.clone());
    let enforcer = AccessEnforcer::new(policies.clone(), knocks.clone());
    (dir, db_path, policies, knocks, enforcer)
}

#[test]
fn policy_crud_and_default_presets_idempotent() {
    let (_dir, _db_path, policies, _knocks, _enforcer) = setup_file_backed();

    let inserted = policies
        .ensure_default_presets()
        .expect("seed default presets");
    assert_eq!(inserted, 5);

    // Second call must be idempotent.
    let inserted_again = policies
        .ensure_default_presets()
        .expect("re-seed default presets");
    assert_eq!(inserted_again, 0);

    let all = policies.list_policies().expect("list policies");
    let ids: Vec<&str> = all.iter().map(|p| p.agent_id.as_str()).collect();
    assert_eq!(
        ids,
        vec![
            "claude-code",
            "claude-desktop",
            "codex",
            "cursor-agent",
            "opencode"
        ]
    );

    let cursor = policies
        .get_policy("cursor-agent")
        .expect("get cursor-agent")
        .expect("cursor-agent exists");
    assert_eq!(cursor.display_name, "Cursor Agent");
    assert_eq!(cursor.allowed_domains, vec!["work", "playbooks"]);
    assert!(cursor.allow_receipts);
    assert!(!cursor.allow_writes);
    assert_eq!(cursor.max_lookback_days, Some(14));
    assert_eq!(cursor.knock_policy, "knock");
    assert_eq!(cursor.status, "active");
    assert!(!cursor.has_token);

    // Upsert a custom agent policy and then partially update it.
    let created = policies
        .upsert_policy(PolicyUpsert {
            agent_id: "custom-helper".to_string(),
            display_name: Some("Custom Helper".to_string()),
            allowed_domains: Some(vec!["work".to_string(), "calendar".to_string()]),
            allow_receipts: Some(false),
            allow_writes: Some(true),
            max_lookback_days: Some(Some(7)),
            knock_policy: Some("auto_deny".to_string()),
            status: Some("active".to_string()),
            expires_at: None,
        })
        .expect("create custom policy");
    assert_eq!(created.allowed_domains, vec!["work", "calendar"]);
    assert!(!created.allow_receipts);
    assert!(created.allow_writes);
    assert_eq!(created.max_lookback_days, Some(7));
    assert_eq!(created.knock_policy, "auto_deny");

    // Partial update clears max_lookback_days to unlimited while keeping domains.
    let updated = policies
        .upsert_policy(PolicyUpsert {
            agent_id: "custom-helper".to_string(),
            max_lookback_days: Some(None),
            knock_policy: Some("auto_allow".to_string()),
            ..PolicyUpsert::default()
        })
        .expect("update custom policy");
    assert_eq!(updated.allowed_domains, vec!["work", "calendar"]);
    assert_eq!(updated.max_lookback_days, None);
    assert_eq!(updated.knock_policy, "auto_allow");

    // Reject invalid inputs cleanly.
    assert!(matches!(
        policies.upsert_policy(PolicyUpsert {
            agent_id: "bad agent id!".to_string(),
            ..PolicyUpsert::default()
        }),
        Err(AccessError::InvalidInput(_))
    ));
    assert!(matches!(
        policies.upsert_policy(PolicyUpsert {
            agent_id: "custom-helper".to_string(),
            max_lookback_days: Some(Some(0)),
            ..PolicyUpsert::default()
        }),
        Err(AccessError::InvalidInput(_))
    ));
    assert!(matches!(
        policies.upsert_policy(PolicyUpsert {
            agent_id: "custom-helper".to_string(),
            status: Some("unknown".to_string()),
            ..PolicyUpsert::default()
        }),
        Err(AccessError::InvalidInput(_))
    ));
}

#[test]
fn token_lifecycle_rotation_revocation_and_constant_time_auth() {
    let (_dir, db_path, policies, _knocks, _enforcer) = setup_file_backed();
    policies.ensure_default_presets().expect("seed presets");

    let owner_token = "owner-master-token-local-test-0001";
    assert!(!is_scoped_visitor_token(owner_token));

    // Owner authentication succeeds in constant time.
    assert!(matches!(
        policies
            .authenticate_bearer(owner_token, owner_token)
            .expect("owner auth"),
        AuthIdentity::Owner
    ));

    // Wrong bearer token fails.
    assert!(matches!(
        policies.authenticate_bearer("wrong-token", owner_token),
        Err(AccessError::Unauthorized(_))
    ));

    // Issue scoped visitor token.
    let issued_1 = policies
        .issue_scoped_token("claude-code")
        .expect("issue token 1");
    let raw_1 = issued_1.expose_raw().to_string();
    assert!(raw_1.starts_with(TOKEN_PREFIX));
    assert_eq!(raw_1.len(), TOKEN_PREFIX.len() + 64);
    assert!(is_scoped_visitor_token(&raw_1));
    assert!(issued_1.token_prefix.starts_with(TOKEN_PREFIX));
    assert!(issued_1.token_prefix.ends_with("..."));

    // Debug impl MUST redact raw_token.
    let debug_repr = format!("{issued_1:?}");
    assert!(debug_repr.contains("[REDACTED]"));
    assert!(!debug_repr.contains(&raw_1));

    // SQLite MUST store ONLY SHA-256 hex digest + short prefix, NEVER the raw token.
    let inspect_conn = Connection::open(&db_path).expect("open db for inspection");
    let (stored_hash, stored_prefix): (Option<String>, Option<String>) = inspect_conn
        .query_row(
            "SELECT token_hash, token_prefix FROM agent_access_policies WHERE agent_id = 'claude-code'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("read stored hash");
    assert_eq!(stored_hash.as_deref(), Some(sha256_hex(&raw_1).as_str()));
    assert_eq!(
        stored_prefix.as_deref(),
        Some(issued_1.token_prefix.as_str())
    );
    assert_ne!(stored_hash.as_deref(), Some(raw_1.as_str()));

    // Authenticate with visitor token.
    let identity = policies
        .authenticate_bearer(&raw_1, owner_token)
        .expect("visitor auth");
    match identity {
        AuthIdentity::Visitor(p) => {
            assert_eq!(p.agent_id, "claude-code");
            assert!(p.allow_writes);
        }
        AuthIdentity::Owner => panic!("visitor token must not authenticate as owner"),
    }

    // last_used_at should be populated.
    let refreshed = policies
        .get_policy("claude-code")
        .expect("get policy")
        .expect("exists");
    assert!(refreshed.has_token);
    assert!(refreshed.last_used_at.is_some());

    // Rotate token: old token must fail immediately, new token must succeed.
    let issued_2 = policies
        .issue_scoped_token("claude-code")
        .expect("rotate token");
    let raw_2 = issued_2.expose_raw().to_string();
    assert_ne!(raw_1, raw_2);
    assert!(matches!(
        policies.authenticate_bearer(&raw_1, owner_token),
        Err(AccessError::Unauthorized(_))
    ));
    assert!(matches!(
        policies
            .authenticate_bearer(&raw_2, owner_token)
            .expect("rotated token auth"),
        AuthIdentity::Visitor(_)
    ));

    // Paused policy must reject bearer auth and policy-by-id auth.
    policies
        .upsert_policy(PolicyUpsert {
            agent_id: "claude-code".to_string(),
            status: Some("paused".to_string()),
            ..PolicyUpsert::default()
        })
        .expect("pause policy");
    assert!(matches!(
        policies.authenticate_bearer(&raw_2, owner_token),
        Err(AccessError::Unauthorized(_))
    ));
    assert!(matches!(
        policies.authenticate_policy_by_id("claude-code"),
        Err(AccessError::Unauthorized(_))
    ));

    // Reactivate, then set past expiration -> must reject.
    let past = (Utc::now() - chrono::Duration::hours(2)).to_rfc3339();
    policies
        .upsert_policy(PolicyUpsert {
            agent_id: "claude-code".to_string(),
            status: Some("active".to_string()),
            expires_at: Some(Some(past)),
            ..PolicyUpsert::default()
        })
        .expect("expire policy");
    assert!(matches!(
        policies.authenticate_bearer(&raw_2, owner_token),
        Err(AccessError::Unauthorized(_))
    ));

    // Clear expiration -> local stdio/CLI policy-by-id succeeds.
    policies
        .upsert_policy(PolicyUpsert {
            agent_id: "claude-code".to_string(),
            expires_at: Some(None),
            ..PolicyUpsert::default()
        })
        .expect("clear expiry");
    assert!(matches!(
        policies
            .authenticate_policy_by_id("claude-code")
            .expect("policy by id"),
        AuthIdentity::Visitor(_)
    ));

    // Revoke token -> clears hash & prefix, marks revoked, rejects token.
    let revoked = policies
        .revoke_scoped_token("claude-code")
        .expect("revoke token");
    assert_eq!(revoked.status, "revoked");
    assert!(!revoked.has_token);
    assert_eq!(revoked.token_prefix, None);
    assert!(matches!(
        policies.authenticate_bearer(&raw_2, owner_token),
        Err(AccessError::Unauthorized(_))
    ));
}

#[tokio::test]
async fn live_concurrent_knock_wakeup_approved_once_under_10ms() {
    let (_dir, _db_path, policies, knocks, enforcer) = setup_file_backed();
    policies.ensure_default_presets().expect("seed presets");
    let identity = policies
        .authenticate_policy_by_id("cursor-agent")
        .expect("auth cursor-agent");

    let enforcer_bg = enforcer.clone();
    let caller = tokio::spawn(async move {
        let outcome = enforcer_bg
            .enforce(
                &identity,
                &AccessRequest {
                    domain: "health".to_string(),
                    tool_name: "lavania_search".to_string(),
                    query_preview: "sleep quality last week".to_string(),
                    is_write: false,
                    wants_receipts: false,
                    requested_lookback_days: Some(30),
                    knock_ttl_seconds: 10,
                },
            )
            .await
            .expect("enforce");
        let woken_at = Instant::now();
        (outcome, woken_at)
    });

    // Wait until the pending knock appears in SQLite.
    let pending = loop {
        let list = knocks.list_pending_knocks().expect("list pending");
        if let Some(first) = list.into_iter().next() {
            break first;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    };
    assert_eq!(pending.agent_id, "cursor-agent");
    assert_eq!(pending.requested_domain, "health");
    assert!(pending.remaining_ttl_seconds > 0);

    let resolve_started = Instant::now();
    let resolved = knocks
        .resolve_knock(&pending.id, ResolveAction::ApprovedOnce)
        .expect("resolve approved_once");
    assert_eq!(resolved.status, "approved_once");
    assert!(resolved.resolved_at.is_some());

    let (outcome, woken_at) = caller.await.expect("join caller");
    let wakeup_ms = woken_at.duration_since(resolve_started).as_secs_f64() * 1000.0;
    eprintln!("measured ApprovedOnce knock wakeup: {wakeup_ms:.3} ms");

    assert!(
        wakeup_ms < 10.0,
        "expected ApprovedOnce wakeup < 10 ms, got {wakeup_ms:.3} ms"
    );
    assert!(outcome.allowed);
    assert_eq!(outcome.reason, "knock_approved_once");
    assert_eq!(outcome.knock_id.as_deref(), Some(pending.id.as_str()));
    assert_eq!(outcome.effective_lookback_days, Some(14));

    // ApprovedOnce must NOT permanently add "health" to cursor-agent policy.
    let updated_policy = policies
        .get_policy("cursor-agent")
        .expect("get policy")
        .expect("exists");
    assert!(!updated_policy
        .allowed_domains
        .contains(&"health".to_string()));

    // Verify audit entry recorded.
    let audits = policies.list_audit_entries(10).expect("list audits");
    assert_eq!(audits.len(), 1);
    assert_eq!(audits[0].decision, "knock_approved_once");
    assert_eq!(audits[0].knock_id.as_deref(), Some(pending.id.as_str()));
}

#[tokio::test]
async fn live_concurrent_knock_wakeup_approved_domain_expands_policy_under_10ms() {
    let (_dir, _db_path, policies, knocks, enforcer) = setup_file_backed();
    policies.ensure_default_presets().expect("seed presets");
    let identity = policies
        .authenticate_policy_by_id("cursor-agent")
        .expect("auth cursor-agent");

    let enforcer_bg = enforcer.clone();
    let identity_bg = identity.clone();
    let caller = tokio::spawn(async move {
        let outcome = enforcer_bg
            .enforce(
                &identity_bg,
                &AccessRequest {
                    domain: "calendar".to_string(),
                    tool_name: "lavania_timeline".to_string(),
                    query_preview: "upcoming standups this week".to_string(),
                    is_write: false,
                    wants_receipts: false,
                    requested_lookback_days: Some(7),
                    knock_ttl_seconds: 10,
                },
            )
            .await
            .expect("enforce");
        let woken_at = Instant::now();
        (outcome, woken_at)
    });

    let pending = loop {
        let list = knocks.list_pending_knocks().expect("list pending");
        if let Some(first) = list.into_iter().next() {
            break first;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    };

    let resolve_started = Instant::now();
    let resolved = knocks
        .resolve_knock(&pending.id, ResolveAction::ApprovedDomain)
        .expect("resolve approved_domain");
    assert_eq!(resolved.status, "approved_domain");

    let (outcome, woken_at) = caller.await.expect("join caller");
    let wakeup_ms = woken_at.duration_since(resolve_started).as_secs_f64() * 1000.0;
    eprintln!("measured ApprovedDomain knock wakeup: {wakeup_ms:.3} ms");

    assert!(
        wakeup_ms < 10.0,
        "expected ApprovedDomain wakeup < 10 ms, got {wakeup_ms:.3} ms"
    );
    assert!(outcome.allowed);
    assert_eq!(outcome.reason, "knock_approved_domain");
    assert_eq!(outcome.effective_lookback_days, Some(7));

    // Policy MUST now include "calendar" permanently.
    let updated_policy = policies
        .get_policy("cursor-agent")
        .expect("get policy")
        .expect("exists");
    assert!(updated_policy
        .allowed_domains
        .contains(&"calendar".to_string()));

    // Subsequent call to "calendar" must succeed immediately with NO knock!
    let immediate = enforcer
        .enforce(
            &identity,
            &AccessRequest {
                domain: "calendar".to_string(),
                tool_name: "lavania_timeline".to_string(),
                query_preview: "next meeting".to_string(),
                is_write: false,
                wants_receipts: false,
                requested_lookback_days: Some(5),
                knock_ttl_seconds: 10,
            },
        )
        .await
        .expect("immediate allow after expansion");
    assert!(immediate.allowed);
    assert_eq!(immediate.reason, "allowed");
    assert!(immediate.knock_id.is_none());
}

#[tokio::test]
async fn knock_fail_closed_ttl_expiration_and_denial() {
    let (_dir, _db_path, policies, knocks, enforcer) = setup_file_backed();
    policies.ensure_default_presets().expect("seed presets");
    let identity = policies
        .authenticate_policy_by_id("opencode")
        .expect("auth opencode");

    // 1. Fail-closed 1s timeout expiration via AccessEnforcer.
    let started = Instant::now();
    let expired_outcome = enforcer
        .enforce(
            &identity,
            &AccessRequest {
                domain: "health".to_string(),
                tool_name: "lavania_search".to_string(),
                query_preview: "check resting heart rate".to_string(),
                is_write: false,
                wants_receipts: false,
                requested_lookback_days: None,
                knock_ttl_seconds: 1,
            },
        )
        .await
        .expect("enforce timeout");
    assert!(started.elapsed() >= Duration::from_millis(900));
    assert!(!expired_outcome.allowed);
    assert_eq!(expired_outcome.reason, "knock_expired");
    let expired_knock_id = expired_outcome.knock_id.expect("knock_id set");

    // Row must now be expired and not listed as pending.
    assert!(knocks
        .list_pending_knocks()
        .expect("list pending")
        .is_empty());
    let snap = knocks.list_knocks(true, 10).expect("list knocks");
    assert_eq!(snap.recent.len(), 1);
    assert_eq!(snap.recent[0].id, expired_knock_id);
    assert_eq!(snap.recent[0].status, "expired");
    assert!(snap.recent[0].resolved_at.is_some());

    // 2. Direct KnockBroker::request_knock denied by human.
    let knocks_bg = knocks.clone();
    let direct_waiter = tokio::spawn(async move {
        knocks_bg
            .request_knock(
                "opencode",
                "personal",
                "lavania_ask",
                "family dinner plan",
                10,
            )
            .await
            .expect("direct request_knock")
    });

    let pending = loop {
        let list = knocks.list_pending_knocks().expect("list pending");
        if let Some(first) = list.into_iter().next() {
            break first;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    };

    knocks
        .resolve_knock(&pending.id, ResolveAction::Denied)
        .expect("deny knock");
    let dec = direct_waiter.await.expect("join direct waiter");
    assert_eq!(dec, KnockDecision::Denied("knock_denied".to_string()));
    assert!(!dec.is_allowed());

    // Verify audit recorded the expiration.
    let audits = policies.list_audit_entries(10).expect("list audits");
    assert!(
        audits
            .iter()
            .any(|a| a.decision == "knock_expired"
                && a.knock_id.as_deref() == Some(&expired_knock_id))
    );
}

#[tokio::test]
async fn l0_scrubbing_on_query_preview_and_audit_and_demo_knock() {
    let (_dir, _db_path, policies, knocks, enforcer) = setup_file_backed();
    policies.ensure_default_presets().expect("seed presets");

    let issued = policies
        .issue_scoped_token("claude-code")
        .expect("issue token");
    let raw_visitor_token = issued.expose_raw().to_string();
    let synthetic_bearer = "Bearer synthetic-bearer-secret-value-0123456789abcdef";
    let padding = "x".repeat(260);
    let dirty_preview = format!(
        "search notes using token {raw_visitor_token} and auth {synthetic_bearer} plus {padding}"
    );

    // Demo knock must scrub secrets AND clip to 200 chars BEFORE storing in SQLite.
    let demo = knocks
        .trigger_demo_knock("cursor-agent", "health", &dirty_preview)
        .expect("trigger demo knock");
    assert_eq!(demo.status, "pending");
    assert!(demo.remaining_ttl_seconds > 0);
    assert!(demo.query_preview.contains("[SECRET_REDACTED]"));
    assert!(!demo.query_preview.contains(&raw_visitor_token));
    assert!(!demo.query_preview.contains("synthetic-bearer-secret-value"));
    assert!(demo.query_preview.chars().count() <= MAX_QUERY_PREVIEW_CHARS);

    // Enforcer audit trail must also scrub secrets from query_preview.
    let identity = policies
        .authenticate_bearer(&raw_visitor_token, "owner-secret-local")
        .expect("auth visitor");
    let outcome = enforcer
        .enforce(
            &identity,
            &AccessRequest {
                domain: "work".to_string(),
                tool_name: "lavania_search".to_string(),
                query_preview: dirty_preview,
                is_write: false,
                wants_receipts: false,
                requested_lookback_days: Some(10),
                knock_ttl_seconds: 5,
            },
        )
        .await
        .expect("enforce work");
    assert!(outcome.allowed);

    let audits = policies.list_audit_entries(10).expect("list audits");
    assert_eq!(audits.len(), 1);
    let detail = audits[0].detail.as_deref().unwrap_or("");
    assert!(detail.contains("[SECRET_REDACTED]"));
    assert!(!detail.contains(&raw_visitor_token));
    assert!(!detail.contains("synthetic-bearer-secret-value"));
}

#[tokio::test]
async fn enforcer_matrix_owner_writes_receipts_auto_policies_and_live_revocation() {
    let (_dir, _db_path, policies, _knocks, enforcer) = setup_file_backed();
    policies.ensure_default_presets().expect("seed presets");

    // 1. Owner bypasses domain, write, receipt, and lookback restrictions.
    let owner_out = enforcer
        .enforce(
            &AuthIdentity::Owner,
            &AccessRequest {
                domain: "health".to_string(),
                tool_name: "lavania_write_memory".to_string(),
                query_preview: "write health note".to_string(),
                is_write: true,
                wants_receipts: true,
                requested_lookback_days: Some(365),
                knock_ttl_seconds: 1,
            },
        )
        .await
        .expect("owner enforce");
    assert!(owner_out.allowed);
    assert_eq!(owner_out.reason, "owner");
    assert!(owner_out.allow_receipts);
    assert_eq!(owner_out.effective_lookback_days, Some(365));

    // 2. Visitor write denied when allow_writes == false.
    let cursor_id = policies
        .authenticate_policy_by_id("cursor-agent")
        .expect("auth cursor");
    let write_denied = enforcer
        .enforce(
            &cursor_id,
            &AccessRequest {
                domain: "work".to_string(),
                tool_name: "lavania_write_memory".to_string(),
                query_preview: "mutate memory".to_string(),
                is_write: true,
                wants_receipts: false,
                requested_lookback_days: None,
                knock_ttl_seconds: 5,
            },
        )
        .await
        .expect("enforce write deny");
    assert!(!write_denied.allowed);
    assert_eq!(write_denied.reason, "writes_not_allowed");

    // 3. Visitor receipts gate & auto_deny / auto_allow / wildcard.
    policies
        .upsert_policy(PolicyUpsert {
            agent_id: "strict-bot".to_string(),
            display_name: Some("Strict Bot".to_string()),
            allowed_domains: Some(vec!["work".to_string()]),
            allow_receipts: Some(false),
            allow_writes: Some(false),
            max_lookback_days: Some(Some(7)),
            knock_policy: Some("auto_deny".to_string()),
            status: Some("active".to_string()),
            expires_at: None,
        })
        .expect("upsert strict-bot");
    let strict_id = policies
        .authenticate_policy_by_id("strict-bot")
        .expect("auth strict-bot");

    let receipt_denied = enforcer
        .enforce(
            &strict_id,
            &AccessRequest {
                domain: "work".to_string(),
                tool_name: "lavania_evidence".to_string(),
                query_preview: "inspect raw receipt".to_string(),
                is_write: false,
                wants_receipts: true,
                requested_lookback_days: Some(3),
                knock_ttl_seconds: 5,
            },
        )
        .await
        .expect("enforce receipt deny");
    assert!(!receipt_denied.allowed);
    assert_eq!(receipt_denied.reason, "receipts_not_allowed");

    let search_ok = enforcer
        .enforce(
            &strict_id,
            &AccessRequest {
                domain: "work".to_string(),
                tool_name: "lavania_search".to_string(),
                query_preview: "sprint plan".to_string(),
                is_write: false,
                wants_receipts: false,
                requested_lookback_days: Some(30),
                knock_ttl_seconds: 5,
            },
        )
        .await
        .expect("enforce work search");
    assert!(search_ok.allowed);
    assert!(!search_ok.allow_receipts);
    assert_eq!(search_ok.effective_lookback_days, Some(7));

    let auto_denied = enforcer
        .enforce(
            &strict_id,
            &AccessRequest {
                domain: "personal".to_string(),
                tool_name: "lavania_search".to_string(),
                query_preview: "personal notes".to_string(),
                is_write: false,
                wants_receipts: false,
                requested_lookback_days: None,
                knock_ttl_seconds: 5,
            },
        )
        .await
        .expect("enforce auto_deny");
    assert!(!auto_denied.allowed);
    assert_eq!(auto_denied.reason, "domain_not_allowed");

    // Switch to auto_allow -> immediately allowed on out-of-scope domain.
    policies
        .upsert_policy(PolicyUpsert {
            agent_id: "strict-bot".to_string(),
            knock_policy: Some("auto_allow".to_string()),
            ..PolicyUpsert::default()
        })
        .expect("update auto_allow");
    let auto_allowed = enforcer
        .enforce(
            &strict_id,
            &AccessRequest {
                domain: "personal".to_string(),
                tool_name: "lavania_search".to_string(),
                query_preview: "personal notes".to_string(),
                is_write: false,
                wants_receipts: false,
                requested_lookback_days: None,
                knock_ttl_seconds: 5,
            },
        )
        .await
        .expect("enforce auto_allow");
    assert!(auto_allowed.allowed);
    assert_eq!(auto_allowed.reason, "auto_allow");

    // Wildcard domain allowlist allows any domain directly.
    policies
        .upsert_policy(PolicyUpsert {
            agent_id: "wildcard-bot".to_string(),
            allowed_domains: Some(vec!["*".to_string()]),
            allow_receipts: Some(true),
            allow_writes: Some(false),
            knock_policy: Some("auto_deny".to_string()),
            status: Some("active".to_string()),
            ..PolicyUpsert::default()
        })
        .expect("upsert wildcard-bot");
    let wildcard_id = policies
        .authenticate_policy_by_id("wildcard-bot")
        .expect("auth wildcard-bot");
    let wildcard_ok = enforcer
        .enforce(
            &wildcard_id,
            &AccessRequest {
                domain: "health".to_string(),
                tool_name: "lavania_search".to_string(),
                query_preview: "sleep summary".to_string(),
                is_write: false,
                wants_receipts: false,
                requested_lookback_days: None,
                knock_ttl_seconds: 5,
            },
        )
        .await
        .expect("wildcard enforce");
    assert!(wildcard_ok.allowed);
    assert_eq!(wildcard_ok.reason, "allowed");

    // Live revocation immediately blocks enforcement even with a previously minted identity.
    policies
        .revoke_scoped_token("strict-bot")
        .expect("revoke strict-bot");
    let revoked_out = enforcer
        .enforce(
            &strict_id,
            &AccessRequest {
                domain: "work".to_string(),
                tool_name: "lavania_search".to_string(),
                query_preview: "after revoke".to_string(),
                is_write: false,
                wants_receipts: false,
                requested_lookback_days: None,
                knock_ttl_seconds: 5,
            },
        )
        .await
        .expect("enforce revoked");
    assert!(!revoked_out.allowed);
    assert_eq!(revoked_out.reason, "policy_revoked");

    // Verify all visitor decisions were persisted in agent_access_audit.
    let audits = policies.list_audit_entries(50).expect("list audits");
    assert!(audits.len() >= 7);
}
