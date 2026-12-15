use chrono::Utc;
use lavania_store::{
    hash_token, verify_token_hash, AccessStore, AgentAccessPolicy, LegacyIndexReader, SqliteStore,
    TOKEN_PREFIX,
};
use rusqlite::{params, Connection};
use tempfile::tempdir;

#[test]
fn constant_time_token_hash_verification() {
    let tok = "lv_agt_0123456789abcdef0123456789abcdef";
    let digest = hash_token(tok);
    assert_eq!(digest.len(), 64);
    assert!(verify_token_hash(tok, &digest));
    assert!(verify_token_hash(tok, &digest.to_ascii_uppercase()));
    assert!(!verify_token_hash("lv_agt_wrong", &digest));
    assert!(!verify_token_hash(tok, "deadbeef"));
    assert!(!verify_token_hash(tok, ""));
}

#[test]
fn access_store_enforces_tokens_domains_lookback_receipts_and_audits_all_decisions() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("lavania.db");
    let sqlite = SqliteStore::open(&db_path).expect("open sqlite");
    let access = AccessStore::new(sqlite);

    let policy = AgentAccessPolicy {
        agent_id: "cursor-agent".to_string(),
        display_name: "Cursor IDE Agent".to_string(),
        allowed_domains: vec!["work".to_string(), "calendar".to_string()],
        allow_receipts: false,
        allow_writes: false,
        max_lookback_days: Some(7),
        status: "active".to_string(),
    };
    access.upsert_policy(&policy).expect("upsert policy");

    let raw_token = access.issue_token("cursor-agent").expect("issue token");
    assert!(raw_token.starts_with(TOKEN_PREFIX));
    assert_eq!(raw_token.len(), TOKEN_PREFIX.len() + 64);

    // Ensure raw token is NOT stored anywhere in the database file, only its SHA-256 hex digest.
    let db_bytes = std::fs::read(&db_path).expect("read db");
    let db_lossy = String::from_utf8_lossy(&db_bytes);
    assert!(
        !db_lossy.contains(&raw_token),
        "raw token must never be persisted on disk"
    );

    let now = Utc::now().timestamp();

    // 1. Allowed: valid token, allowed domain, within 7-day lookback.
    let allow_res = access
        .authenticate_and_check(
            Some(&raw_token),
            Some("cursor-agent"),
            &["work".to_string()],
            Some(now - 2 * 86_400),
            "query",
        )
        .expect("allow check");
    assert!(allow_res.allowed);
    assert_eq!(allow_res.agent_id.as_deref(), Some("cursor-agent"));
    assert_eq!(allow_res.max_lookback_days, Some(7));
    assert!(!allow_res.allow_receipts);

    // 2. Denied: domain outside policy (`health`).
    let deny_domain = access
        .authenticate_and_check(
            Some(&raw_token),
            None,
            &["health".to_string()],
            Some(now - 3600),
            "query",
        )
        .expect("deny domain");
    assert!(!deny_domain.allowed);
    assert!(deny_domain.reason.contains("domain_not_allowed"));

    // 3. Denied: lookback exceeds `max_lookback_days = 7` (requesting 14 days ago).
    let deny_lookback = access
        .authenticate_and_check(
            Some(&raw_token),
            None,
            &["work".to_string()],
            Some(now - 14 * 86_400),
            "timeline",
        )
        .expect("deny lookback");
    assert!(!deny_lookback.allowed);
    assert_eq!(deny_lookback.reason, "lookback_exceeds_policy");

    // 4. Denied: receipt inspection disallowed (`allow_receipts = false`).
    let deny_receipt = access
        .authenticate_and_check(
            Some(&raw_token),
            None,
            &["work".to_string()],
            None,
            "evidence",
        )
        .expect("deny receipt");
    assert!(!deny_receipt.allowed);
    assert_eq!(deny_receipt.reason, "receipts_not_allowed");

    // 5. Denied: write disallowed (`allow_writes = false`).
    let deny_write = access
        .authenticate_and_check(Some(&raw_token), None, &["work".to_string()], None, "write")
        .expect("deny write");
    assert!(!deny_write.allowed);
    assert_eq!(deny_write.reason, "writes_not_allowed");

    // 6. Denied: wrong token prefix.
    let deny_prefix = access
        .authenticate_and_check(
            Some("bad_prefix_token"),
            Some("cursor-agent"),
            &["work".to_string()],
            None,
            "query",
        )
        .expect("deny prefix");
    assert!(!deny_prefix.allowed);
    assert_eq!(deny_prefix.reason, "invalid_token_format");

    // 7. Denied: token omitted when agent has an issued token.
    let deny_missing_tok = access
        .authenticate_and_check(
            None,
            Some("cursor-agent"),
            &["work".to_string()],
            None,
            "query",
        )
        .expect("deny missing token");
    assert!(!deny_missing_tok.allowed);
    assert_eq!(deny_missing_tok.reason, "token_required");

    // 8. Denied: mismatched agent_id with valid token.
    let deny_mismatch = access
        .authenticate_and_check(
            Some(&raw_token),
            Some("other-agent"),
            &["work".to_string()],
            None,
            "query",
        )
        .expect("deny mismatch");
    assert!(!deny_mismatch.allowed);
    assert_eq!(deny_mismatch.reason, "agent_id_mismatch");

    // 9. Revoke policy -> previously valid token is immediately denied.
    assert!(access.revoke_policy("cursor-agent").expect("revoke"));
    let deny_revoked = access
        .authenticate_and_check(Some(&raw_token), None, &["work".to_string()], None, "query")
        .expect("deny revoked");
    assert!(!deny_revoked.allowed);

    // Every one of the 9 decisions MUST be audited in `agent_access_audit`.
    let audits = access.list_audit_entries(50).expect("list audits");
    assert_eq!(audits.len(), 9);
    assert_eq!(audits.iter().filter(|a| a.decision == "allowed").count(), 1);
    assert_eq!(audits.iter().filter(|a| a.decision == "denied").count(), 8);
}

#[test]
fn access_store_falls_back_to_legacy_index_db_and_audits_in_v1_sqlite() {
    let dir = tempdir().expect("tempdir");
    let legacy_path = dir.path().join("legacy_index.db");
    let raw_token = "lv_agt_legacy_bridge_token_999";
    let tok_hash = hash_token(raw_token);

    {
        let conn = Connection::open(&legacy_path).expect("open legacy");
        conn.execute_batch(
            r#"
            CREATE TABLE agent_access_policies (
                agent_id TEXT PRIMARY KEY,
                display_name TEXT NOT NULL,
                token_hash TEXT UNIQUE,
                status TEXT NOT NULL DEFAULT 'active',
                allowed_domains_json TEXT NOT NULL,
                allow_receipts INTEGER NOT NULL DEFAULT 1,
                allow_writes INTEGER NOT NULL DEFAULT 0,
                max_lookback_days INTEGER,
                knock_policy TEXT NOT NULL DEFAULT 'knock',
                expires_at TEXT,
                last_used_at TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            "#,
        )
        .expect("create legacy table");
        conn.execute(
            r#"
            INSERT INTO agent_access_policies (
                agent_id, display_name, token_hash, status, allowed_domains_json,
                allow_receipts, allow_writes, max_lookback_days, created_at, updated_at
            )
            VALUES (?1, ?2, ?3, 'active', '["work"]', 1, 0, 30, '2026-12-15T00:00:00Z', '2026-12-15T00:00:00Z')
            "#,
            params!["legacy-mcp", "Legacy MCP Client", tok_hash],
        )
        .expect("insert legacy policy");
    }

    let sqlite = SqliteStore::open_in_memory().expect("open v1 sqlite");
    let legacy = LegacyIndexReader::open_readonly(&legacy_path).expect("open legacy readonly");
    let access = AccessStore::with_legacy_reader(sqlite, legacy);

    let ok = access
        .authenticate_and_check(
            Some(raw_token),
            None,
            &["work".to_string()],
            None,
            "evidence",
        )
        .expect("legacy auth");
    assert!(ok.allowed);
    assert_eq!(ok.agent_id.as_deref(), Some("legacy-mcp"));
    assert!(ok.allow_receipts);

    let audits = access.list_audit_entries(10).expect("audits");
    assert_eq!(audits.len(), 1);
    assert_eq!(audits[0].agent_id, "legacy-mcp");
    assert_eq!(audits[0].decision, "allowed");
}

#[test]
fn access_store_supports_owner_wildcard_and_paused_policies() {
    let sqlite = SqliteStore::open_in_memory().expect("in-memory sqlite");
    let access = AccessStore::new(sqlite);

    // Owner unscoped call.
    let owner = access
        .authenticate_and_check(None, None, &["health".to_string()], None, "query")
        .expect("owner check");
    assert!(owner.allowed);
    assert!(owner.agent_id.is_none());
    assert!(owner.allow_receipts);

    // Wildcard policy with write + receipt privileges.
    access
        .upsert_policy(&AgentAccessPolicy {
            agent_id: "trusted-admin".to_string(),
            display_name: "Trusted Admin".to_string(),
            allowed_domains: vec!["*".to_string()],
            allow_receipts: true,
            allow_writes: true,
            max_lookback_days: None,
            status: "active".to_string(),
        })
        .expect("upsert wildcard");
    let tok = access.issue_token("trusted-admin").expect("issue token");
    let admin_ok = access
        .authenticate_and_check(
            Some(&tok),
            Some("trusted-admin"),
            &["health".to_string(), "personal".to_string()],
            None,
            "write",
        )
        .expect("admin write");
    assert!(admin_ok.allowed);

    // Paused policy is denied even with valid token.
    access
        .upsert_policy(&AgentAccessPolicy {
            agent_id: "trusted-admin".to_string(),
            display_name: "Trusted Admin".to_string(),
            allowed_domains: vec!["*".to_string()],
            allow_receipts: true,
            allow_writes: true,
            max_lookback_days: None,
            status: "paused".to_string(),
        })
        .expect("pause policy");
    let paused_deny = access
        .authenticate_and_check(Some(&tok), None, &["work".to_string()], None, "query")
        .expect("paused check");
    assert!(!paused_deny.allowed);
    assert_eq!(paused_deny.reason, "policy_status_paused");

    let audits = access.list_audit_entries(10).expect("audits");
    assert_eq!(audits.len(), 3);
}
