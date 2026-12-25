//! Tests for Lavania Guard SQLite security store, constant-time token auth,
//! and tamper-evident SHA-256 hash-chained Ed25519 signed audit ledger.

use lavania_store::{
    genesis_prev_hash, verify_token_hash, AccessStore, AgentAccessPolicy, AuditEventInput,
    SignedAuditLedger, SqliteStore,
};
use tempfile::TempDir;

#[test]
fn signed_audit_ledger_chains_hashes_verifies_signatures_and_catches_tampering() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("guard.db");
    let key_path = dir.path().join("audit_signing.key");

    let sqlite = SqliteStore::open(&db_path).expect("open guard.db");
    let ledger = SignedAuditLedger::open_or_init_key(sqlite.clone(), &key_path).expect("init key");
    assert!(dir.path().join("audit_signing.pub").exists());

    let r1 = ledger
        .append(AuditEventInput {
            actor_id: "claude-code-01".to_string(),
            action: "llm_egress".to_string(),
            target: "anthropic/messages".to_string(),
            decision: "allowed_scrubbed".to_string(),
            l0_redactions: 2,
            l1_redactions: 3,
            watchlist_hits: 1,
            injection_verdict: "benign".to_string(),
            payload_sha256: SignedAuditLedger::sha256_hex(b"redacted-payload-1"),
            detail: "MNPI deal scrubbed before egress".to_string(),
        })
        .expect("append 1");
    assert_eq!(r1.seq, 1);
    assert_eq!(r1.prev_hash, genesis_prev_hash());

    let r2 = ledger
        .append(AuditEventInput {
            actor_id: "codex-02".to_string(),
            action: "mcp_tool_call".to_string(),
            target: "query_deals".to_string(),
            decision: "blocked_injection".to_string(),
            l0_redactions: 0,
            l1_redactions: 0,
            watchlist_hits: 0,
            injection_verdict: "indirect_injection".to_string(),
            payload_sha256: SignedAuditLedger::sha256_hex(b"attack-payload-2"),
            detail: "Detected indirect prompt injection in external PR comment".to_string(),
        })
        .expect("append 2");
    assert_eq!(r2.seq, 2);
    assert_eq!(r2.prev_hash, r1.entry_hash);

    let ok = ledger.verify_chain().expect("verify clean chain");
    assert!(ok.verified);
    assert_eq!(ok.total_entries, 2);
    assert_eq!(ok.head_hash, r2.entry_hash);
    assert!(ok.first_broken_seq.is_none());

    // Simulate an insider tampering with row #1's decision in SQLite directly.
    sqlite
        .with_conn(|conn| {
            conn.execute(
                "UPDATE signed_audit_ledger SET decision = 'allowed_raw' WHERE seq = 1",
                [],
            )?;
            Ok(())
        })
        .expect("tamper row 1");

    let tampered = ledger.verify_chain().expect("verify tampered chain");
    assert!(!tampered.verified);
    assert_eq!(tampered.first_broken_seq, Some(1));
    assert!(tampered
        .failure_reason
        .as_deref()
        .unwrap_or("")
        .contains("tamper"));
}

#[test]
fn access_store_enforces_constant_time_tokens_and_audits_decisions() {
    let sqlite = SqliteStore::open_in_memory().expect("in-memory sqlite");
    let store = AccessStore::new(sqlite);

    store
        .upsert_policy(&AgentAccessPolicy {
            agent_id: "cursor-agent".to_string(),
            display_name: "Cursor Agent".to_string(),
            status: "active".to_string(),
            allowed_domains: vec!["work".to_string()],
            allow_receipts: true,
            allow_writes: false,
            max_lookback_days: Some(7),
        })
        .expect("upsert");

    let raw_token = "lv_agt_test_token_0123456789abcdef";
    let digest = store
        .set_policy_token("cursor-agent", raw_token)
        .expect("set token");
    assert!(verify_token_hash(raw_token, &digest));
    assert!(!verify_token_hash(
        "lv_agt_wrong_token_00000000000000",
        &digest
    ));

    let allow = store
        .enforce_request(raw_token, "read_context", "work", true, false, Some(30))
        .expect("enforce allow");
    assert!(allow.allowed);
    assert_eq!(allow.clamped_lookback_days, Some(7));

    let deny_write = store
        .enforce_request(raw_token, "write_note", "work", false, true, None)
        .expect("enforce write deny");
    assert!(!deny_write.allowed);
    assert_eq!(deny_write.reason, "writes_not_allowed");

    let deny_domain = store
        .enforce_request(raw_token, "read_mnpi", "mnpi", false, false, None)
        .expect("enforce domain deny");
    assert!(!deny_domain.allowed);
    assert_eq!(deny_domain.reason, "domain_not_allowed");

    let audit = store.list_audit(10).expect("list audit");
    assert_eq!(audit.len(), 3);
}
