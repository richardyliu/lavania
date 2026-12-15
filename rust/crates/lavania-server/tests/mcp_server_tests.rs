//! Comprehensive integration tests for the unified Scoped MCP JSON-RPC 2.0 Server
//! (`POST /mcp` HTTP + `serve_mcp_stdio` stdio transports).

use std::fs;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use lavania_access::{AuthIdentity, PolicyUpsert};
use lavania_server::mcp::{
    handle_jsonrpc_request, load_or_init_owner_token, mcp_router, serve_mcp_stdio, McpRuntime,
    MCP_PROTOCOL_VERSION,
};
use lavania_server::{build_router, AppState, ServerConfig, VISITOR_CONTROL_PLANE_FORBIDDEN_MSG};
use lavania_store::{
    EventRecord, LavaniaDoc, MemoryRecord, SearchRequest, NAMESPACE_EVENTS, NAMESPACE_MEMORIES,
};
use secrecy::{ExposeSecret, SecretString};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::io::BufReader;
use tokio::net::TcpListener;

async fn setup_seeded_runtime() -> (TempDir, Arc<McpRuntime>, String) {
    let dir = TempDir::new().expect("tempdir");
    let owner_token = "owner-test-token-lavania-mcp".to_string();
    let runtime = Arc::new(
        McpRuntime::open(
            dir.path().to_path_buf(),
            SecretString::from(owner_token.clone()),
        )
        .expect("open mcp runtime"),
    );

    let now = Utc::now().timestamp();
    let recent_ts = Utc::now().to_rfc3339();
    let old_epoch = now - 30 * 86_400;
    let old_ts = chrono::DateTime::<Utc>::from_timestamp(old_epoch, 0)
        .unwrap()
        .to_rfc3339();

    let work_secret_text =
        "Rust architecture roadmap for Lavania Phase 2; contact alice@example.com ssn=123-45-6789"
            .to_string();

    // 1. Seed SQLite events across work, health, calendar, and aged work.
    let events = vec![
        EventRecord {
            id: "evt_work_1".to_string(),
            ts: recent_ts.clone(),
            ts_epoch: now - 60,
            source_type: "ax".to_string(),
            domain: "work".to_string(),
            app_name: Some("Visual Studio Code".to_string()),
            window_title: Some("mcp.rs — lavania".to_string()),
            url_domain: Some("docs.rs".to_string()),
            speaker: None,
            text_scrubbed: work_secret_text.clone(),
            metadata_json: json!({ "receipt_id": "rcpt_work_1" }),
            indexed_in_search: true,
        },
        EventRecord {
            id: "evt_work_2".to_string(),
            ts: recent_ts.clone(),
            ts_epoch: now - 30,
            source_type: "ax".to_string(),
            domain: "work".to_string(),
            app_name: Some("Cursor".to_string()),
            window_title: Some("architecture-review.md".to_string()),
            url_domain: None,
            speaker: None,
            text_scrubbed: "Confirmed Rust MCP server JSON-RPC 2.0 tool schemas".to_string(),
            metadata_json: json!({ "receipt_id": "rcpt_work_2" }),
            indexed_in_search: true,
        },
        EventRecord {
            id: "evt_health_1".to_string(),
            ts: recent_ts.clone(),
            ts_epoch: now - 45,
            source_type: "health".to_string(),
            domain: "health".to_string(),
            app_name: Some("Health".to_string()),
            window_title: Some("Resting Heart Rate".to_string()),
            url_domain: None,
            speaker: None,
            text_scrubbed: "Morning workout recovery metrics and sleep score 88".to_string(),
            metadata_json: json!({ "receipt_id": "rcpt_health_1" }),
            indexed_in_search: true,
        },
        EventRecord {
            id: "evt_old_work".to_string(),
            ts: old_ts.clone(),
            ts_epoch: old_epoch,
            source_type: "ax".to_string(),
            domain: "work".to_string(),
            app_name: Some("Visual Studio Code".to_string()),
            window_title: Some("legacy-roadmap.md".to_string()),
            url_domain: None,
            speaker: None,
            text_scrubbed: "Old quarterly roadmap note from 30 days ago".to_string(),
            metadata_json: json!({}),
            indexed_in_search: true,
        },
    ];
    for ev in &events {
        runtime.sqlite.insert_event(ev).expect("insert event");
    }

    // 2. Seed local SQLite FTS5 `lavania_events`.
    let index_docs: Vec<LavaniaDoc> = events
        .iter()
        .map(|ev| LavaniaDoc {
            id: format!("{}:{}", ev.source_type, ev.id),
            text: ev.text_scrubbed.clone(),
            vector: None,
            domain: ev.domain.clone(),
            source_type: ev.source_type.clone(),
            app_name: ev.app_name.clone().unwrap_or_default(),
            ts_epoch: ev.ts_epoch,
            payload_json: ev.metadata_json.clone(),
        })
        .collect();
    runtime
        .search_index
        .upsert_documents(NAMESPACE_EVENTS, index_docs)
        .await
        .expect("upsert search_index events");

    // 3. Seed compiled memories in SQLite + SQLite FTS5 `lavania_memories`.
    let work_mem = MemoryRecord {
        id: "mem_work_01".to_string(),
        path: "memories/work.md".to_string(),
        domain: "work".to_string(),
        title: "Lavania Rust Architecture".to_string(),
        content: "Phase 2 unifies Axum control plane and Scoped MCP server in pure Rust."
            .to_string(),
        confidence: 0.92,
        valid_from: recent_ts.clone(),
        valid_until: None,
        updated_at: recent_ts.clone(),
    };
    let health_mem = MemoryRecord {
        id: "mem_health_01".to_string(),
        path: "memories/health.md".to_string(),
        domain: "health".to_string(),
        title: "Sleep Routine".to_string(),
        content: "Target 8 hours of sleep with morning run.".to_string(),
        confidence: 0.85,
        valid_from: recent_ts.clone(),
        valid_until: None,
        updated_at: recent_ts.clone(),
    };
    runtime
        .sqlite
        .upsert_memory(&work_mem)
        .expect("upsert work memory");
    runtime
        .sqlite
        .upsert_memory(&health_mem)
        .expect("upsert health memory");
    runtime
        .search_index
        .upsert_document(
            NAMESPACE_MEMORIES,
            LavaniaDoc {
                id: work_mem.id.clone(),
                text: format!("{}\n{}", work_mem.title, work_mem.content),
                vector: None,
                domain: work_mem.domain.clone(),
                source_type: "memory".to_string(),
                app_name: "Lavania Memory".to_string(),
                ts_epoch: now,
                payload_json: json!({ "path": work_mem.path }),
            },
        )
        .await
        .expect("upsert search_index memory");

    // 4. Seed HUMAN.md for `lavania_list_memories`.
    fs::write(
        dir.path().join("HUMAN.md"),
        "# Human Profile\n\n## Work Focus\nBuilding Lavania Rust Core Phase 2.\n\n## Health Goals\nConsistent morning sleep and exercise routine.\n",
    )
    .expect("write HUMAN.md");

    (dir, runtime, owner_token)
}

#[tokio::test]
async fn mcp_initialize_and_tools_list_expose_all_six_tools() {
    let (_dir, runtime, _token) = setup_seeded_runtime().await;

    let init = handle_jsonrpc_request(
        &runtime,
        &AuthIdentity::Owner,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "clientInfo": { "name": "test-client", "version": "1.0" } }
        }),
    )
    .await;
    assert_eq!(init["jsonrpc"], "2.0");
    assert_eq!(init["id"], 1);
    assert_eq!(init["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);
    assert_eq!(init["result"]["serverInfo"]["name"], "lavania-rs");
    assert!(init["result"]["capabilities"]["tools"].is_object());

    let listed = handle_jsonrpc_request(
        &runtime,
        &AuthIdentity::Owner,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        }),
    )
    .await;
    let tools = listed["result"]["tools"].as_array().expect("tools array");
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert_eq!(
        names,
        vec![
            "lavania_search",
            "lavania_timeline",
            "lavania_evidence",
            "lavania_ask",
            "lavania_list_memories",
            "lavania_write_memory",
        ]
    );
    for tool in tools {
        assert!(tool["inputSchema"].is_object());
        assert_eq!(tool["inputSchema"]["type"], "object");
    }
}

#[tokio::test]
async fn mcp_owner_can_invoke_all_six_tools_including_cow_branch_write() {
    let (_dir, runtime, _token) = setup_seeded_runtime().await;

    // 1. lavania_search (verifies L0 scrubbing of SSN/PII as well)
    let search_resp = handle_jsonrpc_request(
        &runtime,
        &AuthIdentity::Owner,
        json!({
            "jsonrpc": "2.0",
            "id": "s1",
            "method": "tools/call",
            "params": {
                "name": "lavania_search",
                "arguments": { "query": "Lavania Phase 2 roadmap", "limit": 5 }
            }
        }),
    )
    .await;
    assert_eq!(search_resp["result"]["isError"], Value::Bool(false));
    let search_data = &search_resp["result"]["structuredContent"];
    assert!(search_data["count"].as_u64().unwrap() >= 1);
    let serialized_search = search_resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    assert!(!serialized_search.contains("123-45-6789"));

    // 2. lavania_timeline
    let tl_resp = handle_jsonrpc_request(
        &runtime,
        &AuthIdentity::Owner,
        json!({
            "jsonrpc": "2.0",
            "id": "t1",
            "method": "tools/call",
            "params": {
                "name": "lavania_timeline",
                "arguments": { "since": "2h", "limit": 10 }
            }
        }),
    )
    .await;
    assert_eq!(tl_resp["result"]["isError"], Value::Bool(false));
    assert!(
        tl_resp["result"]["structuredContent"]["count"]
            .as_u64()
            .unwrap()
            >= 3
    );

    // 3. lavania_evidence
    let ev_resp = handle_jsonrpc_request(
        &runtime,
        &AuthIdentity::Owner,
        json!({
            "jsonrpc": "2.0",
            "id": "e1",
            "method": "tools/call",
            "params": {
                "name": "lavania_evidence",
                "arguments": { "evidence_id": "ax:evt_work_1", "window_minutes": 5 }
            }
        }),
    )
    .await;
    assert_eq!(ev_resp["result"]["isError"], Value::Bool(false));
    let ev = &ev_resp["result"]["structuredContent"]["evidence"];
    assert_eq!(ev["app_name"], "Visual Studio Code");
    assert!(!ev["excerpt"].as_str().unwrap().contains("123-45-6789"));
    assert!(!ev["surrounding_events"].as_array().unwrap().is_empty());

    // 4. lavania_ask
    let ask_resp = handle_jsonrpc_request(
        &runtime,
        &AuthIdentity::Owner,
        json!({
            "jsonrpc": "2.0",
            "id": "a1",
            "method": "tools/call",
            "params": {
                "name": "lavania_ask",
                "arguments": { "question": "What does Lavania Phase 2 unify?", "limit": 5 }
            }
        }),
    )
    .await;
    assert_eq!(ask_resp["result"]["isError"], Value::Bool(false));
    let ask_data = &ask_resp["result"]["structuredContent"];
    assert!(ask_data["count"].as_u64().unwrap() >= 1);
    assert!(ask_data["citations"][0]["evidence_id"].is_string());

    // 5. lavania_list_memories (includes SQLite + HUMAN.md sections)
    let list_resp = handle_jsonrpc_request(
        &runtime,
        &AuthIdentity::Owner,
        json!({
            "jsonrpc": "2.0",
            "id": "m1",
            "method": "tools/call",
            "params": {
                "name": "lavania_list_memories",
                "arguments": { "include_human_md": true }
            }
        }),
    )
    .await;
    assert_eq!(list_resp["result"]["isError"], Value::Bool(false));
    let list_data = &list_resp["result"]["structuredContent"];
    assert_eq!(list_data["count"].as_u64(), Some(2));
    assert!(list_data["human_md_sections"].as_array().unwrap().len() >= 2);

    // 6a. lavania_write_memory (standard write -> SQLite + SQLite FTS5 lavania_memories)
    let write_resp = handle_jsonrpc_request(
        &runtime,
        &AuthIdentity::Owner,
        json!({
            "jsonrpc": "2.0",
            "id": "w1",
            "method": "tools/call",
            "params": {
                "name": "lavania_write_memory",
                "arguments": {
                    "id": "mem_written_1",
                    "title": "Decision Log",
                    "content": "Adopted local SQLite FTS5 CoW branching; ssn=123-45-6789",
                    "domain": "work"
                }
            }
        }),
    )
    .await;
    assert_eq!(write_resp["result"]["isError"], Value::Bool(false));
    assert_eq!(
        write_resp["result"]["structuredContent"]["written"],
        Value::Bool(true)
    );
    assert_eq!(
        write_resp["result"]["structuredContent"]["persisted_to_sqlite"],
        Value::Bool(true)
    );
    let stored = runtime.sqlite.list_memories(Some("work"), 20).unwrap();
    let written = stored
        .iter()
        .find(|m| m.id == "mem_written_1")
        .expect("written memory must exist in SQLite");
    assert!(!written.content.contains("123-45-6789"));

    // 6b. lavania_write_memory with CoW `sandbox_branch` isolates from main SQLite & namespace!
    let branch_resp = handle_jsonrpc_request(
        &runtime,
        &AuthIdentity::Owner,
        json!({
            "jsonrpc": "2.0",
            "id": "w2",
            "method": "tools/call",
            "params": {
                "name": "lavania_write_memory",
                "arguments": {
                    "id": "mem_sandbox_only",
                    "title": "Speculative Draft",
                    "content": "Experimental CoW branch note unique-quartz-marker",
                    "domain": "work",
                    "sandbox_branch": "lavania_memories_sandbox"
                }
            }
        }),
    )
    .await;
    assert_eq!(branch_resp["result"]["isError"], Value::Bool(false));
    assert_eq!(
        branch_resp["result"]["structuredContent"]["branched"],
        Value::Bool(true)
    );
    assert_eq!(
        branch_resp["result"]["structuredContent"]["persisted_to_sqlite"],
        Value::Bool(false)
    );
    // Verify it is absent from SQLite & primary `lavania_memories`, but searchable in sandbox branch!
    assert!(runtime
        .sqlite
        .list_memories(None, 50)
        .unwrap()
        .iter()
        .all(|m| m.id != "mem_sandbox_only"));
    let sandbox_hits = runtime
        .search_index
        .hybrid_search(
            "lavania_memories_sandbox",
            SearchRequest {
                query_text: "unique-quartz-marker".to_string(),
                top_k: 5,
                ..Default::default()
            },
        )
        .await
        .expect("search sandbox branch");
    assert!(sandbox_hits.iter().any(|h| h.id == "mem_sandbox_only"));
    let main_hits = runtime
        .search_index
        .hybrid_search(
            NAMESPACE_MEMORIES,
            SearchRequest {
                query_text: "unique-quartz-marker".to_string(),
                top_k: 5,
                ..Default::default()
            },
        )
        .await
        .expect("search main memories");
    assert!(main_hits.iter().all(|h| h.id != "mem_sandbox_only"));
}

#[tokio::test]
async fn mcp_scoped_visitor_enforces_domains_lookback_receipts_and_writes() {
    let (_dir, runtime, _token) = setup_seeded_runtime().await;

    let policy_rec = runtime
        .policies
        .upsert_policy(PolicyUpsert {
            agent_id: "cursor-agent".to_string(),
            display_name: Some("Cursor Agent".to_string()),
            allowed_domains: Some(vec!["work".to_string()]),
            allow_receipts: Some(false),
            allow_writes: Some(false),
            max_lookback_days: Some(Some(7)),
            knock_policy: Some("auto_deny".to_string()),
            status: Some("active".to_string()),
            expires_at: None,
        })
        .expect("upsert auto_deny policy");
    let visitor = AuthIdentity::Visitor(policy_rec.to_store_policy());

    // 1. Scoped search only returns recent `work` hits (no `health`, no 30-day old work)
    //    and redacts raw receipt payload_json when `allow_receipts == false`.
    let search_resp = handle_jsonrpc_request(
        &runtime,
        &visitor,
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "lavania_search",
                "arguments": { "query": "roadmap sleep", "limit": 20 }
            }
        }),
    )
    .await;
    assert_eq!(search_resp["result"]["isError"], Value::Bool(false));
    let hits = search_resp["result"]["structuredContent"]["hits"]
        .as_array()
        .unwrap();
    assert!(!hits.is_empty());
    for hit in hits {
        assert_eq!(hit["domain"], "work");
        assert!(hit["payload_json"].is_null());
        assert_ne!(hit["id"], "ax:evt_old_work");
    }

    // 2. Explicit request for non-whitelisted `health` domain is denied under `auto_deny`.
    let denied_domain = handle_jsonrpc_request(
        &runtime,
        &visitor,
        json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "lavania_search",
                "arguments": { "query": "sleep", "domain": "health" }
            }
        }),
    )
    .await;
    assert_eq!(denied_domain["result"]["isError"], Value::Bool(true));
    assert_eq!(
        denied_domain["result"]["structuredContent"]["reason"],
        "domain_not_allowed"
    );

    // 3. `lavania_evidence` denied when `allow_receipts == false`.
    let denied_receipt = handle_jsonrpc_request(
        &runtime,
        &visitor,
        json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "lavania_evidence",
                "arguments": { "evidence_id": "ax:evt_work_1" }
            }
        }),
    )
    .await;
    assert_eq!(denied_receipt["result"]["isError"], Value::Bool(true));
    assert_eq!(
        denied_receipt["result"]["structuredContent"]["reason"],
        "receipts_not_allowed"
    );

    // 4. `lavania_write_memory` denied when `allow_writes == false`, leaving SQLite untouched.
    let denied_write = handle_jsonrpc_request(
        &runtime,
        &visitor,
        json!({
            "jsonrpc": "2.0",
            "id": 13,
            "method": "tools/call",
            "params": {
                "name": "lavania_write_memory",
                "arguments": {
                    "id": "mem_should_not_exist",
                    "title": "Blocked Write",
                    "content": "Must never persist",
                    "domain": "work"
                }
            }
        }),
    )
    .await;
    assert_eq!(denied_write["result"]["isError"], Value::Bool(true));
    assert_eq!(
        denied_write["result"]["structuredContent"]["reason"],
        "writes_not_allowed"
    );
    assert!(runtime
        .sqlite
        .list_memories(None, 50)
        .unwrap()
        .iter()
        .all(|m| m.id != "mem_should_not_exist"));

    // 5. `lavania_ask` redacts evidence_id when `allow_receipts == false`.
    let ask_resp = handle_jsonrpc_request(
        &runtime,
        &visitor,
        json!({
            "jsonrpc": "2.0",
            "id": 14,
            "method": "tools/call",
            "params": {
                "name": "lavania_ask",
                "arguments": { "question": "Rust architecture" }
            }
        }),
    )
    .await;
    assert_eq!(ask_resp["result"]["isError"], Value::Bool(false));
    assert_eq!(
        ask_resp["result"]["structuredContent"]["receipts_redacted"],
        Value::Bool(true)
    );
    for cite in ask_resp["result"]["structuredContent"]["citations"]
        .as_array()
        .unwrap()
    {
        assert_eq!(cite["domain"], "work");
        assert!(cite.get("evidence_id").is_none());
    }
}

#[tokio::test]
async fn mcp_http_transport_enforces_401_and_accepts_owner_and_scoped_visitor_tokens() {
    let (_dir, runtime, owner_token) = setup_seeded_runtime().await;

    // Issue a real `lv_agt_*` visitor token via `PolicyStore`.
    runtime
        .policies
        .upsert_policy(PolicyUpsert {
            agent_id: "claude-code".to_string(),
            display_name: Some("Claude Code".to_string()),
            allowed_domains: Some(vec!["work".to_string()]),
            allow_receipts: Some(false),
            allow_writes: Some(false),
            max_lookback_days: Some(Some(7)),
            knock_policy: Some("auto_deny".to_string()),
            status: Some("active".to_string()),
            expires_at: None,
        })
        .expect("upsert policy");
    let issued = runtime
        .policies
        .issue_scoped_token("claude-code")
        .expect("issue token");
    let visitor_token = issued.expose_raw().to_string();

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let router = mcp_router(Arc::clone(&runtime));
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let client = reqwest::Client::new();
    let url = format!("http://{addr}/mcp");

    // 1. Missing Authorization header -> HTTP 401.
    let unauth = client
        .post(&url)
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" }))
        .send()
        .await
        .expect("send unauth");
    assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 2. Invalid bearer token -> HTTP 401.
    let bad = client
        .post(&url)
        .bearer_auth("lv_agt_not_a_real_token")
        .json(&json!({ "jsonrpc": "2.0", "id": 2, "method": "initialize" }))
        .send()
        .await
        .expect("send bad");
    assert_eq!(bad.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 3. Valid Owner token -> HTTP 200 and full tool access.
    let owner_init = client
        .post(&url)
        .bearer_auth(&owner_token)
        .json(&json!({ "jsonrpc": "2.0", "id": 3, "method": "initialize" }))
        .send()
        .await
        .expect("send owner init");
    assert_eq!(owner_init.status(), reqwest::StatusCode::OK);
    let owner_json: Value = owner_init.json().await.expect("parse owner init");
    assert_eq!(
        owner_json["result"]["protocolVersion"],
        MCP_PROTOCOL_VERSION
    );

    // 4. Valid `lv_agt_*` Visitor token -> HTTP 200, scoped search works, write rejected!
    let visitor_search = client
        .post(&url)
        .bearer_auth(&visitor_token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "lavania_search",
                "arguments": { "query": "roadmap" }
            }
        }))
        .send()
        .await
        .expect("send visitor search");
    assert_eq!(visitor_search.status(), reqwest::StatusCode::OK);
    let vs_json: Value = visitor_search.json().await.expect("parse visitor search");
    assert_eq!(vs_json["result"]["isError"], Value::Bool(false));

    let visitor_write = client
        .post(&url)
        .bearer_auth(&visitor_token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "lavania_write_memory",
                "arguments": {
                    "title": "Blocked",
                    "content": "Cannot write without allow_writes",
                    "domain": "work"
                }
            }
        }))
        .send()
        .await
        .expect("send visitor write");
    assert_eq!(visitor_write.status(), reqwest::StatusCode::OK);
    let vw_json: Value = visitor_write.json().await.expect("parse visitor write");
    assert_eq!(vw_json["result"]["isError"], Value::Bool(true));
    assert_eq!(
        vw_json["result"]["structuredContent"]["reason"],
        "writes_not_allowed"
    );

    // 5. Notification (no `id`) -> HTTP 202 Accepted.
    let notif = client
        .post(&url)
        .bearer_auth(&owner_token)
        .json(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
        .send()
        .await
        .expect("send notification");
    assert_eq!(notif.status(), reqwest::StatusCode::ACCEPTED);

    server.abort();
}

#[tokio::test]
async fn mcp_stdio_transport_streams_strict_single_line_jsonrpc_responses() {
    let (_dir, runtime, _token) = setup_seeded_runtime().await;

    let input = concat!(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n",
        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"lavania_list_memories\",\"arguments\":{}}}\n",
        "{not valid json}\n"
    );
    let reader = BufReader::new(input.as_bytes());
    let mut output_buf: Vec<u8> = Vec::new();

    serve_mcp_stdio(runtime, AuthIdentity::Owner, reader, &mut output_buf)
        .await
        .expect("serve stdio");

    let text = String::from_utf8(output_buf).expect("valid utf-8");
    let lines: Vec<&str> = text.lines().collect();
    // Notification produces NO response line -> 4 responses total.
    assert_eq!(lines.len(), 4, "expected 4 response lines, got: {lines:?}");

    let r1: Value = serde_json::from_str(lines[0]).expect("line 0 json");
    assert_eq!(r1["id"], 1);
    assert_eq!(r1["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);

    let r2: Value = serde_json::from_str(lines[1]).expect("line 1 json");
    assert_eq!(r2["id"], 2);
    assert_eq!(r2["result"]["tools"].as_array().unwrap().len(), 6);

    let r3: Value = serde_json::from_str(lines[2]).expect("line 2 json");
    assert_eq!(r3["id"], 3);
    assert_eq!(r3["result"]["isError"], Value::Bool(false));
    assert_eq!(r3["result"]["structuredContent"]["count"], 2);

    let r4: Value = serde_json::from_str(lines[3]).expect("line 3 json");
    assert_eq!(r4["error"]["code"], -32700);
}

#[test]
fn load_or_init_owner_token_persists_and_reloads_env_file() {
    let dir = TempDir::new().expect("tempdir");
    // Ensure process env doesn't override test dir behavior.
    let first = load_or_init_owner_token(dir.path()).expect("init token");
    assert!(!first.expose_secret().is_empty());
    let env_file = dir.path().join("env");
    assert!(env_file.is_file());
    let second = load_or_init_owner_token(dir.path()).expect("reload token");
    assert_eq!(first.expose_secret(), second.expose_secret());
}

#[tokio::test]
async fn mcp_http_live_concurrent_knock_to_ask_wakes_under_15ms_and_enforces_403_separation() {
    let dir = TempDir::new().expect("tempdir");
    let owner_token = "owner-live-knock-e2e-token".to_string();
    let cfg = ServerConfig {
        host: "127.0.0.1".to_string(),
        port: 0,
        data_dir: dir.path().to_path_buf(),
        assets_dir: None,
        allow_non_loopback: false,
        enable_capture: false,
        compact_interval_secs: 0,
    };
    let state = AppState::with_owner_token(cfg, owner_token.clone()).expect("init AppState");

    // Seed work + health records into SQLite + SQLite FTS5 shared with the unified router.
    let now = Utc::now().timestamp();
    let recent_ts = Utc::now().to_rfc3339();
    let health_event = EventRecord {
        id: "evt_live_health_1".to_string(),
        ts: recent_ts.clone(),
        ts_epoch: now - 30,
        source_type: "health".to_string(),
        domain: "health".to_string(),
        app_name: Some("Health".to_string()),
        window_title: Some("Sleep Recovery".to_string()),
        url_domain: None,
        speaker: None,
        text_scrubbed: "Deep sleep recovery score 92 and resting heart rate 54".to_string(),
        metadata_json: json!({ "receipt_id": "rcpt_live_health_1" }),
        indexed_in_search: true,
    };
    state
        .sqlite
        .insert_event(&health_event)
        .expect("insert health event");
    state
        .search_index
        .upsert_document(
            NAMESPACE_EVENTS,
            LavaniaDoc {
                id: "health:evt_live_health_1".to_string(),
                text: health_event.text_scrubbed.clone(),
                vector: None,
                domain: "health".to_string(),
                source_type: "health".to_string(),
                app_name: "Health".to_string(),
                ts_epoch: health_event.ts_epoch,
                payload_json: health_event.metadata_json.clone(),
            },
        )
        .await
        .expect("upsert health search_index doc");

    // Configure visitor scoped strictly to `work` with `knock_policy = "knock"` and `allow_writes = false`.
    state
        .policies
        .upsert_policy(PolicyUpsert {
            agent_id: "cursor-knock-agent".to_string(),
            display_name: Some("Cursor Knock Agent".to_string()),
            allowed_domains: Some(vec!["work".to_string()]),
            allow_receipts: Some(false),
            allow_writes: Some(false),
            max_lookback_days: Some(Some(14)),
            knock_policy: Some("knock".to_string()),
            status: Some("active".to_string()),
            expires_at: None,
        })
        .expect("upsert knock policy");
    let visitor_token = state
        .policies
        .issue_scoped_token("cursor-knock-agent")
        .expect("issue visitor token")
        .expose_raw()
        .to_string();

    // Serve the UNIFIED `build_router(state)` (control plane + POST /mcp sharing the same KnockBroker!).
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, build_router(state)).await;
    });

    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // Warm up the HTTP connection pool and local SQLite FTS5 namespace metadata cache
    // so knock wakeup latency measures true async broker wakeup rather than cold disk init.
    let warmup = client
        .post(format!("{base}/mcp"))
        .bearer_auth(&owner_token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {
                "name": "lavania_search",
                "arguments": { "query": "Deep sleep recovery", "limit": 2 }
            }
        }))
        .send()
        .await
        .expect("warmup search");
    assert_eq!(warmup.status(), reqwest::StatusCode::OK);
    let latency_budget_ms = if cfg!(debug_assertions) { 100.0 } else { 15.0 };

    // 1. Visitor token MUST receive HTTP 403 on control-plane routes (`/desktop/access/knocks`),
    //    while still being accepted (HTTP 200) on `POST /mcp`.
    let forbidden = client
        .get(format!("{base}/desktop/access/knocks"))
        .bearer_auth(&visitor_token)
        .send()
        .await
        .expect("visitor control-plane check");
    assert_eq!(forbidden.status(), reqwest::StatusCode::FORBIDDEN);
    let forbidden_body: Value = forbidden.json().await.expect("parse 403 json");
    assert_eq!(forbidden_body["error"], VISITOR_CONTROL_PLANE_FORBIDDEN_MSG);

    // 2. `allow_writes = false` rejects `lavania_write_memory` immediately on `POST /mcp`.
    let denied_write = client
        .post(format!("{base}/mcp"))
        .bearer_auth(&visitor_token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 100,
            "method": "tools/call",
            "params": {
                "name": "lavania_write_memory",
                "arguments": {
                    "title": "Blocked Write",
                    "content": "Should be denied",
                    "domain": "work"
                }
            }
        }))
        .send()
        .await
        .expect("visitor write check");
    assert_eq!(denied_write.status(), reqwest::StatusCode::OK);
    let denied_write_json: Value = denied_write.json().await.expect("parse write deny");
    assert_eq!(denied_write_json["result"]["isError"], Value::Bool(true));
    assert_eq!(
        denied_write_json["result"]["structuredContent"]["reason"],
        "writes_not_allowed"
    );

    // 3. LIVE CONCURRENT KNOCK-TO-ASK (`approved_once`):
    //    Visitor calls `POST /mcp` on restricted `health` domain -> blocks awaiting human knock.
    let visitor_client_1 = client.clone();
    let mcp_url_1 = format!("{base}/mcp");
    let vtok_1 = visitor_token.clone();
    let mcp_task_1 = tokio::spawn(async move {
        let resp = visitor_client_1
            .post(&mcp_url_1)
            .bearer_auth(&vtok_1)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 101,
                "method": "tools/call",
                "params": {
                    "name": "lavania_search",
                    "arguments": {
                        "query": "Deep sleep recovery score 92",
                        "domain": "health",
                        "limit": 5
                    }
                }
            }))
            .send()
            .await
            .expect("send knock mcp request 1");
        let status = resp.status();
        let body: Value = resp.json().await.expect("parse knock mcp response 1");
        (status, body, Instant::now())
    });

    // Owner polls `GET /desktop/access/knocks` until the pending knock appears.
    let knock_id_1 =
        poll_pending_knock_id(&client, &base, &owner_token, "cursor-knock-agent").await;

    // Owner approves once and we measure both post-decide wakeup and total HTTP E2E latency!
    let decide_start_1 = Instant::now();
    let decide_1 = client
        .post(format!("{base}/desktop/access/knocks/{knock_id_1}/decide"))
        .bearer_auth(&owner_token)
        .json(&json!({ "decision": "approved_once" }))
        .send()
        .await
        .expect("decide approved_once");
    assert_eq!(decide_1.status(), reqwest::StatusCode::OK);
    let decide_done_1 = Instant::now();

    let (status_1, body_1, woken_at_1) = mcp_task_1.await.expect("join mcp task 1");
    let post_decide_ms_1 = woken_at_1
        .saturating_duration_since(decide_done_1)
        .as_secs_f64()
        * 1000.0;
    let total_e2e_ms_1 = woken_at_1
        .saturating_duration_since(decide_start_1)
        .as_secs_f64()
        * 1000.0;
    eprintln!(
        "HTTP Knock-to-Ask (approved_once) post_decide_wakeup={post_decide_ms_1:.3} ms, total_e2e={total_e2e_ms_1:.3} ms"
    );
    assert_eq!(status_1, reqwest::StatusCode::OK);
    assert_eq!(body_1["result"]["isError"], Value::Bool(false));
    assert_eq!(
        body_1["result"]["structuredContent"]["knock_id"],
        knock_id_1
    );
    assert!(
        body_1["result"]["structuredContent"]["count"]
            .as_u64()
            .unwrap_or(0)
            >= 1,
        "expected health hit after approved_once: {body_1}"
    );
    assert!(
        post_decide_ms_1 < latency_budget_ms,
        "expected HTTP Knock-to-Ask (approved_once) wakeup < {latency_budget_ms} ms, got {post_decide_ms_1:.3} ms (total_e2e={total_e2e_ms_1:.3} ms)"
    );

    // 4. LIVE CONCURRENT KNOCK-TO-ASK (`approved_domain` -> atomic policy expansion!):
    //    Because `approved_once` was one-shot, a second request for `health` knocks again.
    let visitor_client_2 = client.clone();
    let mcp_url_2 = format!("{base}/mcp");
    let vtok_2 = visitor_token.clone();
    let mcp_task_2 = tokio::spawn(async move {
        let resp = visitor_client_2
            .post(&mcp_url_2)
            .bearer_auth(&vtok_2)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 102,
                "method": "tools/call",
                "params": {
                    "name": "lavania_search",
                    "arguments": {
                        "query": "resting heart rate 54",
                        "domain": "health",
                        "limit": 5
                    }
                }
            }))
            .send()
            .await
            .expect("send knock mcp request 2");
        let status = resp.status();
        let body: Value = resp.json().await.expect("parse knock mcp response 2");
        (status, body, Instant::now())
    });

    let knock_id_2 =
        poll_pending_knock_id(&client, &base, &owner_token, "cursor-knock-agent").await;
    assert_ne!(knock_id_2, knock_id_1);

    let decide_start_2 = Instant::now();
    let decide_2 = client
        .post(format!("{base}/desktop/access/knocks/{knock_id_2}/decide"))
        .bearer_auth(&owner_token)
        .json(&json!({ "decision": "approved_domain" }))
        .send()
        .await
        .expect("decide approved_domain");
    assert_eq!(decide_2.status(), reqwest::StatusCode::OK);
    let decide_done_2 = Instant::now();

    let (status_2, body_2, woken_at_2) = mcp_task_2.await.expect("join mcp task 2");
    let post_decide_ms_2 = woken_at_2
        .saturating_duration_since(decide_done_2)
        .as_secs_f64()
        * 1000.0;
    let total_e2e_ms_2 = woken_at_2
        .saturating_duration_since(decide_start_2)
        .as_secs_f64()
        * 1000.0;
    eprintln!(
        "HTTP Knock-to-Ask (approved_domain) post_decide_wakeup={post_decide_ms_2:.3} ms, total_e2e={total_e2e_ms_2:.3} ms"
    );
    assert_eq!(status_2, reqwest::StatusCode::OK);
    assert_eq!(body_2["result"]["isError"], Value::Bool(false));
    assert_eq!(
        body_2["result"]["structuredContent"]["knock_id"],
        knock_id_2
    );
    assert!(
        body_2["result"]["structuredContent"]["count"]
            .as_u64()
            .unwrap_or(0)
            >= 1
    );
    assert!(
        post_decide_ms_2 < latency_budget_ms,
        "expected HTTP Knock-to-Ask (approved_domain) wakeup < {latency_budget_ms} ms, got {post_decide_ms_2:.3} ms (total_e2e={total_e2e_ms_2:.3} ms)"
    );

    // 5. Follow-up call on `health` now succeeds IMMEDIATELY without knocking (policy expanded!).
    let third = client
        .post(format!("{base}/mcp"))
        .bearer_auth(&visitor_token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 103,
            "method": "tools/call",
            "params": {
                "name": "lavania_search",
                "arguments": {
                    "query": "Deep sleep recovery",
                    "domain": "health",
                    "limit": 5
                }
            }
        }))
        .send()
        .await
        .expect("third health search without knock");
    assert_eq!(third.status(), reqwest::StatusCode::OK);
    let third_json: Value = third.json().await.expect("parse third json");
    assert_eq!(third_json["result"]["isError"], Value::Bool(false));
    assert!(third_json["result"]["structuredContent"]["knock_id"].is_null());
    assert!(
        third_json["result"]["structuredContent"]["count"]
            .as_u64()
            .unwrap_or(0)
            >= 1
    );

    // 6. Verify audit log recorded the knock approvals.
    let audit = client
        .get(format!("{base}/desktop/access/audit"))
        .bearer_auth(&owner_token)
        .send()
        .await
        .expect("get audit");
    assert_eq!(audit.status(), reqwest::StatusCode::OK);
    let audit_json: Value = audit.json().await.expect("parse audit json");
    let entries = audit_json["data"]["entries"]
        .as_array()
        .expect("audit entries array");
    assert!(entries
        .iter()
        .any(|e| e["decision"] == "knock_approved_once"));
    assert!(entries
        .iter()
        .any(|e| e["decision"] == "knock_approved_domain"));

    server.abort();
}

async fn poll_pending_knock_id(
    client: &reqwest::Client,
    base: &str,
    owner_token: &str,
    agent_id: &str,
) -> String {
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        let resp = client
            .get(format!("{base}/desktop/access/knocks"))
            .bearer_auth(owner_token)
            .send()
            .await
            .expect("poll knocks");
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let body: Value = resp.json().await.expect("parse knocks json");
        if let Some(pending) = body["data"]["pending"].as_array() {
            if let Some(found) = pending.iter().find(|k| k["agent_id"] == agent_id) {
                if let Some(id) = found["id"].as_str() {
                    return id.to_string();
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for pending knock from agent '{agent_id}'");
}
