//! Comprehensive HTTP integration tests for the Lavania Desktop Control Plane & Constellation API.

use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use chrono::Utc;
use lavania_access::KnockDecision;
use lavania_capture::{IngestOutcome, RawCaptureEvent};
use lavania_server::{
    build_router, is_loopback_host, serve, AppState, ServerConfig, ServerError,
    VISITOR_CONTROL_PLANE_FORBIDDEN_MSG,
};
use lavania_store::{EventRecord, LavaniaDoc, MemoryRecord, NAMESPACE_EVENTS, NAMESPACE_MEMORIES};
use reqwest::{Client, StatusCode};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::net::TcpListener;

const OWNER_TOKEN: &str = "lv_own_test_owner_token_0123456789abcdef";

struct TestServer {
    base_url: String,
    client: Client,
    state: AppState,
    _tmp: TempDir,
}

impl TestServer {
    async fn start() -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let assets_dir = tmp.path().join("model_assets");
        fs::create_dir_all(assets_dir.join("jsm/controls")).expect("create assets dirs");
        fs::write(
            assets_dir.join("viewer.css"),
            b"body { background: #141416; }",
        )
        .expect("css");
        fs::write(
            assets_dir.join("viewer.js"),
            b"console.log('constellation');",
        )
        .expect("js");
        fs::write(
            assets_dir.join("jsm/controls/OrbitControls.js"),
            b"export class OrbitControls {}",
        )
        .expect("orbit");

        // Secret sibling outside assets_dir used to verify traversal/symlink blocking.
        fs::write(tmp.path().join("secret.txt"), b"top-secret-local-data").expect("secret file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let _ = symlink(
                tmp.path().join("secret.txt"),
                assets_dir.join("onboarding.css"),
            );
        }

        let cfg = ServerConfig {
            host: "127.0.0.1".to_string(),
            port: 0,
            data_dir: tmp.path().join("data"),
            assets_dir: Some(assets_dir),
            allow_non_loopback: false,
            enable_capture: true,
            compact_interval_secs: 0,
        };
        let state = AppState::with_owner_token(cfg, OWNER_TOKEN).expect("init AppState");
        state.set_mcp_install_root(tmp.path().join("mcp_clients"));

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr: SocketAddr = listener.local_addr().expect("local_addr");
        let app = build_router(state.clone());

        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = Client::builder()
            .no_proxy()
            .build()
            .expect("reqwest client");

        Self {
            base_url: format!("http://{addr}"),
            client,
            state,
            _tmp: tmp,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base_url, path)
    }

    async fn get_owner(&self, path: &str) -> reqwest::Response {
        self.client
            .get(self.url(path))
            .bearer_auth(OWNER_TOKEN)
            .send()
            .await
            .expect("GET request")
    }

    async fn post_owner(&self, path: &str, body: Value) -> reqwest::Response {
        self.client
            .post(self.url(path))
            .bearer_auth(OWNER_TOKEN)
            .json(&body)
            .send()
            .await
            .expect("POST request")
    }

    async fn put_owner(&self, path: &str, body: Value) -> reqwest::Response {
        self.client
            .put(self.url(path))
            .bearer_auth(OWNER_TOKEN)
            .json(&body)
            .send()
            .await
            .expect("PUT request")
    }

    async fn patch_owner(&self, path: &str, body: Value) -> reqwest::Response {
        self.client
            .patch(self.url(path))
            .bearer_auth(OWNER_TOKEN)
            .json(&body)
            .send()
            .await
            .expect("PATCH request")
    }

    async fn delete_owner(&self, path: &str) -> reqwest::Response {
        self.client
            .delete(self.url(path))
            .bearer_auth(OWNER_TOKEN)
            .send()
            .await
            .expect("DELETE request")
    }
}

#[tokio::test]
async fn test_loopback_only_bind_enforcement() {
    assert!(is_loopback_host("127.0.0.1"));
    assert!(is_loopback_host("::1"));
    assert!(is_loopback_host("localhost"));
    assert!(!is_loopback_host("0.0.0.0"));
    assert!(!is_loopback_host("192.168.1.50"));

    let tmp = TempDir::new().expect("tempdir");
    let cfg = ServerConfig {
        host: "0.0.0.0".to_string(),
        port: 0,
        data_dir: tmp.path().to_path_buf(),
        assets_dir: None,
        allow_non_loopback: false,
        enable_capture: false,
        compact_interval_secs: 0,
    };
    let err = serve(cfg).await.expect_err("0.0.0.0 must be rejected");
    assert!(matches!(err, ServerError::NonLoopbackBindRejected(_)));
}

#[tokio::test]
async fn test_owner_vs_visitor_auth_separation_across_all_route_groups() {
    let srv = TestServer::start().await;

    // Public health check requires no auth.
    let health_res = srv
        .client
        .get(srv.url("/health"))
        .send()
        .await
        .expect("health");
    assert_eq!(health_res.status(), StatusCode::OK);
    let health_json: Value = health_res.json().await.expect("health json");
    assert_eq!(health_json["status"], "ok");

    // Issue a real scoped `lv_agt_*` visitor token for claude-code.
    let issue_res = srv
        .post_owner("/desktop/access/policies/claude-code/token", json!({}))
        .await;
    assert_eq!(issue_res.status(), StatusCode::OK);
    let issue_body: Value = issue_res.json().await.expect("issue json");
    let visitor_token = issue_body["data"]["token"]
        .as_str()
        .expect("issued visitor token")
        .to_string();
    assert!(visitor_token.starts_with("lv_agt_"));

    // Control-plane endpoints spanning all 5 route groups.
    let protected_routes = [
        ("GET", "/desktop/overview"),
        ("POST", "/capture/pause"),
        ("GET", "/hardware/profile"),
        ("GET", "/edge/status"),
        ("GET", "/privacy/status"),
        ("GET", "/desktop/privacy-guard"),
        ("GET", "/desktop/access/policies"),
        ("GET", "/desktop/access/knocks"),
        ("GET", "/mcp/clients"),
        ("POST", "/desktop/ask"),
        ("GET", "/desktop/brief"),
        ("GET", "/desktop/playbooks"),
        ("GET", "/desktop/sources"),
        ("GET", "/desktop/onboarding/state"),
        ("GET", "/desktop/audio/status"),
        ("POST", "/auth/browser-bootstrap"),
        ("POST", "/desktop/model/build"),
    ];

    for (method, path) in protected_routes {
        // 1. Missing bearer -> 401 Unauthorized
        let req_unauth = match method {
            "GET" => srv.client.get(srv.url(path)),
            _ => srv.client.post(srv.url(path)).json(&json!({})),
        };
        let res_unauth = req_unauth.send().await.expect("unauth request");
        assert_eq!(
            res_unauth.status(),
            StatusCode::UNAUTHORIZED,
            "expected 401 for unauthenticated {method} {path}"
        );
        let body_unauth: Value = res_unauth.json().await.expect("401 json");
        assert_eq!(body_unauth["success"], false);

        // 2. Wrong non-visitor bearer -> 401 Unauthorized
        let req_wrong = match method {
            "GET" => srv.client.get(srv.url(path)).bearer_auth("invalid-token"),
            _ => srv
                .client
                .post(srv.url(path))
                .bearer_auth("invalid-token")
                .json(&json!({})),
        };
        let res_wrong = req_wrong.send().await.expect("wrong token request");
        assert_eq!(
            res_wrong.status(),
            StatusCode::UNAUTHORIZED,
            "expected 401 for invalid token on {method} {path}"
        );

        // 3. Valid scoped `lv_agt_*` visitor token -> 403 Forbidden with exact error message
        let req_visitor = match method {
            "GET" => srv.client.get(srv.url(path)).bearer_auth(&visitor_token),
            _ => srv
                .client
                .post(srv.url(path))
                .bearer_auth(&visitor_token)
                .json(&json!({})),
        };
        let res_visitor = req_visitor.send().await.expect("visitor request");
        assert_eq!(
            res_visitor.status(),
            StatusCode::FORBIDDEN,
            "expected 403 for visitor token on {method} {path}"
        );
        let body_visitor: Value = res_visitor.json().await.expect("403 json");
        assert_eq!(body_visitor["success"], false);
        assert_eq!(body_visitor["error"], VISITOR_CONTROL_PLANE_FORBIDDEN_MSG);
    }
}

#[tokio::test]
async fn test_system_privacy_and_edge_control_plane_endpoints() {
    let srv = TestServer::start().await;

    // Overview
    let ov_res = srv.get_owner("/desktop/overview").await;
    assert_eq!(ov_res.status(), StatusCode::OK);
    let ov: Value = ov_res.json().await.expect("overview json");
    assert_eq!(ov["success"], true);
    assert_eq!(ov["data"]["daemon_running"], true);
    assert!(ov["data"]["hardware"]["tier"].is_string());
    assert!(ov["data"]["edge"]["backend"].is_string());
    assert!(ov["data"]["privacy"]["l0_enabled"].as_bool().unwrap());
    assert!(ov["data"]["permissions"]["ocr_backend"].is_string());

    // Capture pause / resume / OCR toggle
    let pause: Value = srv
        .post_owner("/capture/pause", json!({}))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(pause["data"]["capture_paused"], true);
    assert_eq!(pause["data"]["capture_state"], "paused");

    let resume: Value = srv
        .post_owner("/capture/resume", json!({}))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(resume["data"]["capture_paused"], false);
    assert_eq!(resume["data"]["capture_state"], "active");

    let ocr: Value = srv
        .post_owner("/desktop/ocr/toggle", json!({ "enabled": true }))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(ocr["data"]["ocr_enabled"], true);
    assert_eq!(ocr["data"]["ocr_state"], "ready");

    // Hardware profile & tier override
    let hw_bad = srv
        .post_owner("/hardware/tier", json!({ "tier": "invalid" }))
        .await;
    assert_eq!(hw_bad.status(), StatusCode::BAD_REQUEST);

    let hw_xl: Value = srv
        .post_owner("/hardware/tier", json!({ "tier": "xl" }))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(hw_xl["data"]["tier"], "xl");
    assert_eq!(hw_xl["data"]["tier_override"], "xl");

    // Edge start / pull / stop
    let edge_start: Value = srv
        .post_owner("/edge/start", json!({}))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(edge_start["data"]["running"], true);
    assert_eq!(edge_start["data"]["healthy"], true);

    let edge_pull: Value = srv
        .post_owner("/edge/pull", json!({ "dry_run": true }))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(edge_pull["data"]["dry_run"], true);
    assert!(!edge_pull["data"]["planned_files"]
        .as_array()
        .unwrap()
        .is_empty());

    let edge_stop: Value = srv
        .post_owner("/edge/stop", json!({}))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(edge_stop["data"]["running"], false);

    // Privacy status, test (ephemeral L0+L2), and purge-vault
    let priv_test: Value = srv
        .post_owner(
            "/privacy/test",
            json!({ "text": "Contact alice@example.com with api_key=sk-test-1234567890abcdef1234567890" }),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(priv_test["data"]["ephemeral_vault_only"], true);
    assert!(priv_test["data"]["l0_redaction_count"].as_u64().unwrap() >= 1);
    assert!(!priv_test["data"]["l0_masked_text"]
        .as_str()
        .unwrap()
        .contains("sk-test-1234567890abcdef1234567890"));
    assert!(priv_test["data"]["l2_pseudonymized_text"]
        .as_str()
        .unwrap()
        .contains("[EMAIL_1]"));

    let purge_rejected = srv
        .post_owner("/privacy/purge-vault", json!({ "confirm": false }))
        .await;
    assert_eq!(purge_rejected.status(), StatusCode::BAD_REQUEST);

    let purge_ok: Value = srv
        .post_owner("/privacy/purge-vault", json!({ "confirm": true }))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(purge_ok["data"]["keys_rotated"], true);

    // Privacy Guard GET / PUT / prune
    let guard_updated: Value = srv
        .put_owner(
            "/desktop/privacy-guard",
            json!({
                "exclude_private_browsing": true,
                "exclude_password_managers": true,
                "exclude_banking_finance": true,
                "excluded_apps": ["SecretApp"],
                "excluded_domains": ["*.internal.example"],
                "max_storage_gb": 5.0,
                "retention_days": 14,
                "auto_prune_enabled": true
            }),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(guard_updated["data"]["retention_days"], 14);
    assert_eq!(guard_updated["data"]["excluded_apps"][0], "SecretApp");

    let prune: Value = srv
        .post_owner("/desktop/privacy-guard/prune", json!({ "dry_run": true }))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(prune["data"]["dry_run"], true);
}

#[tokio::test]
async fn test_sovereignty_policies_knocks_mcp_clients_and_portability() {
    let srv = TestServer::start().await;

    // Default presets exist
    let policies: Value = srv
        .get_owner("/desktop/access/policies")
        .await
        .json()
        .await
        .unwrap();
    assert!(policies["data"]["policies"].as_array().unwrap().len() >= 5);

    // Upsert policy, issue token, revoke
    let upsert: Value = srv
        .put_owner(
            "/desktop/access/policies/custom-agent",
            json!({
                "display_name": "Custom Agent",
                "allowed_domains": ["work"],
                "allow_receipts": true,
                "allow_writes": false,
                "max_lookback_days": 7,
                "knock_policy": "knock",
                "status": "active",
                "expires_at": null
            }),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(upsert["data"]["policy"]["agent_id"], "custom-agent");
    assert_eq!(upsert["data"]["policy"]["knock_policy"], "knock");

    let token_res: Value = srv
        .post_owner("/desktop/access/policies/custom-agent/token", json!({}))
        .await
        .json()
        .await
        .unwrap();
    assert!(token_res["data"]["token"]
        .as_str()
        .unwrap()
        .starts_with("lv_agt_"));
    assert_eq!(token_res["data"]["policy"]["has_token"], true);

    // Trigger demo knock (verify L0 scrubbing of preview) & approve domain
    let demo_knock: Value = srv
        .post_owner(
            "/desktop/access/knocks/demo",
            json!({
                "agent_id": "custom-agent",
                "requested_domain": "health",
                "tool_name": "lavania_search",
                "query_preview": "Check sleep metrics password=topsecretvalue123"
            }),
        )
        .await
        .json()
        .await
        .unwrap();
    let knock_id = demo_knock["data"]["knock"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(!demo_knock["data"]["knock"]["query_preview"]
        .as_str()
        .unwrap()
        .contains("topsecretvalue123"));

    let knocks_before: Value = srv
        .get_owner("/desktop/access/knocks")
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(
        knocks_before["data"]["pending"].as_array().unwrap().len(),
        1
    );

    let decided: Value = srv
        .post_owner(
            &format!("/desktop/access/knocks/{knock_id}/decide"),
            json!({ "decision": "approved_domain" }),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(decided["data"]["knock"]["status"], "approved_domain");

    // Verify `health` was atomically added to custom-agent's allowed_domains
    let policies_after: Value = srv
        .get_owner("/desktop/access/policies")
        .await
        .json()
        .await
        .unwrap();
    let custom_policy = policies_after["data"]["policies"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["agent_id"] == "custom-agent")
        .expect("custom-agent policy");
    let domains: Vec<&str> = custom_policy["allowed_domains"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(domains.contains(&"health"));

    // Revoke policy
    let revoked: Value = srv
        .post_owner("/desktop/access/policies/custom-agent/revoke", json!({}))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(revoked["data"]["policy"]["status"], "revoked");
    assert_eq!(revoked["data"]["policy"]["has_token"], false);

    // Audit endpoint
    let audit: Value = srv
        .get_owner("/desktop/access/audit?limit=10")
        .await
        .json()
        .await
        .unwrap();
    assert!(audit["data"]["entries"].is_array());

    // MCP clients list + install + unknown 404
    let clients: Value = srv.get_owner("/mcp/clients").await.json().await.unwrap();
    assert_eq!(clients["data"]["clients"].as_array().unwrap().len(), 5);
    assert!(clients["data"]["generic_config_json"]
        .as_str()
        .unwrap()
        .contains("lavania-rs"));

    let install: Value = srv
        .post_owner("/mcp/clients/claude-code/install", json!({}))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(install["data"]["installed"], true);
    assert_eq!(install["data"]["verified"], true);

    let bad_client = srv
        .post_owner("/mcp/clients/nonexistent/install", json!({}))
        .await;
    assert_eq!(bad_client.status(), StatusCode::NOT_FOUND);

    // Portable encrypted vault export -> verify -> restore & readable folder export
    let export_dir = TempDir::new().expect("export dir");
    let bundle_path = export_dir.path().join("backup.lavania-vault");
    let passphrase = "test-passphrase-for-portable-vault";

    let exp: Value = srv
        .post_owner(
            "/desktop/portability/export-vault",
            json!({
                "destination_path": bundle_path.display().to_string(),
                "passphrase": passphrase
            }),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(exp["success"], true);
    assert!(exp["data"]["file_count"].as_u64().unwrap() >= 1);
    assert_eq!(exp["data"]["sha256"].as_str().unwrap().len(), 64);

    let ver: Value = srv
        .post_owner(
            "/desktop/portability/verify-vault",
            json!({
                "bundle_path": bundle_path.display().to_string(),
                "passphrase": passphrase
            }),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(ver["data"]["valid"], true);

    let restore_no_confirm = srv
        .post_owner(
            "/desktop/portability/restore-vault",
            json!({
                "bundle_path": bundle_path.display().to_string(),
                "passphrase": passphrase,
                "confirm": false,
                "overwrite": false
            }),
        )
        .await;
    assert_eq!(restore_no_confirm.status(), StatusCode::BAD_REQUEST);

    let restore_ok: Value = srv
        .post_owner(
            "/desktop/portability/restore-vault",
            json!({
                "bundle_path": bundle_path.display().to_string(),
                "passphrase": passphrase,
                "confirm": true,
                "overwrite": false
            }),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(restore_ok["data"]["restored"], true);

    let readable_dir = export_dir.path().join("readable");
    let folder_exp: Value = srv
        .post_owner(
            "/desktop/portability/export-folder",
            json!({ "destination_dir": readable_dir.display().to_string() }),
        )
        .await
        .json()
        .await
        .unwrap();
    assert!(folder_exp["data"]["file_count"].as_u64().unwrap() >= 1);
    assert!(readable_dir.join("HUMAN.md").is_file());
}

#[tokio::test]
async fn test_product_surfaces_and_sqlite_fts5_ask_verifiable_provenance() {
    let srv = TestServer::start().await;

    // Seed an event in SQLite + Local SQLite FTS5, plus a compiled memory in SQLite FTS5.
    let now = Utc::now();
    let now_iso = now.to_rfc3339();
    let now_epoch = now.timestamp();
    let event_id = "evt_search_provenance_01";
    let event_text =
        "TODO review SQLite FTS5 RaBitQ hybrid search latency benchmark for Lavania Phase 2";

    srv.state
        .sqlite
        .insert_event(&EventRecord {
            id: event_id.to_string(),
            ts: now_iso.clone(),
            ts_epoch: now_epoch,
            source_type: "capture".to_string(),
            domain: "work".to_string(),
            app_name: Some("Zed".to_string()),
            window_title: Some("lavania-server/src/routes/product.rs".to_string()),
            url_domain: None,
            speaker: None,
            text_scrubbed: event_text.to_string(),
            metadata_json: json!({}),
            indexed_in_search: true,
        })
        .expect("insert event");

    srv.state
        .search_index
        .upsert_document(
            NAMESPACE_EVENTS,
            LavaniaDoc {
                id: format!("capture:{event_id}"),
                text: event_text.to_string(),
                vector: None,
                domain: "work".to_string(),
                source_type: "capture".to_string(),
                app_name: "Zed".to_string(),
                ts_epoch: now_epoch,
                payload_json: json!({
                    "title": "SQLite FTS5 RaBitQ benchmark",
                    "window_title": "lavania-server/src/routes/product.rs",
                    "timestamp": now_iso,
                }),
            },
        )
        .await
        .expect("search_index upsert event");

    srv.state
        .sqlite
        .upsert_memory(&MemoryRecord {
            id: "mem_01".to_string(),
            path: "memory/architecture.md".to_string(),
            domain: "engineering".to_string(),
            title: "Rust Core Architecture".to_string(),
            content:
                "Local SQLite FTS5 provides zero-idle-RAM RaBitQ vector and BM25 hybrid search."
                    .to_string(),
            confidence: 0.92,
            valid_from: now_iso.clone(),
            valid_until: None,
            updated_at: now_iso.clone(),
        })
        .expect("upsert memory");

    srv.state
        .search_index
        .upsert_document(
            NAMESPACE_MEMORIES,
            LavaniaDoc {
                id: "memory:mem_01".to_string(),
                text:
                    "Local SQLite FTS5 provides zero-idle-RAM RaBitQ vector and BM25 hybrid search."
                        .to_string(),
                vector: None,
                domain: "engineering".to_string(),
                source_type: "memory".to_string(),
                app_name: "Memory".to_string(),
                ts_epoch: now_epoch,
                payload_json: json!({
                    "title": "Rust Core Architecture",
                    "timestamp": now_iso,
                }),
            },
        )
        .await
        .expect("search_index upsert memory");

    // 1. SQLite FTS5-backed POST /desktop/ask verifiable provenance
    let ask_res: Value = srv
        .post_owner(
            "/desktop/ask",
            json!({
                "question": "SQLite FTS5 RaBitQ hybrid search",
                "days": 7,
                "include_chains": true
            }),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(ask_res["success"], true);
    assert_eq!(ask_res["data"]["mode"], "local_hybrid");
    let citations = ask_res["data"]["citations"].as_array().unwrap();
    assert!(
        !citations.is_empty(),
        "expected verifiable SQLite FTS5 citations"
    );
    assert_eq!(citations[0]["is_direct_evidence"], true);
    let cited_ev_id = citations
        .iter()
        .find_map(|c| c["evidence_id"].as_str())
        .expect("evidence_id on citation");
    assert!(cited_ev_id.contains(':'));
    assert!(!ask_res["data"]["cross_domain_links"]
        .as_array()
        .unwrap()
        .is_empty());

    // 2. Evidence lookup for the exact cited evidence_id
    let ev_res: Value = srv
        .get_owner(&format!(
            "/desktop/evidence/capture:{event_id}?window_minutes=5"
        ))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(ev_res["data"]["evidence_id"], format!("capture:{event_id}"));
    assert!(ev_res["data"]["excerpt"]
        .as_str()
        .unwrap()
        .contains("RaBitQ"));

    // 3. Brief GET + generate
    let brief: Value = srv
        .post_owner("/desktop/brief/generate", json!({ "period_kind": "daily" }))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(brief["data"]["period_kind"], "daily");
    assert!(!brief["data"]["citations"].as_array().unwrap().is_empty());

    let brief_get: Value = srv
        .get_owner("/desktop/brief?period_kind=daily")
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(brief_get["data"]["id"], brief["data"]["id"]);

    // 4. Auto-List refresh + PATCH status
    let refresh: Value = srv
        .post_owner("/desktop/autolist/refresh", json!({ "days": 3 }))
        .await
        .json()
        .await
        .unwrap();
    assert!(refresh["data"]["added"].as_u64().unwrap() >= 1);
    let task_id = refresh["data"]["items"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let patched: Value = srv
        .patch_owner(
            &format!("/desktop/autolist/{task_id}"),
            json!({ "status": "done" }),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(patched["data"]["status"], "done");

    let list_done: Value = srv
        .get_owner("/desktop/autolist?status=done")
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(list_done["data"]["done_count"], 1);

    // 5. Playbooks list / update / toggle / export (scrubbed) / import
    let pbs: Value = srv
        .get_owner("/desktop/playbooks")
        .await
        .json()
        .await
        .unwrap();
    let pb_id = pbs["data"]["playbooks"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let pb_upd: Value = srv
        .put_owner(
            &format!("/desktop/playbooks/{pb_id}"),
            json!({ "description": "Use token=sk-test-1234567890abcdef1234567890 for check" }),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(pb_upd["data"]["id"], pb_id);

    let pb_tog: Value = srv
        .post_owner(
            &format!("/desktop/playbooks/{pb_id}/toggle"),
            json!({ "enabled": false }),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(pb_tog["data"]["enabled"], false);

    let pb_exp: Value = srv
        .post_owner(&format!("/desktop/playbooks/{pb_id}/export"), json!({}))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(pb_exp["data"]["redaction_report"]["safe_to_share"], true);
    assert!(
        pb_exp["data"]["redaction_report"]["redacted_count"]
            .as_u64()
            .unwrap()
            >= 1
    );

    let pb_imp: Value = srv
        .post_owner(
            "/desktop/playbooks/import",
            pb_exp["data"]["playbook"].clone(),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(pb_imp["data"]["playbook"]["source_kind"], "imported");

    // 6. Data Sources import & Calendar sync
    let notes_dir = TempDir::new().expect("notes dir");
    fs::write(
        notes_dir.path().join("notes.md"),
        "Project Phoenix roadmap with password=secretpassvalue999",
    )
    .expect("write note");
    let src_imp: Value = srv
        .post_owner(
            "/desktop/sources/import",
            json!({
                "path": notes_dir.path().display().to_string(),
                "source_kind": "obsidian"
            }),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(src_imp["data"]["imported_files"], 1);

    let cal_sync: Value = srv
        .post_owner(
            "/desktop/sources/calendar/sync",
            json!({ "days_back": 7, "days_forward": 7 }),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(cal_sync["data"]["permission_status"], "authorized");

    let sources: Value = srv
        .get_owner("/desktop/sources")
        .await
        .json()
        .await
        .unwrap();
    assert!(sources["data"]["total_imported_docs"].as_u64().unwrap() >= 1);

    // 7. Onboarding state / complete / reset & Agent CLI shim
    let ob0: Value = srv
        .get_owner("/desktop/onboarding/state")
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(ob0["data"]["completed"], false);

    let ob1: Value = srv
        .post_owner(
            "/desktop/onboarding/complete",
            json!({ "skipped_cloud_setup": true, "first_ask_completed": true }),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(ob1["data"]["completed"], true);
    assert_eq!(ob1["data"]["first_ask_completed"], true);

    let shim: Value = srv
        .post_owner("/desktop/agent-cli/install-shim", json!({}))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(shim["data"]["installed"], true);
    assert!(PathBuf::from(shim["data"]["shim_path"].as_str().unwrap()).is_file());

    let ob2: Value = srv
        .post_owner("/desktop/onboarding/reset", json!({}))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(ob2["data"]["completed"], false);

    // 8. Opt-In Local Audio (strictly OFF by default!)
    let aud0: Value = srv
        .get_owner("/desktop/audio/status")
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(aud0["data"]["enabled"], false);

    let aud1: Value = srv
        .post_owner("/desktop/audio/toggle", json!({ "enabled": true }))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(aud1["data"]["enabled"], true);

    let aud_imp: Value = srv
        .post_owner(
            "/desktop/audio/import",
            json!({ "title": "Design Sync", "source_kind": "file_import" }),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(aud_imp["data"]["inserted_count"], 1);
    let tr_id = aud_imp["data"]["transcripts"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let tr_list: Value = srv
        .get_owner("/desktop/audio/transcripts?limit=10")
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(tr_list["data"]["transcripts"].as_array().unwrap().len(), 1);

    let tr_del: Value = srv
        .delete_owner(&format!("/desktop/audio/transcripts/{tr_id}"))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(tr_del["data"]["deleted"], true);

    let tr_list_after: Value = srv
        .get_owner("/desktop/audio/transcripts?limit=10")
        .await
        .json()
        .await
        .unwrap();
    assert!(tr_list_after["data"]["transcripts"]
        .as_array()
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn test_constellation_bootstrap_graph_and_path_traversal_rejection() {
    let srv = TestServer::start().await;

    // Seed an event with a synthetic secret to verify live graph redaction.
    let now = Utc::now();
    srv.state
        .sqlite
        .insert_event(&EventRecord {
            id: "evt_graph_01".to_string(),
            ts: now.to_rfc3339(),
            ts_epoch: now.timestamp(),
            source_type: "capture".to_string(),
            domain: "work".to_string(),
            app_name: Some("Terminal".to_string()),
            window_title: Some("Deploy script".to_string()),
            url_domain: None,
            speaker: None,
            text_scrubbed: "Deploying build with api_key=sk-test-1234567890abcdef1234567890"
                .to_string(),
            metadata_json: json!({}),
            indexed_in_search: false,
        })
        .expect("insert event");

    // 1. Trigger model build
    let build_res: Value = srv
        .post_owner("/desktop/model/build", json!({}))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(build_res["data"]["started"], true);

    // 2. Issue browser bootstrap URL
    let boot_res = srv
        .post_owner("/auth/browser-bootstrap?view=model", json!({}))
        .await;
    assert_eq!(boot_res.status(), StatusCode::OK);
    let boot_json: Value = boot_res.json().await.unwrap();
    let bootstrap_url = boot_json["data"]["bootstrap_url"]
        .as_str()
        .expect("bootstrap_url");
    assert!(bootstrap_url.starts_with("/model/"));
    assert!(bootstrap_url.ends_with('/'));

    // 3. Invalid session rejected with 401
    let bad_session_res = srv
        .client
        .get(srv.url("/model/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/"))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_session_res.status(), StatusCode::UNAUTHORIZED);

    // 4. Valid session serves HTML shell with <base href="/model/<session>/">
    let html_res = srv.client.get(srv.url(bootstrap_url)).send().await.unwrap();
    assert_eq!(html_res.status(), StatusCode::OK);
    let html_body = html_res.text().await.unwrap();
    assert!(html_body.contains(&format!("<base href=\"{bootstrap_url}\">")));

    // 5. Allowlisted assets load cleanly
    let css_res = srv
        .client
        .get(srv.url(&format!("{bootstrap_url}assets/viewer.css")))
        .send()
        .await
        .unwrap();
    assert_eq!(css_res.status(), StatusCode::OK);
    assert!(css_res
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("text/css"));

    let nested_js = srv
        .client
        .get(srv.url(&format!(
            "{bootstrap_url}assets/jsm/controls/OrbitControls.js"
        )))
        .send()
        .await
        .unwrap();
    assert_eq!(nested_js.status(), StatusCode::OK);

    // 6. Path traversal, encoded traversal, non-allowlisted files, and symlink escapes MUST be rejected!
    let forbidden_paths = [
        format!("{bootstrap_url}assets/..%2fsecret.txt"),
        format!("{bootstrap_url}assets/%2e%2e/secret.txt"),
        format!("{bootstrap_url}assets/jsm/../../secret.txt"),
        format!("{bootstrap_url}assets/not_allowlisted.txt"),
        format!("{bootstrap_url}assets/onboarding.css"), // symlink pointing outside assets_dir!
    ];
    for attack_path in forbidden_paths {
        let res = srv.client.get(srv.url(&attack_path)).send().await.unwrap();
        let status = res.status();
        assert!(
            matches!(
                status,
                StatusCode::BAD_REQUEST | StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
            ),
            "expected 400/403/404 for traversal/escape attempt {attack_path}, got {status}"
        );
        let text = res.text().await.unwrap_or_default();
        assert!(
            !text.contains("top-secret-local-data"),
            "secret leaked via {attack_path}"
        );
    }

    // 7. Live redacted 5-layer graph JSON
    let graph_res = srv
        .client
        .get(srv.url(&format!("{bootstrap_url}graph")))
        .send()
        .await
        .unwrap();
    assert_eq!(graph_res.status(), StatusCode::OK);
    let graph_text = graph_res.text().await.unwrap();
    assert!(
        !graph_text.contains("sk-test-1234567890abcdef1234567890"),
        "graph must L0-scrub secrets"
    );
    let graph_json: Value = serde_json::from_str(&graph_text).unwrap();
    assert!(graph_json["generated_at"].is_string());
    assert!(!graph_json["model"]["points"].as_array().unwrap().is_empty());
    assert!(!graph_json["model"]["volumes"]
        .as_array()
        .unwrap()
        .is_empty());
    assert!(graph_json["model"]["root"].is_object());
    assert!(graph_json["model"]["stats"]["points"].as_u64().unwrap() >= 1);
}

#[tokio::test]
async fn test_http_knock_decide_wakes_live_knock_broker_waiter() {
    let srv = TestServer::start().await;

    // Spawn a concurrent caller awaiting a live KnockBroker approval for `cursor-agent` on `health`.
    let knocks = srv.state.knocks.clone();
    let waiter = tokio::spawn(async move {
        let (knock_id, decision) = knocks
            .request_knock_with_id(
                "cursor-agent",
                "health",
                "lavania_search",
                "Check sleep trend with api_key=sk-test-1234567890abcdef1234567890",
                10,
            )
            .await
            .expect("request_knock_with_id");
        (knock_id, decision, Instant::now())
    });

    // Poll GET /desktop/access/knocks until the live pending knock appears.
    let mut pending_id = None;
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        let body: Value = srv
            .get_owner("/desktop/access/knocks")
            .await
            .json()
            .await
            .unwrap();
        if let Some(first) = body["data"]["pending"]
            .as_array()
            .and_then(|arr| arr.first())
        {
            // Verify L0 secret scrubbing happened BEFORE persistence.
            let preview = first["query_preview"].as_str().unwrap_or_default();
            assert!(!preview.contains("sk-test-1234567890abcdef1234567890"));
            pending_id = first["id"].as_str().map(ToString::to_string);
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let knock_id = pending_id.expect("pending knock must appear in GET /desktop/access/knocks");

    // Resolve via HTTP control plane and measure live oneshot wakeup latency.
    let decide_started = Instant::now();
    let decide_res = srv
        .post_owner(
            &format!("/desktop/access/knocks/{knock_id}/decide"),
            json!({ "decision": "approved_domain" }),
        )
        .await;
    assert_eq!(decide_res.status(), StatusCode::OK);
    let decide_body: Value = decide_res.json().await.unwrap();
    assert_eq!(decide_body["data"]["knock"]["status"], "approved_domain");

    let (resolved_id, decision, woke_at) = tokio::time::timeout(Duration::from_secs(2), waiter)
        .await
        .expect("waiter must wake immediately")
        .expect("waiter join");
    let wakeup_ms = woke_at
        .saturating_duration_since(decide_started)
        .as_secs_f64()
        * 1000.0;
    assert_eq!(resolved_id, knock_id);
    assert_eq!(decision, KnockDecision::ApprovedDomain);
    assert!(
        wakeup_ms < 250.0,
        "expected rapid oneshot wakeup via HTTP decide, got {wakeup_ms:.2} ms"
    );

    // Confirm atomic domain expansion persisted to cursor-agent's policy.
    let policy = srv
        .state
        .policies
        .get_policy("cursor-agent")
        .expect("get_policy")
        .expect("cursor-agent policy exists");
    assert!(
        policy.allowed_domains.iter().any(|d| d == "health"),
        "expected 'health' added atomically to cursor-agent allowed_domains: {:?}",
        policy.allowed_domains
    );
}

#[tokio::test]
async fn test_capture_supervisor_guard_and_ingestion_visible_in_control_plane() {
    let srv = TestServer::start().await;

    // 1. Blocked 1Password event is dropped before SQLite/SQLite FTS5 and increments skip stats.
    let blocked = srv
        .state
        .capture_supervisor
        .ingest_event(RawCaptureEvent {
            source_type: "ax".to_string(),
            app_name: "1Password".to_string(),
            bundle_id: "com.1password.1password".to_string(),
            window_title: "Vault".to_string(),
            url_domain: String::new(),
            is_private_window: false,
            raw_text: "master vault entry".to_string(),
            timestamp: None,
        })
        .await
        .expect("ingest blocked event");
    assert!(matches!(blocked, IngestOutcome::Blocked { .. }));

    // 2. Normal work event is L0-scrubbed and immediately searchable via POST /desktop/ask!
    let ingested = srv
        .state
        .capture_supervisor
        .ingest_event(RawCaptureEvent {
            source_type: "ax".to_string(),
            app_name: "Zed".to_string(),
            bundle_id: "dev.zed.Zed".to_string(),
            window_title: "capture_supervisor_wireup.rs".to_string(),
            url_domain: String::new(),
            is_private_window: false,
            raw_text: "Implementing CaptureSupervisor live dual write telemetry check".to_string(),
            timestamp: None,
        })
        .await
        .expect("ingest normal event");
    assert!(matches!(ingested, IngestOutcome::Ingested { .. }));

    // Privacy guard endpoint reflects live skip stats from CaptureSupervisor.
    let guard_body: Value = srv
        .get_owner("/desktop/privacy-guard")
        .await
        .json()
        .await
        .unwrap();
    assert!(
        guard_body["data"]["skip_stats"]["total_skipped"]
            .as_u64()
            .unwrap()
            >= 1
    );

    // Ask endpoint immediately finds the CaptureSupervisor-ingested SQLite FTS5 document!
    let ask_body: Value = srv
        .post_owner(
            "/desktop/ask",
            json!({ "question": "CaptureSupervisor live dual write telemetry" }),
        )
        .await
        .json()
        .await
        .unwrap();
    assert!(!ask_body["data"]["citations"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn test_phase3_memory_pipeline_build_human_md_graph_ask_brief_autolist_and_playbooks_e2e() {
    let srv = TestServer::start().await;
    let now = Utc::now();
    let now_iso = now.to_rfc3339();
    let now_epoch = now.timestamp();
    let today_key = now.format("%Y-%m-%d").to_string();

    // Seed multi-domain events including a TODO loop and synthetic secrets/PII/home paths
    // to verify Stage 2 compaction -> Stage 3 HUMAN.md + redacted Constellation -> Ask -> Brief -> AutoList -> Playbooks.
    srv.state
        .sqlite
        .insert_event(&EventRecord {
            id: "evt_p3_work_1".to_string(),
            ts: now_iso.clone(),
            ts_epoch: now_epoch - 120,
            source_type: "capture".to_string(),
            domain: "work".to_string(),
            app_name: Some("Zed".to_string()),
            window_title: Some("architecture_plan.rs".to_string()),
            url_domain: Some("github.com".to_string()),
            speaker: None,
            text_scrubbed: "TODO: finalize Lavania Rust Core Phase 3 memory compaction benchmark; contact alice@example.com with sk-test-1234567890abcdef1234567890 at /Users/tester/docs/plan.md".to_string(),
            metadata_json: json!({ "project": "lavania" }),
            indexed_in_search: false,
        })
        .expect("insert work event");

    srv.state
        .sqlite
        .insert_event(&EventRecord {
            id: "evt_p3_cal_1".to_string(),
            ts: now_iso.clone(),
            ts_epoch: now_epoch - 60,
            source_type: "calendar".to_string(),
            domain: "calendar".to_string(),
            app_name: Some("Calendar".to_string()),
            window_title: Some("Phase 3 Architecture Sync".to_string()),
            url_domain: None,
            speaker: None,
            text_scrubbed: "Decided to ship native Rust memory compaction benchmark and verify Constellation redaction".to_string(),
            metadata_json: json!({ "meeting": true }),
            indexed_in_search: false,
        })
        .expect("insert calendar event");

    // 1. POST /desktop/model/build -> runs Stage 2 MemoryCompactor + Stage 3 MemoryProjector
    let build_res: Value = srv
        .post_owner("/desktop/model/build", json!({}))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(build_res["success"], true);
    assert_eq!(build_res["data"]["started"], true);

    // Verify `<data_dir>/HUMAN.md` exists with 0600 permissions and no leaked secret.
    let human_md_path = srv.state.data_dir.join("HUMAN.md");
    assert!(
        human_md_path.is_file(),
        "HUMAN.md must be projected on build"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&human_md_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "HUMAN.md must be owner-only 0600");
    }
    let human_md = fs::read_to_string(&human_md_path).expect("read HUMAN.md");
    assert!(human_md.contains("Identity & Focus"));
    assert!(!human_md.contains("sk-test-1234567890abcdef1234567890"));

    // Verify GET /desktop/overview reports live HUMAN.md & geometry counts.
    let ov: Value = srv
        .get_owner("/desktop/overview")
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(ov["data"]["human_md_exists"], true);
    assert!(ov["data"]["human_md_bytes"].as_u64().unwrap() > 0);
    assert!(ov["data"]["model_counts"]["points"].as_u64().unwrap() >= 1);
    assert!(ov["data"]["model_counts"]["volumes"].as_u64().unwrap() >= 1);
    assert_eq!(ov["data"]["model_counts"]["root"], 1);
    assert!(ov["data"]["model_counts"]["last_build_at"].is_string());

    // 2. Redacted live 5-layer Constellation graph + share-card from MemoryProjector
    let boot: Value = srv
        .post_owner("/auth/browser-bootstrap?view=model", json!({}))
        .await
        .json()
        .await
        .unwrap();
    let bootstrap_url = boot["data"]["bootstrap_url"].as_str().unwrap();

    let graph_text = srv
        .client
        .get(srv.url(&format!("{bootstrap_url}graph")))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!graph_text.contains("sk-test-1234567890abcdef1234567890"));
    assert!(!graph_text.contains("alice@example.com"));
    assert!(!graph_text.contains("/Users/tester/docs/plan.md"));
    let graph_json: Value = serde_json::from_str(&graph_text).unwrap();
    assert_eq!(graph_json["model"]["schema_version"], 1);
    assert!(!graph_json["model"]["points"].as_array().unwrap().is_empty());
    assert!(!graph_json["model"]["volumes"]
        .as_array()
        .unwrap()
        .is_empty());
    assert!(graph_json["model"]["root"].is_object());

    let share_card: Value = srv
        .client
        .get(srv.url(&format!("{bootstrap_url}share-card")))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(share_card["root"].is_object());
    assert!(share_card["stats"]["points"].as_u64().unwrap() >= 1);

    // 3. POST /desktop/ask via AskEngine finds compiled memories & raw events with provenance
    let ask_res: Value = srv
        .post_owner(
            "/desktop/ask",
            json!({
                "question": "Lavania Rust Core Phase 3 memory compaction benchmark",
                "days": 7,
                "include_chains": true
            }),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(ask_res["success"], true);
    assert_eq!(ask_res["data"]["mode"], "local_hybrid");
    assert!(!ask_res["data"]["citations"].as_array().unwrap().is_empty());

    // 4. POST /desktop/brief/generate & GET /desktop/brief via BriefAndAutoListEngine
    let brief_gen: Value = srv
        .post_owner(
            "/desktop/brief/generate",
            json!({ "period_kind": "daily", "period_key": today_key }),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(brief_gen["success"], true);
    assert_eq!(brief_gen["data"]["period_kind"], "daily");
    assert!(!brief_gen["data"]["citations"]
        .as_array()
        .unwrap()
        .is_empty());
    let brief_get: Value = srv
        .get_owner(&format!(
            "/desktop/brief?period_kind=daily&period_key={}",
            brief_gen["data"]["period_key"].as_str().unwrap()
        ))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(brief_get["data"]["id"], brief_gen["data"]["id"]);

    // 5. Auto-List extracts TODO loop with UI status "open" and strictly preserves user "done" across refresh
    let al_refresh: Value = srv
        .post_owner("/desktop/autolist/refresh", json!({ "days": 3 }))
        .await
        .json()
        .await
        .unwrap();
    assert!(al_refresh["data"]["added"].as_u64().unwrap() >= 1);
    let item = &al_refresh["data"]["items"][0];
    assert_eq!(item["status"], "open");
    let item_id = item["id"].as_str().unwrap().to_string();

    let patched: Value = srv
        .patch_owner(
            &format!("/desktop/autolist/{item_id}"),
            json!({ "status": "done" }),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(patched["data"]["status"], "done");

    let al_refresh_again: Value = srv
        .post_owner("/desktop/autolist/refresh", json!({ "days": 3 }))
        .await
        .json()
        .await
        .unwrap();
    let persisted = al_refresh_again["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["id"] == item_id)
        .expect("done item preserved");
    assert_eq!(
        persisted["status"], "done",
        "refresh must preserve user done status"
    );

    // 6. Playbooks: 4 seeded English templates + live execution + redacted export & round-trip import
    let pbs: Value = srv
        .get_owner("/desktop/playbooks")
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(pbs["data"]["total"], 4);
    let pb_ids: Vec<&str> = pbs["data"]["playbooks"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p["id"].as_str())
        .collect();
    assert!(pb_ids.contains(&"daily-standup"));
    assert!(pb_ids.contains(&"weekly-executive-digest"));
    assert!(pb_ids.contains(&"meeting-followup"));
    assert!(pb_ids.contains(&"deep-focus-audit"));

    let run_res: Value = srv
        .post_owner("/desktop/playbooks/daily-standup/run", json!({}))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(run_res["success"], true);
    assert_eq!(run_res["data"]["status"], "completed");
    assert!(run_res["data"]["evidence_count"].as_u64().unwrap() >= 1);
    assert!(run_res["data"]["output_markdown"]
        .as_str()
        .unwrap()
        .contains("Daily Standup"));

    let _ = srv
        .put_owner(
            "/desktop/playbooks/daily-standup",
            json!({
                "description": "Email alice@example.com with key sk-test-1234567890abcdef1234567890 in /Users/tester/work.md"
            }),
        )
        .await;

    let exp: Value = srv
        .post_owner("/desktop/playbooks/daily-standup/export", json!({}))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(exp["data"]["redaction_report"]["safe_to_share"], true);
    assert!(
        exp["data"]["redaction_report"]["redacted_count"]
            .as_u64()
            .unwrap()
            >= 1
    );
    let portable_json = exp["data"]["portable_json"].as_str().unwrap();
    assert!(portable_json.contains("lavania.playbook.v1"));
    assert!(!portable_json.contains("sk-test-1234567890abcdef1234567890"));
    assert!(!portable_json.contains("alice@example.com"));
    assert!(!portable_json.contains("/Users/tester/work.md"));

    // Import portable v1 JSON format cleanly.
    let imp_v1: Value = srv
        .post_owner(
            "/desktop/playbooks/import",
            exp["data"]["portable_playbook"].clone(),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(imp_v1["data"]["playbook"]["source_kind"], "imported");
}
