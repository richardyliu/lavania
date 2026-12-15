//! End-to-end binary tests for `lavania-rs` against real SQLite, Local SQLite FTS5,
//! Legacy Python `index.db`, `AccessStore`, `CaptureGuard`, `StorageQuotaManager`,
//! `LVVAULT1` portable vaults, and `HardwareProfile`.

use std::fs;
use std::io::Write;
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use chrono::Utc;
use lavania_store::{
    AccessStore, AgentAccessPolicy, EventRecord, LavaniaDoc, LocalSearchIndex, SqliteStore,
    NAMESPACE_EVENTS,
};
use rusqlite::{params, Connection};
use serde_json::Value;
use tempfile::TempDir;

fn lavania_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_lavania-rs"))
}

fn run_with_data_dir(dir: &TempDir, args: &[&str]) -> Output {
    lavania_bin()
        .arg("--data-dir")
        .arg(dir.path())
        .args(args)
        .output()
        .expect("failed to execute lavania-rs binary")
}

fn parse_stdout_json(output: &Output) -> Value {
    let stdout = String::from_utf8(output.stdout.clone()).expect("stdout must be UTF-8");
    serde_json::from_str(&stdout).unwrap_or_else(|err| {
        panic!(
            "expected valid JSON on stdout, got error {err}\nstdout: {stdout:?}\nstderr: {:?}",
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn parse_stderr_json(output: &Output) -> Value {
    let stderr = String::from_utf8(output.stderr.clone()).expect("stderr must be UTF-8");
    serde_json::from_str(&stderr).unwrap_or_else(|err| {
        panic!("expected valid JSON on stderr, got error {err}\nstderr: {stderr:?}")
    })
}

#[test]
fn help_succeeds_for_root_and_all_subcommands() {
    for args in [
        vec!["--help"],
        vec!["query", "--help"],
        vec!["timeline", "--help"],
        vec!["evidence", "--help"],
        vec!["privacy", "--help"],
        vec!["privacy", "check", "--help"],
        vec!["privacy", "scrub", "--help"],
        vec!["privacy", "storage", "--help"],
        vec!["vault", "--help"],
        vec!["vault", "export", "--help"],
        vec!["vault", "verify", "--help"],
        vec!["vault", "restore", "--help"],
        vec!["hardware", "--help"],
        vec!["index", "--help"],
        vec!["index", "status", "--help"],
        vec!["index", "snapshot", "--help"],
        vec!["index", "optimize", "--help"],
        vec!["serve", "--help"],
        vec!["mcp", "--help"],
        vec!["start", "--help"],
        vec!["stop", "--help"],
        vec!["status", "--help"],
        vec!["daemon", "--help"],
        vec!["daemon", "start", "--help"],
        vec!["daemon", "stop", "--help"],
        vec!["daemon", "status", "--help"],
        vec!["model", "--help"],
        vec!["model", "build", "--help"],
        vec!["brief", "--help"],
    ] {
        let out = lavania_bin().args(&args).output().expect("run --help");
        assert_eq!(
            out.status.code(),
            Some(0),
            "--help failed for {:?}: stderr={}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("Usage:"),
            "expected Usage in help for {:?}",
            args
        );
    }
}

#[test]
fn hardware_json_stdout_clean_and_fast_startup() {
    let dir = TempDir::new().unwrap();

    // Warmup invocation (primes dyld/filesystem cache) + checks `--verbose` stays off stdout.
    let warmup = run_with_data_dir(&dir, &["hardware", "--json", "--verbose"]);
    assert_eq!(warmup.status.code(), Some(0));
    let json = parse_stdout_json(&warmup);
    assert!(json["os"].as_str().is_some());
    assert!(json["arch"].as_str().is_some());
    assert!(json["cpu_cores"].as_u64().unwrap_or(0) >= 1);
    assert!(json["total_ram_gb"].as_f64().unwrap_or(0.0) > 0.0);
    assert!(matches!(
        json["tier"].as_str(),
        Some("S" | "M" | "L" | "XL")
    ));
    assert!(json["search_cache_mb"].as_u64().unwrap_or(0) > 0);
    assert!(json["search_cache_mb"].as_u64().unwrap_or(0) > 0);

    // Measure warm startup latency for `hardware --json`.
    let start = Instant::now();
    let timed = run_with_data_dir(&dir, &["hardware", "--json"]);
    let elapsed_ms = start.elapsed().as_millis();
    assert_eq!(timed.status.code(), Some(0));
    let _ = parse_stdout_json(&timed);

    let budget_ms = if cfg!(debug_assertions) { 500 } else { 50 };
    assert!(
        elapsed_ms < budget_ms,
        "warm `lavania-rs hardware --json` took {elapsed_ms} ms (budget < {budget_ms} ms)"
    );

    let text_out = run_with_data_dir(&dir, &["hardware"]);
    assert_eq!(text_out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&text_out.stdout).contains("Lavania Hardware Profile"));
}

#[test]
fn privacy_check_and_scrub_enforce_real_rules() {
    let dir = TempDir::new().unwrap();

    // 1. Safari Private Browsing blocked.
    let private_out = run_with_data_dir(
        &dir,
        &[
            "privacy",
            "check",
            "--app",
            "Safari",
            "--window",
            "Private Browsing",
            "--private",
            "--json",
        ],
    );
    assert_eq!(private_out.status.code(), Some(0));
    let private_json = parse_stdout_json(&private_out);
    assert_eq!(private_json["allowed"], Value::Bool(false));
    assert_eq!(
        private_json["category"],
        Value::String("private_browsing".into())
    );

    // 2. 1Password password manager preset blocked.
    let pw_out = run_with_data_dir(
        &dir,
        &[
            "privacy",
            "check",
            "--app",
            "1Password",
            "--bundle-id",
            "com.1password.1password",
            "--json",
        ],
    );
    assert_eq!(pw_out.status.code(), Some(0));
    let pw_json = parse_stdout_json(&pw_out);
    assert_eq!(pw_json["allowed"], Value::Bool(false));
    assert_eq!(
        pw_json["category"],
        Value::String("password_manager".into())
    );

    // 3. Banking domain (subdomain of chase.com) blocked.
    let bank_out = run_with_data_dir(
        &dir,
        &[
            "privacy",
            "check",
            "--app",
            "Google Chrome",
            "--domain",
            "secure.chase.com",
            "--json",
        ],
    );
    assert_eq!(bank_out.status.code(), Some(0));
    let bank_json = parse_stdout_json(&bank_out);
    assert_eq!(bank_json["allowed"], Value::Bool(false));
    assert_eq!(
        bank_json["category"],
        Value::String("banking_finance".into())
    );

    // 4. Normal development window allowed.
    let ok_out = run_with_data_dir(
        &dir,
        &[
            "privacy",
            "check",
            "--app",
            "Visual Studio Code",
            "--window",
            "main.rs — lavania",
            "--domain",
            "docs.rs",
            "--json",
        ],
    );
    assert_eq!(ok_out.status.code(), Some(0));
    let ok_json = parse_stdout_json(&ok_out);
    assert_eq!(ok_json["allowed"], Value::Bool(true));

    // 5. L0 scrubber redacts OpenAI API key, US SSN, and Luhn-valid credit card.
    let raw_secret = format!(
        "key=sk-proj-{} ssn=123-45-6789 card=4532-0151-1283-0366",
        "abcdefghijklmnopqrstuvwxyz0123456789"
    );
    let scrub_out = run_with_data_dir(&dir, &["privacy", "scrub", "--text", &raw_secret, "--json"]);
    assert_eq!(scrub_out.status.code(), Some(0));
    let scrub_json = parse_stdout_json(&scrub_out);
    let scrubbed = scrub_json["scrubbed_text"].as_str().unwrap();
    assert!(scrub_json["hit_count"].as_u64().unwrap() >= 3);
    assert!(!scrubbed.contains("sk-proj-"));
    assert!(!scrubbed.contains("123-45-6789"));
    assert!(!scrubbed.contains("4532-0151-1283-0366"));
}

#[test]
fn privacy_storage_dry_run_and_live_prune_protect_critical_paths() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    // Protected files that MUST NEVER be deleted even under tiny quota.
    fs::create_dir_all(root.join("memory")).unwrap();
    fs::create_dir_all(root.join("models")).unwrap();

    fs::write(root.join("HUMAN.md"), "# Human profile\n").unwrap();
    fs::write(root.join("memory/work.md"), "Important distilled memory.\n").unwrap();
    fs::write(
        root.join("config.toml"),
        "[privacy_guard]\nmax_storage_gb = 10.0\n",
    )
    .unwrap();
    fs::write(root.join("env"), "OPENAI_API_KEY=sk-do-not-delete\n").unwrap();
    fs::write(root.join("lavania.db"), vec![0u8; 4096]).unwrap();
    fs::write(root.join("models/lfm2.bin"), vec![1u8; 8192]).unwrap();
    fs::write(root.join("search_index.db"), "sqlite").unwrap();

    // Prunable raw files exceeding tiny quota.
    fs::create_dir_all(root.join("screenshots")).unwrap();
    fs::create_dir_all(root.join("audio")).unwrap();
    fs::create_dir_all(root.join("capture-buffer")).unwrap();
    let screenshot = root.join("screenshots/old_frame.png");
    let audio = root.join("audio/old_clip.wav");
    let capture = root.join("capture-buffer/old_cap.json");
    fs::write(&screenshot, vec![0xAA; 16_384]).unwrap();
    fs::write(&audio, vec![0xBB; 16_384]).unwrap();
    fs::write(&capture, vec![0xCC; 16_384]).unwrap();

    // Inspect storage report.
    let inspect = run_with_data_dir(&dir, &["privacy", "storage", "--json"]);
    assert_eq!(inspect.status.code(), Some(0));
    let inspect_json = parse_stdout_json(&inspect);
    assert!(inspect_json["screenshots_bytes"].as_u64().unwrap() >= 16_384);
    assert!(inspect_json["models_bytes"].as_u64().unwrap() >= 8192);

    // Dry-run prune reports candidates without mutating disk.
    let dry = run_with_data_dir(
        &dir,
        &[
            "privacy",
            "storage",
            "--prune",
            "--dry-run",
            "--max-storage-gb",
            "0.00001",
            "--json",
        ],
    );
    assert_eq!(dry.status.code(), Some(0));
    let dry_json = parse_stdout_json(&dry);
    assert_eq!(dry_json["dry_run"], Value::Bool(true));
    assert!(dry_json["deleted_files"].as_u64().unwrap() >= 1);
    assert!(screenshot.exists(), "dry-run must never delete screenshots");
    assert!(audio.exists(), "dry-run must never delete audio");
    assert!(capture.exists(), "dry-run must never delete captures");

    // Live prune deletes raw files while preserving EVERY protected path.
    let live = run_with_data_dir(
        &dir,
        &[
            "privacy",
            "storage",
            "--prune",
            "--max-storage-gb",
            "0.00001",
            "--json",
        ],
    );
    assert_eq!(live.status.code(), Some(0));
    let live_json = parse_stdout_json(&live);
    assert_eq!(live_json["dry_run"], Value::Bool(false));
    assert!(live_json["deleted_files"].as_u64().unwrap() >= 3);
    assert!(!screenshot.exists());
    assert!(!audio.exists());
    assert!(!capture.exists());

    for protected in [
        "HUMAN.md",
        "memory/work.md",
        "config.toml",
        "env",
        "lavania.db",
        "models/lfm2.bin",
        "search_index.db",
    ] {
        assert!(
            root.join(protected).exists(),
            "protected path '{protected}' must never be pruned"
        );
    }
}

#[test]
fn vault_export_verify_restore_roundtrip() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    fs::create_dir_all(root.join("memory")).unwrap();
    fs::write(root.join("HUMAN.md"), "# Sovereign Profile\nRust Core.\n").unwrap();
    fs::write(
        root.join("memory/architecture.md"),
        "SQLite FTS5 + Liquid AI LFM.\n",
    )
    .unwrap();
    fs::write(
        root.join("config.toml"),
        "[privacy_guard]\nretention_days = 30\n",
    )
    .unwrap();
    fs::write(
        root.join("env"),
        "OPENAI_API_KEY=sk-test-must-be-excluded\n",
    )
    .unwrap();

    let out_dir = TempDir::new().unwrap();
    let archive_path = out_dir.path().join("sovereign.lavania-vault");
    let restore_dir = TempDir::new().unwrap();
    let passphrase = "sovereign-trinity-passphrase";

    // Export.
    let exported = run_with_data_dir(
        &dir,
        &[
            "vault",
            "export",
            "--out",
            archive_path.to_str().unwrap(),
            "--passphrase",
            passphrase,
            "--json",
        ],
    );
    assert_eq!(
        exported.status.code(),
        Some(0),
        "vault export failed: {}",
        String::from_utf8_lossy(&exported.stderr)
    );
    let export_json = parse_stdout_json(&exported);
    assert_eq!(export_json["verified"], Value::Bool(true));
    assert!(export_json["file_count"].as_u64().unwrap() >= 3);
    assert!(export_json["excluded_secrets"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v.as_str() == Some("env")));

    // Verify with correct passphrase.
    let verified = run_with_data_dir(
        &dir,
        &[
            "vault",
            "verify",
            "--archive",
            archive_path.to_str().unwrap(),
            "--passphrase",
            passphrase,
            "--json",
        ],
    );
    assert_eq!(verified.status.code(), Some(0));
    let verify_json = parse_stdout_json(&verified);
    assert_eq!(verify_json["verified"], Value::Bool(true));

    // Verify with wrong passphrase fails with exit code 3.
    let bad_pass = run_with_data_dir(
        &dir,
        &[
            "vault",
            "verify",
            "--archive",
            archive_path.to_str().unwrap(),
            "--passphrase",
            "wrong-passphrase",
            "--json",
        ],
    );
    assert_eq!(bad_pass.status.code(), Some(3));
    assert!(bad_pass.stdout.is_empty());
    let bad_err = parse_stderr_json(&bad_pass);
    assert_eq!(bad_err["ok"], Value::Bool(false));
    assert_eq!(bad_err["exit_code"], Value::from(3));

    // Restore into clean target directory.
    let restored = run_with_data_dir(
        &dir,
        &[
            "vault",
            "restore",
            "--archive",
            archive_path.to_str().unwrap(),
            "--target",
            restore_dir.path().to_str().unwrap(),
            "--passphrase",
            passphrase,
            "--json",
        ],
    );
    assert_eq!(restored.status.code(), Some(0));
    let restore_json = parse_stdout_json(&restored);
    assert_eq!(restore_json["verified"], Value::Bool(true));

    assert_eq!(
        fs::read_to_string(restore_dir.path().join("HUMAN.md")).unwrap(),
        "# Sovereign Profile\nRust Core.\n"
    );
    assert_eq!(
        fs::read_to_string(restore_dir.path().join("memory/architecture.md")).unwrap(),
        "SQLite FTS5 + Liquid AI LFM.\n"
    );
    assert!(
        !restore_dir.path().join("env").exists(),
        "env secret file must never be restored from a portable vault"
    );
}

#[test]
fn scoped_agent_token_enforces_allow_deny_exit_2_and_audit_log() {
    let dir = TempDir::new().unwrap();
    let sqlite = SqliteStore::open(&dir.path().join("lavania.db")).unwrap();
    let now = Utc::now().timestamp();

    // Seed one work event (with an embedded secret to verify L0 scrubbing) and one personal event.
    let secret_token = format!("sk-proj-{}", "abcdef1234567890abcdef1234567890abcd");
    sqlite
        .insert_event(&EventRecord {
            id: "evt-work-1".to_string(),
            ts: lavania_cli::time_parse::format_epoch_utc(now - 120),
            ts_epoch: now - 120,
            source_type: "ax".to_string(),
            domain: "work".to_string(),
            app_name: Some("Cursor".to_string()),
            window_title: Some("roadmap.md".to_string()),
            url_domain: Some("github.com".to_string()),
            speaker: None,
            text_scrubbed: format!(
                "Quarterly architecture roadmap draft with leaked {secret_token}"
            ),
            metadata_json: serde_json::json!({"project": "lavania"}),
            indexed_in_search: false,
        })
        .unwrap();
    sqlite
        .insert_event(&EventRecord {
            id: "evt-work-2".to_string(),
            ts: lavania_cli::time_parse::format_epoch_utc(now - 60),
            ts_epoch: now - 60,
            source_type: "ax".to_string(),
            domain: "work".to_string(),
            app_name: Some("Terminal".to_string()),
            window_title: Some("cargo test".to_string()),
            url_domain: None,
            speaker: None,
            text_scrubbed: "Running lavania-rs release benchmark".to_string(),
            metadata_json: serde_json::Value::Null,
            indexed_in_search: false,
        })
        .unwrap();
    sqlite
        .insert_event(&EventRecord {
            id: "evt-personal-1".to_string(),
            ts: lavania_cli::time_parse::format_epoch_utc(now - 90),
            ts_epoch: now - 90,
            source_type: "ax".to_string(),
            domain: "personal".to_string(),
            app_name: Some("Notes".to_string()),
            window_title: Some("Personal roadmap".to_string()),
            url_domain: None,
            speaker: None,
            text_scrubbed: "Private family vacation roadmap".to_string(),
            metadata_json: serde_json::Value::Null,
            indexed_in_search: false,
        })
        .unwrap();

    let access = AccessStore::new(sqlite.clone());
    access
        .upsert_policy(&AgentAccessPolicy {
            agent_id: "cursor-work".to_string(),
            display_name: "Cursor Work Agent".to_string(),
            allowed_domains: vec!["work".to_string()],
            allow_receipts: false,
            allow_writes: false,
            max_lookback_days: Some(7),
            status: "active".to_string(),
        })
        .unwrap();
    let work_token = access.issue_token("cursor-work").unwrap();

    access
        .upsert_policy(&AgentAccessPolicy {
            agent_id: "claude-full".to_string(),
            display_name: "Claude Full Agent".to_string(),
            allowed_domains: vec!["*".to_string()],
            allow_receipts: true,
            allow_writes: false,
            max_lookback_days: Some(30),
            status: "active".to_string(),
        })
        .unwrap();
    let full_token = access.issue_token("claude-full").unwrap();

    // 1. Invalid token -> exit code 2 (policy denied) + JSON error on stderr + audit row.
    let invalid = run_with_data_dir(
        &dir,
        &[
            "query",
            "roadmap",
            "--token",
            "lv_agt_definitely_not_a_valid_token",
            "--json",
        ],
    );
    assert_eq!(invalid.status.code(), Some(2));
    assert!(invalid.stdout.is_empty());
    let inv_err = parse_stderr_json(&invalid);
    assert_eq!(inv_err["exit_code"], Value::from(2));
    assert_eq!(inv_err["reason"], Value::String("policy_denied".into()));

    // 2. Domain out of scope (`calendar` not in `["work"]`) -> exit code 2.
    let domain_denied = run_with_data_dir(
        &dir,
        &[
            "query",
            "roadmap",
            "--sources",
            "calendar",
            "--token",
            &work_token,
            "--json",
        ],
    );
    assert_eq!(domain_denied.status.code(), Some(2));

    // 3. Lookback exceeds policy (`30d` > `max_lookback_days = 7`) -> exit code 2.
    let lookback_denied = run_with_data_dir(
        &dir,
        &[
            "query",
            "roadmap",
            "--since",
            "30d",
            "--token",
            &work_token,
            "--json",
        ],
    );
    assert_eq!(lookback_denied.status.code(), Some(2));

    // 4. Receipts disallowed (`allow_receipts = false`) on `evidence` -> exit code 2.
    let receipt_denied = run_with_data_dir(
        &dir,
        &["evidence", "evt-work-1", "--token", &work_token, "--json"],
    );
    assert_eq!(receipt_denied.status.code(), Some(2));

    // 5. Allowed scoped query via `LAVANIA_AGENT_TOKEN` env var returns ONLY `work` hits
    //    and L0-scrubs secret material from excerpts.
    let allowed = lavania_bin()
        .env("LAVANIA_DATA_DIR", dir.path())
        .env("LAVANIA_AGENT_TOKEN", &work_token)
        .args(["query", "roadmap", "--since", "2h", "--json"])
        .output()
        .expect("run scoped query");
    assert_eq!(
        allowed.status.code(),
        Some(0),
        "scoped query failed: {}",
        String::from_utf8_lossy(&allowed.stderr)
    );
    let q_json = parse_stdout_json(&allowed);
    assert_eq!(q_json["agent_id"], Value::String("cursor-work".into()));
    let hits = q_json["hits"].as_array().unwrap();
    assert_eq!(hits.len(), 1, "personal domain event must be filtered out");
    assert_eq!(hits[0]["id"], Value::String("ax:evt-work-1".into()));
    assert_eq!(hits[0]["domain"], Value::String("work".into()));
    assert!(
        !hits[0]["excerpt"].as_str().unwrap().contains("sk-proj-"),
        "L0 scrubber must redact secrets in returned excerpts"
    );
    assert!(
        hits[0]["payload_json"].is_null(),
        "restricted receipts must strip raw payload_json"
    );

    // 6. Full-access agent can inspect `evidence` with `±5 min` surrounding context.
    let ev_out = run_with_data_dir(
        &dir,
        &[
            "evidence",
            "evt-work-1",
            "--window-minutes",
            "5",
            "--token",
            &full_token,
            "--json",
        ],
    );
    assert_eq!(ev_out.status.code(), Some(0));
    let ev_json = parse_stdout_json(&ev_out);
    assert_eq!(
        ev_json["evidence_id"],
        Value::String("ax:evt-work-1".into())
    );
    assert!(!ev_json["excerpt"].as_str().unwrap().contains("sk-proj-"));
    assert!(!ev_json["surrounding_events"].as_array().unwrap().is_empty());

    // 7. Verify `agent_access_audit` logged both denied and allowed calls.
    let audits = access.list_audit_entries(20).unwrap();
    assert!(
        audits.iter().any(|a| a.decision == "denied"),
        "expected denied audit row in agent_access_audit"
    );
    assert!(
        audits.iter().any(|a| a.agent_id == "cursor-work"
            && a.decision == "allowed"
            && a.tool_name == "query"),
        "expected allowed query audit row for cursor-work"
    );
    assert!(
        audits.iter().any(|a| a.agent_id == "claude-full"
            && a.decision == "allowed"
            && a.tool_name == "evidence"),
        "expected allowed evidence audit row for claude-full"
    );
}

#[tokio::test]
async fn local_index_query_status_branch_and_compact_e2e() {
    let dir = TempDir::new().unwrap();
    let now = Utc::now().timestamp();

    // Seed local SQLite FTS5 directly with documents.
    let search_index = LocalSearchIndex::open_default(dir.path()).unwrap();
    search_index
        .upsert_document(
            NAMESPACE_EVENTS,
            LavaniaDoc {
                id: "idx-evt-1".to_string(),
                text: "Designing zero-copy SQLite FTS5 hybrid vector and BM25 compiler pipeline"
                    .to_string(),
                vector: None,
                domain: "work".to_string(),
                source_type: "ax".to_string(),
                app_name: "Cursor".to_string(),
                ts_epoch: now - 300,
                payload_json: serde_json::json!({"title": "SQLite FTS5 pipeline"}),
            },
        )
        .await
        .unwrap();
    search_index
        .upsert_document(
            NAMESPACE_EVENTS,
            LavaniaDoc {
                id: "idx-evt-2".to_string(),
                text: "Grocery list apples oranges milk".to_string(),
                vector: None,
                domain: "personal".to_string(),
                source_type: "ocr".to_string(),
                app_name: "Notes".to_string(),
                ts_epoch: now - 200,
                payload_json: serde_json::json!({"title": "Groceries"}),
            },
        )
        .await
        .unwrap();
    drop(search_index);

    // 1. `search_index compact lavania_events --json`
    let compact = run_with_data_dir(&dir, &["index", "optimize", NAMESPACE_EVENTS, "--json"]);
    assert_eq!(
        compact.status.code(),
        Some(0),
        "search_index compact failed: {}",
        String::from_utf8_lossy(&compact.stderr)
    );
    let compact_json = parse_stdout_json(&compact);
    assert_eq!(
        compact_json["namespace"],
        Value::String(NAMESPACE_EVENTS.into())
    );
    assert_eq!(compact_json["optimized"], Value::Bool(true));

    // 2. `search_index branch lavania_events lavania_events_sandbox --json`
    let branch = run_with_data_dir(
        &dir,
        &[
            "index",
            "snapshot",
            NAMESPACE_EVENTS,
            "lavania_events_sandbox",
            "--json",
        ],
    );
    assert_eq!(
        branch.status.code(),
        Some(0),
        "search_index branch failed: {}",
        String::from_utf8_lossy(&branch.stderr)
    );
    let branch_json = parse_stdout_json(&branch);
    assert_eq!(branch_json["snapshotted"], Value::Bool(true));

    // 3. `search_index status --json` lists both namespaces.
    let status = run_with_data_dir(&dir, &["index", "status", "--json"]);
    assert_eq!(status.status.code(), Some(0));
    let status_json = parse_stdout_json(&status);
    let namespaces: Vec<&str> = status_json["namespaces"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(namespaces.contains(&NAMESPACE_EVENTS));
    assert!(namespaces.contains(&"lavania_events_sandbox"));

    // 4. `lavania-rs query` searches local SQLite FTS5 hybrid index!
    let query = run_with_data_dir(
        &dir,
        &[
            "query",
            "SQLite FTS5 hybrid vector compiler",
            "--since",
            "2h",
            "--limit",
            "5",
            "--json",
        ],
    );
    assert_eq!(query.status.code(), Some(0));
    let q_json = parse_stdout_json(&query);
    let hits = q_json["hits"].as_array().unwrap();
    assert!(!hits.is_empty(), "expected local SQLite FTS5 hit");
    assert_eq!(hits[0]["id"], Value::String("idx-evt-1".into()));
    assert!(hits[0]["score"].as_f64().unwrap() > 0.0);
}

fn create_legacy_index_db(path: &Path) {
    let conn = Connection::open(path).expect("open legacy fixture");
    conn.execute_batch(
        r#"
        CREATE TABLE captures (
            rowid INTEGER PRIMARY KEY AUTOINCREMENT,
            id TEXT UNIQUE NOT NULL,
            timestamp TEXT NOT NULL,
            app_name TEXT,
            bundle_id TEXT,
            window_title TEXT,
            focused_role TEXT,
            focused_value TEXT,
            visible_text TEXT,
            url TEXT
        );
        CREATE VIRTUAL TABLE entries USING fts5(
            id UNINDEXED,
            path UNINDEXED,
            prefix UNINDEXED,
            timestamp UNINDEXED,
            tags,
            content,
            superseded UNINDEXED,
            tokenize = 'unicode61 remove_diacritics 2'
        );
        CREATE TABLE timeline_blocks (
            id TEXT PRIMARY KEY,
            start_time TEXT NOT NULL,
            end_time TEXT NOT NULL,
            timezone TEXT NOT NULL DEFAULT '',
            entries TEXT NOT NULL,
            apps_used TEXT NOT NULL,
            capture_count INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            skill_hints TEXT NOT NULL DEFAULT '[]',
            action_trace TEXT NOT NULL DEFAULT '[]',
            focus_excerpt TEXT NOT NULL DEFAULT '',
            focus_structured TEXT NOT NULL DEFAULT '',
            attention_surface TEXT NOT NULL DEFAULT '',
            attention_confidence REAL NOT NULL DEFAULT 0.0,
            attention_rung TEXT NOT NULL DEFAULT '',
            normalization_status TEXT NOT NULL DEFAULT 'legacy',
            UNIQUE(start_time, end_time)
        );
        CREATE TABLE calendar_events (
            id TEXT PRIMARY KEY,
            calendar_name TEXT NOT NULL,
            title TEXT NOT NULL,
            start_at TEXT NOT NULL,
            end_at TEXT NOT NULL,
            is_all_day INTEGER NOT NULL DEFAULT 0,
            location TEXT,
            notes TEXT,
            attendees_count INTEGER NOT NULL DEFAULT 0,
            synced_at TEXT NOT NULL
        );
        CREATE TABLE audio_transcripts (
            id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL,
            started_at TEXT NOT NULL,
            ended_at TEXT NOT NULL,
            source_kind TEXT NOT NULL,
            title TEXT NOT NULL DEFAULT '',
            speaker TEXT NOT NULL DEFAULT 'Speaker 1',
            language TEXT NOT NULL DEFAULT 'auto',
            transcript_text TEXT NOT NULL,
            engine TEXT NOT NULL,
            confidence REAL NOT NULL DEFAULT 0.0,
            duration_seconds REAL NOT NULL DEFAULT 0.0,
            created_at TEXT NOT NULL
        );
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
    .expect("create legacy schema");

    conn.execute(
        r#"
        INSERT INTO captures (id, timestamp, app_name, bundle_id, window_title, focused_role, focused_value, visible_text, url)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
        "#,
        params![
            "cap-101",
            "2026-12-14T10:00:00Z",
            "Cursor",
            "com.todesktop.cursor",
            "search_index.rs — lavania",
            "AXTextArea",
            "Implementing local SQLite FTS5 hybrid query planner",
            "SQLite FTS5 hybrid query planner",
            "https://github.com/lavania/lavania/pull/42"
        ],
    )
    .expect("insert primary legacy capture");

    conn.execute(
        r#"
        INSERT INTO captures (id, timestamp, app_name, bundle_id, window_title, focused_role, focused_value, visible_text, url)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
        "#,
        params![
            "cap-102",
            "2026-12-14T10:02:00Z",
            "Terminal",
            "com.apple.Terminal",
            "cargo test --release",
            "AXTextArea",
            "All 12 tests passed",
            "All 12 tests passed",
            ""
        ],
    )
    .expect("insert surrounding legacy capture");
}

#[test]
fn legacy_python_index_db_readonly_timeline_query_and_evidence() {
    let dir = TempDir::new().unwrap();
    let legacy_db = dir.path().join("index.db");
    create_legacy_index_db(&legacy_db);
    let before_bytes = fs::read(&legacy_db).unwrap();

    // 1. `timeline` reads legacy Python `index.db` cleanly.
    let tl = run_with_data_dir(
        &dir,
        &[
            "timeline",
            "--since",
            "2026-12-14",
            "--app",
            "Cursor",
            "--json",
        ],
    );
    assert_eq!(tl.status.code(), Some(0));
    let tl_json = parse_stdout_json(&tl);
    let items = tl_json["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["app_name"], Value::String("Cursor".into()));

    // 2. `query` finds legacy capture text.
    let q = run_with_data_dir(
        &dir,
        &["query", "SQLite FTS5 hybrid query planner", "--json"],
    );
    assert_eq!(q.status.code(), Some(0));
    let q_json = parse_stdout_json(&q);
    assert!(!q_json["hits"].as_array().unwrap().is_empty());

    // 3. `evidence` resolves legacy capture + ±5 min surrounding capture.
    let ev = run_with_data_dir(
        &dir,
        &[
            "evidence",
            "capture:cap-101",
            "--window-minutes",
            "5",
            "--json",
        ],
    );
    assert_eq!(
        ev.status.code(),
        Some(0),
        "legacy evidence failed: {}",
        String::from_utf8_lossy(&ev.stderr)
    );
    let ev_json = parse_stdout_json(&ev);
    assert_eq!(ev_json["app_name"], Value::String("Cursor".into()));
    assert!(ev_json["excerpt"]
        .as_str()
        .unwrap()
        .contains("SQLite FTS5 hybrid query planner"));
    assert!(
        !ev_json["surrounding_events"].as_array().unwrap().is_empty(),
        "expected surrounding event cap-102 within ±5 min"
    );

    // 4. Strictly read-only: legacy `index.db` bytes MUST NOT change.
    let after_bytes = fs::read(&legacy_db).unwrap();
    assert_eq!(
        before_bytes, after_bytes,
        "legacy index.db must remain byte-for-byte untouched"
    );
}

#[test]
fn errors_always_exit_3_and_never_collide_with_policy_denied_exit_2() {
    let dir = TempDir::new().unwrap();

    for bad_args in [
        vec!["timeline", "--since", "not-a-duration", "--json"],
        vec!["query", "test", "--limit", "0", "--json"],
        vec!["evidence", "missing-id", "--json"],
        vec!["index", "snapshot", "same", "same", "--json"],
        vec![
            "vault",
            "export",
            "--out",
            "x.vault",
            "--passphrase",
            "  ",
            "--json",
        ],
        vec!["unknown-subcommand", "--json"],
    ] {
        let out = run_with_data_dir(&dir, &bad_args);
        assert_eq!(
            out.status.code(),
            Some(3),
            "expected exit code 3 for {:?}, got {:?}",
            bad_args,
            out.status.code()
        );
        assert!(
            out.stdout.is_empty(),
            "expected empty stdout on error for {:?}",
            bad_args
        );
        let err_json = parse_stderr_json(&out);
        assert_eq!(err_json["ok"], Value::Bool(false));
        assert_eq!(err_json["exit_code"], Value::from(3));
    }
}

fn reserve_ephemeral_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let port = listener.local_addr().expect("local addr").port();
    drop(listener);
    port
}

fn read_owner_token_from_env_file(data_dir: &Path) -> String {
    let content = fs::read_to_string(data_dir.join("env")).expect("read <data_dir>/env");
    for line in content.lines() {
        if let Some(val) = line.trim().strip_prefix("LAVANIA_LOCAL_API_TOKEN=") {
            return val.trim().to_string();
        }
    }
    panic!(
        "LAVANIA_LOCAL_API_TOKEN missing from {}",
        data_dir.display()
    );
}

#[test]
fn mcp_stdio_binary_roundtrip_owner_and_scoped_visitor() {
    let dir = TempDir::new().unwrap();
    let sqlite = SqliteStore::open(&dir.path().join("lavania.db")).unwrap();
    let now = Utc::now().timestamp();
    sqlite
        .insert_event(&EventRecord {
            id: "evt_mcp_cli_1".to_string(),
            ts: Utc::now().to_rfc3339(),
            ts_epoch: now - 15,
            source_type: "ax".to_string(),
            domain: "work".to_string(),
            app_name: Some("Cursor".to_string()),
            window_title: Some("mcp_cli_test.rs".to_string()),
            url_domain: None,
            speaker: None,
            text_scrubbed: "Stdio MCP smoke test roadmap note".to_string(),
            metadata_json: serde_json::json!({}),
            indexed_in_search: false,
        })
        .unwrap();

    // 1. Owner stdio round-trip: initialize + notification + tools/list + tools/call.
    let mut child = lavania_bin()
        .arg("--data-dir")
        .arg(dir.path())
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn lavania-rs mcp");

    {
        let mut stdin = child.stdin.take().expect("piped stdin");
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{{}}}}"
        )
        .unwrap();
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}}"
        )
        .unwrap();
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{{}}}}"
        )
        .unwrap();
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{{\"name\":\"lavania_search\",\"arguments\":{{\"query\":\"Stdio MCP smoke test\"}}}}}}"
        )
        .unwrap();
    }

    let output = child.wait_with_output().expect("wait lavania-rs mcp");
    assert_eq!(
        output.status.code(),
        Some(0),
        "lavania-rs mcp failed: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf-8 stdout");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines.len(),
        3,
        "expected 3 JSON-RPC response lines, got {lines:?}"
    );

    let r1: Value = serde_json::from_str(lines[0]).expect("parse r1");
    assert_eq!(r1["result"]["protocolVersion"], "2024-11-05");
    let r2: Value = serde_json::from_str(lines[1]).expect("parse r2");
    assert_eq!(r2["result"]["tools"].as_array().unwrap().len(), 6);
    let r3: Value = serde_json::from_str(lines[2]).expect("parse r3");
    assert_eq!(r3["result"]["isError"], Value::Bool(false));
    assert!(r3["result"]["structuredContent"]["count"].as_u64().unwrap() >= 1);

    // 2. Scoped visitor with `allow_writes = false` rejected cleanly on write tool.
    let access = AccessStore::new(sqlite);
    access
        .upsert_policy(&AgentAccessPolicy {
            agent_id: "codex".to_string(),
            display_name: "Codex".to_string(),
            allowed_domains: vec!["work".to_string()],
            allow_receipts: false,
            allow_writes: false,
            max_lookback_days: Some(7),
            status: "active".to_string(),
        })
        .unwrap();
    let visitor_token = access.issue_token("codex").unwrap();

    let mut vchild = lavania_bin()
        .arg("--data-dir")
        .arg(dir.path())
        .args(["mcp", "--agent-id", "codex", "--token", &visitor_token])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn visitor lavania-rs mcp");
    {
        let mut stdin = vchild.stdin.take().expect("piped stdin");
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"tools/call\",\"params\":{{\"name\":\"lavania_write_memory\",\"arguments\":{{\"title\":\"Nope\",\"content\":\"Blocked\",\"domain\":\"work\"}}}}}}"
        )
        .unwrap();
    }
    let vout = vchild.wait_with_output().expect("wait visitor mcp");
    assert_eq!(vout.status.code(), Some(0));
    let vline = String::from_utf8(vout.stdout).unwrap();
    let vresp: Value = serde_json::from_str(vline.trim()).unwrap();
    assert_eq!(vresp["result"]["isError"], Value::Bool(true));
    assert_eq!(
        vresp["result"]["structuredContent"]["reason"],
        "writes_not_allowed"
    );

    // 3. Invalid visitor token exits with policy-denied code 2.
    let denied = run_with_data_dir(
        &dir,
        &["mcp", "--token", "lv_agt_invalid_stdio_token", "--json"],
    );
    assert_eq!(denied.status.code(), Some(2));
}

#[test]
fn serve_rejects_non_loopback_without_explicit_flag() {
    let dir = TempDir::new().unwrap();
    let port = reserve_ephemeral_port();
    let out = run_with_data_dir(
        &dir,
        &[
            "serve",
            "--host",
            "0.0.0.0",
            "--port",
            &port.to_string(),
            "--no-capture",
            "--json",
        ],
    );
    assert_eq!(out.status.code(), Some(3));
    let err = parse_stderr_json(&out);
    assert!(err["error"].as_str().unwrap_or("").contains("non-loopback"));
}

#[tokio::test]
async fn serve_health_and_mcp_http_smoke_test() {
    let dir = TempDir::new().unwrap();
    let port = reserve_ephemeral_port();
    let mut child = lavania_bin()
        .arg("--data-dir")
        .arg(dir.path())
        .args([
            "serve",
            "--host",
            "127.0.0.1",
            "--port",
            &port.to_string(),
            "--no-capture",
        ])
        .env_remove("LAVANIA_LOCAL_API_TOKEN")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn lavania-rs serve");

    let client = reqwest::Client::new();
    let health_url = format!("http://127.0.0.1:{port}/health");
    let mcp_url = format!("http://127.0.0.1:{port}/mcp");

    let mut healthy = false;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(resp) = client.get(&health_url).send().await {
            if resp.status().is_success() {
                healthy = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        healthy,
        "lavania-rs serve did not become healthy on {health_url}"
    );

    // Unauthenticated POST /mcp must return 401.
    let unauth = client
        .post(&mcp_url)
        .json(&serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" }))
        .send()
        .await
        .expect("send unauth /mcp");
    assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Authenticated POST /mcp with generated owner token from `<data_dir>/env` returns 200.
    let owner_token = read_owner_token_from_env_file(dir.path());
    let init = client
        .post(&mcp_url)
        .bearer_auth(&owner_token)
        .json(&serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" }))
        .send()
        .await
        .expect("send auth /mcp");
    assert_eq!(init.status(), reqwest::StatusCode::OK);
    let init_json: Value = init.json().await.expect("parse init");
    assert_eq!(init_json["result"]["protocolVersion"], "2024-11-05");

    // Full SwiftUI desktop control plane is mounted on the same `lavania-rs serve` port.
    let overview = client
        .get(format!("http://127.0.0.1:{port}/desktop/overview"))
        .bearer_auth(&owner_token)
        .send()
        .await
        .expect("send /desktop/overview");
    assert_eq!(overview.status(), reqwest::StatusCode::OK);
    let overview_json: Value = overview.json().await.expect("parse overview");
    assert_eq!(overview_json["success"], Value::Bool(true));

    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn daemon_start_status_stop_lifecycle_manages_pid_file() {
    let dir = TempDir::new().unwrap();
    let port = reserve_ephemeral_port();
    let port_str = port.to_string();

    // 1. Initial status is stopped.
    let initial = run_with_data_dir(&dir, &["daemon", "status", "--port", &port_str, "--json"]);
    assert_eq!(initial.status.code(), Some(0));
    let initial_json = parse_stdout_json(&initial);
    assert_eq!(initial_json["running"], Value::Bool(false));

    // 2. Start daemon detached.
    let started = lavania_bin()
        .arg("--data-dir")
        .arg(dir.path())
        .args([
            "daemon",
            "start",
            "--port",
            &port_str,
            "--no-capture",
            "--json",
        ])
        .env_remove("LAVANIA_LOCAL_API_TOKEN")
        .output()
        .expect("run daemon start");
    assert_eq!(
        started.status.code(),
        Some(0),
        "daemon start failed: stderr={}",
        String::from_utf8_lossy(&started.stderr)
    );
    let start_json = parse_stdout_json(&started);
    assert_eq!(start_json["started"], Value::Bool(true));
    assert_eq!(start_json["running"], Value::Bool(true));
    let pid = start_json["pid"].as_u64().expect("pid");
    assert!(pid > 0);
    assert!(dir.path().join("lavania-rs.pid").is_file());

    // 3. Status reports running.
    let running = run_with_data_dir(&dir, &["daemon", "status", "--port", &port_str, "--json"]);
    assert_eq!(running.status.code(), Some(0));
    let running_json = parse_stdout_json(&running);
    assert_eq!(running_json["running"], Value::Bool(true));
    assert_eq!(running_json["pid"], Value::from(pid));

    // 4. Starting again is idempotent (`already_running: true`).
    let again = run_with_data_dir(
        &dir,
        &[
            "daemon",
            "start",
            "--port",
            &port_str,
            "--no-capture",
            "--json",
        ],
    );
    assert_eq!(again.status.code(), Some(0));
    let again_json = parse_stdout_json(&again);
    assert_eq!(again_json["already_running"], Value::Bool(true));
    assert_eq!(again_json["pid"], Value::from(pid));

    // 5. Stop daemon cleanly and remove PID file.
    let stopped = run_with_data_dir(&dir, &["daemon", "stop", "--port", &port_str, "--json"]);
    assert_eq!(stopped.status.code(), Some(0));
    let stop_json = parse_stdout_json(&stopped);
    assert_eq!(stop_json["stopped"], Value::Bool(true));
    assert_eq!(stop_json["was_running"], Value::Bool(true));
    assert!(!dir.path().join("lavania-rs.pid").exists());

    // Brief pause for OS process table cleanup, then verify final status is stopped.
    thread::sleep(Duration::from_millis(50));
    let final_status =
        run_with_data_dir(&dir, &["daemon", "status", "--port", &port_str, "--json"]);
    assert_eq!(final_status.status.code(), Some(0));
    let final_json = parse_stdout_json(&final_status);
    assert_eq!(final_json["running"], Value::Bool(false));
}

#[test]
fn top_level_start_status_stop_bootstraps_token_and_delegates_cleanly() {
    let dir = TempDir::new().unwrap();
    let port = reserve_ephemeral_port();
    let port_str = port.to_string();

    // Start via top-level `lavania-rs start` alias using `LAVANIA_ROOT` fallback
    // (matching `RuntimeSupervisor.swift` env propagation when `--data-dir` and `LAVANIA_DATA_DIR` are unset).
    let started = lavania_bin()
        .args([
            "start",
            "--host",
            "127.0.0.1",
            "--port",
            &port_str,
            "--no-capture",
            "--compact-interval-secs",
            "0",
            "--json",
        ])
        .env_remove("LAVANIA_DATA_DIR")
        .env("LAVANIA_ROOT", dir.path())
        .env_remove("LAVANIA_LOCAL_API_TOKEN")
        .output()
        .expect("run top-level start");
    assert_eq!(
        started.status.code(),
        Some(0),
        "top-level start failed: stderr={}",
        String::from_utf8_lossy(&started.stderr)
    );
    let start_json = parse_stdout_json(&started);
    assert_eq!(start_json["started"], Value::Bool(true));
    assert_eq!(start_json["running"], Value::Bool(true));

    // Verify 256-bit `LAVANIA_LOCAL_API_TOKEN` was auto-bootstrapped into `<data_dir>/env` (0600).
    let env_path = dir.path().join("env");
    assert!(env_path.is_file(), "<data_dir>/env must be created");
    let token = read_owner_token_from_env_file(dir.path());
    assert!(
        token.starts_with("lv_own_") && token.len() == "lv_own_".len() + 64,
        "expected 256-bit lv_own_ token, got len {}",
        token.len()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&env_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "<data_dir>/env must be 0600");
    }

    // Status via top-level `lavania-rs status` alias using `LAVANIA_DATA_DIR`.
    let status = lavania_bin()
        .args(["status", "--port", &port_str, "--json"])
        .env("LAVANIA_DATA_DIR", dir.path())
        .output()
        .expect("run top-level status");
    assert_eq!(status.status.code(), Some(0));
    let status_json = parse_stdout_json(&status);
    assert_eq!(status_json["running"], Value::Bool(true));

    // Stop via top-level `lavania-rs stop` alias.
    let stopped = run_with_data_dir(&dir, &["stop", "--port", &port_str, "--json"]);
    assert_eq!(stopped.status.code(), Some(0));
    let stop_json = parse_stdout_json(&stopped);
    assert_eq!(stop_json["stopped"], Value::Bool(true));
    assert_eq!(stop_json["was_running"], Value::Bool(true));
}

#[test]
fn model_build_and_brief_cli_subcommands_emit_clean_json() {
    let dir = TempDir::new().unwrap();
    let sqlite = SqliteStore::open(&dir.path().join("lavania.db")).unwrap();
    let now = Utc::now();
    let today_str = now.format("%Y-%m-%d").to_string();
    let now_epoch = now.timestamp();
    sqlite
        .insert_event(&EventRecord {
            id: "evt_brief_cli_1".to_string(),
            ts: lavania_cli::time_parse::format_epoch_utc(now_epoch - 60),
            ts_epoch: now_epoch - 60,
            source_type: "ax".to_string(),
            domain: "work".to_string(),
            app_name: Some("Zed".to_string()),
            window_title: Some("lavania_cli.rs".to_string()),
            url_domain: None,
            speaker: None,
            text_scrubbed: "Shipped lavania-rs model build and brief CLI subcommands".to_string(),
            metadata_json: serde_json::json!({}),
            indexed_in_search: false,
        })
        .unwrap();

    // `lavania-rs model build --data-dir ... --json` runs Stage 2 compactor + Stage 3 projector.
    let build = lavania_bin()
        .args([
            "model",
            "build",
            "--data-dir",
            dir.path().to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run model build");
    assert_eq!(
        build.status.code(),
        Some(0),
        "model build failed: stderr={}",
        String::from_utf8_lossy(&build.stderr)
    );
    let build_json = parse_stdout_json(&build);
    assert_eq!(build_json["built"], Value::Bool(true));
    assert_eq!(build_json["human_md_exists"], Value::Bool(true));
    assert!(build_json["events_processed"].as_u64().unwrap() >= 1);
    assert!(build_json["memories_inserted"].as_u64().unwrap() >= 1);
    assert!(build_json["points"].as_u64().unwrap() >= 1);
    assert_eq!(build_json["root"], Value::from(1));

    let human_md = dir.path().join("HUMAN.md");
    assert!(human_md.is_file(), "model build must write HUMAN.md");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&human_md).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "HUMAN.md must be 0600");
    }

    // `lavania-rs brief --generate --date <today> --data-dir ... --json`
    let brief = lavania_bin()
        .args([
            "brief",
            "--generate",
            "--date",
            &today_str,
            "--data-dir",
            dir.path().to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run brief generate");
    assert_eq!(
        brief.status.code(),
        Some(0),
        "brief generate failed: stderr={}",
        String::from_utf8_lossy(&brief.stderr)
    );
    let brief_json = parse_stdout_json(&brief);
    assert_eq!(brief_json["period_kind"], Value::String("daily".into()));
    assert_eq!(brief_json["period_key"], Value::String(today_str.clone()));
    assert!(!brief_json["citations"].as_array().unwrap().is_empty());

    // Subsequent read without `--generate` returns SQLite-persisted brief.
    let cached = run_with_data_dir(&dir, &["brief", "--date", &today_str, "--json"]);
    assert_eq!(cached.status.code(), Some(0));
    let cached_json = parse_stdout_json(&cached);
    assert_eq!(cached_json["id"], brief_json["id"]);
}
