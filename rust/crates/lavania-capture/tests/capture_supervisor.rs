//! End-to-end integration tests for `lavania-capture`:
//! - `CaptureSupervisor` event-driven ingestion with `CaptureGuard` + L0 scrub + SQLite/SQLite FTS5 dual-write
//! - `pause()` / `resume()`, dynamic guard config updates, and periodic `StorageQuotaManager` pruning
//! - Opt-in `LocalAudioManager` (OFF by default, `LAVANIA_AUDIO_MOCK=1`, L0 scrubbing, `delete_transcript`)
//! - macOS Swift helper discovery, JSONL/JSON parsers, and absent-helper graceful degradation

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use lavania_capture::{
    discover_helper_with_hints, is_internal_watcher_line, parse_ax_watcher_jsonl_line,
    parse_calendar_helper_jsonl, parse_vision_ocr_output, AudioImportRequest, AudioSegment,
    CalendarBackend, CaptureError, CaptureSource, CaptureSupervisor, IngestOutcome,
    LocalAudioManager, MacOsAxCaptureSource, MacOsCalendarBackend, MacOsVisionOcrBackend,
    OcrBackend, RawCaptureEvent, NAMESPACE_AUDIO,
};
use lavania_privacy::{PrivacyGuardConfig, SECRET_REDACTED_MASK};
use lavania_store::{LocalSearchIndex, SearchRequest, SqliteStore, NAMESPACE_EVENTS};
use tempfile::TempDir;
use tokio::sync::mpsc;

struct MockCaptureSource {
    events: Vec<RawCaptureEvent>,
    stopped: Arc<AtomicBool>,
}

impl MockCaptureSource {
    fn new(events: Vec<RawCaptureEvent>) -> Self {
        Self {
            events,
            stopped: Arc::new(AtomicBool::new(false)),
        }
    }
}

#[async_trait]
impl CaptureSource for MockCaptureSource {
    fn name(&self) -> &str {
        "mock_capture_source"
    }

    async fn start(&self, tx: mpsc::Sender<RawCaptureEvent>) -> Result<(), CaptureError> {
        for event in &self.events {
            if self.stopped.load(Ordering::SeqCst) {
                break;
            }
            if tx.send(event.clone()).await.is_err() {
                break;
            }
        }
        Ok(())
    }

    async fn stop(&self) -> Result<(), CaptureError> {
        self.stopped.store(true, Ordering::SeqCst);
        Ok(())
    }
}

fn setup_stores() -> (TempDir, Arc<SqliteStore>, Arc<LocalSearchIndex>) {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("lavania.db");
    let sqlite = Arc::new(SqliteStore::open(&db_path).expect("open sqlite"));
    let search_index =
        Arc::new(LocalSearchIndex::open_default(dir.path()).expect("open search_index"));
    (dir, sqlite, search_index)
}

#[tokio::test]
async fn supervisor_blocks_sensitive_events_and_dual_writes_scrubbed_clean_events() {
    let (dir, sqlite, search_index) = setup_stores();
    let supervisor = CaptureSupervisor::new(
        dir.path().to_path_buf(),
        Arc::clone(&sqlite),
        Arc::clone(&search_index),
        PrivacyGuardConfig::default(),
    );

    let secret_api_key = "sk-test-1234567890abcdef1234";
    let secret_password = "password=local-dev-secret-99";

    let mock_source = Arc::new(MockCaptureSource::new(vec![
        // 1. Safari Private window -> MUST be blocked before SQLite & SQLite FTS5
        RawCaptureEvent {
            source_type: "ax".to_string(),
            app_name: "Safari".to_string(),
            bundle_id: "com.apple.Safari".to_string(),
            window_title: "Private Research — Private".to_string(),
            url_domain: "search.example.com".to_string(),
            is_private_window: true,
            raw_text: "PRIVATE_SENTINEL_NEVER_PERSIST".to_string(),
            timestamp: Some("2026-12-14T20:00:00Z".to_string()),
        },
        // 2. 1Password -> MUST be blocked before SQLite & SQLite FTS5
        RawCaptureEvent {
            source_type: "ax".to_string(),
            app_name: "1Password".to_string(),
            bundle_id: "com.1password.1password".to_string(),
            window_title: "All Vaults — 1Password".to_string(),
            url_domain: String::new(),
            is_private_window: false,
            raw_text: "ONEPASSWORD_SENTINEL_NEVER_PERSIST".to_string(),
            timestamp: Some("2026-12-14T20:01:00Z".to_string()),
        },
        // 3. Banking domain (chase.com) -> MUST be blocked before SQLite & SQLite FTS5
        RawCaptureEvent {
            source_type: "ax".to_string(),
            app_name: "Safari".to_string(),
            bundle_id: "com.apple.Safari".to_string(),
            window_title: "Checking Account Overview".to_string(),
            url_domain: "https://secure.chase.com/web/auth/dashboard".to_string(),
            is_private_window: false,
            raw_text: "CHASE_BANKING_SENTINEL_NEVER_PERSIST".to_string(),
            timestamp: Some("2026-12-14T20:02:00Z".to_string()),
        },
        // 4. Clean VS Code event containing an L0 secret -> MUST be scrubbed + dual-written
        RawCaptureEvent {
            source_type: "ax".to_string(),
            app_name: "Visual Studio Code".to_string(),
            bundle_id: "com.microsoft.VSCode".to_string(),
            window_title: format!("supervisor.rs ({secret_api_key}) — lavania"),
            url_domain: String::new(),
            is_private_window: false,
            raw_text: format!(
                "Implementing Lavania SQLite FTS5 capture pipeline with key {secret_api_key} for indexing"
            ),
            timestamp: Some("2026-12-14T20:03:00Z".to_string()),
        },
        // 5. Clean Cursor event containing a password assignment -> MUST be scrubbed + dual-written
        RawCaptureEvent {
            source_type: "ax".to_string(),
            app_name: "Cursor".to_string(),
            bundle_id: "com.todesktop.230313mzl4w4u92".to_string(),
            window_title: "audio.rs — lavania".to_string(),
            url_domain: String::new(),
            is_private_window: false,
            raw_text: format!(
                "Cursor session reviewing Silero VAD audio pipeline with {secret_password} locally"
            ),
            timestamp: Some("2026-12-14T20:04:00Z".to_string()),
        },
    ]));

    let handle = supervisor.spawn_with_source(mock_source);
    handle.await.expect("supervisor task completed cleanly");

    // Verify runtime counters and in-memory CaptureGuard skip stats.
    let status = supervisor.status();
    assert!(!status.running);
    assert!(!status.paused);
    assert_eq!(status.ingested_count, 2);
    assert_eq!(status.skipped_count, 3);

    let skip_stats = supervisor.skip_stats();
    assert_eq!(skip_stats.skipped_private_browsing, 1);
    assert_eq!(skip_stats.skipped_category, 2);
    assert_eq!(skip_stats.total_skipped, 3);

    // Verify SQLite `privacy_guard_stats` recorded every blocked category.
    let guard_stats = sqlite.get_guard_stats().expect("guard stats");
    let count_for = |cat: &str| -> i64 {
        guard_stats
            .iter()
            .find(|g| g.category == cat)
            .map(|g| g.skipped_count)
            .unwrap_or(0)
    };
    assert_eq!(count_for("private_browsing"), 1);
    assert_eq!(count_for("password_manager"), 1);
    assert_eq!(count_for("banking_finance"), 1);

    // Verify SQLite `events` contains ONLY the 2 clean events, fully L0-scrubbed.
    let timeline = sqlite
        .list_timeline(None, 20, None, None)
        .expect("list timeline");
    assert_eq!(timeline.len(), 2);

    for item in &timeline {
        assert!(!item.excerpt.contains("PRIVATE_SENTINEL"));
        assert!(!item.excerpt.contains("ONEPASSWORD_SENTINEL"));
        assert!(!item.excerpt.contains("CHASE_BANKING_SENTINEL"));
        assert!(!item.excerpt.contains(secret_api_key));
        assert!(!item.excerpt.contains("local-dev-secret-99"));
        assert!(item.excerpt.contains(SECRET_REDACTED_MASK));
        if let Some(ref title) = item.window_title {
            assert!(!title.contains(secret_api_key));
        }
    }

    // Verify SQLite `indexed_in_search = 1` on both rows.
    let conn = rusqlite::Connection::open(dir.path().join("lavania.db")).expect("raw sqlite");
    let indexed_rows: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM events WHERE indexed_in_search = 1",
            [],
            |row| row.get(0),
        )
        .expect("count indexed_in_search");
    assert_eq!(indexed_rows, 2);

    // Verify blocked sentinels NEVER appear in local SQLite FTS5.
    for forbidden in [
        "PRIVATE_SENTINEL_NEVER_PERSIST",
        "ONEPASSWORD_SENTINEL_NEVER_PERSIST",
        "CHASE_BANKING_SENTINEL_NEVER_PERSIST",
    ] {
        let hits = search_index
            .hybrid_search(
                NAMESPACE_EVENTS,
                SearchRequest {
                    query_text: forbidden.to_string(),
                    top_k: 5,
                    ..Default::default()
                },
            )
            .await
            .expect("search_index search");
        for hit in &hits {
            assert!(!hit.excerpt.contains(forbidden));
            assert!(!hit.excerpt.contains(secret_api_key));
        }
    }

    // Verify clean VS Code event is immediately searchable via LocalSearchIndex::hybrid_search.
    let vscode_hits = search_index
        .hybrid_search(
            NAMESPACE_EVENTS,
            SearchRequest {
                query_text: "SQLite FTS5 capture pipeline indexing".to_string(),
                allowed_domains: Some(vec!["work".to_string()]),
                top_k: 5,
                ..Default::default()
            },
        )
        .await
        .expect("search_index vscode search");
    assert!(!vscode_hits.is_empty());
    assert_eq!(vscode_hits[0].app_name, "Visual Studio Code");
    assert!(vscode_hits[0].excerpt.contains(SECRET_REDACTED_MASK));
    assert!(!vscode_hits[0].excerpt.contains(secret_api_key));

    // Verify clean Cursor event is also immediately searchable.
    let cursor_hits = search_index
        .hybrid_search(
            NAMESPACE_EVENTS,
            SearchRequest {
                query_text: "Silero VAD audio pipeline Cursor".to_string(),
                top_k: 5,
                ..Default::default()
            },
        )
        .await
        .expect("search_index cursor search");
    assert!(!cursor_hits.is_empty());
    assert!(cursor_hits
        .iter()
        .any(|hit| hit.app_name == "Cursor" && !hit.excerpt.contains("local-dev-secret-99")));
}

#[tokio::test]
async fn supervisor_pause_resume_ocr_and_dynamic_guard_config() {
    let (dir, sqlite, search_index) = setup_stores();
    let supervisor = CaptureSupervisor::new(
        dir.path().to_path_buf(),
        Arc::clone(&sqlite),
        Arc::clone(&search_index),
        PrivacyGuardConfig::default(),
    );

    supervisor.set_ocr_enabled(true);
    assert!(supervisor.status().ocr_enabled);

    // Pause drops events immediately without writing to SQLite or SQLite FTS5.
    supervisor.pause();
    assert!(supervisor.status().paused);

    let paused_outcome = supervisor
        .ingest_event(RawCaptureEvent {
            source_type: "ax".to_string(),
            app_name: "Visual Studio Code".to_string(),
            bundle_id: "com.microsoft.VSCode".to_string(),
            window_title: "lib.rs".to_string(),
            url_domain: String::new(),
            is_private_window: false,
            raw_text: "PAUSED_EVENT_MUST_DROP".to_string(),
            timestamp: None,
        })
        .await
        .expect("ingest paused");
    assert_eq!(paused_outcome, IngestOutcome::Paused);
    assert_eq!(supervisor.status().ingested_count, 0);
    assert!(sqlite
        .list_timeline(None, 10, None, None)
        .expect("timeline")
        .is_empty());

    // Resume re-enables ingestion.
    supervisor.resume();
    assert!(!supervisor.status().paused);

    let resumed_outcome = supervisor
        .ingest_event(RawCaptureEvent {
            source_type: "ax".to_string(),
            app_name: "Visual Studio Code".to_string(),
            bundle_id: "com.microsoft.VSCode".to_string(),
            window_title: "lib.rs".to_string(),
            url_domain: String::new(),
            is_private_window: false,
            raw_text: "Resumed event persisted cleanly".to_string(),
            timestamp: None,
        })
        .await
        .expect("ingest resumed");
    assert!(matches!(resumed_outcome, IngestOutcome::Ingested { .. }));
    assert_eq!(supervisor.status().ingested_count, 1);

    // Dynamically add a custom excluded app & domain and verify enforcement.
    let mut updated_cfg = supervisor.guard_config();
    updated_cfg.excluded_apps.push("SecretVaultApp".to_string());
    updated_cfg
        .excluded_domains
        .push("*.internal.example".to_string());
    supervisor.update_guard_config(updated_cfg.clone());
    assert_eq!(supervisor.guard_config(), updated_cfg);

    let blocked_app = supervisor
        .ingest_event(RawCaptureEvent {
            source_type: "ax".to_string(),
            app_name: "SecretVaultApp".to_string(),
            bundle_id: "com.example.secretvault".to_string(),
            window_title: "Keys".to_string(),
            url_domain: String::new(),
            is_private_window: false,
            raw_text: "Should be dropped".to_string(),
            timestamp: None,
        })
        .await
        .expect("ingest custom app");
    assert!(matches!(
        blocked_app,
        IngestOutcome::Blocked { ref category, .. } if category == "custom_app"
    ));

    let blocked_domain = supervisor
        .ingest_event(RawCaptureEvent {
            source_type: "ax".to_string(),
            app_name: "Safari".to_string(),
            bundle_id: "com.apple.Safari".to_string(),
            window_title: "Wiki".to_string(),
            url_domain: "hr.internal.example".to_string(),
            is_private_window: false,
            raw_text: "Should be dropped".to_string(),
            timestamp: None,
        })
        .await
        .expect("ingest custom domain");
    assert!(matches!(
        blocked_domain,
        IngestOutcome::Blocked { ref category, .. } if category == "custom_domain"
    ));
    assert_eq!(supervisor.skip_stats().skipped_custom, 2);
}

#[tokio::test]
async fn supervisor_periodic_quota_maintenance_prunes_over_quota_screenshots() {
    let (dir, sqlite, search_index) = setup_stores();
    let root = dir.path();

    // Protected files that MUST NEVER be pruned.
    fs::write(root.join("HUMAN.md"), "# Human Memory\nProtected content\n")
        .expect("write HUMAN.md");
    fs::create_dir_all(root.join("memory")).expect("mkdir memory");
    fs::write(root.join("memory/work.md"), "Protected compiled memory").expect("write memory");

    // Over-quota raw screenshots.
    let screenshots_dir = root.join("screenshots");
    fs::create_dir_all(&screenshots_dir).expect("mkdir screenshots");
    let shot_a = screenshots_dir.join("001_old.png");
    let shot_b = screenshots_dir.join("002_old.png");
    fs::write(&shot_a, vec![0xABu8; 4096]).expect("write shot_a");
    fs::write(&shot_b, vec![0xCDu8; 4096]).expect("write shot_b");

    // Tiny quota (~1 KiB) with auto_prune_enabled = true.
    let cfg = PrivacyGuardConfig {
        max_storage_gb: 1024.0 / (1024.0 * 1024.0 * 1024.0),
        auto_prune_enabled: true,
        ..PrivacyGuardConfig::default()
    };

    let supervisor = CaptureSupervisor::new(root.to_path_buf(), sqlite, search_index, cfg);

    let maint_handle = supervisor.spawn_quota_maintenance(Duration::from_millis(25));

    // Poll briefly until the periodic tick prunes the over-quota screenshots.
    let mut pruned = false;
    for _ in 0..40 {
        if !shot_a.exists() && !shot_b.exists() {
            pruned = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    supervisor.shutdown();
    tokio::time::timeout(Duration::from_secs(2), maint_handle)
        .await
        .expect("maintenance task did not hang")
        .expect("maintenance task joined cleanly");

    assert!(
        pruned,
        "periodic quota maintenance should prune over-quota screenshots"
    );
    assert!(
        root.join("HUMAN.md").exists(),
        "HUMAN.md must remain protected"
    );
    assert!(
        root.join("memory/work.md").exists(),
        "memory/work.md must remain protected"
    );
}

#[tokio::test]
async fn local_audio_manager_defaults_off_scrubs_mock_import_and_deletes_cleanly() {
    let (dir, sqlite, search_index) = setup_stores();
    let audio = LocalAudioManager::new(Arc::clone(&sqlite), Arc::clone(&search_index));

    // Strictly OFF by default.
    assert!(!audio.is_enabled());
    let initial_status = audio.status();
    assert!(!initial_status.enabled);
    assert!(initial_status.vad_enabled);
    assert!(!initial_status.active_engine.is_empty());
    assert!(!initial_status.recommended_model.is_empty());
    assert!(!initial_status.available_engines.is_empty());
    assert_eq!(initial_status.transcript_count, 0);

    // Toggle on & switch engine, then toggle back off.
    let enabled_status = audio.toggle(true, Some("sherpa_onnx"));
    assert!(enabled_status.enabled);
    assert_eq!(enabled_status.active_engine, "sherpa_onnx");
    let reset_status = audio.toggle(false, Some("auto"));
    assert!(!reset_status.enabled);

    // Exercise LAVANIA_AUDIO_MOCK=1 offline file import with secret tokens in content & title.
    let secret_token = "sk-test-audio9876543210abcd";
    let audio_file = dir.path().join("standup_notes.wav");
    fs::write(
        &audio_file,
        format!("Discussed Rust architecture deployment token {secret_token} and Silero VAD"),
    )
    .expect("write mock wav");

    // Set LAVANIA_AUDIO_MOCK=1 for this import and restore afterwards.
    let prev_mock = std::env::var("LAVANIA_AUDIO_MOCK").ok();
    std::env::set_var("LAVANIA_AUDIO_MOCK", "1");

    let import_res = audio
        .import_audio(AudioImportRequest {
            file_path: Some(audio_file.clone()),
            title: Some(format!("Weekly Standup {secret_token}")),
            source_kind: Some("file_import".to_string()),
            language: Some("en".to_string()),
            engine: None,
            mock_segments: None,
        })
        .await
        .expect("mock audio import");

    match prev_mock {
        Some(val) => std::env::set_var("LAVANIA_AUDIO_MOCK", val),
        None => std::env::remove_var("LAVANIA_AUDIO_MOCK"),
    }

    assert_eq!(import_res.engine, "mock");
    assert_eq!(import_res.inserted_count, 1);
    assert!(import_res.l0_redactions >= 2);
    assert_eq!(import_res.transcripts.len(), 1);

    let imported_id = import_res.transcripts[0].id.clone();
    assert!(!import_res.transcripts[0]
        .transcript_text
        .contains(secret_token));
    assert!(!import_res.transcripts[0].title.contains(secret_token));
    assert!(import_res.transcripts[0]
        .transcript_text
        .contains(SECRET_REDACTED_MASK));
    assert!(import_res.transcripts[0]
        .title
        .contains(SECRET_REDACTED_MASK));

    // Verify persisted SQLite row is L0-scrubbed.
    let listed = audio.list_transcripts(20).expect("list transcripts");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, imported_id);
    assert!(!listed[0].transcript_text.contains(secret_token));

    // Verify local SQLite FTS5 (`lavania_audio` and `lavania_events`) indexed scrubbed transcript.
    let audio_hits = search_index
        .hybrid_search(
            NAMESPACE_AUDIO,
            SearchRequest {
                query_text: "Rust architecture Silero VAD".to_string(),
                top_k: 5,
                ..Default::default()
            },
        )
        .await
        .expect("search_index audio search");
    assert!(!audio_hits.is_empty());
    assert_eq!(audio_hits[0].id, imported_id);
    assert!(!audio_hits[0].excerpt.contains(secret_token));
    assert!(audio_hits[0].excerpt.contains(SECRET_REDACTED_MASK));

    let unified_hits = search_index
        .hybrid_search(
            NAMESPACE_EVENTS,
            SearchRequest {
                query_text: "Rust architecture Silero VAD".to_string(),
                source_types: Some(vec!["audio".to_string()]),
                top_k: 5,
                ..Default::default()
            },
        )
        .await
        .expect("search_index unified audio search");
    assert!(!unified_hits.is_empty());
    assert!(!unified_hits[0].excerpt.contains(secret_token));

    // Verify explicit `mock_segments` import with another secret token.
    let seg_secret = "lv_agt_test1234567890ab";
    let seg_res = audio
        .import_audio(AudioImportRequest {
            file_path: None,
            title: Some("Design Review".to_string()),
            source_kind: Some("meeting_system".to_string()),
            language: Some("en".to_string()),
            engine: Some("mock".to_string()),
            mock_segments: Some(vec![AudioSegment {
                started_at: "2026-12-14T21:00:00Z".to_string(),
                ended_at: "2026-12-14T21:00:15Z".to_string(),
                speaker: "Speaker 2".to_string(),
                text: format!("Never expose agent token {seg_secret} in transcript storage"),
                language: "en".to_string(),
                confidence: 0.96,
                duration_seconds: 15.0,
            }]),
        })
        .await
        .expect("mock_segments import");
    assert_eq!(seg_res.inserted_count, 1);
    assert!(!seg_res.transcripts[0].transcript_text.contains(seg_secret));
    assert!(seg_res.transcripts[0]
        .transcript_text
        .contains(SECRET_REDACTED_MASK));
    assert_eq!(audio.status().transcript_count, 2);

    // Verify delete_transcript removes row from SQLite and SQLite FTS5 cleanly.
    let deleted_first = audio
        .delete_transcript(&imported_id)
        .await
        .expect("delete transcript");
    assert!(deleted_first);

    let deleted_second = audio
        .delete_transcript(&imported_id)
        .await
        .expect("delete again");
    assert!(!deleted_second);

    let remaining = audio.list_transcripts(20).expect("remaining transcripts");
    assert_eq!(remaining.len(), 1);
    assert_ne!(remaining[0].id, imported_id);
    assert_eq!(audio.status().transcript_count, 1);

    // Verify unsupported audio extension is rejected cleanly.
    let bad_file = dir.path().join("notes.txt");
    fs::write(&bad_file, "not audio").expect("write txt");
    let bad_err = audio
        .import_audio(AudioImportRequest {
            file_path: Some(bad_file),
            engine: Some("mock".to_string()),
            ..Default::default()
        })
        .await
        .expect_err("reject unsupported extension");
    assert!(matches!(bad_err, CaptureError::InvalidInput(_)));
}

#[tokio::test]
async fn macos_helper_parsers_discovery_and_absent_helper_safety() {
    // 1. Parse lavania-ax-watcher JSONL lines.
    let focus_line = r#"{"event_type":"AXFocusedWindowChanged","pid":4242,"app_name":"Cursor","bundle_id":"com.todesktop.230313mzl4w4u92","window_title":"supervisor.rs — lavania","timestamp":"2026-12-14T21:42:00.123Z"}"#;
    let parsed = parse_ax_watcher_jsonl_line(focus_line).expect("parse focus line");
    assert_eq!(parsed.source_type, "ax");
    assert_eq!(parsed.app_name, "Cursor");
    assert_eq!(parsed.bundle_id, "com.todesktop.230313mzl4w4u92");
    assert_eq!(parsed.window_title, "supervisor.rs — lavania");
    assert_eq!(parsed.raw_text, "supervisor.rs — lavania");
    assert!(!parsed.is_private_window);
    assert!(!is_internal_watcher_line(focus_line));

    let internal_line = r#"{"event_type":"_watcher_started","pid":1,"app_name":"lavania-ax-watcher","bundle_id":"","window_title":"","timestamp":"2026-12-14T21:42:00Z"}"#;
    assert!(is_internal_watcher_line(internal_line));

    let element_line = r#"{"event_type":"UserMouseClick","app_name":"Safari","bundle_id":"com.apple.Safari","window_title":"Docs","url":"https://docs.rs/tokio","element":{"role":"AXButton","value":"Run Tests"},"timestamp":"2026-12-14T21:43:00Z"}"#;
    let el_parsed = parse_ax_watcher_jsonl_line(element_line).expect("parse element line");
    assert_eq!(el_parsed.url_domain, "https://docs.rs/tokio");
    assert_eq!(el_parsed.raw_text, "Run Tests");

    assert!(parse_ax_watcher_jsonl_line("").is_err());
    assert!(parse_ax_watcher_jsonl_line("not json").is_err());

    // 2. Parse lavania-vision-ocr JSON output.
    let ocr_json = r#"{"ok":true,"texts":["Line one","Line two"],"boxes":[[0,0,10,10],[0,10,10,20]],"scores":[0.99,0.95]}"#;
    assert_eq!(
        parse_vision_ocr_output(ocr_json).expect("parse ocr"),
        "Line one\nLine two"
    );
    assert!(parse_vision_ocr_output(r#"{"ok":false}"#).is_err());

    // 3. Parse lavania-calendar-helper JSONL output.
    let cal_jsonl = concat!(
        r#"{"attendees_count":3,"calendar_name":"Work","end_at":"2026-12-15T18:00:00Z","id":"evt-1","is_all_day":false,"location":"Room 4","notes":"Review Phase 2","start_at":"2026-12-15T17:00:00Z","title":"Architecture Sync"}"#,
        "\n"
    );
    let cal_events = parse_calendar_helper_jsonl(cal_jsonl).expect("parse calendar jsonl");
    assert_eq!(cal_events.len(), 1);
    assert_eq!(cal_events[0].id, "evt-1");
    assert_eq!(cal_events[0].title, "Architecture Sync");
    assert_eq!(cal_events[0].attendees_count, 3);

    // 4. Helper discovery handles executable vs non-executable cleanly.
    let tmp = TempDir::new().expect("tempdir");
    let fake_helper = tmp.path().join("lavania-test-helper");
    fs::write(&fake_helper, "#!/bin/sh\necho ok\n").expect("write helper");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fake_helper, fs::Permissions::from_mode(0o644)).expect("chmod 644");
        assert!(
            discover_helper_with_hints("lavania-test-helper", &[tmp.path().to_path_buf()])
                .is_none()
        );
        fs::set_permissions(&fake_helper, fs::Permissions::from_mode(0o755)).expect("chmod 755");
    }
    let found = discover_helper_with_hints("lavania-test-helper", &[tmp.path().to_path_buf()]);
    assert_eq!(found, Some(fake_helper));

    // 5. Absent helpers never crash and cleanly report Unavailable.
    let ax_absent = MacOsAxCaptureSource::with_helper_path(None);
    assert!(!ax_absent.is_available());
    let (tx, _rx) = mpsc::channel(4);
    assert!(matches!(
        ax_absent.start(tx).await,
        Err(CaptureError::Unavailable(_))
    ));
    ax_absent.stop().await.expect("stop absent watcher");

    let ocr_absent = MacOsVisionOcrBackend::with_helper_path(None);
    assert!(!ocr_absent.is_available());
    assert!(matches!(
        ocr_absent.extract_text(&PathBuf::from("missing.png")).await,
        Err(CaptureError::Unavailable(_))
    ));

    let cal_absent = MacOsCalendarBackend::with_helper_path(None);
    assert!(!cal_absent.is_available());
    assert_eq!(cal_absent.permission_status().await, "unavailable");
    assert!(matches!(
        cal_absent.sync_upcoming(7).await,
        Err(CaptureError::Unavailable(_))
    ));
}

#[cfg(unix)]
#[tokio::test]
async fn macos_helper_subprocesses_stream_jsonl_ocr_and_calendar_cleanly() {
    use std::os::unix::fs::PermissionsExt;

    let (dir, sqlite, search_index) = setup_stores();
    let bin_dir = dir.path().join("helpers");
    fs::create_dir_all(&bin_dir).expect("mkdir helpers");

    // 1. Synthetic `lavania-ax-watcher` script emitting an internal event, a blocked
    //    1Password event, and a clean VS Code event.
    let ax_script = bin_dir.join("lavania-ax-watcher");
    fs::write(
        &ax_script,
        concat!(
            "#!/bin/sh\n",
            "printf '%s\\n' '{\"event_type\":\"_watcher_started\",\"app_name\":\"lavania-ax-watcher\"}'\n",
            "printf '%s\\n' '{\"event_type\":\"AXFocusedWindowChanged\",\"app_name\":\"1Password\",\"bundle_id\":\"com.1password.1password\",\"window_title\":\"Vault\"}'\n",
            "printf '%s\\n' '{\"event_type\":\"AXFocusedWindowChanged\",\"app_name\":\"Visual Studio Code\",\"bundle_id\":\"com.microsoft.VSCode\",\"window_title\":\"macos.rs — lavania\",\"raw_text\":\"Subprocess JSONL streaming verified\",\"timestamp\":\"2026-12-14T22:00:00Z\"}'\n",
        ),
    )
    .expect("write ax script");
    fs::set_permissions(&ax_script, fs::Permissions::from_mode(0o755)).expect("chmod ax");

    let supervisor = CaptureSupervisor::new(
        dir.path().to_path_buf(),
        Arc::clone(&sqlite),
        Arc::clone(&search_index),
        PrivacyGuardConfig::default(),
    );
    let ax_source = Arc::new(MacOsAxCaptureSource::with_helper_path(Some(ax_script)));
    let handle = supervisor.spawn_with_source(ax_source);
    handle.await.expect("ax source completed");

    // Internal `_watcher_started` ignored; 1Password blocked; VS Code ingested.
    assert_eq!(supervisor.status().ingested_count, 1);
    assert_eq!(supervisor.status().skipped_count, 1);

    // 2. Synthetic `lavania-vision-ocr` script reading stdin and returning JSON.
    let ocr_script = bin_dir.join("lavania-vision-ocr");
    fs::write(
        &ocr_script,
        "#!/bin/sh\ncat >/dev/null\nprintf '%s' '{\"ok\":true,\"texts\":[\"Heading\",\"Body text\"],\"boxes\":[],\"scores\":[]}'\n",
    )
    .expect("write ocr script");
    fs::set_permissions(&ocr_script, fs::Permissions::from_mode(0o755)).expect("chmod ocr");

    let fake_image = dir.path().join("screen.png");
    fs::write(&fake_image, b"FAKE_PNG_BYTES").expect("write fake image");
    let ocr = MacOsVisionOcrBackend::with_helper_path(Some(ocr_script));
    let extracted = ocr.extract_text(&fake_image).await.expect("ocr extract");
    assert_eq!(extracted, "Heading\nBody text");

    // 3. Synthetic `lavania-calendar-helper` script supporting `--check-permission` and sync.
    let cal_script = bin_dir.join("lavania-calendar-helper");
    fs::write(
        &cal_script,
        concat!(
            "#!/bin/sh\n",
            "if [ \"$1\" = \"--check-permission\" ]; then\n",
            "  printf '%s\\n' '{\"status\":\"authorized\"}'\n",
            "  exit 0\n",
            "fi\n",
            "printf '%s\\n' '{\"id\":\"cal-1\",\"calendar_name\":\"Work\",\"title\":\"Sprint Demo\",\"start_at\":\"2026-12-16T10:00:00Z\",\"end_at\":\"2026-12-16T10:30:00Z\",\"is_all_day\":false,\"location\":null,\"notes\":\"Bring benchmarks\",\"attendees_count\":4}'\n",
        ),
    )
    .expect("write cal script");
    fs::set_permissions(&cal_script, fs::Permissions::from_mode(0o755)).expect("chmod cal");

    let cal = MacOsCalendarBackend::with_helper_path(Some(cal_script));
    assert_eq!(cal.permission_status().await, "authorized");
    let events = cal.sync_upcoming(7).await.expect("sync calendar");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].title, "Sprint Demo");
}

#[tokio::test]
async fn local_audio_hardware_recommendations_and_in_memory_delete() {
    let dir = TempDir::new().expect("tempdir");
    let sqlite = Arc::new(SqliteStore::open_in_memory().expect("in-memory sqlite"));
    let search_index =
        Arc::new(LocalSearchIndex::open_default(dir.path()).expect("open search_index"));

    // Simulate a Linux Tier-S machine (8 GiB RAM) to verify sherpa-onnx Moonshine-Tiny recommendation.
    let linux_s = lavania_edge::classify_hardware(
        "linux",
        "x86_64",
        "Generic x86_64 CPU",
        4,
        8 * 1024 * 1024 * 1024,
    );
    let audio = LocalAudioManager::with_hardware_profile(sqlite, search_index, linux_s);
    let status = audio.status();
    assert!(!status.enabled);
    assert_eq!(status.active_engine, "sherpa_onnx");
    assert!(status.recommended_model.contains("Moonshine-Tiny"));
    assert!(status.recommended_model.contains("Silero VAD"));

    // Import and delete against an in-memory SQLite store.
    let imported = audio
        .import_audio(AudioImportRequest {
            title: Some("In-Memory Test".to_string()),
            mock_segments: Some(vec![AudioSegment {
                started_at: "2026-12-14T22:30:00Z".to_string(),
                ended_at: "2026-12-14T22:30:10Z".to_string(),
                speaker: "Speaker 1".to_string(),
                text: "Verify in-memory audio delete behavior".to_string(),
                language: "en".to_string(),
                confidence: 0.99,
                duration_seconds: 10.0,
            }]),
            ..Default::default()
        })
        .await
        .expect("import in-memory");
    let id = imported.transcripts[0].id.clone();
    assert_eq!(audio.list_transcripts(10).expect("list").len(), 1);
    assert!(audio.delete_transcript(&id).await.expect("delete"));
    assert!(!audio.delete_transcript(&id).await.expect("delete twice"));
    assert!(audio
        .list_transcripts(10)
        .expect("list after delete")
        .is_empty());
}
