use lavania_store::{AudioTranscriptRecord, EventRecord, MemoryRecord, SqliteStore};
use serde_json::json;
use tempfile::tempdir;

#[test]
fn sqlite_v1_schema_creates_all_11_tables_and_enforces_unix_0600() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("lavania.db");
    let store = SqliteStore::open(&db_path).expect("open sqlite v1");

    let tables = store.table_names().expect("table names");
    let expected = [
        "agent_access_audit",
        "agent_access_policies",
        "audio_transcripts",
        "events",
        "graph_edges",
        "graph_nodes",
        "knock_requests",
        "memories",
        "playbooks",
        "privacy_guard_stats",
        "pseudonym_vault",
    ];
    for name in expected {
        assert!(
            tables.iter().any(|t| t == name),
            "missing expected v1 table '{name}' in {tables:?}"
        );
    }
    assert_eq!(tables.len(), 11);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&db_path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "expected 0600 permissions, got {mode:o}");
    }
}

#[test]
fn sqlite_v1_crud_timeline_search_and_evidence_window() {
    let store = SqliteStore::open_in_memory().expect("in-memory store");
    let center = 1_765_770_000i64;

    let sample_events = [
        (
            "ev-before-far",
            center - 600,
            "ax",
            "work",
            "Cursor",
            "Older edit outside 5m window",
        ),
        (
            "ev-before-near",
            center - 180,
            "ax",
            "work",
            "Cursor",
            "Opened lavania-store crate",
        ),
        (
            "ev-target",
            center,
            "ocr",
            "work",
            "Terminal",
            "Ran cargo test -p lavania-store --release",
        ),
        (
            "ev-after-near",
            center + 240,
            "ax",
            "work",
            "Slack",
            "Shared SQLite FTS5 benchmark update",
        ),
        (
            "ev-after-far",
            center + 720,
            "calendar",
            "calendar",
            "Calendar",
            "Evening standup",
        ),
    ];

    for (id, epoch, src, dom, app, text) in sample_events {
        store
            .insert_event(&EventRecord {
                id: id.to_string(),
                ts: "2026-12-15T04:00:00Z".to_string(),
                ts_epoch: epoch,
                source_type: src.to_string(),
                domain: dom.to_string(),
                app_name: Some(app.to_string()),
                window_title: Some(format!("{app} Window")),
                url_domain: None,
                speaker: None,
                text_scrubbed: text.to_string(),
                metadata_json: json!({ "origin": "test" }),
                indexed_in_search: false,
            })
            .expect("insert event");
    }

    assert!(store.mark_event_indexed("ev-target").expect("mark indexed"));

    // Filtered timeline listing.
    let cursor_items = store
        .list_timeline(Some(center - 300), 10, Some("cursor"), Some("ax"))
        .expect("list timeline");
    assert_eq!(cursor_items.len(), 1);
    assert_eq!(cursor_items[0].id, "ev-before-near");
    assert_eq!(cursor_items[0].evidence_id, "ax:ev-before-near");

    // Text search across events.
    let hits = store
        .search_events_text("SQLite FTS5 benchmark", Some(center - 60), 10)
        .expect("search events");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].id, "ev-after-near");

    // Evidence context with ±5 minute window around `ev-target`.
    let ctx = store
        .get_evidence_context("ocr:ev-target", 5)
        .expect("evidence context")
        .expect("evidence exists");
    assert_eq!(ctx.evidence_id, "ocr:ev-target");
    assert_eq!(ctx.source_type, "ocr");
    let surrounding_ids: Vec<&str> = ctx
        .surrounding_events
        .iter()
        .map(|e| e.id.as_str())
        .collect();
    assert_eq!(surrounding_ids, vec!["ev-before-near", "ev-after-near"]);

    // Memories upsert + update + filter.
    store
        .upsert_memory(&MemoryRecord {
            id: "mem-1".to_string(),
            path: "work/lavania-rust.md".to_string(),
            domain: "work".to_string(),
            title: "Lavania Rust Core".to_string(),
            content: "Initial draft".to_string(),
            confidence: 0.7,
            valid_from: "2026-12-15T00:00:00Z".to_string(),
            valid_until: None,
            updated_at: "2026-12-15T04:00:00Z".to_string(),
        })
        .expect("insert memory");
    store
        .upsert_memory(&MemoryRecord {
            id: "mem-1".to_string(),
            path: "work/lavania-rust.md".to_string(),
            domain: "work".to_string(),
            title: "Lavania Rust Core".to_string(),
            content: "Updated with native SQLite FTS5 search".to_string(),
            confidence: 0.95,
            valid_from: "2026-12-15T00:00:00Z".to_string(),
            valid_until: None,
            updated_at: "2026-12-15T05:00:00Z".to_string(),
        })
        .expect("update memory");
    let memories = store
        .list_memories(Some("work"), 10)
        .expect("list memories");
    assert_eq!(memories.len(), 1);
    assert_eq!(
        memories[0].content,
        "Updated with native SQLite FTS5 search"
    );

    // Audio transcripts CRUD + evidence context.
    store
        .insert_audio_transcript(&AudioTranscriptRecord {
            id: "aud-1".to_string(),
            session_id: "sess-1".to_string(),
            started_at: "2026-12-15T04:00:30Z".to_string(),
            ended_at: "2026-12-15T04:01:30Z".to_string(),
            ts_epoch: center + 30,
            source_kind: "microphone".to_string(),
            title: "Architecture Sync".to_string(),
            speaker: "Alice".to_string(),
            language: "en".to_string(),
            transcript_text: "Zero-leak compile-time privacy firewall looks solid".to_string(),
            engine: "whisper-local".to_string(),
            confidence: 0.94,
            duration_seconds: 60.0,
            created_at: "2026-12-15T04:01:31Z".to_string(),
        })
        .expect("insert audio");
    let audio_rows = store
        .list_audio_transcripts(Some(center), 10)
        .expect("list audio");
    assert_eq!(audio_rows.len(), 1);
    assert_eq!(audio_rows[0].speaker, "Alice");

    let audio_ctx = store
        .get_evidence_context("audio:aud-1", 5)
        .expect("audio evidence")
        .expect("audio found");
    assert_eq!(audio_ctx.speaker.as_deref(), Some("Alice"));
    assert!(audio_ctx
        .surrounding_events
        .iter()
        .any(|e| e.id == "ev-target"));

    // Privacy guard stats counters.
    assert_eq!(
        store
            .increment_guard_stat("private_browsing", 2)
            .expect("inc 1"),
        2
    );
    assert_eq!(
        store
            .increment_guard_stat("private_browsing", 3)
            .expect("inc 2"),
        5
    );
    assert_eq!(
        store
            .increment_guard_stat("banking_finance", 1)
            .expect("inc 3"),
        1
    );
    let stats = store.get_guard_stats().expect("get guard stats");
    assert_eq!(stats.len(), 2);
    assert_eq!(stats[0].category, "banking_finance");
    assert_eq!(stats[0].skipped_count, 1);
    assert_eq!(stats[1].category, "private_browsing");
    assert_eq!(stats[1].skipped_count, 5);
}
