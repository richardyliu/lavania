use std::path::Path;

use lavania_store::{hash_token, LegacyIndexReader};
use rusqlite::{params, Connection};
use sha2::{Digest, Sha256};
use tempfile::tempdir;

fn create_legacy_fixture_db(path: &Path, token_hash: &str) {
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
            "2026-12-15T10:00:00Z",
            "Cursor",
            "com.todesktop.cursor",
            "search_index.rs — lavania",
            "AXTextArea",
            "Implementing native SQLite FTS5 hybrid query planner",
            "SQLite FTS5 hybrid query planner",
            "https://github.com/lavania/lavania/pull/42"
        ],
    )
    .expect("insert capture");

    conn.execute(
        r#"
        INSERT INTO timeline_blocks (id, start_time, end_time, entries, apps_used, capture_count, created_at, focus_excerpt, focus_structured, attention_surface)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
        "#,
        params![
            "blk-202",
            "2026-12-15T10:02:00Z",
            "2026-12-15T10:07:00Z",
            r#"["Reviewed Rust workspace crates"]"#,
            r#"["Cursor","Terminal"]"#,
            5i64,
            "2026-12-15T10:07:05Z",
            "Cargo clippy check",
            "Completed Rust Core Phase 1 verification",
            "lavania/rust"
        ],
    )
    .expect("insert block");

    conn.execute(
        r#"
        INSERT INTO calendar_events (id, calendar_name, title, start_at, end_at, is_all_day, location, notes, attendees_count, synced_at)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
        "#,
        params![
            "cal-303",
            "Engineering",
            "Lavania Rust Core Review",
            "2026-12-15T10:04:00Z",
            "2026-12-15T10:30:00Z",
            0i64,
            "Room 4B",
            "Discuss SQLite FTS5 integration",
            3i64,
            "2026-12-15T09:00:00Z"
        ],
    )
    .expect("insert calendar");

    conn.execute(
        r#"
        INSERT INTO audio_transcripts (id, session_id, started_at, ended_at, source_kind, title, speaker, language, transcript_text, engine, confidence, duration_seconds, created_at)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
        "#,
        params![
            "aud-404",
            "sess-9",
            "2026-12-15T10:03:00Z",
            "2026-12-15T10:03:45Z",
            "microphone",
            "Standup Note",
            "Bob",
            "en",
            "Legacy bridge must stay strictly read-only",
            "whisper-local",
            0.91f64,
            45.0f64,
            "2026-12-15T10:03:46Z"
        ],
    )
    .expect("insert audio");

    conn.execute(
        r#"
        INSERT INTO entries (id, path, prefix, timestamp, tags, content, superseded)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
        "#,
        params![
            "ent-505",
            "work/architecture.md",
            "work",
            "2026-12-15T09:50:00Z",
            "rust sqlite",
            "SQLite FTS5 powers fast local hybrid search",
            "0"
        ],
    )
    .expect("insert active entry");

    conn.execute(
        r#"
        INSERT INTO entries (id, path, prefix, timestamp, tags, content, superseded)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
        "#,
        params![
            "ent-old",
            "work/architecture.md",
            "work",
            "2026-12-14T09:50:00Z",
            "rust sqlite",
            "Superseded SQLite FTS5 draft that must not appear",
            "1"
        ],
    )
    .expect("insert superseded entry");

    conn.execute(
        r#"
        INSERT INTO agent_access_policies (
            agent_id, display_name, token_hash, status, allowed_domains_json,
            allow_receipts, allow_writes, max_lookback_days, knock_policy,
            expires_at, last_used_at, created_at, updated_at
        )
        VALUES (?1, ?2, ?3, 'active', ?4, 1, 0, 7, 'knock', NULL, NULL, ?5, ?5)
        "#,
        params![
            "claude-code",
            "Claude Code",
            token_hash,
            r#"["work","calendar"]"#,
            "2026-12-15T08:00:00Z"
        ],
    )
    .expect("insert legacy policy");
}

fn sha256_file(path: &Path) -> String {
    let bytes = std::fs::read(path).expect("read file");
    hex::encode(Sha256::digest(&bytes))
}

#[test]
fn legacy_reader_queries_all_tables_and_never_mutates_db() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("index.db");
    let raw_token = "lv_agt_legacy_fixture_token_1234567890";
    let tok_hash = hash_token(raw_token);

    create_legacy_fixture_db(&db_path, &tok_hash);
    let digest_before = sha256_file(&db_path);

    let reader = LegacyIndexReader::open_readonly(&db_path).expect("open readonly");

    // 1. Timeline listing across all legacy sources.
    let all_items = reader
        .list_timeline(None, 20, None, None)
        .expect("list all timeline");
    assert_eq!(all_items.len(), 4);
    assert_eq!(all_items[0].evidence_id, "calendar:cal-303");
    assert_eq!(all_items[1].evidence_id, "audio:aud-404");
    assert_eq!(all_items[2].evidence_id, "block:blk-202");
    assert_eq!(all_items[3].evidence_id, "capture:cap-101");
    assert_eq!(all_items[3].url_domain.as_deref(), Some("github.com"));

    // Filtered by app + source.
    let cursor_only = reader
        .list_timeline(None, 10, Some("cursor"), Some("capture"))
        .expect("filtered timeline");
    assert_eq!(cursor_only.len(), 1);
    assert_eq!(cursor_only[0].evidence_id, "capture:cap-101");

    // 2. Text search across captures, entries (excluding superseded!), calendar, audio.
    let search_hits = reader
        .search_text("SQLite FTS5", None, 20)
        .expect("search legacy text");
    let hit_ids: Vec<&str> = search_hits.iter().map(|i| i.evidence_id.as_str()).collect();
    assert!(hit_ids.contains(&"capture:cap-101"));
    assert!(hit_ids.contains(&"calendar:cal-303"));
    assert!(hit_ids.contains(&"entry:ent-505"));
    assert!(
        !hit_ids.contains(&"entry:ent-old"),
        "superseded legacy entry must be filtered out"
    );

    // 3. Evidence context with ±5 minute surrounding items.
    let ctx = reader
        .get_evidence_context("capture:cap-101", 5)
        .expect("evidence context")
        .expect("capture found");
    assert_eq!(ctx.evidence_id, "capture:cap-101");
    assert_eq!(ctx.url_domain.as_deref(), Some("github.com"));
    let surrounding_ids: Vec<&str> = ctx
        .surrounding_events
        .iter()
        .map(|e| e.evidence_id.as_str())
        .collect();
    assert_eq!(
        surrounding_ids,
        vec!["block:blk-202", "audio:aud-404", "calendar:cal-303"]
    );

    // 4. Policy lookup by agent_id and constant-time token hash.
    let by_id = reader
        .load_policy("claude-code")
        .expect("load policy")
        .expect("policy exists");
    assert_eq!(by_id.allowed_domains, vec!["work", "calendar"]);
    assert_eq!(by_id.max_lookback_days, Some(7));

    let by_hash = reader
        .find_policy_by_token_hash(&tok_hash)
        .expect("find by token hash")
        .expect("token matched");
    assert_eq!(by_hash.agent_id, "claude-code");

    assert!(reader
        .find_policy_by_token_hash(&hash_token("lv_agt_wrong_token"))
        .expect("wrong hash")
        .is_none());

    // Confirm legacy database file bytes were never mutated.
    let digest_after = sha256_file(&db_path);
    assert_eq!(
        digest_before, digest_after,
        "legacy index.db MUST NOT be mutated by read-only queries"
    );
}

#[test]
fn legacy_reader_handles_partial_schema_gracefully() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("partial.db");
    {
        let conn = Connection::open(&db_path).expect("open partial");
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
            INSERT INTO captures (id, timestamp, app_name, window_title, visible_text)
            VALUES ('cap-only', '2026-12-15T11:00:00Z', 'Terminal', 'zsh', 'cargo test --release');
            "#,
        )
        .expect("seed partial db");
    }

    let reader = LegacyIndexReader::open_readonly(&db_path).expect("open readonly");
    let timeline = reader
        .list_timeline(None, 10, None, None)
        .expect("list partial timeline");
    assert_eq!(timeline.len(), 1);
    assert_eq!(timeline[0].evidence_id, "capture:cap-only");

    let hits = reader
        .search_text("cargo test", None, 10)
        .expect("search partial");
    assert_eq!(hits.len(), 1);
    assert!(reader
        .load_policy("missing")
        .expect("no policy table")
        .is_none());
}
