//! Clean v1 SQLite OLTP store (`~/.lavania/lavania.db`, WAL mode, `0600` permissions).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::Utc;
use parking_lot::Mutex;
use rusqlite::types::Value;
use rusqlite::{params, params_from_iter, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use tracing::debug;

use crate::{
    clip_text, format_epoch_rfc3339, parse_timestamp_epoch, EvidenceContext, StoreError,
    TimelineItem,
};

const SCHEMA_V1_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY,
    ts TEXT NOT NULL,
    ts_epoch INTEGER NOT NULL,
    source_type TEXT NOT NULL,
    domain TEXT NOT NULL,
    app_name TEXT,
    window_title TEXT,
    url_domain TEXT,
    speaker TEXT,
    text_scrubbed TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    indexed_in_search INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_events_ts_epoch ON events(ts_epoch DESC);
CREATE INDEX IF NOT EXISTS idx_events_domain_ts ON events(domain, ts_epoch DESC);
CREATE INDEX IF NOT EXISTS idx_events_source_ts ON events(source_type, ts_epoch DESC);
CREATE INDEX IF NOT EXISTS idx_events_app ON events(app_name);

CREATE TABLE IF NOT EXISTS memories (
    id TEXT PRIMARY KEY,
    path TEXT NOT NULL,
    domain TEXT NOT NULL,
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    confidence REAL NOT NULL DEFAULT 0.5,
    valid_from TEXT NOT NULL,
    valid_until TEXT,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_memories_domain_updated ON memories(domain, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_memories_path ON memories(path);

CREATE TABLE IF NOT EXISTS graph_nodes (
    id TEXT PRIMARY KEY,
    layer TEXT NOT NULL CHECK(layer IN ('point', 'line', 'face', 'volume', 'root')),
    domain TEXT NOT NULL DEFAULT 'work',
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    confidence REAL NOT NULL DEFAULT 0.5,
    valid_from TEXT NOT NULL,
    valid_until TEXT,
    evidence_ids_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_graph_nodes_layer ON graph_nodes(layer, domain);

CREATE TABLE IF NOT EXISTS graph_edges (
    id TEXT PRIMARY KEY,
    src_node_id TEXT NOT NULL,
    dst_node_id TEXT NOT NULL,
    relation TEXT NOT NULL,
    confidence REAL NOT NULL DEFAULT 0.5,
    valid_from TEXT NOT NULL,
    valid_until TEXT,
    evidence_ids_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    FOREIGN KEY(src_node_id) REFERENCES graph_nodes(id) ON DELETE CASCADE,
    FOREIGN KEY(dst_node_id) REFERENCES graph_nodes(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_graph_edges_src ON graph_edges(src_node_id);
CREATE INDEX IF NOT EXISTS idx_graph_edges_dst ON graph_edges(dst_node_id);

CREATE TABLE IF NOT EXISTS audio_transcripts (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    started_at TEXT NOT NULL,
    ended_at TEXT NOT NULL,
    ts_epoch INTEGER NOT NULL,
    source_kind TEXT NOT NULL DEFAULT 'microphone',
    title TEXT NOT NULL DEFAULT '',
    speaker TEXT NOT NULL DEFAULT 'Speaker 1',
    language TEXT NOT NULL DEFAULT 'auto',
    transcript_text TEXT NOT NULL,
    engine TEXT NOT NULL DEFAULT 'local',
    confidence REAL NOT NULL DEFAULT 0.0,
    duration_seconds REAL NOT NULL DEFAULT 0.0,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audio_transcripts_ts_epoch ON audio_transcripts(ts_epoch DESC);

CREATE TABLE IF NOT EXISTS pseudonym_vault (
    token TEXT PRIMARY KEY,
    category TEXT NOT NULL,
    sensitivity TEXT NOT NULL,
    text_hmac TEXT NOT NULL UNIQUE,
    ciphertext BLOB NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_access_policies (
    agent_id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    token_hash TEXT UNIQUE,
    status TEXT NOT NULL DEFAULT 'active',
    allowed_domains_json TEXT NOT NULL DEFAULT '[]',
    allow_receipts INTEGER NOT NULL DEFAULT 1,
    allow_writes INTEGER NOT NULL DEFAULT 0,
    max_lookback_days INTEGER,
    expires_at TEXT,
    last_used_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS knock_requests (
    id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    agent_name TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    requested_domain TEXT NOT NULL,
    query_preview TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    decided_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_knock_requests_status ON knock_requests(status, created_at DESC);

CREATE TABLE IF NOT EXISTS agent_access_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    domain TEXT NOT NULL,
    decision TEXT NOT NULL,
    knock_id TEXT,
    detail TEXT
);
CREATE INDEX IF NOT EXISTS idx_agent_access_audit_ts ON agent_access_audit(timestamp DESC);

CREATE TABLE IF NOT EXISTS playbooks (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    definition_json TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_run_at TEXT,
    last_status TEXT,
    run_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS privacy_guard_stats (
    category TEXT PRIMARY KEY,
    skipped_count INTEGER NOT NULL DEFAULT 0,
    last_skipped_at TEXT
);
"#;

/// Normalized timeline event persisted in the v1 `events` table.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventRecord {
    pub id: String,
    pub ts: String,
    pub ts_epoch: i64,
    pub source_type: String,
    pub domain: String,
    pub app_name: Option<String>,
    pub window_title: Option<String>,
    pub url_domain: Option<String>,
    pub speaker: Option<String>,
    pub text_scrubbed: String,
    pub metadata_json: serde_json::Value,
    pub indexed_in_search: bool,
}

/// Compiled personal memory entry persisted in the v1 `memories` table.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryRecord {
    pub id: String,
    pub path: String,
    pub domain: String,
    pub title: String,
    pub content: String,
    pub confidence: f64,
    pub valid_from: String,
    pub valid_until: Option<String>,
    pub updated_at: String,
}

/// Local ASR transcript entry persisted in the v1 `audio_transcripts` table.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AudioTranscriptRecord {
    pub id: String,
    pub session_id: String,
    pub started_at: String,
    pub ended_at: String,
    pub ts_epoch: i64,
    pub source_kind: String,
    pub title: String,
    pub speaker: String,
    pub language: String,
    pub transcript_text: String,
    pub engine: String,
    pub confidence: f64,
    pub duration_seconds: f64,
    pub created_at: String,
}

/// Aggregated capture-guard skip counter in `privacy_guard_stats`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardStatEntry {
    pub category: String,
    pub skipped_count: i64,
    pub last_skipped_at: Option<String>,
}

/// Thread-safe handle to the clean v1 Lavania SQLite OLTP store.
#[derive(Clone)]
pub struct SqliteStore {
    conn: Arc<Mutex<Connection>>,
    path: Option<PathBuf>,
}

impl std::fmt::Debug for SqliteStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteStore")
            .field("path", &self.path)
            .finish()
    }
}

impl SqliteStore {
    /// Opens or creates a v1 SQLite database at `path` with WAL mode, `foreign_keys = ON`,
    /// and `0600` file permissions on Unix.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path)?;
        set_owner_only_permissions(path)?;
        configure_connection(&conn, true)?;
        conn.execute_batch(SCHEMA_V1_DDL)?;
        debug!(path = %path.display(), "opened v1 SQLite OLTP store");
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            path: Some(path.to_path_buf()),
        })
    }

    /// Opens an in-memory v1 SQLite database initialized with all 11 tables.
    pub fn open_in_memory() -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory()?;
        configure_connection(&conn, false)?;
        conn.execute_batch(SCHEMA_V1_DDL)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            path: None,
        })
    }

    /// Returns the filesystem path if this store is file-backed.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Lists all user tables created in this SQLite database.
    pub fn table_names(&self) -> Result<Vec<String>, StoreError> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
            )?;
            let rows = stmt
                .query_map([], |row| row.get::<_, String>(0))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    /// Inserts or replaces a normalized event row.
    pub fn insert_event(&self, event: &EventRecord) -> Result<(), StoreError> {
        let metadata_str = serde_json::to_string(&event.metadata_json)?;
        self.with_conn(|conn| {
            conn.execute(
                r#"
                INSERT INTO events (
                    id, ts, ts_epoch, source_type, domain, app_name, window_title,
                    url_domain, speaker, text_scrubbed, metadata_json, indexed_in_search
                )
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                ON CONFLICT(id) DO UPDATE SET
                    ts = excluded.ts,
                    ts_epoch = excluded.ts_epoch,
                    source_type = excluded.source_type,
                    domain = excluded.domain,
                    app_name = excluded.app_name,
                    window_title = excluded.window_title,
                    url_domain = excluded.url_domain,
                    speaker = excluded.speaker,
                    text_scrubbed = excluded.text_scrubbed,
                    metadata_json = excluded.metadata_json,
                    indexed_in_search = excluded.indexed_in_search
                "#,
                params![
                    event.id,
                    event.ts,
                    event.ts_epoch,
                    event.source_type,
                    event.domain,
                    event.app_name,
                    event.window_title,
                    event.url_domain,
                    event.speaker,
                    event.text_scrubbed,
                    metadata_str,
                    if event.indexed_in_search { 1i64 } else { 0i64 },
                ],
            )?;
            Ok(())
        })
    }

    /// Marks an event as indexed in the local SQLite FTS5 search index.
    pub fn mark_event_indexed(&self, event_id: &str) -> Result<bool, StoreError> {
        self.with_conn(|conn| {
            let updated = conn.execute(
                "UPDATE events SET indexed_in_search = 1 WHERE id = ?1",
                params![event_id],
            )?;
            Ok(updated > 0)
        })
    }

    /// Lists timeline items from `events` ordered newest-first, with optional time, app, and source filters.
    pub fn list_timeline(
        &self,
        since_epoch: Option<i64>,
        limit: usize,
        app_filter: Option<&str>,
        source_filter: Option<&str>,
    ) -> Result<Vec<TimelineItem>, StoreError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let mut sql = String::from(
            "SELECT id, ts, ts_epoch, source_type, domain, app_name, window_title, url_domain, speaker, text_scrubbed FROM events WHERE 1 = 1",
        );
        let mut args: Vec<Value> = Vec::new();

        if let Some(since) = since_epoch {
            sql.push_str(" AND ts_epoch >= ?");
            args.push(Value::Integer(since));
        }
        if let Some(app) = app_filter.map(str::trim).filter(|s| !s.is_empty()) {
            sql.push_str(" AND LOWER(COALESCE(app_name, '')) LIKE ?");
            args.push(Value::Text(format!("%{}%", app.to_ascii_lowercase())));
        }
        if let Some(src) = source_filter
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"))
        {
            sql.push_str(" AND LOWER(source_type) = ?");
            args.push(Value::Text(src.to_ascii_lowercase()));
        }
        sql.push_str(" ORDER BY ts_epoch DESC, id DESC LIMIT ?");
        args.push(Value::Integer(limit as i64));

        self.with_conn(|conn| {
            let mut stmt = conn.prepare(&sql)?;
            let items = stmt
                .query_map(params_from_iter(args), row_to_timeline_item)?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(items)
        })
    }

    /// Performs case-insensitive text search across `events` (text, window title, app name, URL domain, speaker).
    pub fn search_events_text(
        &self,
        query: &str,
        since_epoch: Option<i64>,
        limit: usize,
    ) -> Result<Vec<TimelineItem>, StoreError> {
        let cleaned = query.trim();
        if cleaned.is_empty() || limit == 0 {
            return Ok(Vec::new());
        }
        let pattern = format!("%{}%", cleaned.to_ascii_lowercase());
        let mut sql = String::from(
            r#"
            SELECT id, ts, ts_epoch, source_type, domain, app_name, window_title, url_domain, speaker, text_scrubbed
            FROM events
            WHERE (
                LOWER(text_scrubbed) LIKE ?1
                OR LOWER(COALESCE(window_title, '')) LIKE ?1
                OR LOWER(COALESCE(app_name, '')) LIKE ?1
                OR LOWER(COALESCE(url_domain, '')) LIKE ?1
                OR LOWER(COALESCE(speaker, '')) LIKE ?1
            )
            "#,
        );
        let mut args: Vec<Value> = vec![Value::Text(pattern)];
        if let Some(since) = since_epoch {
            sql.push_str(" AND ts_epoch >= ?");
            args.push(Value::Integer(since));
        }
        sql.push_str(" ORDER BY ts_epoch DESC, id DESC LIMIT ?");
        args.push(Value::Integer(limit as i64));

        self.with_conn(|conn| {
            let mut stmt = conn.prepare(&sql)?;
            let items = stmt
                .query_map(params_from_iter(args), row_to_timeline_item)?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(items)
        })
    }

    /// Resolves a verifiable evidence item (`<prefix>:<id>` or bare `<id>`) with `±window_minutes`
    /// surrounding timeline events ordered chronologically.
    pub fn get_evidence_context(
        &self,
        evidence_id: &str,
        window_minutes: i64,
    ) -> Result<Option<EvidenceContext>, StoreError> {
        let cleaned = evidence_id.trim();
        if cleaned.is_empty() {
            return Ok(None);
        }
        let (prefix_opt, target_id) = match cleaned.split_once(':') {
            Some((prefix, id)) if !prefix.trim().is_empty() && !id.trim().is_empty() => {
                (Some(prefix.trim().to_ascii_lowercase()), id.trim())
            }
            _ => (None, cleaned),
        };
        let half_window_secs = window_minutes.max(0).saturating_mul(60);

        self.with_conn(|conn| {
            // 1. Check `audio_transcripts` directly when prefixed with `audio`.
            if matches!(prefix_opt.as_deref(), Some("audio" | "audio_transcript")) {
                if let Some(ctx) = lookup_audio_evidence(conn, target_id, half_window_secs)? {
                    return Ok(Some(ctx));
                }
            }

            // 2. Check `memories` directly when prefixed with `memory`.
            if matches!(prefix_opt.as_deref(), Some("memory" | "memories")) {
                if let Some(ctx) = lookup_memory_evidence(conn, target_id, half_window_secs)? {
                    return Ok(Some(ctx));
                }
            }

            // 3. Check `events` by target_id (or full cleaned string as fallback).
            if let Some(ctx) = lookup_event_evidence(conn, target_id, half_window_secs)? {
                return Ok(Some(ctx));
            }
            if prefix_opt.is_some() {
                if let Some(ctx) = lookup_event_evidence(conn, cleaned, half_window_secs)? {
                    return Ok(Some(ctx));
                }
            }

            // 4. Unprefixed fallback into `audio_transcripts` and `memories`.
            if prefix_opt.is_none() {
                if let Some(ctx) = lookup_audio_evidence(conn, target_id, half_window_secs)? {
                    return Ok(Some(ctx));
                }
                if let Some(ctx) = lookup_memory_evidence(conn, target_id, half_window_secs)? {
                    return Ok(Some(ctx));
                }
            }

            Ok(None)
        })
    }

    /// Inserts or updates a compiled personal memory entry.
    pub fn upsert_memory(&self, memory: &MemoryRecord) -> Result<(), StoreError> {
        self.with_conn(|conn| {
            conn.execute(
                r#"
                INSERT INTO memories (
                    id, path, domain, title, content, confidence, valid_from, valid_until, updated_at
                )
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                ON CONFLICT(id) DO UPDATE SET
                    path = excluded.path,
                    domain = excluded.domain,
                    title = excluded.title,
                    content = excluded.content,
                    confidence = excluded.confidence,
                    valid_from = excluded.valid_from,
                    valid_until = excluded.valid_until,
                    updated_at = excluded.updated_at
                "#,
                params![
                    memory.id,
                    memory.path,
                    memory.domain,
                    memory.title,
                    memory.content,
                    memory.confidence,
                    memory.valid_from,
                    memory.valid_until,
                    memory.updated_at,
                ],
            )?;
            Ok(())
        })
    }

    /// Lists compiled memories optionally filtered by `domain`, ordered by `updated_at DESC`.
    pub fn list_memories(
        &self,
        domain_filter: Option<&str>,
        limit: usize,
    ) -> Result<Vec<MemoryRecord>, StoreError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let mut sql = String::from(
            "SELECT id, path, domain, title, content, confidence, valid_from, valid_until, updated_at FROM memories WHERE 1 = 1",
        );
        let mut args: Vec<Value> = Vec::new();
        if let Some(domain) = domain_filter.map(str::trim).filter(|s| !s.is_empty()) {
            sql.push_str(" AND LOWER(domain) = ?");
            args.push(Value::Text(domain.to_ascii_lowercase()));
        }
        sql.push_str(" ORDER BY updated_at DESC, id DESC LIMIT ?");
        args.push(Value::Integer(limit as i64));

        self.with_conn(|conn| {
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt
                .query_map(params_from_iter(args), |row| {
                    Ok(MemoryRecord {
                        id: row.get(0)?,
                        path: row.get(1)?,
                        domain: row.get(2)?,
                        title: row.get(3)?,
                        content: row.get(4)?,
                        confidence: row.get(5)?,
                        valid_from: row.get(6)?,
                        valid_until: row.get(7)?,
                        updated_at: row.get(8)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    /// Inserts or replaces an opt-in local audio transcript record.
    pub fn insert_audio_transcript(
        &self,
        transcript: &AudioTranscriptRecord,
    ) -> Result<(), StoreError> {
        self.with_conn(|conn| {
            conn.execute(
                r#"
                INSERT INTO audio_transcripts (
                    id, session_id, started_at, ended_at, ts_epoch, source_kind, title,
                    speaker, language, transcript_text, engine, confidence, duration_seconds, created_at
                )
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
                ON CONFLICT(id) DO UPDATE SET
                    session_id = excluded.session_id,
                    started_at = excluded.started_at,
                    ended_at = excluded.ended_at,
                    ts_epoch = excluded.ts_epoch,
                    source_kind = excluded.source_kind,
                    title = excluded.title,
                    speaker = excluded.speaker,
                    language = excluded.language,
                    transcript_text = excluded.transcript_text,
                    engine = excluded.engine,
                    confidence = excluded.confidence,
                    duration_seconds = excluded.duration_seconds,
                    created_at = excluded.created_at
                "#,
                params![
                    transcript.id,
                    transcript.session_id,
                    transcript.started_at,
                    transcript.ended_at,
                    transcript.ts_epoch,
                    transcript.source_kind,
                    transcript.title,
                    transcript.speaker,
                    transcript.language,
                    transcript.transcript_text,
                    transcript.engine,
                    transcript.confidence,
                    transcript.duration_seconds,
                    transcript.created_at,
                ],
            )?;
            Ok(())
        })
    }

    /// Lists local audio transcripts ordered newest-first.
    pub fn list_audio_transcripts(
        &self,
        since_epoch: Option<i64>,
        limit: usize,
    ) -> Result<Vec<AudioTranscriptRecord>, StoreError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let mut sql = String::from(
            r#"
            SELECT id, session_id, started_at, ended_at, ts_epoch, source_kind, title,
                   speaker, language, transcript_text, engine, confidence, duration_seconds, created_at
            FROM audio_transcripts
            WHERE 1 = 1
            "#,
        );
        let mut args: Vec<Value> = Vec::new();
        if let Some(since) = since_epoch {
            sql.push_str(" AND ts_epoch >= ?");
            args.push(Value::Integer(since));
        }
        sql.push_str(" ORDER BY ts_epoch DESC, id DESC LIMIT ?");
        args.push(Value::Integer(limit as i64));

        self.with_conn(|conn| {
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt
                .query_map(params_from_iter(args), |row| {
                    Ok(AudioTranscriptRecord {
                        id: row.get(0)?,
                        session_id: row.get(1)?,
                        started_at: row.get(2)?,
                        ended_at: row.get(3)?,
                        ts_epoch: row.get(4)?,
                        source_kind: row.get(5)?,
                        title: row.get(6)?,
                        speaker: row.get(7)?,
                        language: row.get(8)?,
                        transcript_text: row.get(9)?,
                        engine: row.get(10)?,
                        confidence: row.get(11)?,
                        duration_seconds: row.get(12)?,
                        created_at: row.get(13)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    /// Increments the skipped-capture counter for a privacy guard `category` and returns the new total.
    pub fn increment_guard_stat(&self, category: &str, delta: i64) -> Result<i64, StoreError> {
        let now = Utc::now().to_rfc3339();
        let step = delta.max(0);
        self.with_conn(|conn| {
            conn.execute(
                r#"
                INSERT INTO privacy_guard_stats (category, skipped_count, last_skipped_at)
                VALUES (?1, ?2, ?3)
                ON CONFLICT(category) DO UPDATE SET
                    skipped_count = privacy_guard_stats.skipped_count + excluded.skipped_count,
                    last_skipped_at = excluded.last_skipped_at
                "#,
                params![category, step, now],
            )?;
            let count: i64 = conn.query_row(
                "SELECT skipped_count FROM privacy_guard_stats WHERE category = ?1",
                params![category],
                |row| row.get(0),
            )?;
            Ok(count)
        })
    }

    /// Returns all recorded privacy guard skip counters ordered by category name.
    pub fn get_guard_stats(&self) -> Result<Vec<GuardStatEntry>, StoreError> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT category, skipped_count, last_skipped_at FROM privacy_guard_stats ORDER BY category ASC",
            )?;
            let rows = stmt
                .query_map([], |row| {
                    Ok(GuardStatEntry {
                        category: row.get(0)?,
                        skipped_count: row.get(1)?,
                        last_skipped_at: row.get(2)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    /// Executes a closure with exclusive access to the underlying SQLite connection.
    pub(crate) fn with_conn<F, T>(&self, f: F) -> Result<T, StoreError>
    where
        F: FnOnce(&Connection) -> Result<T, StoreError>,
    {
        let guard = self.conn.lock();
        f(&guard)
    }
}

fn configure_connection(conn: &Connection, enable_wal: bool) -> Result<(), StoreError> {
    if enable_wal {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
    }
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.pragma_update(None, "busy_timeout", 5000i64)?;
    Ok(())
}

#[cfg(unix)]
fn set_owner_only_permissions(path: &Path) -> Result<(), StoreError> {
    use std::os::unix::fs::PermissionsExt;
    if path.exists() {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn set_owner_only_permissions(_path: &Path) -> Result<(), StoreError> {
    Ok(())
}

fn row_to_timeline_item(row: &rusqlite::Row<'_>) -> rusqlite::Result<TimelineItem> {
    let id: String = row.get(0)?;
    let ts: String = row.get(1)?;
    let ts_epoch: i64 = row.get(2)?;
    let source_type: String = row.get(3)?;
    let domain: String = row.get(4)?;
    let app_name: Option<String> = row.get(5)?;
    let window_title: Option<String> = row.get(6)?;
    let url_domain: Option<String> = row.get(7)?;
    let speaker: Option<String> = row.get(8)?;
    let text_scrubbed: String = row.get(9)?;

    let summary = {
        let summary_source = window_title
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| app_name.as_deref().filter(|s| !s.trim().is_empty()))
            .unwrap_or(&text_scrubbed);
        clip_text(summary_source, 120)
    };

    Ok(TimelineItem {
        evidence_id: format!("{source_type}:{id}"),
        id,
        timestamp: if ts.trim().is_empty() {
            format_epoch_rfc3339(ts_epoch)
        } else {
            ts
        },
        ts_epoch,
        source_type,
        domain,
        app_name,
        window_title,
        url_domain,
        speaker,
        summary,
        excerpt: text_scrubbed,
    })
}

fn query_surrounding_events(
    conn: &Connection,
    center_epoch: i64,
    half_window_secs: i64,
    exclude_evidence_id: &str,
) -> Result<Vec<TimelineItem>, StoreError> {
    let min_epoch = center_epoch.saturating_sub(half_window_secs);
    let max_epoch = center_epoch.saturating_add(half_window_secs);
    let mut stmt = conn.prepare(
        r#"
        SELECT id, ts, ts_epoch, source_type, domain, app_name, window_title, url_domain, speaker, text_scrubbed
        FROM events
        WHERE ts_epoch >= ?1 AND ts_epoch <= ?2
        ORDER BY ts_epoch ASC, id ASC
        LIMIT 100
        "#,
    )?;
    let mut items = Vec::new();
    let rows = stmt.query_map(params![min_epoch, max_epoch], row_to_timeline_item)?;
    for row in rows {
        let item = row?;
        if item.evidence_id != exclude_evidence_id && item.id != exclude_evidence_id {
            items.push(item);
        }
    }
    Ok(items)
}

fn lookup_event_evidence(
    conn: &Connection,
    target_id: &str,
    half_window_secs: i64,
) -> Result<Option<EvidenceContext>, StoreError> {
    let item = conn
        .query_row(
            r#"
            SELECT id, ts, ts_epoch, source_type, domain, app_name, window_title, url_domain, speaker, text_scrubbed
            FROM events
            WHERE id = ?1
            "#,
            params![target_id],
            row_to_timeline_item,
        )
        .optional()?;

    let Some(item) = item else {
        return Ok(None);
    };
    let surrounding =
        query_surrounding_events(conn, item.ts_epoch, half_window_secs, &item.evidence_id)?;
    Ok(Some(EvidenceContext {
        evidence_id: item.evidence_id,
        source_type: item.source_type,
        timestamp: Some(item.timestamp),
        app_name: item.app_name,
        window_title: item.window_title,
        url_domain: item.url_domain,
        speaker: item.speaker,
        title: item.summary,
        excerpt: item.excerpt,
        surrounding_events: surrounding,
    }))
}

fn lookup_audio_evidence(
    conn: &Connection,
    target_id: &str,
    half_window_secs: i64,
) -> Result<Option<EvidenceContext>, StoreError> {
    let row = conn
        .query_row(
            r#"
            SELECT id, started_at, ts_epoch, title, speaker, transcript_text
            FROM audio_transcripts
            WHERE id = ?1
            "#,
            params![target_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                ))
            },
        )
        .optional()?;

    let Some((id, started_at, ts_epoch, title, speaker, transcript_text)) = row else {
        return Ok(None);
    };
    let evidence_id = format!("audio:{id}");
    let surrounding = query_surrounding_events(conn, ts_epoch, half_window_secs, &evidence_id)?;
    let display_title = if title.trim().is_empty() {
        format!("Audio Transcript ({speaker})")
    } else {
        title
    };
    Ok(Some(EvidenceContext {
        evidence_id,
        source_type: "audio".to_string(),
        timestamp: Some(started_at),
        app_name: Some("Audio".to_string()),
        window_title: Some(display_title.clone()),
        url_domain: None,
        speaker: Some(speaker),
        title: clip_text(&display_title, 120),
        excerpt: transcript_text,
        surrounding_events: surrounding,
    }))
}

fn lookup_memory_evidence(
    conn: &Connection,
    target_id: &str,
    half_window_secs: i64,
) -> Result<Option<EvidenceContext>, StoreError> {
    let row = conn
        .query_row(
            r#"
            SELECT id, path, title, content, updated_at
            FROM memories
            WHERE id = ?1 OR path = ?1
            "#,
            params![target_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                ))
            },
        )
        .optional()?;

    let Some((id, path, title, content, updated_at)) = row else {
        return Ok(None);
    };
    let evidence_id = format!("memory:{id}");
    let surrounding = match parse_timestamp_epoch(&updated_at) {
        Some(epoch) => query_surrounding_events(conn, epoch, half_window_secs, &evidence_id)?,
        None => Vec::new(),
    };
    Ok(Some(EvidenceContext {
        evidence_id,
        source_type: "memory".to_string(),
        timestamp: Some(updated_at),
        app_name: None,
        window_title: Some(path),
        url_domain: None,
        speaker: None,
        title: clip_text(&title, 120),
        excerpt: content,
        surrounding_events: surrounding,
    }))
}
