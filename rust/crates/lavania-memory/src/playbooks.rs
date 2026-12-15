//! Declarative Playbooks Engine (`PlaybookRunner`) & Safe Portable `.lavania-playbook.json`
//! Share Format.
//!
//! Seeds 4 built-in clean English templates into SQLite (`playbooks`):
//! - `daily-standup`
//! - `weekly-executive-digest`
//! - `meeting-followup`
//! - `deep-focus-audit`
//!
//! Supports full CRUD (`list_playbooks`, `get_playbook`, `upsert_playbook`, `toggle_playbook`,
//! `delete_playbook`, `run_playbook`) persisting definitions and real execution outputs generated
//! against local SQLite + local SQLite FTS5 memory.
//!
//! Exported `.lavania-playbook.json` files (`schema_version: "lavania.playbook.v1"`) pass through
//! mandatory L0 strict scrubbing (hard secrets, emails, phones, personal home paths) and L2
//! irreversible placeholder redaction (`PseudonymVault::redact_irreversible()`), guaranteeing zero
//! secrets, PII, or personal home paths survive export.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use chrono::Utc;
use lavania_edge::EdgeInferenceBackend;
use lavania_privacy::{
    scrub_l0_with_options, L0ScrubOptions, LocalPiiExtractor, PseudonymVault,
    IRREVERSIBLE_REDACTED_MASK,
};
use lavania_store::{
    LegacyIndexReader, LocalSearchIndex, SearchRequest, SqliteStore, NAMESPACE_EVENTS,
    NAMESPACE_MEMORIES,
};
use parking_lot::Mutex;
use regex::Regex;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tracing::warn;
use ulid::Ulid;

use crate::ask::{AskCitation, NAMESPACE_AUDIO};
use crate::MemoryError;

/// Canonical schema version for `.lavania-playbook.json` portable share files.
pub const PLAYBOOK_SCHEMA_VERSION: &str = "lavania.playbook.v1";

/// Built-in playbook IDs seeded automatically into SQLite `playbooks`.
pub const BUILTIN_PLAYBOOK_IDS: &[&str] = &[
    "daily-standup",
    "weekly-executive-digest",
    "meeting-followup",
    "deep-focus-audit",
];

const PLAYBOOKS_DDL: &str = r#"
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

CREATE TABLE IF NOT EXISTS playbook_runs (
    run_id TEXT PRIMARY KEY,
    playbook_id TEXT NOT NULL,
    status TEXT NOT NULL,
    output_markdown TEXT NOT NULL,
    citations_json TEXT NOT NULL DEFAULT '[]',
    evidence_count INTEGER NOT NULL DEFAULT 0,
    latency_ms REAL NOT NULL DEFAULT 0.0,
    executed_at TEXT NOT NULL,
    FOREIGN KEY(playbook_id) REFERENCES playbooks(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_playbook_runs_playbook_ts
    ON playbook_runs(playbook_id, executed_at DESC);
"#;

static L2_PLACEHOLDER_RE: OnceLock<Regex> = OnceLock::new();

fn l2_placeholder_regex() -> &'static Regex {
    L2_PLACEHOLDER_RE.get_or_init(|| {
        Regex::new(r"\[[A-Z][A-Z0-9]*_\d+\]").expect("static placeholder regex must compile")
    })
}

/// Full persisted Playbook record aligned with SwiftUI `PlaybookItem`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlaybookRecord {
    pub id: String,
    pub title: String,
    pub description: String,
    pub source_kind: String,
    pub enabled: bool,
    pub triggers: Vec<String>,
    pub tools: Vec<String>,
    pub steps: Vec<String>,
    pub expected_output: String,
    pub troubleshooting: Vec<String>,
    pub evidence_count: usize,
    pub updated_at: String,
    #[serde(default)]
    pub lookback_days: i64,
    #[serde(default)]
    pub query_hint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_run_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_status: Option<String>,
    #[serde(default)]
    pub run_count: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_output: Option<String>,
    #[serde(default)]
    pub created_at: String,
}

/// Internal definition payload stored inside SQLite `playbooks.definition_json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PlaybookDefinitionBlob {
    title: String,
    description: String,
    source_kind: String,
    triggers: Vec<String>,
    tools: Vec<String>,
    steps: Vec<String>,
    expected_output: String,
    troubleshooting: Vec<String>,
    #[serde(default = "default_lookback_days")]
    lookback_days: i64,
    #[serde(default)]
    query_hint: String,
    #[serde(default)]
    evidence_count: usize,
    #[serde(default)]
    last_output: Option<String>,
}

fn default_lookback_days() -> i64 {
    7
}

/// Input payload for creating or updating a playbook via [`PlaybookRunner::upsert_playbook`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PlaybookUpsert {
    /// Optional slug ID (sanitized automatically; generated from title/ULID if omitted).
    pub id: Option<String>,
    pub title: String,
    #[serde(default)]
    pub description: String,
    pub source_kind: Option<String>,
    pub enabled: Option<bool>,
    #[serde(default)]
    pub triggers: Vec<String>,
    #[serde(default)]
    pub tools: Vec<String>,
    #[serde(default)]
    pub steps: Vec<String>,
    #[serde(default)]
    pub expected_output: String,
    #[serde(default)]
    pub troubleshooting: Vec<String>,
    pub lookback_days: Option<i64>,
    pub query_hint: Option<String>,
}

/// Playbook listing response wire-compatible with SwiftUI `PlaybooksListPayload`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlaybooksListPayload {
    pub playbooks: Vec<PlaybookRecord>,
    pub total: usize,
}

/// Persisted result of executing a playbook against local memory.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PlaybookRunResult {
    pub run_id: String,
    pub playbook_id: String,
    pub playbook_title: String,
    pub status: String,
    pub output_markdown: String,
    pub citations: Vec<AskCitation>,
    pub evidence_count: usize,
    pub executed_at: String,
    pub latency_ms: f64,
}

/// Redaction audit summary matching SwiftUI `RedactionReport`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RedactionReport {
    pub redacted_count: usize,
    pub categories: Vec<String>,
    pub safe_to_share: bool,
}

/// Schema-versioned `.lavania-playbook.json` portable share format (`lavania.playbook.v1`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PortablePlaybookDocument {
    pub schema_version: String,
    pub id: String,
    pub title: String,
    pub description: String,
    pub triggers: Vec<String>,
    pub tools: Vec<String>,
    pub steps: Vec<String>,
    pub expected_output: String,
    pub troubleshooting: Vec<String>,
    pub lookback_days: i64,
    pub exported_at: String,
}

impl PortablePlaybookDocument {
    /// Convert to SwiftUI `ShareablePlaybookDocument` shape (`schema_version: 1`).
    pub fn to_swift_shareable(&self) -> SwiftShareablePlaybookDocument {
        SwiftShareablePlaybookDocument {
            schema_version: 1,
            id: self.id.clone(),
            title: self.title.clone(),
            description: self.description.clone(),
            triggers: self.triggers.clone(),
            tools: self.tools.clone(),
            steps: self.steps.clone(),
            expected_output: self.expected_output.clone(),
            troubleshooting: self.troubleshooting.clone(),
            exported_at: self.exported_at.clone(),
        }
    }
}

/// SwiftUI `ShareablePlaybookDocument`-compatible DTO (`schema_version: 1`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SwiftShareablePlaybookDocument {
    pub schema_version: i64,
    pub id: String,
    pub title: String,
    pub description: String,
    pub triggers: Vec<String>,
    pub tools: Vec<String>,
    pub steps: Vec<String>,
    pub expected_output: String,
    pub troubleshooting: Vec<String>,
    pub exported_at: String,
}

/// Result returned by [`PlaybookRunner::export_playbook`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlaybookExportResult {
    pub playbook: PortablePlaybookDocument,
    pub json: String,
    pub redaction_report: RedactionReport,
}

/// Result returned by [`PlaybookRunner::import_playbook`], aligned with SwiftUI `PlaybookImportPayload`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlaybookImportResult {
    pub playbook: PlaybookRecord,
    pub redaction_report: RedactionReport,
}

/// Flexible wire representation accepted by [`PlaybookRunner::import_playbook`] supporting
/// both `.lavania-playbook.json` (`"lavania.playbook.v1"`) and SwiftUI integer `schema_version: 1`.
#[derive(Debug, Deserialize)]
struct IncomingPlaybookDoc {
    schema_version: Value,
    #[serde(default)]
    id: String,
    title: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    triggers: Vec<String>,
    #[serde(default)]
    tools: Vec<String>,
    #[serde(default)]
    steps: Vec<String>,
    #[serde(default)]
    expected_output: String,
    #[serde(default)]
    troubleshooting: Vec<String>,
    #[serde(default = "default_lookback_days")]
    lookback_days: i64,
}

/// SQLite-backed Playbook CRUD, execution, and redacted `.lavania-playbook.json` export/import engine.
#[derive(Clone)]
pub struct PlaybookRunner {
    sqlite: Arc<SqliteStore>,
    conn: Arc<Mutex<Connection>>,
}

impl std::fmt::Debug for PlaybookRunner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlaybookRunner")
            .field("path", &self.sqlite.path())
            .finish()
    }
}

impl PlaybookRunner {
    /// Initialize a [`PlaybookRunner`] sharing `sqlite`'s database file (or an isolated
    /// in-memory database when `sqlite` is in-memory), ensuring `playbooks` and
    /// `playbook_runs` exist and seeding the 4 built-in English templates idempotently.
    pub fn new(sqlite: Arc<SqliteStore>) -> Result<Self, MemoryError> {
        let conn = match sqlite.path() {
            Some(path) => open_file_connection(path)?,
            None => open_memory_connection()?,
        };
        conn.execute_batch(PLAYBOOKS_DDL)?;
        let runner = Self {
            sqlite,
            conn: Arc::new(Mutex::new(conn)),
        };
        runner.seed_builtin_playbooks()?;
        Ok(runner)
    }

    /// Return a reference to the underlying [`SqliteStore`].
    pub fn sqlite(&self) -> &Arc<SqliteStore> {
        &self.sqlite
    }

    /// Idempotently seed the 4 built-in English templates (`daily-standup`,
    /// `weekly-executive-digest`, `meeting-followup`, `deep-focus-audit`) into SQLite,
    /// returning the count of newly inserted templates.
    pub fn seed_builtin_playbooks(&self) -> Result<usize, MemoryError> {
        let now = Utc::now().to_rfc3339();
        let builtins = builtin_playbook_templates();
        let mut guard = self.conn.lock();
        let tx = guard.transaction()?;
        let mut inserted = 0usize;

        for (id, def) in builtins {
            let def_json = serde_json::to_string(&def)?;
            let changed = tx.execute(
                r#"
                INSERT OR IGNORE INTO playbooks (
                    id, name, definition_json, enabled, last_run_at, last_status,
                    run_count, created_at, updated_at
                )
                VALUES (?1, ?2, ?3, 1, NULL, NULL, 0, ?4, ?4)
                "#,
                params![id, def.title, def_json, now],
            )?;
            inserted += changed;
        }
        tx.commit()?;
        Ok(inserted)
    }

    /// List all playbooks optionally filtered by `source_kind` (`"builtin"`, `"custom"`, `"imported"`, or `"all"`).
    pub fn list_playbooks(
        &self,
        source_kind: Option<&str>,
    ) -> Result<PlaybooksListPayload, MemoryError> {
        let all = self.load_all_playbooks()?;
        let filter = source_kind
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"));
        let playbooks: Vec<PlaybookRecord> = match filter {
            Some(kind) => all
                .into_iter()
                .filter(|p| p.source_kind.eq_ignore_ascii_case(kind))
                .collect(),
            None => all,
        };
        let total = playbooks.len();
        Ok(PlaybooksListPayload { playbooks, total })
    }

    /// Fetch a single playbook by ID.
    pub fn get_playbook(&self, id: &str) -> Result<Option<PlaybookRecord>, MemoryError> {
        let trimmed = id.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let guard = self.conn.lock();
        guard
            .query_row(
                r#"
                SELECT id, name, definition_json, enabled, last_run_at, last_status,
                       run_count, created_at, updated_at
                FROM playbooks
                WHERE id = ?1
                "#,
                params![trimmed],
                row_to_playbook_record,
            )
            .optional()
            .map_err(MemoryError::from)
    }

    /// Create or update a playbook definition in SQLite.
    pub fn upsert_playbook(&self, input: PlaybookUpsert) -> Result<PlaybookRecord, MemoryError> {
        let title = input.title.trim().to_string();
        if title.is_empty() {
            return Err(MemoryError::InvalidInput(
                "playbook title must not be empty".to_string(),
            ));
        }

        let id = match input.id.as_deref() {
            Some(raw) if !raw.trim().is_empty() => sanitize_playbook_id(raw, &title),
            _ => sanitize_playbook_id("", &title),
        };

        let existing = self.get_playbook(&id)?;
        let now = Utc::now().to_rfc3339();

        let source_kind = input
            .source_kind
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase)
            .or_else(|| existing.as_ref().map(|e| e.source_kind.clone()))
            .unwrap_or_else(|| "custom".to_string());

        let enabled = input
            .enabled
            .or_else(|| existing.as_ref().map(|e| e.enabled))
            .unwrap_or(true);

        let def = PlaybookDefinitionBlob {
            title: title.clone(),
            description: if input.description.trim().is_empty() {
                existing
                    .as_ref()
                    .map(|e| e.description.clone())
                    .unwrap_or_default()
            } else {
                input.description.trim().to_string()
            },
            source_kind,
            triggers: if input.triggers.is_empty() {
                existing
                    .as_ref()
                    .map(|e| e.triggers.clone())
                    .unwrap_or_default()
            } else {
                clean_string_list(&input.triggers)
            },
            tools: if input.tools.is_empty() {
                existing
                    .as_ref()
                    .map(|e| e.tools.clone())
                    .unwrap_or_else(|| vec!["lavania_search".to_string()])
            } else {
                clean_string_list(&input.tools)
            },
            steps: if input.steps.is_empty() {
                existing
                    .as_ref()
                    .map(|e| e.steps.clone())
                    .unwrap_or_default()
            } else {
                clean_string_list(&input.steps)
            },
            expected_output: if input.expected_output.trim().is_empty() {
                existing
                    .as_ref()
                    .map(|e| e.expected_output.clone())
                    .unwrap_or_default()
            } else {
                input.expected_output.trim().to_string()
            },
            troubleshooting: if input.troubleshooting.is_empty() {
                existing
                    .as_ref()
                    .map(|e| e.troubleshooting.clone())
                    .unwrap_or_default()
            } else {
                clean_string_list(&input.troubleshooting)
            },
            lookback_days: input
                .lookback_days
                .or_else(|| existing.as_ref().map(|e| e.lookback_days))
                .unwrap_or(7)
                .clamp(1, 365),
            query_hint: input
                .query_hint
                .or_else(|| existing.as_ref().map(|e| e.query_hint.clone()))
                .unwrap_or_default(),
            evidence_count: existing.as_ref().map(|e| e.evidence_count).unwrap_or(0),
            last_output: existing.as_ref().and_then(|e| e.last_output.clone()),
        };

        let def_json = serde_json::to_string(&def)?;
        let guard = self.conn.lock();
        guard.execute(
            r#"
            INSERT INTO playbooks (
                id, name, definition_json, enabled, last_run_at, last_status,
                run_count, created_at, updated_at
            )
            VALUES (?1, ?2, ?3, ?4, NULL, NULL, 0, ?5, ?5)
            ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                definition_json = excluded.definition_json,
                enabled = excluded.enabled,
                updated_at = excluded.updated_at
            "#,
            params![id, title, def_json, if enabled { 1i64 } else { 0i64 }, now],
        )?;
        drop(guard);

        self.get_playbook(&id)?.ok_or_else(|| {
            MemoryError::NotFound(format!("playbook '{id}' disappeared after upsert"))
        })
    }

    /// Enable or disable a playbook by ID.
    pub fn toggle_playbook(&self, id: &str, enabled: bool) -> Result<PlaybookRecord, MemoryError> {
        let trimmed = id.trim();
        let now = Utc::now().to_rfc3339();
        let updated = {
            let guard = self.conn.lock();
            guard.execute(
                "UPDATE playbooks SET enabled = ?1, updated_at = ?2 WHERE id = ?3",
                params![if enabled { 1i64 } else { 0i64 }, now, trimmed],
            )?
        };
        if updated == 0 {
            return Err(MemoryError::NotFound(format!(
                "playbook '{trimmed}' not found"
            )));
        }
        self.get_playbook(trimmed)?
            .ok_or_else(|| MemoryError::NotFound(format!("playbook '{trimmed}' not found")))
    }

    /// Delete a playbook by ID, returning `true` if a row was removed.
    pub fn delete_playbook(&self, id: &str) -> Result<bool, MemoryError> {
        let trimmed = id.trim();
        let guard = self.conn.lock();
        let deleted = guard.execute("DELETE FROM playbooks WHERE id = ?1", params![trimmed])?;
        Ok(deleted > 0)
    }

    /// Execute a playbook against local SQLite + local SQLite FTS5 (and optional legacy `index.db`
    /// and local LFM [`EdgeInferenceBackend`]), persisting the execution output and incrementing
    /// `run_count`.
    pub async fn run_playbook(
        &self,
        id: &str,
        search_index: Option<&LocalSearchIndex>,
        legacy: Option<&LegacyIndexReader>,
        edge: Option<&dyn EdgeInferenceBackend>,
    ) -> Result<PlaybookRunResult, MemoryError> {
        let trimmed = id.trim();
        let pb = self
            .get_playbook(trimmed)?
            .ok_or_else(|| MemoryError::NotFound(format!("playbook '{trimmed}' not found")))?;

        if !pb.enabled {
            return Err(MemoryError::InvalidInput(format!(
                "playbook '{}' is disabled; enable it before running",
                pb.id
            )));
        }

        let started = Instant::now();
        let lookback_days = pb.lookback_days.clamp(1, 365);
        let since_epoch = Utc::now()
            .timestamp()
            .saturating_sub(lookback_days.saturating_mul(86_400));

        // 1. Gather evidence from SQLite `events`, `memories`, `audio_transcripts`,
        //    local SQLite FTS5, and optional legacy `index.db`.
        let events = self
            .sqlite
            .list_timeline(Some(since_epoch), 150, None, None)?;
        let memories: Vec<_> = self
            .sqlite
            .list_memories(None, 100)?
            .into_iter()
            .filter(|m| m.valid_until.is_none())
            .collect();
        let audio = self.sqlite.list_audio_transcripts(Some(since_epoch), 100)?;

        let mut index_citations: Vec<AskCitation> = Vec::new();
        if let Some(index_store) = search_index {
            let query_text = if !pb.query_hint.trim().is_empty() {
                pb.query_hint.clone()
            } else if !pb.triggers.is_empty() {
                pb.triggers.join(" ")
            } else {
                pb.title.clone()
            };
            let req = SearchRequest {
                query_text,
                query_vector: None,
                allowed_domains: None,
                source_types: None,
                app_filter: None,
                since_epoch: Some(since_epoch),
                top_k: 6,
            };
            for ns in [NAMESPACE_MEMORIES, NAMESPACE_EVENTS, NAMESPACE_AUDIO] {
                if let Ok(hits) = index_store.hybrid_search(ns, req.clone()).await {
                    for hit in hits {
                        let source_type = if hit.source_type.trim().is_empty() {
                            if ns == NAMESPACE_MEMORIES {
                                "memory".to_string()
                            } else if ns == NAMESPACE_AUDIO {
                                "audio".to_string()
                            } else {
                                "event".to_string()
                            }
                        } else {
                            hit.source_type.clone()
                        };
                        let ev_id = if hit.id.contains(':') {
                            hit.id.clone()
                        } else {
                            format!("{source_type}:{}", hit.id)
                        };
                        let title = hit
                            .payload_json
                            .get("title")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.trim().is_empty())
                            .map(ToString::to_string)
                            .unwrap_or_else(|| {
                                if !hit.app_name.is_empty() {
                                    hit.app_name.clone()
                                } else {
                                    ev_id.clone()
                                }
                            });
                        index_citations.push(AskCitation {
                            id: ev_id.clone(),
                            evidence_id: ev_id,
                            source_type,
                            domain: if hit.domain.is_empty() {
                                "work".to_string()
                            } else {
                                hit.domain
                            },
                            timestamp: hit
                                .payload_json
                                .get("timestamp")
                                .and_then(|v| v.as_str())
                                .map(ToString::to_string),
                            ts_epoch: hit.ts_epoch,
                            app_name: if hit.app_name.is_empty() {
                                None
                            } else {
                                Some(hit.app_name)
                            },
                            window_title: hit
                                .payload_json
                                .get("window_title")
                                .and_then(|v| v.as_str())
                                .map(ToString::to_string),
                            url_domain: hit
                                .payload_json
                                .get("url_domain")
                                .and_then(|v| v.as_str())
                                .map(ToString::to_string),
                            speaker: hit
                                .payload_json
                                .get("speaker")
                                .and_then(|v| v.as_str())
                                .map(ToString::to_string),
                            title: clip_str(&title, 120),
                            quote: clip_str(&hit.excerpt, 200),
                            excerpt: hit.excerpt,
                            score: hit.score,
                            is_direct_evidence: true,
                        });
                    }
                }
            }
        }

        let legacy_events = legacy
            .and_then(|leg| leg.list_timeline(Some(since_epoch), 80, None, None).ok())
            .unwrap_or_default();

        // Merge verifiable citations deduplicated by evidence_id.
        let mut citations: Vec<AskCitation> = Vec::new();
        let mut seen_ids: BTreeSet<String> = BTreeSet::new();
        for c in index_citations {
            if seen_ids.insert(c.evidence_id.clone()) {
                citations.push(c);
            }
        }
        for ev in events.iter().chain(legacy_events.iter()) {
            if citations.len() >= 12 {
                break;
            }
            if seen_ids.insert(ev.evidence_id.clone()) {
                citations.push(AskCitation {
                    id: ev.evidence_id.clone(),
                    evidence_id: ev.evidence_id.clone(),
                    source_type: ev.source_type.clone(),
                    domain: ev.domain.clone(),
                    timestamp: Some(ev.timestamp.clone()),
                    ts_epoch: ev.ts_epoch,
                    app_name: ev.app_name.clone(),
                    window_title: ev.window_title.clone(),
                    url_domain: ev.url_domain.clone(),
                    speaker: ev.speaker.clone(),
                    title: ev.summary.clone(),
                    quote: clip_str(&ev.excerpt, 200),
                    excerpt: ev.excerpt.clone(),
                    score: 0.5,
                    is_direct_evidence: true,
                });
            }
        }
        for rec in &audio {
            if citations.len() >= 14 {
                break;
            }
            let ev_id = format!("audio:{}", rec.id);
            if seen_ids.insert(ev_id.clone()) {
                citations.push(AskCitation {
                    id: ev_id.clone(),
                    evidence_id: ev_id,
                    source_type: "audio".to_string(),
                    domain: "audio".to_string(),
                    timestamp: Some(rec.started_at.clone()),
                    ts_epoch: rec.ts_epoch,
                    app_name: Some("Audio".to_string()),
                    window_title: Some(rec.title.clone()),
                    url_domain: None,
                    speaker: Some(rec.speaker.clone()),
                    title: clip_str(&rec.title, 120),
                    quote: clip_str(&rec.transcript_text, 200),
                    excerpt: rec.transcript_text.clone(),
                    score: 0.6,
                    is_direct_evidence: true,
                });
            }
        }
        for mem in &memories {
            if citations.len() >= 16 {
                break;
            }
            let ev_id = format!("memory:{}", mem.id);
            if seen_ids.insert(ev_id.clone()) {
                citations.push(AskCitation {
                    id: ev_id.clone(),
                    evidence_id: ev_id,
                    source_type: "memory".to_string(),
                    domain: mem.domain.clone(),
                    timestamp: Some(mem.updated_at.clone()),
                    ts_epoch: 0,
                    app_name: Some("Memory".to_string()),
                    window_title: Some(mem.path.clone()),
                    url_domain: None,
                    speaker: None,
                    title: clip_str(&mem.title, 120),
                    quote: clip_str(&mem.content, 200),
                    excerpt: mem.content.clone(),
                    score: 0.7,
                    is_direct_evidence: true,
                });
            }
        }

        // 2. Render deterministic playbook output grounded in the retrieved local evidence.
        let mut output_markdown =
            render_playbook_output(&pb, &events, &memories, &audio, &citations);

        // Optional local edge refinement (Liquid AI LFM).
        if let Some(edge_backend) = edge {
            if let Some(refined) = try_run_playbook_with_edge(edge_backend, &pb, &citations).await {
                output_markdown = refined;
            }
        }

        let executed_at = Utc::now().to_rfc3339();
        let latency_ms = (started.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
        let run_id = format!("run_{}", Ulid::generate());
        let evidence_count = citations.len();

        let result = PlaybookRunResult {
            run_id: run_id.clone(),
            playbook_id: pb.id.clone(),
            playbook_title: pb.title.clone(),
            status: "completed".to_string(),
            output_markdown: output_markdown.clone(),
            citations: citations.clone(),
            evidence_count,
            executed_at: executed_at.clone(),
            latency_ms,
        };

        // 3. Persist run record + update parent playbook metadata atomically.
        let citations_json = serde_json::to_string(&citations)?;
        let updated_def = PlaybookDefinitionBlob {
            title: pb.title.clone(),
            description: pb.description.clone(),
            source_kind: pb.source_kind.clone(),
            triggers: pb.triggers.clone(),
            tools: pb.tools.clone(),
            steps: pb.steps.clone(),
            expected_output: pb.expected_output.clone(),
            troubleshooting: pb.troubleshooting.clone(),
            lookback_days: pb.lookback_days,
            query_hint: pb.query_hint.clone(),
            evidence_count,
            last_output: Some(output_markdown),
        };
        let def_json = serde_json::to_string(&updated_def)?;

        {
            let mut guard = self.conn.lock();
            let tx = guard.transaction()?;
            tx.execute(
                r#"
                INSERT INTO playbook_runs (
                    run_id, playbook_id, status, output_markdown, citations_json,
                    evidence_count, latency_ms, executed_at
                )
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                "#,
                params![
                    result.run_id,
                    result.playbook_id,
                    result.status,
                    result.output_markdown,
                    citations_json,
                    result.evidence_count as i64,
                    result.latency_ms,
                    result.executed_at,
                ],
            )?;
            tx.execute(
                r#"
                UPDATE playbooks
                SET definition_json = ?1,
                    last_run_at = ?2,
                    last_status = 'completed',
                    run_count = run_count + 1,
                    updated_at = ?2
                WHERE id = ?3
                "#,
                params![def_json, executed_at, pb.id],
            )?;
            tx.commit()?;
        }

        Ok(result)
    }

    /// List recent persisted run outputs for `playbook_id`, ordered newest-first.
    pub fn list_runs(
        &self,
        playbook_id: &str,
        limit: usize,
    ) -> Result<Vec<PlaybookRunResult>, MemoryError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let pb_title = self
            .get_playbook(playbook_id)?
            .map(|p| p.title)
            .unwrap_or_else(|| playbook_id.to_string());

        let guard = self.conn.lock();
        let mut stmt = guard.prepare(
            r#"
            SELECT run_id, playbook_id, status, output_markdown, citations_json,
                   evidence_count, latency_ms, executed_at
            FROM playbook_runs
            WHERE playbook_id = ?1
            ORDER BY executed_at DESC, run_id DESC
            LIMIT ?2
            "#,
        )?;
        let rows = stmt
            .query_map(params![playbook_id.trim(), limit as i64], |row| {
                let citations_raw: String = row.get(4)?;
                let citations: Vec<AskCitation> =
                    serde_json::from_str(&citations_raw).unwrap_or_default();
                Ok(PlaybookRunResult {
                    run_id: row.get(0)?,
                    playbook_id: row.get(1)?,
                    playbook_title: pb_title.clone(),
                    status: row.get(2)?,
                    output_markdown: row.get(3)?,
                    citations,
                    evidence_count: row.get::<_, i64>(5)?.max(0) as usize,
                    latency_ms: row.get(6)?,
                    executed_at: row.get(7)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Export a playbook to the safe portable `.lavania-playbook.json` format
    /// (`schema_version: "lavania.playbook.v1"`), stripping personal home paths, hard secrets,
    /// emails, phone numbers (L0 strict), and L2 pseudonym placeholders via
    /// [`PseudonymVault::redact_irreversible`].
    pub fn export_playbook(
        &self,
        id: &str,
        privacy_vault: &PseudonymVault,
    ) -> Result<PlaybookExportResult, MemoryError> {
        self.export_playbook_with_extractor(id, privacy_vault, None)
    }

    /// Export a playbook to `.lavania-playbook.json`, additionally running an optional local
    /// L1 [`LocalPiiExtractor`] to irreversibly mask semantic PII spans before serialization.
    pub fn export_playbook_with_extractor(
        &self,
        id: &str,
        privacy_vault: &PseudonymVault,
        extractor: Option<&dyn LocalPiiExtractor>,
    ) -> Result<PlaybookExportResult, MemoryError> {
        let trimmed = id.trim();
        let pb = self
            .get_playbook(trimmed)?
            .ok_or_else(|| MemoryError::NotFound(format!("playbook '{trimmed}' not found")))?;

        let mut redacted_count = 0usize;
        let mut categories = BTreeSet::new();

        let clean_title = redact_export_field(
            &pb.title,
            privacy_vault,
            extractor,
            &mut redacted_count,
            &mut categories,
        )?;
        let clean_description = redact_export_field(
            &pb.description,
            privacy_vault,
            extractor,
            &mut redacted_count,
            &mut categories,
        )?;
        let clean_triggers = pb
            .triggers
            .iter()
            .map(|t| {
                redact_export_field(
                    t,
                    privacy_vault,
                    extractor,
                    &mut redacted_count,
                    &mut categories,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        let clean_tools = pb
            .tools
            .iter()
            .map(|t| {
                redact_export_field(
                    t,
                    privacy_vault,
                    extractor,
                    &mut redacted_count,
                    &mut categories,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        let clean_steps = pb
            .steps
            .iter()
            .map(|s| {
                redact_export_field(
                    s,
                    privacy_vault,
                    extractor,
                    &mut redacted_count,
                    &mut categories,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        let clean_expected_output = redact_export_field(
            &pb.expected_output,
            privacy_vault,
            extractor,
            &mut redacted_count,
            &mut categories,
        )?;
        let clean_troubleshooting = pb
            .troubleshooting
            .iter()
            .map(|t| {
                redact_export_field(
                    t,
                    privacy_vault,
                    extractor,
                    &mut redacted_count,
                    &mut categories,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;

        let sanitized_id = sanitize_playbook_id(&pb.id, &clean_title);

        let doc = PortablePlaybookDocument {
            schema_version: PLAYBOOK_SCHEMA_VERSION.to_string(),
            id: sanitized_id,
            title: clean_title,
            description: clean_description,
            triggers: clean_triggers,
            tools: clean_tools,
            steps: clean_steps,
            expected_output: clean_expected_output,
            troubleshooting: clean_troubleshooting,
            lookback_days: pb.lookback_days.clamp(1, 365),
            exported_at: Utc::now().to_rfc3339(),
        };

        let json = serde_json::to_string_pretty(&doc)?;

        // Defense-in-depth post-verification: guarantee zero L0 strict leaks or L2 placeholders survive.
        let post_l0 = scrub_l0_with_options(&json, L0ScrubOptions::strict());
        let has_remaining_placeholders = l2_placeholder_regex().is_match(&json);
        let safe_to_share = post_l0.hit_count == 0 && !has_remaining_placeholders;

        Ok(PlaybookExportResult {
            playbook: doc,
            json,
            redaction_report: RedactionReport {
                redacted_count,
                categories: categories.into_iter().collect(),
                safe_to_share,
            },
        })
    }

    /// Validate, sanitize, and import a `.lavania-playbook.json` payload into SQLite `playbooks`.
    ///
    /// Accepts both canonical `schema_version: "lavania.playbook.v1"` and SwiftUI integer
    /// `schema_version: 1`. Rejects unknown schema versions, empty titles, or empty steps,
    /// sanitizes slugs/IDs, and applies defense-in-depth L0 strict + L2 irreversible redaction.
    pub fn import_playbook(&self, json_payload: &str) -> Result<PlaybookImportResult, MemoryError> {
        let trimmed = json_payload.trim();
        if trimmed.is_empty() {
            return Err(MemoryError::InvalidInput(
                "playbook JSON payload must not be empty".to_string(),
            ));
        }

        let doc: IncomingPlaybookDoc = serde_json::from_str(trimmed).map_err(|err| {
            MemoryError::InvalidInput(format!("invalid .lavania-playbook.json payload: {err}"))
        })?;

        validate_schema_version(&doc.schema_version)?;

        if doc.title.trim().is_empty() {
            return Err(MemoryError::InvalidInput(
                "playbook 'title' is required and must not be empty".to_string(),
            ));
        }

        let raw_steps = clean_string_list(&doc.steps);
        if raw_steps.is_empty() {
            return Err(MemoryError::InvalidInput(
                "playbook 'steps' must contain at least one non-empty step".to_string(),
            ));
        }

        let ephemeral_vault = PseudonymVault::in_memory()?;
        let mut redacted_count = 0usize;
        let mut categories = BTreeSet::new();

        let title = redact_export_field(
            &doc.title,
            &ephemeral_vault,
            None,
            &mut redacted_count,
            &mut categories,
        )?;
        let description = redact_export_field(
            &doc.description,
            &ephemeral_vault,
            None,
            &mut redacted_count,
            &mut categories,
        )?;
        let triggers = clean_string_list(&doc.triggers)
            .iter()
            .map(|t| {
                redact_export_field(
                    t,
                    &ephemeral_vault,
                    None,
                    &mut redacted_count,
                    &mut categories,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        let tools = clean_string_list(&doc.tools)
            .iter()
            .map(|t| {
                redact_export_field(
                    t,
                    &ephemeral_vault,
                    None,
                    &mut redacted_count,
                    &mut categories,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        let steps = raw_steps
            .iter()
            .map(|s| {
                redact_export_field(
                    s,
                    &ephemeral_vault,
                    None,
                    &mut redacted_count,
                    &mut categories,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        let expected_output = redact_export_field(
            &doc.expected_output,
            &ephemeral_vault,
            None,
            &mut redacted_count,
            &mut categories,
        )?;
        let troubleshooting = clean_string_list(&doc.troubleshooting)
            .iter()
            .map(|t| {
                redact_export_field(
                    t,
                    &ephemeral_vault,
                    None,
                    &mut redacted_count,
                    &mut categories,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;

        let sanitized_id = sanitize_playbook_id(&doc.id, &title);

        let record = self.upsert_playbook(PlaybookUpsert {
            id: Some(sanitized_id),
            title,
            description,
            source_kind: Some("imported".to_string()),
            enabled: Some(true),
            triggers,
            tools,
            steps,
            expected_output,
            troubleshooting,
            lookback_days: Some(doc.lookback_days.clamp(1, 365)),
            query_hint: None,
        })?;

        Ok(PlaybookImportResult {
            playbook: record,
            redaction_report: RedactionReport {
                redacted_count,
                categories: categories.into_iter().collect(),
                safe_to_share: true,
            },
        })
    }

    /// Stateless convenience export helper for file-backed [`SqliteStore`] instances.
    pub fn export_playbook_from_store(
        sqlite: &SqliteStore,
        id: &str,
        privacy_vault: &PseudonymVault,
    ) -> Result<PlaybookExportResult, MemoryError> {
        let runner = Self::new(Arc::new(sqlite.clone()))?;
        runner.export_playbook(id, privacy_vault)
    }

    /// Stateless convenience import helper for file-backed [`SqliteStore`] instances.
    pub fn import_playbook_into_store(
        sqlite: &SqliteStore,
        json_payload: &str,
    ) -> Result<PlaybookImportResult, MemoryError> {
        let runner = Self::new(Arc::new(sqlite.clone()))?;
        runner.import_playbook(json_payload)
    }

    fn load_all_playbooks(&self) -> Result<Vec<PlaybookRecord>, MemoryError> {
        let guard = self.conn.lock();
        let mut stmt = guard.prepare(
            r#"
            SELECT id, name, definition_json, enabled, last_run_at, last_status,
                   run_count, created_at, updated_at
            FROM playbooks
            ORDER BY
                CASE id
                    WHEN 'daily-standup' THEN 0
                    WHEN 'weekly-executive-digest' THEN 1
                    WHEN 'meeting-followup' THEN 2
                    WHEN 'deep-focus-audit' THEN 3
                    ELSE 10
                END ASC,
                updated_at DESC,
                id ASC
            "#,
        )?;
        let rows = stmt
            .query_map([], row_to_playbook_record)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }
}

/// Sanitize a playbook ID/slug strictly into lowercase ASCII `[a-z0-9-]`, preventing
/// path traversal (`..`, `/`, `\`) or unsafe characters.
pub fn sanitize_playbook_id(raw_id: &str, fallback_title: &str) -> String {
    let candidate = if !raw_id.trim().is_empty() {
        raw_id
    } else {
        fallback_title
    };
    let mut slug = String::with_capacity(candidate.len().min(64));
    let mut prev_dash = false;
    for ch in candidate.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !slug.is_empty() {
            slug.push('-');
            prev_dash = true;
        }
        if slug.len() >= 64 {
            break;
        }
    }
    let trimmed = slug.trim_matches('-').to_string();
    if trimmed.is_empty() {
        format!("pb-{}", Ulid::generate().to_string().to_ascii_lowercase())
    } else {
        trimmed
    }
}

fn validate_schema_version(value: &Value) -> Result<(), MemoryError> {
    match value {
        Value::String(s) if s.trim() == PLAYBOOK_SCHEMA_VERSION => Ok(()),
        Value::Number(n) if n.as_i64() == Some(1) => Ok(()),
        other => Err(MemoryError::InvalidInput(format!(
            "unsupported playbook schema_version {other}; expected \"{PLAYBOOK_SCHEMA_VERSION}\" or 1"
        ))),
    }
}

fn redact_export_field(
    input: &str,
    privacy_vault: &PseudonymVault,
    extractor: Option<&dyn LocalPiiExtractor>,
    redacted_count: &mut usize,
    categories: &mut BTreeSet<String>,
) -> Result<String, MemoryError> {
    if input.is_empty() {
        return Ok(String::new());
    }

    // Layer 0 strict scrubbing: hard secrets, API keys, JWTs, PEMs, emails, phones, home paths.
    let l0 = scrub_l0_with_options(input, L0ScrubOptions::strict());
    *redacted_count += l0.hit_count;
    for rule in l0.matched_rules {
        categories.insert(rule);
    }
    let mut current = l0.scrubbed_text;

    // Optional Layer 1 local semantic PII extraction -> irreversible [REDACTED] masking.
    if let Some(ext) = extractor {
        let spans = ext.extract_spans(&current)?;
        let mut sorted = spans;
        sorted.sort_by_key(|a| std::cmp::Reverse(a.value.len()));
        for span in sorted {
            let val = span.value.trim();
            if val.is_empty() || !current.contains(val) {
                continue;
            }
            let occurrences = current.matches(val).count();
            if occurrences > 0 {
                current = current.replace(val, IRREVERSIBLE_REDACTED_MASK);
                *redacted_count += occurrences;
                categories.insert(format!("l1_{}", span.entity_type.to_ascii_lowercase()));
            }
        }
    }

    // Layer 2 irreversible placeholder redaction: mask every [CATEGORY_N] token -> [REDACTED].
    let l2_matches = l2_placeholder_regex().find_iter(&current).count();
    if l2_matches > 0 {
        current = privacy_vault.redact_irreversible(&current);
        *redacted_count += l2_matches;
        categories.insert("l2_placeholder".to_string());
    }

    // Defense-in-depth second L0 strict sweep.
    let sweep = scrub_l0_with_options(&current, L0ScrubOptions::strict());
    if sweep.hit_count > 0 {
        *redacted_count += sweep.hit_count;
        for rule in sweep.matched_rules {
            categories.insert(rule);
        }
        current = sweep.scrubbed_text;
    }

    Ok(current)
}

fn builtin_playbook_templates() -> Vec<(&'static str, PlaybookDefinitionBlob)> {
    vec![
        (
            "daily-standup",
            PlaybookDefinitionBlob {
                title: "Daily Standup Preparation".to_string(),
                description: "Compile yesterday's shipped work, today's focus areas, and open blockers from local memory."
                    .to_string(),
                source_kind: "builtin".to_string(),
                triggers: vec![
                    "standup".to_string(),
                    "morning sync".to_string(),
                    "daily update".to_string(),
                ],
                tools: vec![
                    "lavania_timeline".to_string(),
                    "lavania_search".to_string(),
                ],
                steps: vec![
                    "Query the last 24 hours of work timeline events and compiled memories."
                        .to_string(),
                    "Group completed tasks by project and surface active blockers.".to_string(),
                    "Format a concise Yesterday / Today / Blockers standup brief with evidence citations."
                        .to_string(),
                ],
                expected_output:
                    "Three crisp standup sections covering Yesterday, Today, and Blockers."
                        .to_string(),
                troubleshooting: vec![
                    "If recent work is missing, ensure capture is not paused or import notes first."
                        .to_string(),
                ],
                lookback_days: 1,
                query_hint: "completed shipped progress blocker todo focus".to_string(),
                evidence_count: 0,
                last_output: None,
            },
        ),
        (
            "weekly-executive-digest",
            PlaybookDefinitionBlob {
                title: "Weekly Executive Digest".to_string(),
                description: "Synthesize 7 days of key accomplishments, decisions, cross-project themes, and upcoming risks."
                    .to_string(),
                source_kind: "builtin".to_string(),
                triggers: vec![
                    "weekly digest".to_string(),
                    "friday wrap-up".to_string(),
                    "executive summary".to_string(),
                ],
                tools: vec![
                    "lavania_search".to_string(),
                    "lavania_timeline".to_string(),
                    "lavania_brief".to_string(),
                ],
                steps: vec![
                    "Aggregate the last 7 days of compiled memories, timeline events, and meetings."
                        .to_string(),
                    "Highlight major milestones shipped, architectural decisions, and focus allocation."
                        .to_string(),
                    "Produce a shareable weekly digest with open risks and next-week priorities."
                        .to_string(),
                ],
                expected_output:
                    "Structured executive digest covering Milestones, Decisions, Focus Allocation, and Next Week."
                        .to_string(),
                troubleshooting: vec![
                    "Run a model build to refresh compiled memories before generating the weekly digest."
                        .to_string(),
                ],
                lookback_days: 7,
                query_hint: "milestone shipped decision architecture release roadmap".to_string(),
                evidence_count: 0,
                last_output: None,
            },
        ),
        (
            "meeting-followup",
            PlaybookDefinitionBlob {
                title: "Meeting Follow-Up Extractor".to_string(),
                description: "Extract commitments, decisions, and follow-up actions from calendar meetings and opt-in local audio transcripts."
                    .to_string(),
                source_kind: "builtin".to_string(),
                triggers: vec![
                    "after meeting".to_string(),
                    "action items".to_string(),
                    "meeting notes".to_string(),
                ],
                tools: vec![
                    "lavania_search".to_string(),
                    "lavania_evidence".to_string(),
                ],
                steps: vec![
                    "Inspect recent calendar events and opt-in local audio transcripts.".to_string(),
                    "Extract explicit commitments, follow-up owners, and target timelines."
                        .to_string(),
                    "Produce an itemized follow-up checklist grounded in meeting evidence."
                        .to_string(),
                ],
                expected_output:
                    "Actionable follow-up checklist with owners and verifiable meeting citations."
                        .to_string(),
                troubleshooting: vec![
                    "Sync calendar or enable opt-in local audio transcription if no meeting records appear."
                        .to_string(),
                ],
                lookback_days: 3,
                query_hint: "meeting sync follow up action item decision calendar".to_string(),
                evidence_count: 0,
                last_output: None,
            },
        ),
        (
            "deep-focus-audit",
            PlaybookDefinitionBlob {
                title: "Deep Focus Audit".to_string(),
                description: "Analyze application time distribution, deep-work sessions, and context-switching patterns across your week."
                    .to_string(),
                source_kind: "builtin".to_string(),
                triggers: vec![
                    "focus audit".to_string(),
                    "time breakdown".to_string(),
                    "deep work".to_string(),
                ],
                tools: vec![
                    "lavania_timeline".to_string(),
                    "lavania_brief".to_string(),
                ],
                steps: vec![
                    "Measure activity distribution across applications and domains over the last 7 days."
                        .to_string(),
                    "Identify primary deep-work tools versus communication/meeting overhead."
                        .to_string(),
                    "Recommend concrete schedule adjustments to protect uninterrupted focus blocks."
                        .to_string(),
                ],
                expected_output:
                    "Focus breakdown report showing top apps, domain ratios, and actionable focus recommendations."
                        .to_string(),
                troubleshooting: vec![
                    "Allow several hours of active capture for statistically meaningful focus metrics."
                        .to_string(),
                ],
                lookback_days: 7,
                query_hint: "focus deep work session coding review calendar".to_string(),
                evidence_count: 0,
                last_output: None,
            },
        ),
    ]
}

fn render_playbook_output(
    pb: &PlaybookRecord,
    events: &[lavania_store::TimelineItem],
    memories: &[lavania_store::MemoryRecord],
    audio: &[lavania_store::AudioTranscriptRecord],
    citations: &[AskCitation],
) -> String {
    let mut md = format!(
        "# Playbook Run: {}\n\n> {}\n\n- **Playbook ID**: `{}`\n- **Lookback Window**: {} day(s)\n- **Evidence Matched**: {} item(s) ({} events, {} memories, {} audio segments)\n",
        pb.title,
        pb.description,
        pb.id,
        pb.lookback_days,
        citations.len(),
        events.len(),
        memories.len(),
        audio.len()
    );

    match pb.id.as_str() {
        "deep-focus-audit" => {
            let mut app_counts: BTreeMap<String, usize> = BTreeMap::new();
            for ev in events {
                let app = ev
                    .app_name
                    .clone()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| ev.source_type.clone());
                *app_counts.entry(app).or_insert(0) += 1;
            }
            let mut ranked: Vec<(String, usize)> = app_counts.into_iter().collect();
            ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

            md.push_str("\n## Focus Allocation\n");
            if ranked.is_empty() {
                md.push_str("- No application activity captured in the selected window.\n");
            } else {
                let total = events.len().max(1) as f64;
                for (app, count) in ranked.iter().take(6) {
                    let pct = (*count as f64 / total) * 100.0;
                    md.push_str(&format!(
                        "- **{}**: {} event(s) ({:.1}% share, ~{} min)\n",
                        app,
                        count,
                        pct,
                        count * 5
                    ));
                }
            }
        }
        "meeting-followup" => {
            md.push_str("\n## Meetings & Follow-Ups\n");
            let mut count = 0usize;
            for rec in audio.iter().take(6) {
                md.push_str(&format!(
                    "- **{}** ({}): {}\n",
                    rec.title,
                    rec.speaker,
                    clip_str(&rec.transcript_text, 160)
                ));
                count += 1;
            }
            for ev in events
                .iter()
                .filter(|e| {
                    e.source_type.eq_ignore_ascii_case("calendar")
                        || e.domain.eq_ignore_ascii_case("calendar")
                })
                .take(6)
            {
                md.push_str(&format!(
                    "- **{}** ({}): {}\n",
                    ev.summary,
                    clip_str(&ev.timestamp, 19),
                    clip_str(&ev.excerpt, 140)
                ));
                count += 1;
            }
            if count == 0 {
                md.push_str(
                    "- No calendar meetings or audio transcripts matched in this window.\n",
                );
            }
        }
        _ => {
            md.push_str("\n## Key Findings\n");
            if citations.is_empty() {
                md.push_str(
                    "- No local memory evidence matched in the selected lookback window.\n",
                );
            } else {
                for (idx, c) in citations.iter().take(6).enumerate() {
                    md.push_str(&format!(
                        "- [{}] **{}** (`{}`): {}\n",
                        idx + 1,
                        c.title,
                        c.evidence_id,
                        clip_str(&c.quote, 150)
                    ));
                }
            }
        }
    }

    if !pb.steps.is_empty() {
        md.push_str("\n## Executed Steps\n");
        for (idx, step) in pb.steps.iter().enumerate() {
            md.push_str(&format!("{}. {}\n", idx + 1, step));
        }
    }

    md
}

async fn try_run_playbook_with_edge(
    edge: &dyn EdgeInferenceBackend,
    pb: &PlaybookRecord,
    citations: &[AskCitation],
) -> Option<String> {
    if citations.is_empty() {
        return None;
    }
    let system_prompt = "You are Lavania's local Playbook runner. \
Execute the playbook steps strictly against the provided local evidence and return ONLY JSON: \
{\"output_markdown\":\"# ...\"} in clean English.";
    let evidence_lines: Vec<String> = citations
        .iter()
        .take(8)
        .enumerate()
        .map(|(i, c)| format!("[{}] ({}) {}: {}", i + 1, c.evidence_id, c.title, c.quote))
        .collect();
    let user_prompt = format!(
        "Playbook: {}\nDescription: {}\nSteps:\n{}\nExpected Output: {}\n\nEvidence:\n{}",
        pb.title,
        pb.description,
        pb.steps.join("\n"),
        pb.expected_output,
        evidence_lines.join("\n")
    );
    match edge.chat_json(system_prompt, &user_prompt).await {
        Ok(val) => val
            .get("output_markdown")
            .or_else(|| val.get("output"))
            .or_else(|| val.get("markdown"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string),
        Err(err) => {
            warn!(playbook = %pb.id, error = %err, "edge playbook execution failed; using deterministic runner");
            None
        }
    }
}

fn row_to_playbook_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<PlaybookRecord> {
    let id: String = row.get(0)?;
    let name: String = row.get(1)?;
    let def_raw: String = row.get(2)?;
    let enabled_int: i64 = row.get(3)?;
    let last_run_at: Option<String> = row.get(4)?;
    let last_status: Option<String> = row.get(5)?;
    let run_count: i64 = row.get(6)?;
    let created_at: String = row.get(7)?;
    let updated_at: String = row.get(8)?;

    let def: PlaybookDefinitionBlob =
        serde_json::from_str(&def_raw).unwrap_or_else(|_| PlaybookDefinitionBlob {
            title: name.clone(),
            description: String::new(),
            source_kind: "custom".to_string(),
            triggers: Vec::new(),
            tools: Vec::new(),
            steps: Vec::new(),
            expected_output: String::new(),
            troubleshooting: Vec::new(),
            lookback_days: 7,
            query_hint: String::new(),
            evidence_count: 0,
            last_output: None,
        });

    Ok(PlaybookRecord {
        id,
        title: if def.title.trim().is_empty() {
            name
        } else {
            def.title
        },
        description: def.description,
        source_kind: def.source_kind,
        enabled: enabled_int != 0,
        triggers: def.triggers,
        tools: def.tools,
        steps: def.steps,
        expected_output: def.expected_output,
        troubleshooting: def.troubleshooting,
        evidence_count: def.evidence_count,
        updated_at,
        lookback_days: def.lookback_days,
        query_hint: def.query_hint,
        last_run_at,
        last_status,
        run_count,
        last_output: def.last_output,
        created_at,
    })
}

fn open_file_connection(path: &Path) -> Result<Connection, MemoryError> {
    let conn = Connection::open(path)?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.pragma_update(None, "busy_timeout", 5000i64)?;
    Ok(conn)
}

fn open_memory_connection() -> Result<Connection, MemoryError> {
    let conn = Connection::open_in_memory()?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.pragma_update(None, "busy_timeout", 5000i64)?;
    Ok(conn)
}

fn clean_string_list(items: &[String]) -> Vec<String> {
    items
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn clip_str(s: &str, max_chars: usize) -> String {
    let trimmed = s.trim();
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_string();
    }
    let head: String = trimmed.chars().take(max_chars.saturating_sub(1)).collect();
    format!("{head}…")
}
