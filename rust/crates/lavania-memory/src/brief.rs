//! Daily Brief & Persistent Auto-List Engine (`BriefAndAutoListEngine`).
//!
//! Compiles structured Daily/Weekly Briefs from SQLite v1 (`events`, `memories`,
//! `audio_transcripts`), optional local SQLite FTS5 highlights, optional legacy
//! `index.db` entries, and optional local LFM [`EdgeInferenceBackend`] synthesis,
//! persisting results cleanly in SQLite (`daily_briefs`).
//!
//! Extracts actionable open loops (`TODO:`, `follow up`, `action item`, `need to`,
//! upcoming calendar prep) into SQLite (`autolist_items`) while **strictly preserving**
//! user status transitions (`done` / `dismissed` / `snoozed`) across refreshes.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::sync::Arc;

use chrono::{DateTime, Duration, NaiveDate, NaiveDateTime, TimeZone, Utc};
use lavania_edge::EdgeInferenceBackend;
use lavania_store::{
    LegacyIndexReader, LocalSearchIndex, SearchRequest, SqliteStore, TimelineItem,
    NAMESPACE_MEMORIES,
};
use parking_lot::Mutex;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::warn;
use ulid::Ulid;

use crate::ask::AskCitation;
use crate::MemoryError;

const BRIEF_AND_AUTOLIST_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS daily_briefs (
    id TEXT PRIMARY KEY,
    date TEXT NOT NULL,
    period_kind TEXT NOT NULL DEFAULT 'daily',
    period_key TEXT NOT NULL,
    summary TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    generated_at TEXT NOT NULL,
    UNIQUE(period_kind, period_key)
);
CREATE INDEX IF NOT EXISTS idx_daily_briefs_date
    ON daily_briefs(date DESC, generated_at DESC);

CREATE TABLE IF NOT EXISTS autolist_items (
    id TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    context TEXT NOT NULL,
    priority TEXT NOT NULL DEFAULT 'medium',
    source_app TEXT,
    source_evidence_id TEXT,
    receipt_quote TEXT,
    suggested_agent_prompt TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'todo',
    due_hint TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_autolist_status_updated
    ON autolist_items(status, updated_at DESC);
"#;

/// Valid Auto-List lifecycle statuses.
pub const VALID_AUTOLIST_STATUSES: &[&str] = &["todo", "open", "done", "dismissed", "snoozed"];

const ACTION_MARKERS: &[&str] = &[
    "todo:",
    "todo ",
    "[ ]",
    "action item",
    "follow up",
    "follow-up",
    "followup",
    "need to ",
    "needs to ",
    "must ",
    "remember to ",
    "don't forget",
    "next step",
    "deadline",
];

const HIGH_PRIORITY_MARKERS: &[&str] = &[
    "urgent", "asap", "blocker", "p0", "critical", "deadline", "eod", "today",
];

const DECISION_MARKERS: &[&str] = &[
    "decided",
    "decision",
    "agreed",
    "approved",
    "finalized",
    "shipped",
    "launched",
    "confirmed",
];

const BLOCKER_MARKERS: &[&str] = &[
    "blocked",
    "blocker",
    "waiting on",
    "failing",
    "regression",
    "incident",
    "outage",
];

/// App time slice aligned with SwiftUI `AppTimeSlice`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AppTimeSlice {
    pub app_name: String,
    pub minutes: f64,
    pub share_pct: f64,
}

/// Quantitative activity statistics included in [`DailyBrief`].
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct BriefStats {
    pub total_events: usize,
    pub total_memories: usize,
    pub total_meetings: usize,
    pub total_audio_segments: usize,
    pub open_loops_count: usize,
    pub distinct_apps: usize,
    pub estimated_active_minutes: f64,
}

/// Structured Daily/Weekly Brief persisted in SQLite (`daily_briefs`) and wire-compatible
/// with SwiftUI `BriefPayload`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DailyBrief {
    pub id: String,
    pub date: String,
    pub period_kind: String,
    pub period_key: String,
    pub summary: String,
    pub highlights: Vec<String>,
    pub accomplishments: Vec<String>,
    pub decisions: Vec<String>,
    pub blockers: Vec<String>,
    pub focus_areas: Vec<String>,
    pub meetings: Vec<String>,
    pub open_loops: Vec<String>,
    pub time_breakdown: Vec<AppTimeSlice>,
    pub citations: Vec<AskCitation>,
    pub stats: BriefStats,
    pub generated_at: String,
    pub markdown: String,
}

/// Actionable follow-up item persisted in SQLite (`autolist_items`) and wire-compatible
/// with SwiftUI `AutoListItem`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AutoListItem {
    pub id: String,
    pub title: String,
    pub context: String,
    pub priority: String,
    pub source_app: Option<String>,
    pub receipt_quote: Option<String>,
    pub suggested_agent_prompt: String,
    pub status: String,
    pub due_hint: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_evidence_id: Option<String>,
}

impl AutoListItem {
    /// Returns the UI-normalized status string (`"open"` for `"todo"`, preserving others).
    pub fn status_for_ui(&self) -> &str {
        if self.status.eq_ignore_ascii_case("todo") {
            "open"
        } else {
            &self.status
        }
    }
}

/// Auto-List listing response wire-compatible with SwiftUI `AutoListPayload`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AutoListPayload {
    pub items: Vec<AutoListItem>,
    pub open_count: usize,
    pub done_count: usize,
    pub dismissed_count: usize,
}

/// Auto-List refresh response wire-compatible with SwiftUI `AutoListRefreshPayload`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AutoListRefreshResult {
    pub added: usize,
    pub preserved_existing: usize,
    pub total_open: usize,
    pub items: Vec<AutoListItem>,
}

struct ExtractedActionCandidate {
    fingerprint: String,
    title: String,
    context: String,
    priority: String,
    source_app: Option<String>,
    source_evidence_id: Option<String>,
    receipt_quote: Option<String>,
    suggested_agent_prompt: String,
    due_hint: Option<String>,
}

/// Persistent SQLite-backed Daily Brief & Auto-List engine.
#[derive(Clone)]
pub struct BriefAndAutoListEngine {
    sqlite: Arc<SqliteStore>,
    conn: Arc<Mutex<Connection>>,
}

impl std::fmt::Debug for BriefAndAutoListEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BriefAndAutoListEngine")
            .field("path", &self.sqlite.path())
            .finish()
    }
}

impl BriefAndAutoListEngine {
    /// Initialize a [`BriefAndAutoListEngine`] sharing `sqlite`'s underlying SQLite database
    /// file (or an isolated in-memory database when `sqlite` is in-memory) and ensuring
    /// `daily_briefs` and `autolist_items` tables exist.
    pub fn new(sqlite: Arc<SqliteStore>) -> Result<Self, MemoryError> {
        let conn = match sqlite.path() {
            Some(path) => open_file_connection(path)?,
            None => open_memory_connection()?,
        };
        conn.execute_batch(BRIEF_AND_AUTOLIST_DDL)?;
        Ok(Self {
            sqlite,
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Return a reference to the underlying [`SqliteStore`].
    pub fn sqlite(&self) -> &Arc<SqliteStore> {
        &self.sqlite
    }

    /// Compile and persist a structured Daily Brief for `date` (`YYYY-MM-DD`, defaults to today UTC).
    pub async fn generate_brief(
        &self,
        date: &str,
        search_index: Option<&LocalSearchIndex>,
        legacy: Option<&LegacyIndexReader>,
        edge: Option<&dyn EdgeInferenceBackend>,
    ) -> Result<DailyBrief, MemoryError> {
        let normalized_date = normalize_date_key(date);
        self.generate_period_brief("daily", &normalized_date, search_index, legacy, edge)
            .await
    }

    /// Compile and persist a structured Daily or Weekly Brief (`period_kind` in `"daily" | "weekly"`).
    pub async fn generate_period_brief(
        &self,
        period_kind: &str,
        period_key: &str,
        search_index: Option<&LocalSearchIndex>,
        legacy: Option<&LegacyIndexReader>,
        edge: Option<&dyn EdgeInferenceBackend>,
    ) -> Result<DailyBrief, MemoryError> {
        let kind = match period_kind.trim().to_ascii_lowercase().as_str() {
            "weekly" => "weekly",
            _ => "daily",
        };
        let key = if period_key.trim().is_empty() {
            Utc::now().format("%Y-%m-%d").to_string()
        } else {
            period_key.trim().to_string()
        };
        let date_str = extract_date_or_today(&key);
        let (window_start, window_end) = compute_period_bounds(kind, &date_str);

        // 1. Gather events from SQLite v1 within the target period window.
        let mut events: Vec<TimelineItem> = self
            .sqlite
            .list_timeline(Some(window_start), 500, None, None)?
            .into_iter()
            .filter(|ev| ev.ts_epoch <= window_end)
            .collect();

        // Merge optional legacy `index.db` items for the same window.
        if let Some(legacy_store) = legacy {
            if let Ok(legacy_items) =
                legacy_store.list_timeline(Some(window_start), 250, None, None)
            {
                let mut seen: HashSet<String> =
                    events.iter().map(|e| e.evidence_id.clone()).collect();
                for item in legacy_items {
                    if item.ts_epoch <= window_end && seen.insert(item.evidence_id.clone()) {
                        events.push(item);
                    }
                }
            }
        }
        events.sort_by_key(|a| std::cmp::Reverse(a.ts_epoch));

        // 2. Gather compiled memories from SQLite v1.
        let all_memories = self.sqlite.list_memories(None, 200)?;
        let active_memories: Vec<_> = all_memories
            .into_iter()
            .filter(|m| m.valid_until.is_none())
            .filter(|m| {
                parse_iso_epoch(&m.updated_at)
                    .map(|ep| ep >= window_start && ep <= window_end)
                    .unwrap_or(true)
            })
            .collect();

        // 3. Gather opt-in local audio transcripts for the window.
        let audio_transcripts: Vec<_> = self
            .sqlite
            .list_audio_transcripts(Some(window_start), 200)?
            .into_iter()
            .filter(|t| t.ts_epoch <= window_end)
            .collect();

        // 4. Optional SQLite FTS5 memory enrichment for highlights when SQLite memories are sparse.
        let mut index_highlights: Vec<String> = Vec::new();
        if let Some(index_store) = search_index {
            let search_req = SearchRequest {
                query_text: "summary focus progress decision meeting".to_string(),
                query_vector: None,
                allowed_domains: None,
                source_types: None,
                app_filter: None,
                since_epoch: Some(window_start),
                top_k: 6,
            };
            if let Ok(hits) = index_store
                .hybrid_search(NAMESPACE_MEMORIES, search_req)
                .await
            {
                for hit in hits {
                    if hit.ts_epoch <= window_end && !hit.excerpt.trim().is_empty() {
                        let title = hit
                            .payload_json
                            .get("title")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.trim().is_empty())
                            .unwrap_or("Memory");
                        index_highlights.push(format!("{title}: {}", clip_str(&hit.excerpt, 120)));
                    }
                }
            }
        }

        // 5. Compute app time breakdown and focus areas.
        let mut app_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut domain_counts: BTreeMap<String, usize> = BTreeMap::new();
        for ev in &events {
            let app = ev
                .app_name
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| ev.source_type.clone());
            *app_counts.entry(app).or_insert(0) += 1;
            if !ev.domain.trim().is_empty() {
                *domain_counts.entry(ev.domain.clone()).or_insert(0) += 1;
            }
        }

        let total_events = events.len();
        let mut time_breakdown: Vec<AppTimeSlice> = app_counts
            .iter()
            .map(|(app_name, &count)| {
                let share_pct = if total_events > 0 {
                    ((count as f64 / total_events as f64) * 1000.0).round() / 10.0
                } else {
                    0.0
                };
                AppTimeSlice {
                    app_name: app_name.clone(),
                    minutes: (count as f64) * 5.0,
                    share_pct,
                }
            })
            .collect();
        time_breakdown.sort_by(|a, b| {
            b.minutes
                .partial_cmp(&a.minutes)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.app_name.cmp(&b.app_name))
        });

        let mut focus_areas: Vec<String> = time_breakdown
            .iter()
            .take(5)
            .map(|slice| {
                format!(
                    "{} ({:.0} min, {:.1}%)",
                    slice.app_name, slice.minutes, slice.share_pct
                )
            })
            .collect();
        if focus_areas.is_empty() && !active_memories.is_empty() {
            let mut mem_domains: Vec<String> = active_memories
                .iter()
                .map(|m| m.domain.clone())
                .collect::<HashSet<_>>()
                .into_iter()
                .collect();
            mem_domains.sort();
            focus_areas = mem_domains;
        }

        // 6. Compile meetings (calendar events + audio transcripts).
        let mut meetings: Vec<String> = Vec::new();
        let mut seen_meetings: HashSet<String> = HashSet::new();
        for ev in &events {
            if ev.source_type.eq_ignore_ascii_case("calendar")
                || ev.domain.eq_ignore_ascii_case("calendar")
            {
                let label = format!("{} ({})", ev.summary, clip_str(&ev.timestamp, 19));
                if seen_meetings.insert(label.to_ascii_lowercase()) {
                    meetings.push(label);
                }
            }
        }
        for rec in &audio_transcripts {
            let title = if rec.title.trim().is_empty() {
                "Recorded Meeting".to_string()
            } else {
                rec.title.clone()
            };
            let label = format!(
                "{} — {}: {}",
                title,
                rec.speaker,
                clip_str(&rec.transcript_text, 100)
            );
            if seen_meetings.insert(label.to_ascii_lowercase()) {
                meetings.push(label);
            }
        }
        meetings.truncate(10);

        // 7. Extract decisions, blockers, open loops, and highlights.
        let mut decisions: Vec<String> = Vec::new();
        let mut blockers: Vec<String> = Vec::new();
        let mut open_loops: Vec<String> = Vec::new();
        let mut seen_open: HashSet<String> = HashSet::new();

        // Include existing open Auto-List items first.
        if let Ok(autolist) = self.list_autolist(Some("open")) {
            for item in autolist.items.into_iter().take(8) {
                if seen_open.insert(item.title.to_ascii_lowercase()) {
                    open_loops.push(item.title);
                }
            }
        }

        for ev in &events {
            let lower = ev.excerpt.to_ascii_lowercase();
            if DECISION_MARKERS.iter().any(|m| lower.contains(m)) && decisions.len() < 6 {
                let entry = format!("{}: {}", ev.summary, clip_str(&ev.excerpt, 120));
                if !decisions.contains(&entry) {
                    decisions.push(entry);
                }
            }
            if BLOCKER_MARKERS.iter().any(|m| lower.contains(m)) && blockers.len() < 6 {
                let entry = format!("{}: {}", ev.summary, clip_str(&ev.excerpt, 120));
                if !blockers.contains(&entry) {
                    blockers.push(entry);
                }
            }
            if let Some(action_title) = extract_action_title(&ev.summary, &ev.excerpt) {
                if open_loops.len() < 10 && seen_open.insert(action_title.to_ascii_lowercase()) {
                    open_loops.push(action_title);
                }
            }
        }

        for rec in &audio_transcripts {
            let lower = rec.transcript_text.to_ascii_lowercase();
            if DECISION_MARKERS.iter().any(|m| lower.contains(m)) && decisions.len() < 6 {
                decisions.push(format!(
                    "{} ({}): {}",
                    rec.title,
                    rec.speaker,
                    clip_str(&rec.transcript_text, 120)
                ));
            }
            if let Some(action_title) = extract_action_title(&rec.title, &rec.transcript_text) {
                if open_loops.len() < 10 && seen_open.insert(action_title.to_ascii_lowercase()) {
                    open_loops.push(action_title);
                }
            }
        }

        let mut highlights: Vec<String> = Vec::new();
        let mut seen_hl: HashSet<String> = HashSet::new();
        for mem in active_memories.iter().take(5) {
            let line = format!("{}: {}", mem.title, clip_str(&mem.content, 120));
            if seen_hl.insert(line.to_ascii_lowercase()) {
                highlights.push(line);
            }
        }
        for idx_hl in index_highlights {
            if highlights.len() >= 8 {
                break;
            }
            if seen_hl.insert(idx_hl.to_ascii_lowercase()) {
                highlights.push(idx_hl);
            }
        }
        for ev in events.iter().take(6) {
            if highlights.len() >= 8 {
                break;
            }
            let line = format!("{}: {}", ev.summary, clip_str(&ev.excerpt, 110));
            if seen_hl.insert(line.to_ascii_lowercase()) {
                highlights.push(line);
            }
        }

        // 8. Build verifiable provenance citations.
        let mut citations: Vec<AskCitation> = Vec::new();
        let mut seen_cit: HashSet<String> = HashSet::new();
        for ev in events.iter().take(6) {
            if seen_cit.insert(ev.evidence_id.clone()) {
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
                    quote: clip_str(&ev.excerpt, 180),
                    excerpt: ev.excerpt.clone(),
                    score: 1.0,
                    is_direct_evidence: true,
                });
            }
        }
        for rec in audio_transcripts.iter().take(3) {
            let ev_id = format!("audio:{}", rec.id);
            if seen_cit.insert(ev_id.clone()) {
                let title = if rec.title.trim().is_empty() {
                    format!("Audio ({})", rec.speaker)
                } else {
                    rec.title.clone()
                };
                citations.push(AskCitation {
                    id: ev_id.clone(),
                    evidence_id: ev_id,
                    source_type: "audio".to_string(),
                    domain: "audio".to_string(),
                    timestamp: Some(rec.started_at.clone()),
                    ts_epoch: rec.ts_epoch,
                    app_name: Some("Audio".to_string()),
                    window_title: Some(title.clone()),
                    url_domain: None,
                    speaker: Some(rec.speaker.clone()),
                    title: clip_str(&title, 120),
                    quote: clip_str(&rec.transcript_text, 180),
                    excerpt: rec.transcript_text.clone(),
                    score: 0.9,
                    is_direct_evidence: true,
                });
            }
        }
        for mem in active_memories.iter().take(3) {
            let ev_id = format!("memory:{}", mem.id);
            if seen_cit.insert(ev_id.clone()) {
                citations.push(AskCitation {
                    id: ev_id.clone(),
                    evidence_id: ev_id,
                    source_type: "memory".to_string(),
                    domain: mem.domain.clone(),
                    timestamp: Some(mem.updated_at.clone()),
                    ts_epoch: parse_iso_epoch(&mem.updated_at).unwrap_or(0),
                    app_name: Some("Memory".to_string()),
                    window_title: Some(mem.path.clone()),
                    url_domain: None,
                    speaker: None,
                    title: clip_str(&mem.title, 120),
                    quote: clip_str(&mem.content, 180),
                    excerpt: mem.content.clone(),
                    score: 0.95,
                    is_direct_evidence: true,
                });
            }
        }

        let estimated_active_minutes: f64 = time_breakdown.iter().map(|t| t.minutes).sum();
        let stats = BriefStats {
            total_events,
            total_memories: active_memories.len(),
            total_meetings: meetings.len(),
            total_audio_segments: audio_transcripts.len(),
            open_loops_count: open_loops.len(),
            distinct_apps: time_breakdown.len(),
            estimated_active_minutes,
        };

        let mut summary = build_deterministic_brief_summary(kind, &key, &stats, &domain_counts);

        // Optional sovereign local edge refinement (Liquid AI LFM).
        if let Some(edge_backend) = edge {
            if let Some(refined) = try_refine_brief_with_edge(
                edge_backend,
                kind,
                &key,
                &highlights,
                &meetings,
                &open_loops,
            )
            .await
            {
                if let Some(s) = refined.summary {
                    summary = s;
                }
                if !refined.highlights.is_empty() {
                    highlights = refined.highlights;
                }
            }
        }

        let accomplishments = highlights.clone();
        let generated_at = Utc::now().to_rfc3339();
        let markdown = render_brief_markdown(
            kind,
            &key,
            &summary,
            &highlights,
            &focus_areas,
            &meetings,
            &decisions,
            &blockers,
            &open_loops,
        );

        let brief = DailyBrief {
            id: format!("brief_{}", Ulid::generate()),
            date: date_str,
            period_kind: kind.to_string(),
            period_key: key,
            summary,
            highlights,
            accomplishments,
            decisions,
            blockers,
            focus_areas,
            meetings,
            open_loops,
            time_breakdown,
            citations,
            stats,
            generated_at,
            markdown,
        };

        self.persist_brief(&brief)?;
        Ok(brief)
    }

    /// Retrieve the persisted [`DailyBrief`] for `date` (`YYYY-MM-DD`, `"daily"` period).
    pub fn get_brief_for_date(&self, date: &str) -> Result<Option<DailyBrief>, MemoryError> {
        let normalized = normalize_date_key(date);
        self.get_brief_for_period("daily", &normalized)
    }

    /// Retrieve a persisted brief by `(period_kind, period_key)`.
    pub fn get_brief_for_period(
        &self,
        period_kind: &str,
        period_key: &str,
    ) -> Result<Option<DailyBrief>, MemoryError> {
        let kind = match period_kind.trim().to_ascii_lowercase().as_str() {
            "weekly" => "weekly",
            _ => "daily",
        };
        let key = period_key.trim();
        if key.is_empty() {
            return Ok(None);
        }
        let guard = self.conn.lock();
        let payload: Option<String> = guard
            .query_row(
                "SELECT payload_json FROM daily_briefs WHERE period_kind = ?1 AND period_key = ?2",
                params![kind, key],
                |row| row.get(0),
            )
            .optional()?;
        match payload {
            Some(raw) => Ok(Some(serde_json::from_str(&raw)?)),
            None => Ok(None),
        }
    }

    /// Retrieve the most recently generated [`DailyBrief`] from SQLite.
    pub fn get_latest_brief(&self) -> Result<Option<DailyBrief>, MemoryError> {
        let guard = self.conn.lock();
        let payload: Option<String> = guard
            .query_row(
                "SELECT payload_json FROM daily_briefs ORDER BY generated_at DESC, date DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        match payload {
            Some(raw) => Ok(Some(serde_json::from_str(&raw)?)),
            None => Ok(None),
        }
    }

    /// Extract actionable follow-up items (`TODO:`, `follow up`, `action item`, `need to`,
    /// upcoming calendar prep) from local SQLite + optional legacy `index.db` into
    /// `autolist_items`, **strictly preserving** existing user status transitions
    /// (`done` / `dismissed` / `snoozed`).
    pub fn refresh_autolist(
        &self,
        legacy: Option<&LegacyIndexReader>,
        lookback_days: Option<i64>,
    ) -> Result<AutoListRefreshResult, MemoryError> {
        let since_epoch = lookback_days.filter(|&d| d > 0).map(|d| {
            Utc::now()
                .timestamp()
                .saturating_sub(d.saturating_mul(86_400))
        });

        let mut candidates: Vec<ExtractedActionCandidate> = Vec::new();
        let mut seen_fps: HashSet<String> = HashSet::new();

        // 1. Scan SQLite `events`.
        let events = self.sqlite.list_timeline(since_epoch, 300, None, None)?;
        for ev in &events {
            if let Some(cand) = extract_candidate_from_timeline(ev) {
                if seen_fps.insert(cand.fingerprint.clone()) {
                    candidates.push(cand);
                }
            }
        }

        // 2. Scan SQLite `audio_transcripts`.
        let transcripts = self.sqlite.list_audio_transcripts(since_epoch, 200)?;
        for rec in &transcripts {
            if let Some(action_title) = extract_action_title(&rec.title, &rec.transcript_text) {
                let fp = compute_fingerprint(&action_title);
                if seen_fps.insert(fp.clone()) {
                    let priority = infer_priority(&rec.transcript_text);
                    candidates.push(ExtractedActionCandidate {
                        fingerprint: fp,
                        title: action_title.clone(),
                        context: clip_str(&rec.transcript_text, 220),
                        priority,
                        source_app: Some("Audio".to_string()),
                        source_evidence_id: Some(format!("audio:{}", rec.id)),
                        receipt_quote: Some(clip_str(&rec.transcript_text, 160)),
                        suggested_agent_prompt: format!(
                            "Help me complete this meeting follow-up from {}: {}",
                            rec.speaker, action_title
                        ),
                        due_hint: infer_due_hint(&rec.transcript_text),
                    });
                }
            }
        }

        // 3. Scan active SQLite `memories`.
        let memories = self.sqlite.list_memories(None, 200)?;
        for mem in &memories {
            if mem.valid_until.is_some() {
                continue;
            }
            if let Some(action_title) = extract_action_title(&mem.title, &mem.content) {
                let fp = compute_fingerprint(&action_title);
                if seen_fps.insert(fp.clone()) {
                    let priority = infer_priority(&mem.content);
                    candidates.push(ExtractedActionCandidate {
                        fingerprint: fp,
                        title: action_title.clone(),
                        context: clip_str(&mem.content, 220),
                        priority,
                        source_app: Some("Memory".to_string()),
                        source_evidence_id: Some(format!("memory:{}", mem.id)),
                        receipt_quote: Some(clip_str(&mem.content, 160)),
                        suggested_agent_prompt: format!("Help me follow up on: {action_title}"),
                        due_hint: infer_due_hint(&mem.content),
                    });
                }
            }
        }

        // 4. Scan optional legacy `index.db`.
        if let Some(legacy_store) = legacy {
            if let Ok(legacy_items) = legacy_store.list_timeline(since_epoch, 200, None, None) {
                for ev in &legacy_items {
                    if let Some(cand) = extract_candidate_from_timeline(ev) {
                        if seen_fps.insert(cand.fingerprint.clone()) {
                            candidates.push(cand);
                        }
                    }
                }
            }
        }

        let now = Utc::now().to_rfc3339();
        let mut added = 0usize;
        let mut preserved_existing = 0usize;

        {
            let mut guard = self.conn.lock();
            let tx = guard.transaction()?;
            for cand in candidates {
                // INSERT OR IGNORE strictly preserves existing rows and their user-edited status
                // (`done`, `dismissed`, `snoozed`, etc.).
                let id = format!("task_{}", Ulid::generate());
                let changed = tx.execute(
                    r#"
                    INSERT OR IGNORE INTO autolist_items (
                        id, fingerprint, title, context, priority, source_app,
                        source_evidence_id, receipt_quote, suggested_agent_prompt,
                        status, due_hint, created_at, updated_at
                    )
                    VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'todo', ?10, ?11, ?11)
                    "#,
                    params![
                        id,
                        cand.fingerprint,
                        cand.title,
                        cand.context,
                        cand.priority,
                        cand.source_app,
                        cand.source_evidence_id,
                        cand.receipt_quote,
                        cand.suggested_agent_prompt,
                        cand.due_hint,
                        now,
                    ],
                )?;
                if changed > 0 {
                    added += 1;
                } else {
                    preserved_existing += 1;
                }
            }
            tx.commit()?;
        }

        let payload = self.list_autolist(None)?;
        Ok(AutoListRefreshResult {
            added,
            preserved_existing,
            total_open: payload.open_count,
            items: payload.items,
        })
    }

    /// List persisted Auto-List items with optional status filter (`None` or `"all"`, `"todo"`,
    /// `"open"`, `"done"`, `"dismissed"`, `"snoozed"`).
    pub fn list_autolist(
        &self,
        status_filter: Option<&str>,
    ) -> Result<AutoListPayload, MemoryError> {
        let all = self.load_all_autolist_items()?;
        let open_count = all.iter().filter(|i| is_open_status(&i.status)).count();
        let done_count = all
            .iter()
            .filter(|i| i.status.eq_ignore_ascii_case("done"))
            .count();
        let dismissed_count = all
            .iter()
            .filter(|i| i.status.eq_ignore_ascii_case("dismissed"))
            .count();

        let filter_norm = status_filter
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);

        let items = match filter_norm.as_deref() {
            None | Some("all") => all,
            Some("open") | Some("todo") => all
                .into_iter()
                .filter(|i| is_open_status(&i.status))
                .collect(),
            Some(target) => all
                .into_iter()
                .filter(|i| i.status.eq_ignore_ascii_case(target))
                .collect(),
        };

        Ok(AutoListPayload {
            items,
            open_count,
            done_count,
            dismissed_count,
        })
    }

    /// Update the status of a single Auto-List item (`todo | open | done | dismissed | snoozed`).
    pub fn update_item_status(&self, id: &str, status: &str) -> Result<AutoListItem, MemoryError> {
        let trimmed_id = id.trim();
        if trimmed_id.is_empty() {
            return Err(MemoryError::InvalidInput(
                "autolist item id must not be empty".to_string(),
            ));
        }
        let normalized_status = status.trim().to_ascii_lowercase();
        if !VALID_AUTOLIST_STATUSES.contains(&normalized_status.as_str()) {
            return Err(MemoryError::InvalidInput(format!(
                "invalid autolist status '{}'; expected one of: {}",
                status,
                VALID_AUTOLIST_STATUSES.join(", ")
            )));
        }

        let now = Utc::now().to_rfc3339();
        let guard = self.conn.lock();
        let updated = guard.execute(
            "UPDATE autolist_items SET status = ?1, updated_at = ?2 WHERE id = ?3",
            params![normalized_status, now, trimmed_id],
        )?;
        if updated == 0 {
            return Err(MemoryError::NotFound(format!(
                "autolist item '{trimmed_id}' not found"
            )));
        }
        let item = guard.query_row(
            r#"
            SELECT id, title, context, priority, source_app, source_evidence_id,
                   receipt_quote, suggested_agent_prompt, status, due_hint,
                   created_at, updated_at
            FROM autolist_items
            WHERE id = ?1
            "#,
            params![trimmed_id],
            row_to_autolist_item,
        )?;
        Ok(item)
    }

    /// Stateless convenience wrapper for file-backed [`SqliteStore`] instances.
    pub async fn generate_brief_for_store(
        date: &str,
        sqlite: &SqliteStore,
        search_index: Option<&LocalSearchIndex>,
        legacy: Option<&LegacyIndexReader>,
        edge: Option<&dyn EdgeInferenceBackend>,
    ) -> Result<DailyBrief, MemoryError> {
        let engine = Self::new(Arc::new(sqlite.clone()))?;
        engine
            .generate_brief(date, search_index, legacy, edge)
            .await
    }

    /// Stateless convenience wrapper returning the latest persisted brief for a file-backed store.
    pub fn get_latest_brief_for_store(
        sqlite: &SqliteStore,
    ) -> Result<Option<DailyBrief>, MemoryError> {
        let engine = Self::new(Arc::new(sqlite.clone()))?;
        engine.get_latest_brief()
    }

    /// Stateless convenience wrapper returning the persisted brief for `date` in a file-backed store.
    pub fn get_brief_for_date_in_store(
        sqlite: &SqliteStore,
        date: &str,
    ) -> Result<Option<DailyBrief>, MemoryError> {
        let engine = Self::new(Arc::new(sqlite.clone()))?;
        engine.get_brief_for_date(date)
    }

    /// Stateless convenience wrapper refreshing Auto-List items in a file-backed store.
    pub fn refresh_autolist_for_store(
        sqlite: &SqliteStore,
        legacy: Option<&LegacyIndexReader>,
    ) -> Result<AutoListRefreshResult, MemoryError> {
        let engine = Self::new(Arc::new(sqlite.clone()))?;
        engine.refresh_autolist(legacy, Some(7))
    }

    /// Stateless convenience wrapper listing Auto-List items in a file-backed store.
    pub fn list_autolist_for_store(
        sqlite: &SqliteStore,
        status_filter: Option<&str>,
    ) -> Result<AutoListPayload, MemoryError> {
        let engine = Self::new(Arc::new(sqlite.clone()))?;
        engine.list_autolist(status_filter)
    }

    /// Stateless convenience wrapper updating an Auto-List item's status in a file-backed store.
    pub fn update_item_status_for_store(
        sqlite: &SqliteStore,
        id: &str,
        status: &str,
    ) -> Result<AutoListItem, MemoryError> {
        let engine = Self::new(Arc::new(sqlite.clone()))?;
        engine.update_item_status(id, status)
    }

    fn persist_brief(&self, brief: &DailyBrief) -> Result<(), MemoryError> {
        let payload_json = serde_json::to_string(brief)?;
        let guard = self.conn.lock();
        guard.execute(
            r#"
            INSERT INTO daily_briefs (id, date, period_kind, period_key, summary, payload_json, generated_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            ON CONFLICT(period_kind, period_key) DO UPDATE SET
                id = excluded.id,
                date = excluded.date,
                summary = excluded.summary,
                payload_json = excluded.payload_json,
                generated_at = excluded.generated_at
            "#,
            params![
                brief.id,
                brief.date,
                brief.period_kind,
                brief.period_key,
                brief.summary,
                payload_json,
                brief.generated_at,
            ],
        )?;
        Ok(())
    }

    fn load_all_autolist_items(&self) -> Result<Vec<AutoListItem>, MemoryError> {
        let guard = self.conn.lock();
        let mut stmt = guard.prepare(
            r#"
            SELECT id, title, context, priority, source_app, source_evidence_id,
                   receipt_quote, suggested_agent_prompt, status, due_hint,
                   created_at, updated_at
            FROM autolist_items
            ORDER BY
                CASE WHEN status IN ('todo', 'open') THEN 0 ELSE 1 END ASC,
                CASE priority WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END ASC,
                updated_at DESC,
                id DESC
            "#,
        )?;
        let rows = stmt
            .query_map([], row_to_autolist_item)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }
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

fn row_to_autolist_item(row: &rusqlite::Row<'_>) -> rusqlite::Result<AutoListItem> {
    Ok(AutoListItem {
        id: row.get(0)?,
        title: row.get(1)?,
        context: row.get(2)?,
        priority: row.get(3)?,
        source_app: row.get(4)?,
        source_evidence_id: row.get(5)?,
        receipt_quote: row.get(6)?,
        suggested_agent_prompt: row.get(7)?,
        status: row.get(8)?,
        due_hint: row.get(9)?,
        created_at: row.get(10)?,
        updated_at: row.get(11)?,
    })
}

fn is_open_status(status: &str) -> bool {
    status.eq_ignore_ascii_case("todo") || status.eq_ignore_ascii_case("open")
}

fn extract_candidate_from_timeline(ev: &TimelineItem) -> Option<ExtractedActionCandidate> {
    let is_calendar = ev.source_type.eq_ignore_ascii_case("calendar")
        || ev.domain.eq_ignore_ascii_case("calendar");

    // 1. Explicit action markers inside text or summary.
    if let Some(action_title) = extract_action_title(&ev.summary, &ev.excerpt) {
        let fp = compute_fingerprint(&action_title);
        let priority = infer_priority(&ev.excerpt);
        let due_hint = infer_due_hint(&ev.excerpt).or_else(|| {
            if is_calendar {
                Some(clip_str(&ev.timestamp, 16))
            } else {
                None
            }
        });
        return Some(ExtractedActionCandidate {
            fingerprint: fp,
            title: action_title.clone(),
            context: clip_str(&ev.excerpt, 220),
            priority,
            source_app: ev.app_name.clone().or_else(|| Some(ev.source_type.clone())),
            source_evidence_id: Some(ev.evidence_id.clone()),
            receipt_quote: Some(clip_str(&ev.excerpt, 160)),
            suggested_agent_prompt: format!("Help me follow up on: {action_title}"),
            due_hint,
        });
    }

    // 2. Upcoming calendar prep items.
    if is_calendar {
        let now_epoch = Utc::now().timestamp();
        let lower = format!("{} {}", ev.summary, ev.excerpt).to_ascii_lowercase();
        let is_upcoming = ev.ts_epoch >= now_epoch.saturating_sub(3_600);
        let is_prep_meeting = ["prep", "agenda", "review", "sync", "standup", "demo", "1:1"]
            .iter()
            .any(|k| lower.contains(k));
        if is_upcoming || is_prep_meeting {
            let meeting_name = clip_str(&ev.summary, 80);
            let title = format!("Prepare for {meeting_name}");
            let fp = compute_fingerprint(&title);
            return Some(ExtractedActionCandidate {
                fingerprint: fp,
                title: title.clone(),
                context: clip_str(&ev.excerpt, 220),
                priority: if is_upcoming {
                    "high".to_string()
                } else {
                    "medium".to_string()
                },
                source_app: ev.app_name.clone().or_else(|| Some("Calendar".to_string())),
                source_evidence_id: Some(ev.evidence_id.clone()),
                receipt_quote: Some(clip_str(&ev.excerpt, 160)),
                suggested_agent_prompt: format!(
                    "Summarize relevant context and prepare talking points for: {meeting_name}"
                ),
                due_hint: Some(clip_str(&ev.timestamp, 16)),
            });
        }
    }

    None
}

fn extract_action_title(summary: &str, text: &str) -> Option<String> {
    let combined = format!("{text}\n{summary}");
    for raw_line in combined.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if let Some(marker) = ACTION_MARKERS.iter().find(|&&m| lower.contains(m)) {
            let cleaned = strip_action_prefix(line, marker);
            let final_title = if cleaned.len() >= 4 {
                cleaned
            } else if !summary.trim().is_empty() {
                summary.trim().to_string()
            } else {
                line.to_string()
            };
            return Some(clip_str(&final_title, 100));
        }
    }
    None
}

fn strip_action_prefix(line: &str, marker: &str) -> String {
    let trimmed = line.trim_start_matches(['-', '*', '•', ' ']);
    let lower = trimmed.to_ascii_lowercase();
    if let Some(pos) = lower.find(marker) {
        let after = &trimmed[pos..];
        let cleaned = after
            .strip_prefix("[ ]")
            .unwrap_or(after)
            .trim_start_matches(|c: char| c == ':' || c == '-' || c.is_whitespace());
        if !cleaned.is_empty() {
            return cleaned.to_string();
        }
    }
    trimmed.to_string()
}

fn infer_priority(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    if HIGH_PRIORITY_MARKERS.iter().any(|m| lower.contains(m)) {
        "high".to_string()
    } else if lower.contains("nice to have") || lower.contains("someday") || lower.contains("later")
    {
        "low".to_string()
    } else {
        "medium".to_string()
    }
}

fn infer_due_hint(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    if lower.contains("today") || lower.contains("eod") {
        Some("Today".to_string())
    } else if lower.contains("tomorrow") {
        Some("Tomorrow".to_string())
    } else if lower.contains("this week") || lower.contains("friday") {
        Some("This week".to_string())
    } else if lower.contains("next week") {
        Some("Next week".to_string())
    } else {
        None
    }
}

fn compute_fingerprint(title: &str) -> String {
    let normalized: String = title
        .to_ascii_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let mut hasher = Sha256::new();
    hasher.update(normalized.as_bytes());
    hex::encode(hasher.finalize())
}

fn normalize_date_key(date: &str) -> String {
    let trimmed = date.trim();
    if NaiveDate::parse_from_str(trimmed, "%Y-%m-%d").is_ok() {
        return trimmed.to_string();
    }
    Utc::now().format("%Y-%m-%d").to_string()
}

fn extract_date_or_today(period_key: &str) -> String {
    let trimmed = period_key.trim();
    if trimmed.len() >= 10 && NaiveDate::parse_from_str(&trimmed[..10], "%Y-%m-%d").is_ok() {
        return trimmed[..10].to_string();
    }
    Utc::now().format("%Y-%m-%d").to_string()
}

fn compute_period_bounds(period_kind: &str, date_str: &str) -> (i64, i64) {
    let date =
        NaiveDate::parse_from_str(date_str, "%Y-%m-%d").unwrap_or_else(|_| Utc::now().date_naive());
    let end_dt = date
        .and_hms_opt(23, 59, 59)
        .map(|naive| Utc.from_utc_datetime(&naive))
        .unwrap_or_else(Utc::now);
    let days_back = if period_kind == "weekly" { 6 } else { 0 };
    let start_date = date - Duration::days(days_back);
    let start_dt = start_date
        .and_hms_opt(0, 0, 0)
        .map(|naive| Utc.from_utc_datetime(&naive))
        .unwrap_or_else(|| end_dt - Duration::days(1));
    (start_dt.timestamp(), end_dt.timestamp())
}

fn build_deterministic_brief_summary(
    period_kind: &str,
    period_key: &str,
    stats: &BriefStats,
    domain_counts: &BTreeMap<String, usize>,
) -> String {
    if stats.total_events == 0 && stats.total_memories == 0 && stats.total_audio_segments == 0 {
        return format!("No captured activity recorded yet for {period_kind} period {period_key}.");
    }
    let top_domain = domain_counts
        .iter()
        .max_by_key(|(_, &cnt)| cnt)
        .map(|(dom, _)| dom.as_str())
        .unwrap_or("work");
    format!(
        "Compiled {} event(s), {} memory note(s), and {} meeting/audio item(s) for {} period {} (primary domain: {}, {} open loop(s)).",
        stats.total_events,
        stats.total_memories,
        stats.total_meetings,
        period_kind,
        period_key,
        top_domain,
        stats.open_loops_count
    )
}

#[derive(Debug, Default)]
struct EdgeBriefRefinement {
    summary: Option<String>,
    highlights: Vec<String>,
}

async fn try_refine_brief_with_edge(
    edge: &dyn EdgeInferenceBackend,
    period_kind: &str,
    period_key: &str,
    highlights: &[String],
    meetings: &[String],
    open_loops: &[String],
) -> Option<EdgeBriefRefinement> {
    if highlights.is_empty() && meetings.is_empty() && open_loops.is_empty() {
        return None;
    }
    let system_prompt = "You are Lavania's local Daily Brief compiler. \
Given structured local activity bullets, return ONLY JSON: \
{\"summary\":\"1-2 crisp sentences in English\",\"highlights\":[\"bullet 1\",\"bullet 2\"]}.";
    let user_prompt = format!(
        "Period: {period_kind} ({period_key})\nHighlights:\n{}\nMeetings:\n{}\nOpen Loops:\n{}",
        highlights.join("\n"),
        meetings.join("\n"),
        open_loops.join("\n")
    );
    match edge.chat_json(system_prompt, &user_prompt).await {
        Ok(val) => {
            let summary = val
                .get("summary")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            let hl: Vec<String> = val
                .get("highlights")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string)
                        .collect()
                })
                .unwrap_or_default();
            Some(EdgeBriefRefinement {
                summary,
                highlights: hl,
            })
        }
        Err(err) => {
            warn!(error = %err, "local edge brief refinement failed; using deterministic brief");
            None
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn render_brief_markdown(
    period_kind: &str,
    period_key: &str,
    summary: &str,
    highlights: &[String],
    focus_areas: &[String],
    meetings: &[String],
    decisions: &[String],
    blockers: &[String],
    open_loops: &[String],
) -> String {
    let mut md = format!("# Lavania {period_kind} Brief ({period_key})\n\n{summary}\n");

    append_md_section(&mut md, "Highlights", highlights, "No highlights yet.");
    append_md_section(
        &mut md,
        "Focus Areas",
        focus_areas,
        "No focus areas recorded.",
    );
    if !meetings.is_empty() {
        append_md_section(&mut md, "Meetings", meetings, "");
    }
    if !decisions.is_empty() {
        append_md_section(&mut md, "Decisions", decisions, "");
    }
    if !blockers.is_empty() {
        append_md_section(&mut md, "Blockers", blockers, "");
    }
    if !open_loops.is_empty() {
        append_md_section(&mut md, "Open Loops", open_loops, "");
    }
    md
}

fn append_md_section(md: &mut String, heading: &str, items: &[String], empty_msg: &str) {
    md.push_str(&format!("\n## {heading}\n"));
    if items.is_empty() {
        if !empty_msg.is_empty() {
            md.push_str(&format!("- {empty_msg}\n"));
        }
    } else {
        for item in items {
            md.push_str(&format!("- {item}\n"));
        }
    }
}

fn clip_str(s: &str, max_chars: usize) -> String {
    let trimmed = s.trim();
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_string();
    }
    let head: String = trimmed.chars().take(max_chars.saturating_sub(1)).collect();
    format!("{head}…")
}

fn parse_iso_epoch(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.timestamp());
    }
    for fmt in [
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
    ] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(trimmed, fmt) {
            return Some(Utc.from_utc_datetime(&naive).timestamp());
        }
    }
    if let Ok(date) = NaiveDate::parse_from_str(trimmed, "%Y-%m-%d") {
        if let Some(naive) = date.and_hms_opt(0, 0, 0) {
            return Some(Utc.from_utc_datetime(&naive).timestamp());
        }
    }
    trimmed.parse::<i64>().ok()
}
