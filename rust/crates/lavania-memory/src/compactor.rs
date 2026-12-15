//! Stage 2 — Single-Pass Structured Compactor (`Events/Audio -> Memory + Graph Delta`).
//!
//! Replaces 14 legacy Python micro-stages with one clean, atomic compaction pass supporting:
//! - **Sovereign Local Mode** (default, zero network): local LFM [`EdgeInferenceBackend`]
//!   with automatic fallback to a deterministic local heuristic compactor.
//! - **Hybrid Cloud Mode** (opt-in): compile-time zero-leak boundary (`RawText` ->
//!   [`PrivacyFirewall::prepare_outbound`] -> [`ScrubbedPayload`] -> [`CloudChatTransport::send_chat`]
//!   -> [`PrivacyFirewall::rehydrate`]).
//! - **Temporal Reconciliation & Atomic SQLite Commit**: deduplicates identical claims,
//!   closes superseded records (`valid_until = now`), emits vertical `supersedes` edges, and
//!   commits `memories`, `graph_nodes`, `graph_edges`, and `memory_compaction_state` in a
//!   single SQLite transaction.
//! - **Local SQLite FTS5 Indexing & Optional Staging**: upserts compiled memories into
//!   `lavania_memories` with indexed SQLite metadata (`domain`, `source_type = "memory"`,
//!   `ts_epoch`), optionally staging through a snapshot namespace (`lavania_memories_stage`).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, NaiveDateTime, TimeZone, Utc};
use lavania_edge::{CloudClient, CloudResponse, EdgeError, EdgeInferenceBackend};
use lavania_privacy::{scrub_l0, LocalPiiExtractor, PrivacyFirewall, RawText, ScrubbedPayload};
use lavania_store::{
    AudioTranscriptRecord, LavaniaDoc, LocalSearchIndex, MemoryRecord, SearchRequest, SqliteStore,
    NAMESPACE_MEMORIES,
};
use parking_lot::Mutex;
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tracing::{debug, warn};
use ulid::Ulid;

use crate::MemoryError;

/// Default maximum uncompacted source rows processed per single compaction pass.
pub const DEFAULT_COMPACTION_BATCH_SIZE: usize = 50;
/// Default time-grouping window (30 minutes) for deterministic local compaction.
pub const DEFAULT_COMPACTION_WINDOW_SECS: i64 = 1800;
/// Default SQLite FTS5 staging namespace name.
pub const DEFAULT_SEARCH_STAGING_NAMESPACE: &str = "lavania_memories_stage";
/// Default cloud model identifier when `CompactionMode::HybridCloud` is enabled.
pub const DEFAULT_HYBRID_CLOUD_MODEL: &str = "gpt-4o-mini";

const COMPACTION_SYSTEM_PROMPT: &str = r#"You are Lavania's single-pass personal memory compactor.
Given a chronological batch of local desktop events and audio transcripts, return ONLY a valid JSON object matching:
{
  "memories": [
    {
      "topic_key": "optional-stable-topic-slug",
      "domain": "work|personal|calendar|audio|other",
      "title": "Concise English claim title",
      "content": "Concise factual summary grounded in the batch",
      "confidence": 0.85,
      "evidence_ids": ["screen:ev_1"]
    }
  ],
  "graph_nodes": [
    {
      "id": "optional_stable_id",
      "layer": "point|face|volume|root",
      "domain": "work",
      "title": "Node label",
      "content": "Node summary",
      "confidence": 0.8,
      "evidence_ids": ["screen:ev_1"]
    }
  ],
  "graph_edges": [
    {
      "src_node_id": "source node id or title",
      "dst_node_id": "destination node id or title",
      "relation": "engaged_with|belongs_to|co_occurs|discussed_in|supersedes",
      "confidence": 0.75,
      "evidence_ids": ["screen:ev_1"]
    }
  ]
}
Use 100% English. Do not include markdown fences or commentary."#;

const COMPACTOR_AUX_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS memory_compaction_state (
    source_kind TEXT NOT NULL,
    source_id TEXT NOT NULL,
    compacted_at TEXT NOT NULL,
    PRIMARY KEY (source_kind, source_id)
);
CREATE INDEX IF NOT EXISTS idx_memory_compaction_state_kind
    ON memory_compaction_state(source_kind, compacted_at DESC);

CREATE TABLE IF NOT EXISTS memory_topics (
    memory_id TEXT PRIMARY KEY,
    topic_key TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_memory_topics_key ON memory_topics(topic_key);
"#;

const IN_MEMORY_CORE_DDL: &str = r#"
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
"#;

/// Execution mode for Stage 2 structured memory compaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompactionMode {
    /// Default zero-network mode: local LFM inference if available, with automatic
    /// fallback to deterministic local heuristic compaction.
    #[default]
    SovereignLocal,
    /// Opt-in firewalled cloud mode enforcing `RawText -> PrivacyFirewall -> ScrubbedPayload
    /// -> CloudChatTransport -> PseudonymVault::rehydrate()` at compile time.
    HybridCloud,
}

/// Configuration for [`MemoryCompactor`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompactionConfig {
    /// Execution mode (`SovereignLocal` by default).
    pub mode: CompactionMode,
    /// Maximum uncompacted rows (events + audio transcripts) per pass (default 50).
    pub batch_size: usize,
    /// Grouping window in seconds for deterministic local compaction (default 1800).
    pub window_secs: i64,
    /// Model identifier passed to cloud transport in `HybridCloud` mode.
    pub cloud_model: String,
    /// When `true`, upserts into a SQLite FTS5 staging namespace and verifies
    /// searchability before promoting into `search_namespace`.
    pub use_cow_staging: bool,
    /// Target SQLite FTS5 namespace for compiled memories (default `lavania_memories`).
    pub search_namespace: String,
    /// Staging SQLite FTS5 namespace used when `use_cow_staging` is `true`.
    pub search_staging_namespace: String,
}

impl Default for CompactionConfig {
    fn default() -> Self {
        Self {
            mode: CompactionMode::SovereignLocal,
            batch_size: DEFAULT_COMPACTION_BATCH_SIZE,
            window_secs: DEFAULT_COMPACTION_WINDOW_SECS,
            cloud_model: DEFAULT_HYBRID_CLOUD_MODEL.to_string(),
            use_cow_staging: false,
            search_namespace: NAMESPACE_MEMORIES.to_string(),
            search_staging_namespace: DEFAULT_SEARCH_STAGING_NAMESPACE.to_string(),
        }
    }
}

/// Compile-time zero-leak cloud chat transport trait.
///
/// Outbound methods accept ONLY `&ScrubbedPayload`; passing raw `String`, `&str`,
/// or `RawText` is rejected by the Rust compiler.
#[async_trait]
pub trait CloudChatTransport: Send + Sync {
    /// Send a verified [`ScrubbedPayload`] to `model` and return the structured response.
    async fn send_chat(
        &self,
        payload: &ScrubbedPayload,
        model: &str,
    ) -> Result<CloudResponse, EdgeError>;
}

#[async_trait]
impl CloudChatTransport for CloudClient {
    async fn send_chat(
        &self,
        payload: &ScrubbedPayload,
        model: &str,
    ) -> Result<CloudResponse, EdgeError> {
        CloudClient::send_chat(self, payload, model).await
    }
}

/// A single compiled memory item inside a [`CompactionDelta`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CompactionMemoryItem {
    /// Optional stable topic slug for temporal reconciliation & superseding.
    #[serde(default)]
    pub topic_key: Option<String>,
    /// Optional human Markdown path (defaults to `memory/<domain>.md`).
    #[serde(default)]
    pub path: Option<String>,
    /// Domain (`work`, `personal`, `calendar`, `audio`, etc.).
    #[serde(default = "default_domain")]
    pub domain: String,
    /// Concise English headline / claim title.
    pub title: String,
    /// Grounded factual claim / summary content.
    pub content: String,
    /// Confidence score clamped to `[0.0, 1.0]`.
    #[serde(default = "default_confidence")]
    pub confidence: f64,
    /// Verifiable evidence IDs supporting this memory (`screen:<id>`, `audio:<id>`, etc.).
    #[serde(default)]
    pub evidence_ids: Vec<String>,
    /// Optional effective start timestamp (RFC 3339).
    #[serde(default)]
    pub valid_from: Option<String>,
}

/// A single Constellation graph node inside a [`CompactionDelta`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CompactionGraphNode {
    /// Optional node identifier (generated deterministically if omitted).
    #[serde(default)]
    pub id: Option<String>,
    /// Constellation layer (`point`, `line`, `face`, `volume`, `root`).
    #[serde(default = "default_node_layer")]
    pub layer: String,
    /// Domain (`work`, `personal`, `calendar`, `audio`, etc.).
    #[serde(default = "default_domain")]
    pub domain: String,
    /// Concise node label.
    pub title: String,
    /// Detailed node claim / description.
    pub content: String,
    /// Confidence score clamped to `[0.0, 1.0]`.
    #[serde(default = "default_confidence")]
    pub confidence: f64,
    /// Supporting verifiable evidence IDs.
    #[serde(default)]
    pub evidence_ids: Vec<String>,
    /// Optional effective start timestamp (RFC 3339).
    #[serde(default)]
    pub valid_from: Option<String>,
}

/// A single semantic or evolution graph edge inside a [`CompactionDelta`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CompactionGraphEdge {
    /// Optional edge identifier (generated deterministically if omitted).
    #[serde(default)]
    pub id: Option<String>,
    /// Source node ID (or node title resolved within the delta/store).
    pub src_node_id: String,
    /// Destination node ID (or node title resolved within the delta/store).
    pub dst_node_id: String,
    /// Semantic relation predicate (e.g. `engaged_with`, `belongs_to`, `co_occurs`, `supersedes`).
    pub relation: String,
    /// Confidence score clamped to `[0.0, 1.0]`.
    #[serde(default = "default_confidence")]
    pub confidence: f64,
    /// Supporting verifiable evidence IDs.
    #[serde(default)]
    pub evidence_ids: Vec<String>,
    /// Optional effective start timestamp (RFC 3339).
    #[serde(default)]
    pub valid_from: Option<String>,
}

/// Structured output produced by a single compaction pass before temporal reconciliation.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CompactionDelta {
    #[serde(default)]
    pub memories: Vec<CompactionMemoryItem>,
    #[serde(default)]
    pub graph_nodes: Vec<CompactionGraphNode>,
    #[serde(default)]
    pub graph_edges: Vec<CompactionGraphEdge>,
}

/// Execution summary returned by [`MemoryCompactor::run_once`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactionReport {
    pub mode: CompactionMode,
    /// Actual execution path used: `"lfm_local"`, `"deterministic_local"`, `"hybrid_cloud"`, or `"noop"`.
    pub execution_path: String,
    pub events_processed: usize,
    pub audio_processed: usize,
    pub memories_inserted: usize,
    pub memories_deduplicated: usize,
    pub memories_superseded: usize,
    pub graph_nodes_upserted: usize,
    pub graph_edges_upserted: usize,
    pub indexed_documents_upserted: usize,
    pub used_cow_staging: bool,
    pub compacted_at: String,
}

#[derive(Debug, Clone)]
struct SourceBatchItem {
    source_kind: &'static str, // "event" or "audio"
    source_id: String,
    evidence_id: String,
    ts: String,
    ts_epoch: i64,
    source_type: String,
    domain: String,
    app_name: Option<String>,
    window_title: Option<String>,
    url_domain: Option<String>,
    speaker: Option<String>,
    text: String,
}

#[derive(Debug, Clone)]
struct ExistingMemoryRow {
    id: String,
    domain: String,
    title: String,
    content: String,
    confidence: f64,
    topic_key: Option<String>,
}

#[derive(Debug, Clone)]
struct CommittedMemory {
    record: MemoryRecord,
    evidence_ids: Vec<String>,
}

struct AtomicCommitOutcome {
    committed_memories: Vec<CommittedMemory>,
    superseded_memory_ids: Vec<String>,
    memories_inserted: usize,
    memories_deduplicated: usize,
    memories_superseded: usize,
    graph_nodes_upserted: usize,
    graph_edges_upserted: usize,
}

/// Single-pass structured memory compactor (Stage 2).
pub struct MemoryCompactor {
    sqlite: Arc<SqliteStore>,
    search_index: Option<Arc<LocalSearchIndex>>,
    edge: Option<Arc<dyn EdgeInferenceBackend>>,
    cloud: Option<Arc<dyn CloudChatTransport>>,
    firewall: Option<Arc<PrivacyFirewall>>,
    pii_extractor: Option<Arc<dyn LocalPiiExtractor>>,
    config: CompactionConfig,
    conn: Arc<Mutex<Connection>>,
    is_file_backed: bool,
}

impl std::fmt::Debug for MemoryCompactor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryCompactor")
            .field("mode", &self.config.mode)
            .field("batch_size", &self.config.batch_size)
            .field("use_cow_staging", &self.config.use_cow_staging)
            .field("has_search_index", &self.search_index.is_some())
            .field("has_edge", &self.edge.is_some())
            .field("has_cloud", &self.cloud.is_some())
            .field("is_file_backed", &self.is_file_backed)
            .finish()
    }
}

impl MemoryCompactor {
    /// Creates a new [`MemoryCompactor`] sharing the SQLite database file of `sqlite`
    /// (with WAL mode and `foreign_keys = ON`), or an auxiliary in-memory store when
    /// `sqlite` is in-memory.
    pub fn new(
        sqlite: Arc<SqliteStore>,
        search_index: Option<Arc<LocalSearchIndex>>,
        config: CompactionConfig,
    ) -> Result<Self, MemoryError> {
        let (conn, is_file_backed) = match sqlite.path() {
            Some(path) => (open_file_connection(path)?, true),
            None => (open_in_memory_connection()?, false),
        };
        conn.execute_batch(COMPACTOR_AUX_DDL)?;

        Ok(Self {
            sqlite,
            search_index,
            edge: None,
            cloud: None,
            firewall: None,
            pii_extractor: None,
            config,
            conn: Arc::new(Mutex::new(conn)),
            is_file_backed,
        })
    }

    /// Attaches a local LFM [`EdgeInferenceBackend`] for Sovereign Local structured compaction.
    pub fn with_edge_backend(mut self, edge: Arc<dyn EdgeInferenceBackend>) -> Self {
        self.edge = Some(edge);
        self
    }

    /// Optionally attaches a local LFM [`EdgeInferenceBackend`].
    pub fn with_optional_edge_backend(
        mut self,
        edge: Option<Arc<dyn EdgeInferenceBackend>>,
    ) -> Self {
        self.edge = edge;
        self
    }

    /// Attaches a firewalled cloud transport, [`PrivacyFirewall`], and optional L1
    /// [`LocalPiiExtractor`] for `CompactionMode::HybridCloud`.
    pub fn with_cloud_transport(
        mut self,
        cloud: Arc<dyn CloudChatTransport>,
        firewall: Arc<PrivacyFirewall>,
        pii_extractor: Option<Arc<dyn LocalPiiExtractor>>,
    ) -> Self {
        self.cloud = Some(cloud);
        self.firewall = Some(firewall);
        self.pii_extractor = pii_extractor;
        self
    }

    /// Convenience helper wrapping [`lavania_edge::CloudClient`] as [`CloudChatTransport`].
    pub fn with_cloud_client(
        self,
        client: Arc<CloudClient>,
        firewall: Arc<PrivacyFirewall>,
        pii_extractor: Option<Arc<dyn LocalPiiExtractor>>,
    ) -> Self {
        let transport: Arc<dyn CloudChatTransport> = client;
        self.with_cloud_transport(transport, firewall, pii_extractor)
    }

    /// Returns the active [`CompactionConfig`].
    pub fn config(&self) -> &CompactionConfig {
        &self.config
    }

    /// Runs a single bounded compaction pass over uncompacted `events` and `audio_transcripts`.
    pub async fn run_once(&self) -> Result<CompactionReport, MemoryError> {
        let now_rfc3339 = Utc::now().to_rfc3339();
        let batch_limit = self.config.batch_size.max(1);
        let batch = self.load_uncompacted_batch(batch_limit)?;

        if batch.is_empty() {
            return Ok(CompactionReport {
                mode: self.config.mode,
                execution_path: "noop".to_string(),
                compacted_at: now_rfc3339,
                ..Default::default()
            });
        }

        let events_processed = batch.iter().filter(|b| b.source_kind == "event").count();
        let audio_processed = batch.iter().filter(|b| b.source_kind == "audio").count();

        let (delta, execution_path) = match self.config.mode {
            CompactionMode::SovereignLocal => self.extract_sovereign_local(&batch).await,
            CompactionMode::HybridCloud => {
                let delta = self.extract_hybrid_cloud(&batch).await?;
                (delta, "hybrid_cloud".to_string())
            }
        };

        let commit = self.commit_delta_atomically(&batch, delta, &now_rfc3339)?;

        // Mirror committed memories into the caller's in-memory `SqliteStore` when not file-backed.
        if !self.is_file_backed {
            for committed in &commit.committed_memories {
                self.sqlite.upsert_memory(&committed.record)?;
            }
            // Also reflect `valid_until` closures on superseded rows in the in-memory SqliteStore.
            if !commit.superseded_memory_ids.is_empty() {
                let existing = self.sqlite.list_memories(None, 10_000)?;
                let superseded_set: BTreeSet<&str> = commit
                    .superseded_memory_ids
                    .iter()
                    .map(String::as_str)
                    .collect();
                for mut mem in existing {
                    if superseded_set.contains(mem.id.as_str()) && mem.valid_until.is_none() {
                        mem.valid_until = Some(now_rfc3339.clone());
                        mem.updated_at = now_rfc3339.clone();
                        self.sqlite.upsert_memory(&mem)?;
                    }
                }
            }
        }

        let (indexed_documents_upserted, used_cow_staging) = self
            .index_memories_in_search(&commit.committed_memories, &commit.superseded_memory_ids)
            .await?;

        Ok(CompactionReport {
            mode: self.config.mode,
            execution_path,
            events_processed,
            audio_processed,
            memories_inserted: commit.memories_inserted,
            memories_deduplicated: commit.memories_deduplicated,
            memories_superseded: commit.memories_superseded,
            graph_nodes_upserted: commit.graph_nodes_upserted,
            graph_edges_upserted: commit.graph_edges_upserted,
            indexed_documents_upserted,
            used_cow_staging,
            compacted_at: now_rfc3339,
        })
    }

    /// Runs compaction passes repeatedly until no uncompacted rows remain or `max_batches` is reached.
    pub async fn run_until_caught_up(
        &self,
        max_batches: usize,
    ) -> Result<Vec<CompactionReport>, MemoryError> {
        let mut reports = Vec::new();
        for _ in 0..max_batches.max(1) {
            let report = self.run_once().await?;
            let processed = report.events_processed + report.audio_processed;
            reports.push(report);
            if processed == 0 {
                break;
            }
        }
        Ok(reports)
    }

    fn load_uncompacted_batch(&self, limit: usize) -> Result<Vec<SourceBatchItem>, MemoryError> {
        if self.is_file_backed {
            let conn = self.conn.lock();
            let mut items = Vec::with_capacity(limit);

            {
                let mut stmt = conn.prepare(
                    r#"
                    SELECT e.id, e.ts, e.ts_epoch, e.source_type, e.domain,
                           e.app_name, e.window_title, e.url_domain, e.speaker, e.text_scrubbed
                    FROM events e
                    LEFT JOIN memory_compaction_state c
                      ON c.source_kind = 'event' AND c.source_id = e.id
                    WHERE c.source_id IS NULL
                    ORDER BY e.ts_epoch ASC, e.id ASC
                    LIMIT ?1
                    "#,
                )?;
                let rows = stmt.query_map(params![limit as i64], |row| {
                    let id: String = row.get(0)?;
                    let source_type: String = row.get(3)?;
                    Ok(SourceBatchItem {
                        source_kind: "event",
                        evidence_id: format!("{source_type}:{id}"),
                        source_id: id,
                        ts: row.get(1)?,
                        ts_epoch: row.get(2)?,
                        source_type,
                        domain: row.get(4)?,
                        app_name: row.get(5)?,
                        window_title: row.get(6)?,
                        url_domain: row.get(7)?,
                        speaker: row.get(8)?,
                        text: row.get(9)?,
                    })
                })?;
                for row in rows {
                    items.push(row?);
                }
            }

            let remaining = limit.saturating_sub(items.len());
            if remaining > 0 {
                let mut stmt = conn.prepare(
                    r#"
                    SELECT a.id, a.started_at, a.ts_epoch, a.source_kind,
                           a.title, a.speaker, a.transcript_text
                    FROM audio_transcripts a
                    LEFT JOIN memory_compaction_state c
                      ON c.source_kind = 'audio' AND c.source_id = a.id
                    WHERE c.source_id IS NULL
                    ORDER BY a.ts_epoch ASC, a.id ASC
                    LIMIT ?1
                    "#,
                )?;
                let rows = stmt.query_map(params![remaining as i64], |row| {
                    let id: String = row.get(0)?;
                    let title: String = row.get(4)?;
                    let speaker: String = row.get(5)?;
                    Ok(SourceBatchItem {
                        source_kind: "audio",
                        evidence_id: format!("audio:{id}"),
                        source_id: id,
                        ts: row.get(1)?,
                        ts_epoch: row.get(2)?,
                        source_type: "audio".to_string(),
                        domain: "audio".to_string(),
                        app_name: Some("Audio".to_string()),
                        window_title: if title.trim().is_empty() {
                            None
                        } else {
                            Some(title)
                        },
                        url_domain: None,
                        speaker: if speaker.trim().is_empty() {
                            None
                        } else {
                            Some(speaker)
                        },
                        text: row.get(6)?,
                    })
                })?;
                for row in rows {
                    items.push(row?);
                }
            }

            items.sort_by(|a, b| {
                a.ts_epoch
                    .cmp(&b.ts_epoch)
                    .then_with(|| a.source_id.cmp(&b.source_id))
            });
            items.truncate(limit);
            return Ok(items);
        }

        // In-memory SqliteStore fallback: read via public SqliteStore methods and filter against
        // our local compaction state ledger.
        let compacted = {
            let conn = self.conn.lock();
            let mut stmt =
                conn.prepare("SELECT source_kind, source_id FROM memory_compaction_state")?;
            let pairs = stmt
                .query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })?
                .collect::<Result<BTreeSet<_>, _>>()?;
            pairs
        };

        let mut items = Vec::new();
        for ev in self.sqlite.list_timeline(None, 10_000, None, None)? {
            if compacted.contains(&("event".to_string(), ev.id.clone())) {
                continue;
            }
            let text = if !ev.excerpt.trim().is_empty() {
                ev.excerpt
            } else {
                ev.summary
            };
            items.push(SourceBatchItem {
                source_kind: "event",
                source_id: ev.id,
                evidence_id: ev.evidence_id,
                ts: ev.timestamp,
                ts_epoch: ev.ts_epoch,
                source_type: ev.source_type,
                domain: ev.domain,
                app_name: ev.app_name,
                window_title: ev.window_title,
                url_domain: ev.url_domain,
                speaker: ev.speaker,
                text,
            });
        }

        for audio in self.sqlite.list_audio_transcripts(None, 10_000)? {
            if compacted.contains(&("audio".to_string(), audio.id.clone())) {
                continue;
            }
            items.push(audio_to_batch_item(audio));
        }

        items.sort_by(|a, b| {
            a.ts_epoch
                .cmp(&b.ts_epoch)
                .then_with(|| a.source_id.cmp(&b.source_id))
        });
        items.truncate(limit);
        Ok(items)
    }

    async fn extract_sovereign_local(
        &self,
        batch: &[SourceBatchItem],
    ) -> (CompactionDelta, String) {
        if let Some(ref edge) = self.edge {
            let prompt = format_batch_prompt(batch, true);
            match edge.chat_json(COMPACTION_SYSTEM_PROMPT, &prompt).await {
                Ok(value) => match parse_structured_delta_value(&value) {
                    Ok(delta) => {
                        debug!(
                            memories = delta.memories.len(),
                            nodes = delta.graph_nodes.len(),
                            edges = delta.graph_edges.len(),
                            "sovereign local compaction succeeded via edge backend"
                        );
                        return (delta, "lfm_local".to_string());
                    }
                    Err(err) => {
                        warn!(
                            error = %err,
                            "edge backend returned invalid CompactionDelta JSON; falling back to deterministic local compactor"
                        );
                    }
                },
                Err(err) => {
                    warn!(
                        error = %err,
                        "edge backend unavailable during compaction; falling back to deterministic local compactor"
                    );
                }
            }
        }

        let delta = compact_deterministically(batch, self.config.window_secs);
        (delta, "deterministic_local".to_string())
    }

    async fn extract_hybrid_cloud(
        &self,
        batch: &[SourceBatchItem],
    ) -> Result<CompactionDelta, MemoryError> {
        let cloud = self.cloud.as_ref().ok_or_else(|| {
            MemoryError::InvalidInput(
                "HybridCloud compaction requires a CloudChatTransport (fail-closed)".to_string(),
            )
        })?;
        let firewall = self.firewall.as_ref().ok_or_else(|| {
            MemoryError::InvalidInput(
                "HybridCloud compaction requires a PrivacyFirewall (fail-closed)".to_string(),
            )
        })?;

        let raw_prompt = RawText::new(format_batch_prompt(batch, false));
        let scrubbed: ScrubbedPayload =
            firewall.prepare_outbound(&raw_prompt, self.pii_extractor.as_deref())?;

        debug!(
            model = %self.config.cloud_model,
            redaction_count = scrubbed.redaction_count(),
            "sending firewalled ScrubbedPayload to cloud compaction transport"
        );

        let response = cloud.send_chat(&scrubbed, &self.config.cloud_model).await?;

        let rehydrated = firewall.rehydrate(&response.content)?;
        let cleaned = strip_markdown_json_fence(&rehydrated);
        let parsed: Value = serde_json::from_str(cleaned)?;
        parse_structured_delta_value(&parsed)
    }

    fn commit_delta_atomically(
        &self,
        batch: &[SourceBatchItem],
        delta: CompactionDelta,
        now_iso: &str,
    ) -> Result<AtomicCommitOutcome, MemoryError> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let mut existing_memories = load_active_memories_in_tx(&tx)?;
        let mut committed_memories: Vec<CommittedMemory> = Vec::new();
        let mut superseded_memory_ids: Vec<String> = Vec::new();
        let mut memories_inserted = 0usize;
        let mut memories_deduplicated = 0usize;
        let mut memories_superseded = 0usize;

        // Track memory point nodes created/superseded so vertical `supersedes` edges stay coherent.
        let mut pending_nodes: Vec<CompactionGraphNode> = Vec::new();
        let mut pending_edges: Vec<CompactionGraphEdge> = Vec::new();
        let explicit_point_titles: BTreeSet<(String, String)> = delta
            .graph_nodes
            .iter()
            .filter(|n| normalize_layer(&n.layer) == "point")
            .map(|n| (sanitize_domain(&n.domain), normalize_key(&n.title)))
            .collect();

        for item in delta.memories {
            let domain = sanitize_domain(&item.domain);
            let title = scrub_l0(item.title.trim()).scrubbed_text;
            let content = scrub_l0(item.content.trim()).scrubbed_text;
            if title.is_empty() && content.is_empty() {
                continue;
            }
            let final_title = if title.is_empty() {
                clip_text(&content, 80)
            } else {
                title
            };
            let final_content = if content.is_empty() {
                final_title.clone()
            } else {
                content
            };

            let confidence = clamp_confidence(item.confidence);
            let valid_from = item
                .valid_from
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .unwrap_or_else(|| now_iso.to_string());
            let path = item
                .path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .unwrap_or_else(|| format!("memory/{domain}.md"));
            let topic_key = item
                .topic_key
                .as_deref()
                .map(normalize_key)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| normalize_key(&final_title));

            let norm_title = normalize_key(&final_title);
            let norm_content = normalize_key(&final_content);

            let matched_idx = existing_memories.iter().position(|existing| {
                existing.domain == domain
                    && (normalize_key(&existing.title) == norm_title
                        || existing
                            .topic_key
                            .as_deref()
                            .is_some_and(|k| !k.is_empty() && k == topic_key))
            });

            let mut superseded_prev: Option<(String, String)> = None;
            if let Some(idx) = matched_idx {
                let existing = &existing_memories[idx];
                if normalize_key(&existing.title) == norm_title
                    && normalize_key(&existing.content) == norm_content
                {
                    // Exact duplicate claim: deduplicate without inserting a new row.
                    memories_deduplicated += 1;
                    if confidence > existing.confidence {
                        tx.execute(
                            "UPDATE memories SET confidence = ?1, updated_at = ?2 WHERE id = ?3",
                            params![confidence, now_iso, existing.id],
                        )?;
                        existing_memories[idx].confidence = confidence;
                    }
                    continue;
                }

                // Newer claim supersedes the older active claim on the same entity/topic.
                let old_id = existing.id.clone();
                let old_title = existing.title.clone();
                tx.execute(
                    "UPDATE memories SET valid_until = ?1, updated_at = ?1 WHERE id = ?2",
                    params![now_iso, old_id],
                )?;
                superseded_prev = Some((old_id.clone(), old_title));
                superseded_memory_ids.push(old_id);
                memories_superseded += 1;
                existing_memories.remove(idx);
            }

            let memory_id = format!("mem_{}", Ulid::generate());
            let record = MemoryRecord {
                id: memory_id.clone(),
                path,
                domain: domain.clone(),
                title: final_title.clone(),
                content: final_content.clone(),
                confidence,
                valid_from: valid_from.clone(),
                valid_until: None,
                updated_at: now_iso.to_string(),
            };

            tx.execute(
                r#"
                INSERT INTO memories (
                    id, path, domain, title, content, confidence, valid_from, valid_until, updated_at
                )
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, ?8)
                "#,
                params![
                    record.id,
                    record.path,
                    record.domain,
                    record.title,
                    record.content,
                    record.confidence,
                    record.valid_from,
                    record.updated_at,
                ],
            )?;
            tx.execute(
                r#"
                INSERT INTO memory_topics (memory_id, topic_key)
                VALUES (?1, ?2)
                ON CONFLICT(memory_id) DO UPDATE SET topic_key = excluded.topic_key
                "#,
                params![record.id, topic_key],
            )?;

            existing_memories.push(ExistingMemoryRow {
                id: record.id.clone(),
                domain: record.domain.clone(),
                title: record.title.clone(),
                content: record.content.clone(),
                confidence: record.confidence,
                topic_key: Some(topic_key),
            });

            memories_inserted += 1;

            // Ensure every committed memory has a coherent point node (avoiding duplicates when
            // the delta already supplied an explicit point node for the same title).
            let new_point_id = format!("pt_{memory_id}");
            let has_explicit_point = explicit_point_titles.contains(&(domain.clone(), norm_title));
            if !has_explicit_point || superseded_prev.is_some() {
                pending_nodes.push(CompactionGraphNode {
                    id: Some(new_point_id.clone()),
                    layer: "point".to_string(),
                    domain: domain.clone(),
                    title: final_title,
                    content: final_content,
                    confidence,
                    evidence_ids: item.evidence_ids.clone(),
                    valid_from: Some(valid_from.clone()),
                });
            }

            if let Some((old_mem_id, old_title)) = superseded_prev {
                let candidate_old_id = format!("pt_{old_mem_id}");
                let old_point_id = if node_exists_in_tx(&tx, &candidate_old_id)? {
                    Some(candidate_old_id)
                } else {
                    find_active_node_by_title_in_tx(&tx, "point", &domain, &old_title)?
                        .map(|(id, _)| id)
                };
                if let Some(old_pt_id) = old_point_id {
                    tx.execute(
                        "UPDATE graph_nodes SET valid_until = ?1, updated_at = ?1 WHERE id = ?2",
                        params![now_iso, old_pt_id],
                    )?;
                    pending_edges.push(CompactionGraphEdge {
                        id: Some(format!("edge_sup_{new_point_id}_{old_pt_id}")),
                        src_node_id: new_point_id,
                        dst_node_id: old_pt_id,
                        relation: "supersedes".to_string(),
                        confidence: 0.95,
                        evidence_ids: item.evidence_ids.clone(),
                        valid_from: Some(valid_from),
                    });
                }
            }

            committed_memories.push(CommittedMemory {
                record,
                evidence_ids: item.evidence_ids,
            });
        }

        // Upsert all graph nodes (explicit delta nodes + synthesized memory point nodes).
        let mut node_id_lookup: HashMap<String, String> = HashMap::new();
        let mut existing_node_ids: BTreeSet<String> = load_existing_node_ids_in_tx(&tx)?;
        let mut graph_nodes_upserted = 0usize;

        for node in delta.graph_nodes.into_iter().chain(pending_nodes) {
            let layer = normalize_layer(&node.layer);
            let domain = sanitize_domain(&node.domain);
            let title = scrub_l0(node.title.trim()).scrubbed_text;
            let content = scrub_l0(node.content.trim()).scrubbed_text;
            if title.is_empty() && content.is_empty() {
                continue;
            }
            let final_title = if title.is_empty() {
                clip_text(&content, 80)
            } else {
                title
            };
            let final_content = if content.is_empty() {
                final_title.clone()
            } else {
                content
            };

            let node_id = node
                .id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .unwrap_or_else(|| deterministic_node_id(layer, &domain, &final_title));
            let confidence = clamp_confidence(node.confidence);
            let valid_from = node
                .valid_from
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .unwrap_or_else(|| now_iso.to_string());
            let evidence_json = serde_json::to_string(&node.evidence_ids)?;

            // Check if an active node with the same (layer, domain, title) has different content.
            if let Some((prev_id, prev_content)) =
                find_active_node_by_title_in_tx(&tx, layer, &domain, &final_title)?
            {
                if prev_id != node_id
                    && normalize_key(&prev_content) != normalize_key(&final_content)
                {
                    tx.execute(
                        "UPDATE graph_nodes SET valid_until = ?1, updated_at = ?1 WHERE id = ?2",
                        params![now_iso, prev_id],
                    )?;
                    pending_edges.push(CompactionGraphEdge {
                        id: Some(format!("edge_sup_{node_id}_{prev_id}")),
                        src_node_id: node_id.clone(),
                        dst_node_id: prev_id,
                        relation: "supersedes".to_string(),
                        confidence: 0.9,
                        evidence_ids: node.evidence_ids.clone(),
                        valid_from: Some(valid_from.clone()),
                    });
                }
            }

            tx.execute(
                r#"
                INSERT INTO graph_nodes (
                    id, layer, domain, title, content, confidence, valid_from, valid_until,
                    evidence_ids_json, created_at, updated_at
                )
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, ?8, ?9, ?9)
                ON CONFLICT(id) DO UPDATE SET
                    layer = excluded.layer,
                    domain = excluded.domain,
                    title = excluded.title,
                    content = excluded.content,
                    confidence = excluded.confidence,
                    evidence_ids_json = excluded.evidence_ids_json,
                    updated_at = excluded.updated_at
                "#,
                params![
                    node_id,
                    layer,
                    domain,
                    final_title,
                    final_content,
                    confidence,
                    valid_from,
                    evidence_json,
                    now_iso,
                ],
            )?;

            node_id_lookup.insert(node_id.clone(), node_id.clone());
            node_id_lookup.insert(normalize_key(&final_title), node_id.clone());
            existing_node_ids.insert(node_id);
            graph_nodes_upserted += 1;
        }

        // Map all existing node IDs (including recently superseded historical nodes) and active titles.
        for id in &existing_node_ids {
            node_id_lookup
                .entry(id.clone())
                .or_insert_with(|| id.clone());
        }
        for (id, title) in load_existing_node_titles_in_tx(&tx)? {
            node_id_lookup
                .entry(normalize_key(&title))
                .or_insert_with(|| id.clone());
            node_id_lookup.entry(id.clone()).or_insert(id);
        }

        // Upsert all graph edges whose endpoints exist in `graph_nodes`.
        let mut graph_edges_upserted = 0usize;
        for edge in delta.graph_edges.into_iter().chain(pending_edges) {
            let src_resolved = resolve_node_ref(&edge.src_node_id, &node_id_lookup);
            let dst_resolved = resolve_node_ref(&edge.dst_node_id, &node_id_lookup);
            let (Some(src_id), Some(dst_id)) = (src_resolved, dst_resolved) else {
                debug!(
                    src = %edge.src_node_id,
                    dst = %edge.dst_node_id,
                    relation = %edge.relation,
                    "skipping graph edge referencing unknown node"
                );
                continue;
            };
            if src_id == dst_id
                || !existing_node_ids.contains(&src_id)
                || !existing_node_ids.contains(&dst_id)
            {
                continue;
            }
            let relation = normalize_relation(&edge.relation);
            let edge_id = edge
                .id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .unwrap_or_else(|| deterministic_edge_id(&src_id, &dst_id, &relation));
            let confidence = clamp_confidence(edge.confidence);
            let valid_from = edge
                .valid_from
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .unwrap_or_else(|| now_iso.to_string());
            let evidence_json = serde_json::to_string(&edge.evidence_ids)?;

            tx.execute(
                r#"
                INSERT INTO graph_edges (
                    id, src_node_id, dst_node_id, relation, confidence, valid_from, valid_until,
                    evidence_ids_json, created_at
                )
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, ?7, ?8)
                ON CONFLICT(id) DO UPDATE SET
                    relation = excluded.relation,
                    confidence = excluded.confidence,
                    evidence_ids_json = excluded.evidence_ids_json
                "#,
                params![
                    edge_id,
                    src_id,
                    dst_id,
                    relation,
                    confidence,
                    valid_from,
                    evidence_json,
                    now_iso,
                ],
            )?;
            graph_edges_upserted += 1;
        }

        // Record compacted source cursors atomically inside the same transaction.
        for item in batch {
            tx.execute(
                r#"
                INSERT OR REPLACE INTO memory_compaction_state (source_kind, source_id, compacted_at)
                VALUES (?1, ?2, ?3)
                "#,
                params![item.source_kind, item.source_id, now_iso],
            )?;
        }

        tx.commit()?;

        Ok(AtomicCommitOutcome {
            committed_memories,
            superseded_memory_ids,
            memories_inserted,
            memories_deduplicated,
            memories_superseded,
            graph_nodes_upserted,
            graph_edges_upserted,
        })
    }

    async fn index_memories_in_search(
        &self,
        committed: &[CommittedMemory],
        superseded_ids: &[String],
    ) -> Result<(usize, bool), MemoryError> {
        let Some(ref search_index) = self.search_index else {
            return Ok((0, false));
        };
        if committed.is_empty() {
            return Ok((0, false));
        }

        let docs: Vec<LavaniaDoc> = committed
            .iter()
            .map(|item| {
                let rec = &item.record;
                let ts_epoch =
                    parse_rfc3339_epoch(&rec.valid_from).unwrap_or_else(|| Utc::now().timestamp());
                LavaniaDoc {
                    id: rec.id.clone(),
                    text: format!("{}\n{}", rec.title, rec.content),
                    vector: None,
                    domain: rec.domain.clone(),
                    source_type: "memory".to_string(),
                    app_name: "compactor".to_string(),
                    ts_epoch,
                    payload_json: json!({
                        "id": rec.id,
                        "path": rec.path,
                        "domain": rec.domain,
                        "title": rec.title,
                        "confidence": rec.confidence,
                        "valid_from": rec.valid_from,
                        "valid_until": rec.valid_until,
                        "evidence_ids": item.evidence_ids,
                    }),
                }
            })
            .collect();

        let primary_ns = &self.config.search_namespace;
        let mut used_cow_staging = false;

        if self.config.use_cow_staging {
            let staging_ns = &self.config.search_staging_namespace;
            let _ = search_index.delete_namespace(staging_ns).await;

            let primary_exists = search_index
                .status()?
                .namespaces
                .iter()
                .any(|ns| ns == primary_ns);
            if primary_exists {
                search_index
                    .snapshot_namespace(primary_ns, staging_ns)
                    .await?;
            }

            search_index
                .upsert_documents(staging_ns, docs.clone())
                .await?;
            if !superseded_ids.is_empty() && primary_exists {
                let _ = search_index
                    .delete_documents(staging_ns, superseded_ids.to_vec())
                    .await;
            }

            // Verify the staged CoW branch returns search hits before promoting to primary.
            let verify_query = committed[0].record.title.clone();
            let verify_hits = search_index
                .hybrid_search(
                    staging_ns,
                    SearchRequest {
                        query_text: verify_query,
                        allowed_domains: Some(vec![committed[0].record.domain.clone()]),
                        source_types: Some(vec!["memory".to_string()]),
                        top_k: 3,
                        ..Default::default()
                    },
                )
                .await?;
            if verify_hits.is_empty() {
                let _ = search_index.delete_namespace(staging_ns).await;
                return Err(MemoryError::InvalidInput(
                    "SQLite FTS5 CoW staging verification returned zero hits; promotion aborted"
                        .to_string(),
                ));
            }

            // Promote verified batch to primary namespace and drop staging branch.
            search_index
                .upsert_documents(primary_ns, docs.clone())
                .await?;
            if !superseded_ids.is_empty() && primary_exists {
                let _ = search_index
                    .delete_documents(primary_ns, superseded_ids.to_vec())
                    .await;
            }
            let _ = search_index.delete_namespace(staging_ns).await;
            used_cow_staging = true;
        } else {
            let primary_exists = search_index
                .status()?
                .namespaces
                .iter()
                .any(|ns| ns == primary_ns);
            search_index
                .upsert_documents(primary_ns, docs.clone())
                .await?;
            if !superseded_ids.is_empty() && primary_exists {
                let _ = search_index
                    .delete_documents(primary_ns, superseded_ids.to_vec())
                    .await;
            }
        }

        Ok((docs.len(), used_cow_staging))
    }
}

/// Deterministic zero-network local heuristic compactor.
///
/// Groups events and audio transcripts by `(domain, app_name, time_window)` to synthesize
/// structured memories, Constellation graph nodes (`point`, `face`, `volume`), and semantic
/// graph edges (`belongs_to`, `engaged_with`, `co_occurs`).
fn compact_deterministically(batch: &[SourceBatchItem], window_secs: i64) -> CompactionDelta {
    let bucket_secs = window_secs.max(60);
    let mut groups: BTreeMap<(String, String, i64), Vec<&SourceBatchItem>> = BTreeMap::new();

    for item in batch {
        let domain = sanitize_domain(&item.domain);
        let app = item
            .app_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&item.source_type)
            .to_string();
        let bucket = item.ts_epoch.div_euclid(bucket_secs);
        groups.entry((domain, app, bucket)).or_default().push(item);
    }

    let mut delta = CompactionDelta::default();
    let mut domain_face_ids: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut domain_evidence: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for ((domain, app, bucket), items) in groups {
        let first_ts = items
            .first()
            .map(|i| i.ts.clone())
            .unwrap_or_else(|| Utc::now().to_rfc3339());
        let evidence_ids: Vec<String> = items.iter().map(|i| i.evidence_id.clone()).collect();
        for ev_id in &evidence_ids {
            domain_evidence
                .entry(domain.clone())
                .or_default()
                .insert(ev_id.clone());
        }

        // Choose a clean subject title from window titles or transcript titles in this window.
        let subject = items
            .iter()
            .filter_map(|i| i.window_title.as_deref())
            .map(str::trim)
            .find(|s| !s.is_empty())
            .map(|s| clip_text(s, 72))
            .unwrap_or_else(|| format!("{app} {domain} session"));

        let title = if subject
            .to_ascii_lowercase()
            .contains(&app.to_ascii_lowercase())
        {
            subject.clone()
        } else {
            format!("{app}: {subject}")
        };

        // Deduplicate salient excerpts inside the window.
        let mut unique_snippets: Vec<String> = Vec::new();
        let mut seen_norm: BTreeSet<String> = BTreeSet::new();
        for item in &items {
            let cleaned = scrub_l0(item.text.trim()).scrubbed_text;
            let snippet = clip_text(&cleaned, 200);
            if snippet.is_empty() {
                continue;
            }
            let norm = normalize_key(&snippet);
            if seen_norm.insert(norm) {
                unique_snippets.push(snippet);
            }
            if unique_snippets.len() >= 4 {
                break;
            }
        }

        let summary_body = if unique_snippets.is_empty() {
            format!(
                "Observed {} {} activity item(s) in {}.",
                items.len(),
                domain,
                app
            )
        } else {
            unique_snippets.join(" | ")
        };

        let confidence = (0.62 + 0.06 * (items.len().min(5) as f64)).min(0.94);
        let topic_key = format!(
            "{}::{}::{}",
            domain,
            normalize_key(&app),
            normalize_key(&subject)
        );

        delta.memories.push(CompactionMemoryItem {
            topic_key: Some(topic_key),
            path: Some(format!("memory/{domain}.md")),
            domain: domain.clone(),
            title: title.clone(),
            content: summary_body.clone(),
            confidence,
            evidence_ids: evidence_ids.clone(),
            valid_from: Some(first_ts.clone()),
        });

        let face_id = deterministic_node_id("face", &domain, &format!("{app} {domain} focus"));
        delta.graph_nodes.push(CompactionGraphNode {
            id: Some(face_id.clone()),
            layer: "face".to_string(),
            domain: domain.clone(),
            title: format!("{app} ({domain})"),
            content: format!("Recurring {domain} workflow in {app}: {summary_body}"),
            confidence: (confidence + 0.05).min(0.96),
            evidence_ids: evidence_ids.clone(),
            valid_from: Some(first_ts.clone()),
        });
        domain_face_ids
            .entry(domain.clone())
            .or_default()
            .push(face_id.clone());

        let point_id = deterministic_node_id("point", &domain, &format!("{title}@{bucket}"));
        delta.graph_nodes.push(CompactionGraphNode {
            id: Some(point_id.clone()),
            layer: "point".to_string(),
            domain: domain.clone(),
            title: title.clone(),
            content: summary_body.clone(),
            confidence,
            evidence_ids: evidence_ids.clone(),
            valid_from: Some(first_ts.clone()),
        });

        delta.graph_edges.push(CompactionGraphEdge {
            id: None,
            src_node_id: point_id.clone(),
            dst_node_id: face_id.clone(),
            relation: "belongs_to".to_string(),
            confidence,
            evidence_ids: evidence_ids.clone(),
            valid_from: Some(first_ts.clone()),
        });

        // Extract entity nodes from speakers and URL domains and link them with semantic edges.
        let mut entity_ids: Vec<String> = Vec::new();
        for item in &items {
            if let Some(ref speaker) = item.speaker {
                let sp = speaker.trim();
                if !sp.is_empty() {
                    let ent_id = deterministic_node_id("point", &domain, &format!("speaker:{sp}"));
                    delta.graph_nodes.push(CompactionGraphNode {
                        id: Some(ent_id.clone()),
                        layer: "point".to_string(),
                        domain: domain.clone(),
                        title: format!("Speaker {sp}"),
                        content: format!("Participant {sp} in {title}"),
                        confidence: 0.78,
                        evidence_ids: vec![item.evidence_id.clone()],
                        valid_from: Some(item.ts.clone()),
                    });
                    delta.graph_edges.push(CompactionGraphEdge {
                        id: None,
                        src_node_id: ent_id.clone(),
                        dst_node_id: point_id.clone(),
                        relation: "discussed_in".to_string(),
                        confidence: 0.8,
                        evidence_ids: vec![item.evidence_id.clone()],
                        valid_from: Some(item.ts.clone()),
                    });
                    entity_ids.push(ent_id);
                }
            }
            if let Some(ref url_dom) = item.url_domain {
                let host = url_dom.trim();
                if !host.is_empty() {
                    let ent_id = deterministic_node_id("point", &domain, &format!("site:{host}"));
                    delta.graph_nodes.push(CompactionGraphNode {
                        id: Some(ent_id.clone()),
                        layer: "point".to_string(),
                        domain: domain.clone(),
                        title: host.to_string(),
                        content: format!("Referenced web resource {host} during {title}"),
                        confidence: 0.76,
                        evidence_ids: vec![item.evidence_id.clone()],
                        valid_from: Some(item.ts.clone()),
                    });
                    delta.graph_edges.push(CompactionGraphEdge {
                        id: None,
                        src_node_id: point_id.clone(),
                        dst_node_id: ent_id.clone(),
                        relation: "engaged_with".to_string(),
                        confidence: 0.78,
                        evidence_ids: vec![item.evidence_id.clone()],
                        valid_from: Some(item.ts.clone()),
                    });
                    entity_ids.push(ent_id);
                }
            }
        }

        for pair in entity_ids.windows(2).take(4) {
            if pair[0] != pair[1] {
                delta.graph_edges.push(CompactionGraphEdge {
                    id: None,
                    src_node_id: pair[0].clone(),
                    dst_node_id: pair[1].clone(),
                    relation: "co_occurs".to_string(),
                    confidence: 0.7,
                    evidence_ids: evidence_ids.clone(),
                    valid_from: Some(first_ts.clone()),
                });
            }
        }
    }

    // Create domain-level volume nodes and link faces to volumes.
    for (domain, face_ids) in domain_face_ids {
        let evs: Vec<String> = domain_evidence
            .get(&domain)
            .map(|set| set.iter().cloned().collect())
            .unwrap_or_default();
        let vol_id = deterministic_node_id("volume", &domain, &format!("{domain} focus cluster"));
        delta.graph_nodes.push(CompactionGraphNode {
            id: Some(vol_id.clone()),
            layer: "volume".to_string(),
            domain: domain.clone(),
            title: format!("{} Focus Cluster", capitalize_first(&domain)),
            content: format!(
                "Consolidated {} workflow patterns ({} active patterns).",
                domain,
                face_ids.len()
            ),
            confidence: 0.85,
            evidence_ids: evs.clone(),
            valid_from: None,
        });
        for face_id in face_ids {
            delta.graph_edges.push(CompactionGraphEdge {
                id: None,
                src_node_id: face_id,
                dst_node_id: vol_id.clone(),
                relation: "belongs_to".to_string(),
                confidence: 0.85,
                evidence_ids: evs.clone(),
                valid_from: None,
            });
        }
    }

    delta
}

fn format_batch_prompt(batch: &[SourceBatchItem], scrub_hard_secrets: bool) -> String {
    let entries: Vec<Value> = batch
        .iter()
        .map(|item| {
            let text = if scrub_hard_secrets {
                scrub_l0(&item.text).scrubbed_text
            } else {
                item.text.clone()
            };
            json!({
                "evidence_id": item.evidence_id,
                "timestamp": item.ts,
                "source_type": item.source_type,
                "domain": item.domain,
                "app_name": item.app_name,
                "window_title": item.window_title,
                "url_domain": item.url_domain,
                "speaker": item.speaker,
                "text": text,
            })
        })
        .collect();
    serde_json::to_string_pretty(&json!({ "batch": entries })).unwrap_or_else(|_| "{}".to_string())
}

fn parse_structured_delta_value(value: &Value) -> Result<CompactionDelta, MemoryError> {
    let obj = value.as_object().ok_or_else(|| {
        MemoryError::InvalidInput("CompactionDelta response must be a JSON object".to_string())
    })?;
    let has_known_key = obj.contains_key("memories")
        || obj.contains_key("graph_nodes")
        || obj.contains_key("graph_edges");
    if !has_known_key {
        return Err(MemoryError::InvalidInput(
            "CompactionDelta JSON missing memories/graph_nodes/graph_edges keys".to_string(),
        ));
    }
    let delta: CompactionDelta = serde_json::from_value(value.clone())?;
    Ok(delta)
}

fn strip_markdown_json_fence(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("```") {
        let rest = rest
            .strip_prefix("json")
            .or_else(|| rest.strip_prefix("JSON"))
            .unwrap_or(rest)
            .trim_start_matches(['\r', '\n']);
        if let Some(inner) = rest.strip_suffix("```") {
            return inner.trim();
        }
    }
    trimmed
}

fn open_file_connection(path: &Path) -> Result<Connection, MemoryError> {
    let conn = Connection::open(path)?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.pragma_update(None, "busy_timeout", 5000i64)?;
    Ok(conn)
}

fn open_in_memory_connection() -> Result<Connection, MemoryError> {
    let conn = Connection::open_in_memory()?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.execute_batch(IN_MEMORY_CORE_DDL)?;
    Ok(conn)
}

fn load_active_memories_in_tx(tx: &Transaction<'_>) -> Result<Vec<ExistingMemoryRow>, MemoryError> {
    let mut stmt = tx.prepare(
        r#"
        SELECT m.id, m.domain, m.title, m.content, m.confidence, t.topic_key
        FROM memories m
        LEFT JOIN memory_topics t ON t.memory_id = m.id
        WHERE m.valid_until IS NULL
        ORDER BY m.updated_at DESC, m.id DESC
        "#,
    )?;
    let rows = stmt
        .query_map([], |row| {
            Ok(ExistingMemoryRow {
                id: row.get(0)?,
                domain: sanitize_domain(&row.get::<_, String>(1)?),
                title: row.get(2)?,
                content: row.get(3)?,
                confidence: row.get(4)?,
                topic_key: row.get(5)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

fn node_exists_in_tx(tx: &Transaction<'_>, node_id: &str) -> Result<bool, MemoryError> {
    let exists: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM graph_nodes WHERE id = ?1",
            params![node_id],
            |row| row.get(0),
        )
        .optional()?;
    Ok(exists.is_some())
}

fn find_active_node_by_title_in_tx(
    tx: &Transaction<'_>,
    layer: &str,
    domain: &str,
    title: &str,
) -> Result<Option<(String, String)>, MemoryError> {
    let row = tx
        .query_row(
            r#"
            SELECT id, content
            FROM graph_nodes
            WHERE layer = ?1 AND domain = ?2 AND LOWER(title) = LOWER(?3) AND valid_until IS NULL
            ORDER BY updated_at DESC
            LIMIT 1
            "#,
            params![layer, domain, title],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()?;
    Ok(row)
}

fn load_existing_node_ids_in_tx(tx: &Transaction<'_>) -> Result<BTreeSet<String>, MemoryError> {
    let mut stmt = tx.prepare("SELECT id FROM graph_nodes")?;
    let ids = stmt
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<Result<BTreeSet<_>, _>>()?;
    Ok(ids)
}

fn load_existing_node_titles_in_tx(
    tx: &Transaction<'_>,
) -> Result<Vec<(String, String)>, MemoryError> {
    let mut stmt = tx.prepare("SELECT id, title FROM graph_nodes WHERE valid_until IS NULL")?;
    let rows = stmt
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

fn resolve_node_ref(raw: &str, lookup: &HashMap<String, String>) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(found) = lookup.get(trimmed) {
        return Some(found.clone());
    }
    lookup.get(&normalize_key(trimmed)).cloned()
}

fn audio_to_batch_item(audio: AudioTranscriptRecord) -> SourceBatchItem {
    SourceBatchItem {
        source_kind: "audio",
        evidence_id: format!("audio:{}", audio.id),
        source_id: audio.id,
        ts: audio.started_at,
        ts_epoch: audio.ts_epoch,
        source_type: "audio".to_string(),
        domain: "audio".to_string(),
        app_name: Some("Audio".to_string()),
        window_title: if audio.title.trim().is_empty() {
            None
        } else {
            Some(audio.title)
        },
        url_domain: None,
        speaker: if audio.speaker.trim().is_empty() {
            None
        } else {
            Some(audio.speaker)
        },
        text: audio.transcript_text,
    }
}

fn default_domain() -> String {
    "work".to_string()
}

fn default_node_layer() -> String {
    "point".to_string()
}

fn default_confidence() -> f64 {
    0.75
}

fn clamp_confidence(v: f64) -> f64 {
    if v.is_finite() {
        v.clamp(0.0, 1.0)
    } else {
        0.5
    }
}

fn sanitize_domain(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('_');
    if trimmed.is_empty() {
        "work".to_string()
    } else {
        trimmed.to_string()
    }
}

fn normalize_layer(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "point" | "points" => "point",
        "line" | "lines" => "line",
        "face" | "faces" => "face",
        "volume" | "volumes" => "volume",
        "root" => "root",
        _ => "point",
    }
}

fn normalize_relation(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('_');
    if trimmed.is_empty() {
        "related_to".to_string()
    } else {
        trimmed.to_string()
    }
}

fn normalize_key(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

fn deterministic_node_id(layer: &str, domain: &str, key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(layer.as_bytes());
    hasher.update(b"|");
    hasher.update(domain.as_bytes());
    hasher.update(b"|");
    hasher.update(normalize_key(key).as_bytes());
    let digest = hex::encode(hasher.finalize());
    let prefix = match layer {
        "point" => "pt",
        "line" => "ln",
        "face" => "face",
        "volume" => "vol",
        "root" => "root",
        _ => "nd",
    };
    format!("{prefix}_{}", &digest[..16])
}

fn deterministic_edge_id(src: &str, dst: &str, relation: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(src.as_bytes());
    hasher.update(b"->");
    hasher.update(dst.as_bytes());
    hasher.update(b"|");
    hasher.update(relation.as_bytes());
    let digest = hex::encode(hasher.finalize());
    format!("edge_{}", &digest[..16])
}

fn clip_text(text: &str, max_chars: usize) -> String {
    let cleaned = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if cleaned.chars().count() <= max_chars {
        return cleaned;
    }
    let prefix: String = cleaned.chars().take(max_chars.saturating_sub(1)).collect();
    format!("{prefix}…")
}

fn capitalize_first(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
        None => String::new(),
    }
}

fn parse_rfc3339_epoch(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.timestamp());
    }
    for fmt in ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%d %H:%M:%S"] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(trimmed, fmt) {
            return Some(Utc.from_utc_datetime(&naive).timestamp());
        }
    }
    None
}
