//! Verifiable Hybrid `AskEngine` (Local SQLite FTS5 + SQLite v1 + Legacy `index.db` Bridge).
//!
//! Combines local SQLite FTS5 hybrid retrieval (BM25 full-text + optional float32 cosine
//! similarity + SQL metadata filters) across `lavania_memories`, `lavania_events`, and
//! `lavania_audio` with SQLite v1 (`memories`, `events`, `audio_transcripts`) and optional
//! read-only legacy Python `index.db` fallback.
//!
//! Synthesis supports three strict modes:
//! 1. **Sovereign Local Edge** via optional [`EdgeInferenceBackend`] (Liquid AI LFM).
//! 2. **Opt-in Firewalled Cloud** strictly enforcing
//!    `RawText -> PrivacyFirewall::prepare_outbound() -> &ScrubbedPayload -> CloudClient::send_chat() -> PseudonymVault::rehydrate()`.
//! 3. **Deterministic Offline Evidence Synthesis** (`< 5 ms`, zero network).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use chrono::{DateTime, NaiveDate, NaiveDateTime, TimeZone, Utc};
use lavania_edge::{CloudClient, CloudResponse, EdgeError, EdgeInferenceBackend};
use lavania_privacy::{LocalPiiExtractor, PrivacyFirewall, RawText, ScrubbedPayload};
use lavania_store::{
    AudioTranscriptRecord, LegacyIndexReader, LocalSearchIndex, MemoryRecord, SearchRequest,
    SqliteStore, TimelineItem, NAMESPACE_EVENTS, NAMESPACE_MEMORIES,
};
use serde::{Deserialize, Serialize};
use tracing::{debug, warn};

use crate::MemoryError;

/// Dedicated local SQLite FTS5 namespace for scrubbed local audio transcripts.
pub const NAMESPACE_AUDIO: &str = "lavania_audio";

/// Default maximum number of citations returned by [`AskEngine::ask`].
pub const DEFAULT_TOP_K: usize = 8;

/// Hard upper bound for citations returned by [`AskEngine::ask`].
pub const MAX_TOP_K: usize = 32;

/// Default maximum time delta (seconds) for purely temporal cross-domain correlation (60 min).
const TEMPORAL_CORRELATION_WINDOW_SECS: i64 = 3_600;

/// Maximum time delta (seconds) for keyword + temporal cross-domain correlation (24 hours).
const KEYWORD_CORRELATION_WINDOW_SECS: i64 = 86_400;

/// Stop words excluded from keyword extraction and cross-domain link detection.
const STOP_WORDS: &[&str] = &[
    "about", "after", "again", "against", "also", "been", "before", "being", "between", "both",
    "could", "does", "doing", "down", "during", "each", "from", "have", "having", "here", "into",
    "just", "more", "most", "other", "over", "same", "should", "some", "such", "than", "that",
    "their", "them", "then", "there", "these", "they", "this", "those", "through", "under",
    "until", "very", "want", "were", "what", "when", "where", "which", "while", "will", "with",
    "would", "your",
];

fn default_true() -> bool {
    true
}

/// Request parameters for [`AskEngine::ask`] and [`AskEngine::retrieve`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AskRequest {
    /// Natural-language question or search query.
    pub question: String,
    /// Optional lookback window in days (ignored if `since_epoch` is explicitly provided).
    pub days: Option<i64>,
    /// Optional explicit UTC epoch lower bound (seconds).
    pub since_epoch: Option<i64>,
    /// Optional domain allowlist (SQL metadata filter in SQLite FTS5, enforced across all stores).
    pub allowed_domains: Option<Vec<String>>,
    /// Optional source-type allowlist (e.g. `["capture", "memory", "audio", "calendar"]`).
    pub source_types: Option<Vec<String>>,
    /// Optional application name filter.
    pub app_filter: Option<String>,
    /// Maximum citations to return (defaults to [`DEFAULT_TOP_K`], clamped to `1..=32`).
    pub top_k: Option<usize>,
    /// Whether to compute cross-domain provenance links (defaults to `true`).
    #[serde(default = "default_true")]
    pub include_chains: bool,
    /// Opt-in flag permitting firewalled cloud synthesis via [`PrivacyFirewall`].
    #[serde(default)]
    pub allow_cloud: bool,
    /// Optional cloud model override when `allow_cloud` is `true`.
    pub cloud_model: Option<String>,
}

/// Verifiable provenance citation aligned with SwiftUI `AskCitation`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AskCitation {
    /// Primary identifier (canonical `evidence_id`, e.g. `capture:<id>`, `memory:<id>`, `audio:<id>`).
    pub id: String,
    /// Canonical verifiable evidence identifier accepted by `/desktop/evidence/{evidence_id}`.
    pub evidence_id: String,
    /// Origin source type (`memory`, `capture`, `audio`, `calendar`, `event`, `obsidian`, etc.).
    pub source_type: String,
    /// Normalized memory domain (`work`, `personal`, `calendar`, `audio`, `notes`, etc.).
    pub domain: String,
    /// RFC 3339 timestamp string when available.
    pub timestamp: Option<String>,
    /// UTC Unix timestamp in seconds (`0` if unknown).
    pub ts_epoch: i64,
    /// Originating application name when available.
    pub app_name: Option<String>,
    /// Originating window title or file/memory path when available.
    pub window_title: Option<String>,
    /// Originating URL host/domain when available.
    pub url_domain: Option<String>,
    /// Speaker label for audio transcripts when available.
    pub speaker: Option<String>,
    /// Concise citation title.
    pub title: String,
    /// Concise clipped quote for inline display.
    pub quote: String,
    /// Full evidence excerpt.
    pub excerpt: String,
    /// Retrieval relevance score (higher is more relevant).
    pub score: f32,
    /// Whether this citation points to verifiable local evidence.
    pub is_direct_evidence: bool,
}

/// Correlated link across multiple domains or source types aligned with SwiftUI `CrossDomainLink`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CrossDomainLink {
    /// Link classification (`meeting_to_work`, `meeting_alignment`, `cross_domain_correlation`, `provenance_chain`).
    pub kind: String,
    /// Human-readable explanation of the cross-domain relationship.
    pub summary: String,
    /// Sorted distinct source types / domains connected by this link.
    pub sources: Vec<String>,
    /// Canonical evidence IDs participating in this link.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_ids: Vec<String>,
    /// Shared meaningful keywords connecting the linked items.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shared_keywords: Vec<String>,
}

/// Response returned by [`AskEngine::ask`], wire-compatible with SwiftUI `AskResponsePayload`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AskResponse {
    /// Synthesized answer grounded in local evidence.
    pub answer: String,
    /// Ranked, deduplicated verifiable provenance citations.
    pub citations: Vec<AskCitation>,
    /// Detected cross-domain provenance links.
    pub cross_domain_links: Vec<CrossDomainLink>,
    /// Synthesis mode used (`local_hybrid`, `local_edge`, or `firewalled_cloud`).
    pub mode: String,
    /// End-to-end ask latency in milliseconds.
    pub latency_ms: f64,
    /// Number of privacy firewall redactions/pseudonymizations applied (non-zero in firewalled cloud mode).
    pub redactions_applied: usize,
}

/// Compile-time zero-leak cloud synthesis transport accepting strictly `&ScrubbedPayload`.
///
/// Implemented directly for [`lavania_edge::CloudClient`] and testable with mock transports
/// without weakening the type-state boundary.
#[async_trait]
pub trait CloudSynthesisTransport: Send + Sync {
    /// Send a verified [`ScrubbedPayload`] to a remote cloud chat model.
    async fn send_scrubbed(
        &self,
        payload: &ScrubbedPayload,
        model: &str,
    ) -> Result<CloudResponse, EdgeError>;
}

#[async_trait]
impl CloudSynthesisTransport for CloudClient {
    async fn send_scrubbed(
        &self,
        payload: &ScrubbedPayload,
        model: &str,
    ) -> Result<CloudResponse, EdgeError> {
        self.send_chat(payload, model).await
    }
}

/// Opt-in firewalled cloud synthesis configuration for [`AskEngine`].
#[derive(Clone)]
pub struct FirewalledCloudContext {
    firewall: Arc<PrivacyFirewall>,
    pii_extractor: Option<Arc<dyn LocalPiiExtractor>>,
    transport: Arc<dyn CloudSynthesisTransport>,
    default_model: String,
}

impl std::fmt::Debug for FirewalledCloudContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FirewalledCloudContext")
            .field("firewall_config", &self.firewall.config())
            .field("has_pii_extractor", &self.pii_extractor.is_some())
            .field("default_model", &self.default_model)
            .finish()
    }
}

impl FirewalledCloudContext {
    /// Construct a firewalled cloud context backed by [`CloudClient`].
    pub fn new(
        firewall: Arc<PrivacyFirewall>,
        client: Arc<CloudClient>,
        default_model: impl Into<String>,
    ) -> Self {
        Self {
            firewall,
            pii_extractor: None,
            transport: client,
            default_model: default_model.into(),
        }
    }

    /// Construct a firewalled cloud context backed by a custom [`CloudSynthesisTransport`].
    pub fn with_transport(
        firewall: Arc<PrivacyFirewall>,
        transport: Arc<dyn CloudSynthesisTransport>,
        default_model: impl Into<String>,
    ) -> Self {
        Self {
            firewall,
            pii_extractor: None,
            transport,
            default_model: default_model.into(),
        }
    }

    /// Attach a local L1 PII extractor required when `firewall.config().fail_closed` is enabled.
    pub fn with_pii_extractor(mut self, extractor: Arc<dyn LocalPiiExtractor>) -> Self {
        self.pii_extractor = Some(extractor);
        self
    }

    /// Return the configured [`PrivacyFirewall`].
    pub fn firewall(&self) -> &Arc<PrivacyFirewall> {
        &self.firewall
    }
}

/// Verifiable hybrid question-answering engine spanning local SQLite FTS5, SQLite v1,
/// and optional legacy Python `index.db`.
#[derive(Clone)]
pub struct AskEngine {
    sqlite: Arc<SqliteStore>,
    search_index: Arc<LocalSearchIndex>,
    legacy: Option<Arc<LegacyIndexReader>>,
    edge: Option<Arc<dyn EdgeInferenceBackend>>,
    cloud: Option<FirewalledCloudContext>,
}

impl std::fmt::Debug for AskEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AskEngine")
            .field("has_legacy", &self.legacy.is_some())
            .field("has_edge", &self.edge.is_some())
            .field("has_cloud", &self.cloud.is_some())
            .finish()
    }
}

impl AskEngine {
    /// Construct a sovereign local [`AskEngine`] over SQLite v1 and local SQLite FTS5.
    pub fn new(sqlite: Arc<SqliteStore>, search_index: Arc<LocalSearchIndex>) -> Self {
        Self {
            sqlite,
            search_index,
            legacy: None,
            edge: None,
            cloud: None,
        }
    }

    /// Attach an optional read-only legacy Python `index.db` bridge.
    pub fn with_legacy(mut self, legacy: Option<Arc<LegacyIndexReader>>) -> Self {
        self.legacy = legacy;
        self
    }

    /// Attach an optional local LFM [`EdgeInferenceBackend`] for sovereign local synthesis.
    pub fn with_edge(mut self, edge: Option<Arc<dyn EdgeInferenceBackend>>) -> Self {
        self.edge = edge;
        self
    }

    /// Attach an optional opt-in [`FirewalledCloudContext`] for firewalled cloud synthesis.
    pub fn with_cloud(mut self, cloud: Option<FirewalledCloudContext>) -> Self {
        self.cloud = cloud;
        self
    }

    /// Execute hybrid retrieval across local SQLite FTS5, SQLite v1, and optional legacy `index.db`,
    /// detect cross-domain provenance links, and synthesize a verifiable answer.
    pub async fn ask(&self, request: AskRequest) -> Result<AskResponse, MemoryError> {
        let question = request.question.trim().to_string();
        if question.is_empty() {
            return Err(MemoryError::InvalidInput(
                "question must not be empty".to_string(),
            ));
        }

        let started = Instant::now();
        let citations = self.retrieve(&request).await?;
        let cross_domain_links =
            Self::detect_cross_domain_links(&citations, request.include_chains);

        let (answer, mode, redactions_applied) = if citations.is_empty() {
            (
                format!(
                    "No local memory entries matched \"{question}\" in the selected time window. Try widening the lookback window or importing notes."
                ),
                "local_hybrid".to_string(),
                0usize,
            )
        } else if request.allow_cloud {
            if let Some(ref cloud_ctx) = self.cloud {
                let model = request
                    .cloud_model
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&cloud_ctx.default_model);
                let (rehydrated_answer, redactions) = self
                    .synthesize_firewalled_cloud(
                        &question,
                        &citations,
                        &cross_domain_links,
                        cloud_ctx,
                        model,
                    )
                    .await?;
                (
                    rehydrated_answer,
                    "firewalled_cloud".to_string(),
                    redactions,
                )
            } else {
                return Err(MemoryError::InvalidInput(
                    "allow_cloud requested but no FirewalledCloudContext is configured".to_string(),
                ));
            }
        } else if let Some(ref edge) = self.edge {
            match self
                .synthesize_local_edge(&question, &citations, &cross_domain_links, edge.as_ref())
                .await
            {
                Ok(edge_answer) => (edge_answer, "local_edge".to_string(), 0usize),
                Err(err) => {
                    warn!(error = %err, "local edge ask synthesis failed; falling back to deterministic offline synthesis");
                    (
                        synthesize_offline_answer(&question, &citations, &cross_domain_links),
                        "local_hybrid".to_string(),
                        0usize,
                    )
                }
            }
        } else {
            (
                synthesize_offline_answer(&question, &citations, &cross_domain_links),
                "local_hybrid".to_string(),
                0usize,
            )
        };

        let latency_ms = (started.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;

        Ok(AskResponse {
            answer,
            citations,
            cross_domain_links,
            mode,
            latency_ms,
            redactions_applied,
        })
    }

    /// Run hybrid retrieval across local SQLite FTS5 (`lavania_memories`, `lavania_events`,
    /// `lavania_audio`), SQLite v1 (`memories`, `events`, `audio_transcripts`), and optional
    /// legacy `index.db`, returning deduplicated, score-ranked [`AskCitation`] records.
    pub async fn retrieve(&self, request: &AskRequest) -> Result<Vec<AskCitation>, MemoryError> {
        let question = request.question.trim();
        if question.is_empty() {
            return Err(MemoryError::InvalidInput(
                "question must not be empty".to_string(),
            ));
        }

        let top_k = request.top_k.unwrap_or(DEFAULT_TOP_K).clamp(1, MAX_TOP_K);
        let since_epoch = resolve_since_epoch(request);
        let allowed_domains = normalize_filter_list(request.allowed_domains.as_deref());
        let source_types = normalize_filter_list(request.source_types.as_deref());
        let app_filter = request
            .app_filter
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        // Fail fast if caller supplied an explicit empty domain allowlist.
        if request
            .allowed_domains
            .as_ref()
            .is_some_and(|domains| domains.is_empty())
        {
            return Ok(Vec::new());
        }

        let search_req = SearchRequest {
            query_text: question.to_string(),
            query_vector: None,
            allowed_domains: allowed_domains.clone(),
            source_types: source_types.clone(),
            app_filter: app_filter.clone(),
            since_epoch,
            top_k: top_k.saturating_mul(2),
        };

        let mut by_id: HashMap<String, AskCitation> = HashMap::new();
        let query_terms = extract_query_terms(question);

        // 1. Local SQLite FTS5 hybrid search across memories, events, and opt-in local audio.
        for namespace in [NAMESPACE_MEMORIES, NAMESPACE_EVENTS, NAMESPACE_AUDIO] {
            match self
                .search_index
                .hybrid_search(namespace, search_req.clone())
                .await
            {
                Ok(hits) => {
                    for hit in hits {
                        let source_type = if hit.source_type.trim().is_empty() {
                            default_source_for_namespace(namespace).to_string()
                        } else {
                            hit.source_type.trim().to_ascii_lowercase()
                        };
                        let domain = if hit.domain.trim().is_empty() {
                            default_domain_for_source(&source_type).to_string()
                        } else {
                            hit.domain.trim().to_ascii_lowercase()
                        };
                        if !passes_filters(
                            &domain,
                            &source_type,
                            if hit.app_name.is_empty() {
                                None
                            } else {
                                Some(hit.app_name.as_str())
                            },
                            hit.ts_epoch,
                            allowed_domains.as_deref(),
                            source_types.as_deref(),
                            app_filter.as_deref(),
                            since_epoch,
                        ) {
                            continue;
                        }

                        let evidence_id = canonical_evidence_id(&source_type, &hit.id);
                        let window_title = hit
                            .payload_json
                            .get("window_title")
                            .and_then(|v| v.as_str())
                            .map(ToString::to_string)
                            .filter(|s| !s.trim().is_empty());
                        let url_domain = hit
                            .payload_json
                            .get("url_domain")
                            .and_then(|v| v.as_str())
                            .map(ToString::to_string)
                            .filter(|s| !s.trim().is_empty());
                        let speaker = hit
                            .payload_json
                            .get("speaker")
                            .and_then(|v| v.as_str())
                            .map(ToString::to_string)
                            .filter(|s| !s.trim().is_empty());
                        let title = hit
                            .payload_json
                            .get("title")
                            .and_then(|v| v.as_str())
                            .map(ToString::to_string)
                            .or_else(|| window_title.clone())
                            .filter(|s| !s.trim().is_empty())
                            .unwrap_or_else(|| {
                                if !hit.app_name.trim().is_empty() {
                                    hit.app_name.clone()
                                } else {
                                    evidence_id.clone()
                                }
                            });
                        let timestamp = hit
                            .payload_json
                            .get("timestamp")
                            .and_then(|v| v.as_str())
                            .map(ToString::to_string)
                            .or_else(|| format_epoch_iso(hit.ts_epoch));

                        let app_name = if hit.app_name.trim().is_empty() {
                            None
                        } else {
                            Some(hit.app_name)
                        };

                        // Preserve SQLite FTS5's native hybrid RRF score verbatim so SQLite FTS5 ranking
                        // is strictly honored across namespaces.
                        let citation = AskCitation {
                            id: evidence_id.clone(),
                            evidence_id: evidence_id.clone(),
                            source_type,
                            domain,
                            timestamp,
                            ts_epoch: hit.ts_epoch,
                            app_name,
                            window_title,
                            url_domain,
                            speaker,
                            title: clip_str(&title, 120),
                            quote: clip_str(&hit.excerpt, 240),
                            excerpt: hit.excerpt,
                            score: hit.score,
                            is_direct_evidence: true,
                        };
                        merge_citation(&mut by_id, citation);
                    }
                }
                Err(err) => {
                    debug!(namespace, error = %err, "SQLite FTS5 namespace query skipped or unavailable");
                }
            }
        }

        // 2. SQLite v1 `events` direct substring search + token-level enrichment.
        if let Ok(rows) =
            self.sqlite
                .search_events_text(question, since_epoch, top_k.saturating_mul(2))
        {
            for item in rows {
                if passes_filters(
                    &item.domain,
                    &item.source_type,
                    item.app_name.as_deref(),
                    item.ts_epoch,
                    allowed_domains.as_deref(),
                    source_types.as_deref(),
                    app_filter.as_deref(),
                    since_epoch,
                ) {
                    let score = score_lexical_fallback(
                        question,
                        &query_terms,
                        &[
                            item.summary.as_str(),
                            item.excerpt.as_str(),
                            item.window_title.as_deref().unwrap_or(""),
                            item.app_name.as_deref().unwrap_or(""),
                        ],
                        true,
                    );
                    merge_citation(&mut by_id, timeline_item_to_citation(item, score));
                }
            }
        }

        // 3. SQLite v1 `memories` search (covers compiled memories even if not yet indexed in SQLite FTS5).
        if let Ok(memories) = self.sqlite.list_memories(None, 250) {
            for mem in memories {
                // Skip superseded historical memory entries unless no active entries exist.
                if mem.valid_until.is_some() {
                    continue;
                }
                let ts_epoch = parse_iso_epoch(&mem.updated_at).unwrap_or(0);
                if !passes_filters(
                    &mem.domain,
                    "memory",
                    Some("Memory"),
                    ts_epoch,
                    allowed_domains.as_deref(),
                    source_types.as_deref(),
                    app_filter.as_deref(),
                    since_epoch,
                ) {
                    continue;
                }
                if let Some(score) = match_and_score_fields(
                    question,
                    &query_terms,
                    &[
                        mem.title.as_str(),
                        mem.content.as_str(),
                        mem.path.as_str(),
                        mem.domain.as_str(),
                    ],
                ) {
                    merge_citation(&mut by_id, memory_to_citation(mem, ts_epoch, score));
                }
            }
        }

        // 4. SQLite v1 `audio_transcripts` search.
        if let Ok(transcripts) = self.sqlite.list_audio_transcripts(since_epoch, 250) {
            for rec in transcripts {
                if !passes_filters(
                    "audio",
                    "audio",
                    Some("Audio"),
                    rec.ts_epoch,
                    allowed_domains.as_deref(),
                    source_types.as_deref(),
                    app_filter.as_deref(),
                    since_epoch,
                ) {
                    continue;
                }
                if let Some(score) = match_and_score_fields(
                    question,
                    &query_terms,
                    &[
                        rec.title.as_str(),
                        rec.speaker.as_str(),
                        rec.transcript_text.as_str(),
                    ],
                ) {
                    merge_citation(&mut by_id, audio_to_citation(rec, score));
                }
            }
        }

        // 5. Optional legacy Python `index.db` read-only bridge.
        if let Some(ref legacy) = self.legacy {
            if let Ok(rows) = legacy.search_text(question, since_epoch, top_k.saturating_mul(2)) {
                for item in rows {
                    if passes_filters(
                        &item.domain,
                        &item.source_type,
                        item.app_name.as_deref(),
                        item.ts_epoch,
                        allowed_domains.as_deref(),
                        source_types.as_deref(),
                        app_filter.as_deref(),
                        since_epoch,
                    ) {
                        let score = score_lexical_fallback(
                            question,
                            &query_terms,
                            &[
                                item.summary.as_str(),
                                item.excerpt.as_str(),
                                item.window_title.as_deref().unwrap_or(""),
                                item.app_name.as_deref().unwrap_or(""),
                            ],
                            true,
                        );
                        merge_citation(&mut by_id, timeline_item_to_citation(item, score));
                    }
                }
            }
        }

        // 6. Token-level fallback across recent SQLite + legacy timeline if recall is still sparse.
        if by_id.len() < top_k && !query_terms.is_empty() {
            if let Ok(recent) =
                self.sqlite
                    .list_timeline(since_epoch, 120, app_filter.as_deref(), None)
            {
                for item in recent {
                    if !passes_filters(
                        &item.domain,
                        &item.source_type,
                        item.app_name.as_deref(),
                        item.ts_epoch,
                        allowed_domains.as_deref(),
                        source_types.as_deref(),
                        app_filter.as_deref(),
                        since_epoch,
                    ) {
                        continue;
                    }
                    if let Some(score) = match_and_score_fields(
                        question,
                        &query_terms,
                        &[
                            item.summary.as_str(),
                            item.excerpt.as_str(),
                            item.window_title.as_deref().unwrap_or(""),
                            item.app_name.as_deref().unwrap_or(""),
                        ],
                    ) {
                        merge_citation(&mut by_id, timeline_item_to_citation(item, score));
                    }
                }
            }

            if let Some(ref legacy) = self.legacy {
                if let Ok(recent) =
                    legacy.list_timeline(since_epoch, 80, app_filter.as_deref(), None)
                {
                    for item in recent {
                        if !passes_filters(
                            &item.domain,
                            &item.source_type,
                            item.app_name.as_deref(),
                            item.ts_epoch,
                            allowed_domains.as_deref(),
                            source_types.as_deref(),
                            app_filter.as_deref(),
                            since_epoch,
                        ) {
                            continue;
                        }
                        if let Some(score) = match_and_score_fields(
                            question,
                            &query_terms,
                            &[
                                item.summary.as_str(),
                                item.excerpt.as_str(),
                                item.window_title.as_deref().unwrap_or(""),
                                item.app_name.as_deref().unwrap_or(""),
                            ],
                        ) {
                            merge_citation(&mut by_id, timeline_item_to_citation(item, score));
                        }
                    }
                }
            }
        }

        let mut results: Vec<AskCitation> = by_id.into_values().collect();
        results.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.ts_epoch.cmp(&a.ts_epoch))
                .then_with(|| a.evidence_id.cmp(&b.evidence_id))
        });
        results.truncate(top_k);
        Ok(results)
    }

    /// Detect cross-domain correlations across retrieved citations (for example, linking an
    /// audio meeting transcript, a calendar event, and an IDE work session within overlapping
    /// time windows or shared domain keywords).
    pub fn detect_cross_domain_links(
        citations: &[AskCitation],
        include_chains: bool,
    ) -> Vec<CrossDomainLink> {
        if !include_chains || citations.len() < 2 {
            return Vec::new();
        }

        let keyword_sets: Vec<BTreeSet<String>> = citations
            .iter()
            .map(|c| {
                let mut text = String::new();
                text.push_str(&c.title);
                text.push(' ');
                text.push_str(&c.excerpt);
                if let Some(ref wt) = c.window_title {
                    text.push(' ');
                    text.push_str(wt);
                }
                extract_keywords(&text)
            })
            .collect();

        // Build adjacency list of cross-domain / cross-source correlated citations.
        let n = citations.len();
        let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
        let mut edge_keywords: HashMap<(usize, usize), Vec<String>> = HashMap::new();

        for i in 0..n {
            for j in (i + 1)..n {
                let a = &citations[i];
                let b = &citations[j];
                let distinct_source = !a.source_type.eq_ignore_ascii_case(&b.source_type);
                let distinct_domain = !a.domain.eq_ignore_ascii_case(&b.domain);
                if !distinct_source && !distinct_domain {
                    continue;
                }

                let shared: Vec<String> = keyword_sets[i]
                    .intersection(&keyword_sets[j])
                    .cloned()
                    .collect();

                let both_timed = a.ts_epoch > 0 && b.ts_epoch > 0;
                let time_gap = if both_timed {
                    Some((a.ts_epoch - b.ts_epoch).abs())
                } else {
                    None
                };

                let keyword_linked = !shared.is_empty()
                    && time_gap.is_none_or(|gap| gap <= KEYWORD_CORRELATION_WINDOW_SECS);
                let temporal_linked =
                    time_gap.is_some_and(|gap| gap <= TEMPORAL_CORRELATION_WINDOW_SECS);

                if keyword_linked || temporal_linked {
                    adj[i].push(j);
                    adj[j].push(i);
                    edge_keywords.insert((i, j), shared);
                }
            }
        }

        // Extract connected components of size >= 2 as structured cross-domain links.
        let mut visited = vec![false; n];
        let mut links: Vec<CrossDomainLink> = Vec::new();

        for start in 0..n {
            if visited[start] || adj[start].is_empty() {
                continue;
            }
            let mut stack = vec![start];
            let mut component = Vec::new();
            visited[start] = true;
            while let Some(u) = stack.pop() {
                component.push(u);
                for &v in &adj[u] {
                    if !visited[v] {
                        visited[v] = true;
                        stack.push(v);
                    }
                }
            }
            component.sort_unstable();
            if component.len() < 2 {
                continue;
            }

            let mut sources: BTreeSet<String> = BTreeSet::new();
            let mut domains: BTreeSet<String> = BTreeSet::new();
            let mut evidence_ids: Vec<String> = Vec::with_capacity(component.len());
            let mut shared_kw: BTreeSet<String> = BTreeSet::new();
            let mut min_ts: Option<i64> = None;
            let mut max_ts: Option<i64> = None;

            for &idx in &component {
                let c = &citations[idx];
                sources.insert(c.source_type.clone());
                if !c.domain.is_empty() {
                    domains.insert(c.domain.clone());
                }
                evidence_ids.push(c.evidence_id.clone());
                if c.ts_epoch > 0 {
                    min_ts = Some(min_ts.map_or(c.ts_epoch, |m| m.min(c.ts_epoch)));
                    max_ts = Some(max_ts.map_or(c.ts_epoch, |m| m.max(c.ts_epoch)));
                }
            }

            for a_pos in 0..component.len() {
                for b_pos in (a_pos + 1)..component.len() {
                    let pair = (component[a_pos], component[b_pos]);
                    if let Some(kws) = edge_keywords.get(&pair) {
                        for kw in kws {
                            shared_kw.insert(kw.clone());
                        }
                    }
                }
            }

            let has_audio = sources.contains("audio");
            let has_calendar = sources.contains("calendar") || domains.contains("calendar");
            let has_work = sources.contains("capture")
                || sources.contains("event")
                || sources.contains("memory")
                || sources.contains("block")
                || domains.contains("work")
                || domains.contains("engineering");

            let kind = if (has_audio || has_calendar) && has_work {
                "meeting_to_work"
            } else if has_audio && has_calendar {
                "meeting_alignment"
            } else {
                "cross_domain_correlation"
            };

            let sources_vec: Vec<String> = sources.into_iter().collect();
            let shared_vec: Vec<String> = shared_kw.into_iter().take(5).collect();

            let mut detail_parts = Vec::new();
            if !shared_vec.is_empty() {
                detail_parts.push(format!("shared topics: {}", shared_vec.join(", ")));
            }
            if let (Some(lo), Some(hi)) = (min_ts, max_ts) {
                let span_mins = ((hi - lo) / 60).max(0);
                if span_mins <= 60 {
                    detail_parts.push(format!("within {span_mins} min window"));
                } else {
                    let span_hours = ((hi - lo) as f64 / 3600.0).ceil() as i64;
                    detail_parts.push(format!("within {span_hours}h window"));
                }
            }

            let detail_suffix = if detail_parts.is_empty() {
                String::new()
            } else {
                format!(" ({})", detail_parts.join("; "))
            };

            links.push(CrossDomainLink {
                kind: kind.to_string(),
                summary: format!(
                    "Connected {} verifiable evidence items across [{}]{detail_suffix}.",
                    component.len(),
                    sources_vec.join(", ")
                ),
                sources: sources_vec,
                evidence_ids,
                shared_keywords: shared_vec,
            });
        }

        // Fallback provenance chain when multiple domains/sources matched without pairwise overlap.
        if links.is_empty() {
            let distinct_domains: BTreeSet<String> = citations
                .iter()
                .filter(|c| !c.domain.is_empty())
                .map(|c| c.domain.clone())
                .collect();
            let distinct_sources: BTreeSet<String> =
                citations.iter().map(|c| c.source_type.clone()).collect();
            if distinct_domains.len() > 1 || distinct_sources.len() > 1 {
                let domains_list: Vec<String> = distinct_domains.into_iter().collect();
                let sources_list: Vec<String> = distinct_sources.into_iter().collect();
                let evidence_ids: Vec<String> =
                    citations.iter().map(|c| c.evidence_id.clone()).collect();
                links.push(CrossDomainLink {
                    kind: "provenance_chain".to_string(),
                    summary: format!(
                        "Connected {} verifiable citations across domains [{}].",
                        citations.len(),
                        if domains_list.is_empty() {
                            sources_list.join(", ")
                        } else {
                            domains_list.join(", ")
                        }
                    ),
                    sources: sources_list,
                    evidence_ids,
                    shared_keywords: Vec::new(),
                });
            }
        }

        links.truncate(5);
        links
    }

    async fn synthesize_local_edge(
        &self,
        question: &str,
        citations: &[AskCitation],
        links: &[CrossDomainLink],
        edge: &dyn EdgeInferenceBackend,
    ) -> Result<String, MemoryError> {
        let system_prompt = "You are Lavania's local personal memory assistant. \
Answer the user's question concisely in clean English grounded ONLY in the numbered evidence snippets. \
Include inline citation markers like [1], [2]. Return ONLY JSON: {\"answer\":\"...\"}.";
        let user_prompt = build_synthesis_prompt(question, citations, links);
        let response = edge.chat_json(system_prompt, &user_prompt).await?;
        extract_answer_from_json(&response).ok_or_else(|| {
            MemoryError::Edge(EdgeError::InvalidResponse(
                "edge ask response missing non-empty 'answer' field".to_string(),
            ))
        })
    }

    async fn synthesize_firewalled_cloud(
        &self,
        question: &str,
        citations: &[AskCitation],
        links: &[CrossDomainLink],
        cloud_ctx: &FirewalledCloudContext,
        model: &str,
    ) -> Result<(String, usize), MemoryError> {
        let raw_prompt_text = format!(
            "You are Lavania's firewalled personal memory assistant. \
Answer concisely in clean English grounded ONLY in the provided evidence snippets, preserving any [CATEGORY_N] placeholders verbatim.\n\n{}",
            build_synthesis_prompt(question, citations, links)
        );
        // Strictly wrap untrusted content in RawText and pass through the 3-layer PrivacyFirewall.
        let raw_text = RawText::new(raw_prompt_text);
        let scrubbed: ScrubbedPayload = cloud_ctx
            .firewall
            .prepare_outbound(&raw_text, cloud_ctx.pii_extractor.as_deref())?;
        let redactions = scrubbed.redaction_count();

        // Outbound cloud transport accepts ONLY `&ScrubbedPayload` at compile time.
        let cloud_resp = cloud_ctx.transport.send_scrubbed(&scrubbed, model).await?;

        // Rehydrate L2 pseudonym placeholders locally using the PseudonymVault.
        let rehydrated = cloud_ctx.firewall.rehydrate(&cloud_resp.content)?;
        let cleaned = rehydrated.trim().to_string();
        if cleaned.is_empty() {
            return Ok((
                synthesize_offline_answer(question, citations, links),
                redactions,
            ));
        }
        Ok((cleaned, redactions))
    }
}

fn build_synthesis_prompt(
    question: &str,
    citations: &[AskCitation],
    links: &[CrossDomainLink],
) -> String {
    let mut prompt = format!("Question: {question}\n\nEvidence:\n");
    for (idx, c) in citations.iter().take(8).enumerate() {
        let ts = c.timestamp.as_deref().unwrap_or("unknown time");
        let app = c.app_name.as_deref().unwrap_or(&c.source_type);
        let speaker_part = c
            .speaker
            .as_deref()
            .map(|s| format!(" speaker={s}"))
            .unwrap_or_default();
        prompt.push_str(&format!(
            "[{}] ({} / {}, {}{}) {}: {}\n",
            idx + 1,
            c.source_type,
            app,
            ts,
            speaker_part,
            c.title,
            clip_str(&c.excerpt, 280)
        ));
    }
    if !links.is_empty() {
        prompt.push_str("\nCross-Domain Links:\n");
        for link in links {
            prompt.push_str(&format!("- [{}] {}\n", link.kind, link.summary));
        }
    }
    prompt
}

fn extract_answer_from_json(value: &serde_json::Value) -> Option<String> {
    if let Some(s) = value.as_str() {
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    for key in ["answer", "summary", "response", "text", "content"] {
        if let Some(s) = value.get(key).and_then(|v| v.as_str()) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn synthesize_offline_answer(
    question: &str,
    citations: &[AskCitation],
    links: &[CrossDomainLink],
) -> String {
    let bullets: Vec<String> = citations
        .iter()
        .take(3)
        .enumerate()
        .map(|(i, c)| {
            let ctx = c
                .speaker
                .as_deref()
                .map(|s| format!(" ({s})"))
                .or_else(|| c.app_name.as_deref().map(|a| format!(" ({a})")))
                .unwrap_or_default();
            format!(
                "[{}] {}{}: {}",
                i + 1,
                c.title,
                ctx,
                clip_str(&c.quote, 150)
            )
        })
        .collect();

    let mut answer = format!(
        "Found {} verifiable local evidence match(es) for \"{}\":\n{}",
        citations.len(),
        question,
        bullets.join("\n")
    );
    if let Some(first_link) = links.first() {
        answer.push_str(&format!("\nCross-domain link: {}", first_link.summary));
    }
    answer
}

fn resolve_since_epoch(req: &AskRequest) -> Option<i64> {
    if req.since_epoch.is_some() {
        return req.since_epoch;
    }
    req.days.filter(|&d| d > 0).map(|d| {
        Utc::now()
            .timestamp()
            .saturating_sub(d.saturating_mul(86_400))
    })
}

fn normalize_filter_list(values: Option<&[String]>) -> Option<Vec<String>> {
    let vals = values?;
    let cleaned: Vec<String> = vals
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "all" && s != "*")
        .collect();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

#[allow(clippy::too_many_arguments)]
fn passes_filters(
    domain: &str,
    source_type: &str,
    app_name: Option<&str>,
    ts_epoch: i64,
    allowed_domains: Option<&[String]>,
    source_types: Option<&[String]>,
    app_filter: Option<&str>,
    since_epoch: Option<i64>,
) -> bool {
    if let Some(since) = since_epoch {
        if ts_epoch > 0 && ts_epoch < since {
            return false;
        }
    }
    if let Some(domains) = allowed_domains {
        let d_lower = domain.trim().to_ascii_lowercase();
        if !domains.iter().any(|allowed| allowed == &d_lower) {
            return false;
        }
    }
    if let Some(sources) = source_types {
        let s_lower = source_type.trim().to_ascii_lowercase();
        if !sources.iter().any(|allowed| allowed == &s_lower) {
            return false;
        }
    }
    if let Some(app_needle) = app_filter {
        let needle = app_needle.to_ascii_lowercase();
        let matched = app_name
            .map(|a| a.to_ascii_lowercase().contains(&needle))
            .unwrap_or(false);
        if !matched {
            return false;
        }
    }
    true
}

fn default_source_for_namespace(namespace: &str) -> &'static str {
    if namespace == NAMESPACE_MEMORIES {
        "memory"
    } else if namespace == NAMESPACE_AUDIO {
        "audio"
    } else {
        "event"
    }
}

fn default_domain_for_source(source_type: &str) -> &'static str {
    match source_type {
        "calendar" => "calendar",
        "audio" => "audio",
        "health" => "health",
        "obsidian" | "notion" | "folder" => "notes",
        _ => "work",
    }
}

fn canonical_evidence_id(source_type: &str, raw_id: &str) -> String {
    let trimmed = raw_id.trim();
    if trimmed.contains(':') {
        trimmed.to_string()
    } else {
        format!("{source_type}:{trimmed}")
    }
}

fn merge_citation(map: &mut HashMap<String, AskCitation>, incoming: AskCitation) {
    match map.get_mut(&incoming.evidence_id) {
        Some(existing) => {
            if incoming.score > existing.score {
                existing.score = incoming.score;
            }
            if existing.window_title.is_none() && incoming.window_title.is_some() {
                existing.window_title = incoming.window_title;
            }
            if existing.url_domain.is_none() && incoming.url_domain.is_some() {
                existing.url_domain = incoming.url_domain;
            }
            if existing.speaker.is_none() && incoming.speaker.is_some() {
                existing.speaker = incoming.speaker;
            }
            if existing.app_name.is_none() && incoming.app_name.is_some() {
                existing.app_name = incoming.app_name;
            }
            if existing.timestamp.is_none() && incoming.timestamp.is_some() {
                existing.timestamp = incoming.timestamp;
            }
            if existing.ts_epoch == 0 && incoming.ts_epoch > 0 {
                existing.ts_epoch = incoming.ts_epoch;
            }
            if incoming.excerpt.len() > existing.excerpt.len() {
                existing.excerpt = incoming.excerpt;
                existing.quote = clip_str(&existing.excerpt, 240);
            }
        }
        None => {
            map.insert(incoming.evidence_id.clone(), incoming);
        }
    }
}

fn timeline_item_to_citation(item: TimelineItem, score: f32) -> AskCitation {
    let evidence_id = canonical_evidence_id(&item.source_type, &item.evidence_id);
    AskCitation {
        id: evidence_id.clone(),
        evidence_id,
        source_type: item.source_type,
        domain: item.domain,
        timestamp: if item.timestamp.trim().is_empty() {
            format_epoch_iso(item.ts_epoch)
        } else {
            Some(item.timestamp)
        },
        ts_epoch: item.ts_epoch,
        app_name: item.app_name,
        window_title: item.window_title,
        url_domain: item.url_domain,
        speaker: item.speaker,
        title: clip_str(&item.summary, 120),
        quote: clip_str(&item.excerpt, 240),
        excerpt: item.excerpt,
        score,
        is_direct_evidence: true,
    }
}

fn memory_to_citation(mem: MemoryRecord, ts_epoch: i64, score: f32) -> AskCitation {
    let evidence_id = canonical_evidence_id("memory", &mem.id);
    AskCitation {
        id: evidence_id.clone(),
        evidence_id,
        source_type: "memory".to_string(),
        domain: mem.domain,
        timestamp: Some(mem.updated_at),
        ts_epoch,
        app_name: Some("Memory".to_string()),
        window_title: if mem.path.trim().is_empty() {
            None
        } else {
            Some(mem.path)
        },
        url_domain: None,
        speaker: None,
        title: clip_str(&mem.title, 120),
        quote: clip_str(&mem.content, 240),
        excerpt: mem.content,
        score,
        is_direct_evidence: true,
    }
}

fn audio_to_citation(rec: AudioTranscriptRecord, score: f32) -> AskCitation {
    let evidence_id = canonical_evidence_id("audio", &rec.id);
    let title = if rec.title.trim().is_empty() {
        format!("Audio Transcript ({})", rec.speaker)
    } else {
        rec.title
    };
    AskCitation {
        id: evidence_id.clone(),
        evidence_id,
        source_type: "audio".to_string(),
        domain: "audio".to_string(),
        timestamp: if rec.started_at.trim().is_empty() {
            format_epoch_iso(rec.ts_epoch)
        } else {
            Some(rec.started_at)
        },
        ts_epoch: rec.ts_epoch,
        app_name: Some("Audio".to_string()),
        window_title: Some(title.clone()),
        url_domain: None,
        speaker: Some(rec.speaker),
        title: clip_str(&title, 120),
        quote: clip_str(&rec.transcript_text, 240),
        excerpt: rec.transcript_text,
        score,
        is_direct_evidence: true,
    }
}

fn extract_query_terms(question: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    question
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .map(|w| w.to_ascii_lowercase())
        .filter(|w| w.len() >= 3 && !STOP_WORDS.contains(&w.as_str()))
        .filter(|w| seen.insert(w.clone()))
        .collect()
}

fn extract_keywords(text: &str) -> BTreeSet<String> {
    text.split(|c: char| !c.is_alphanumeric() && c != '_')
        .map(|w| w.to_ascii_lowercase())
        .filter(|w| w.len() >= 4 && !STOP_WORDS.contains(&w.as_str()))
        .filter(|w| !w.chars().all(|c| c.is_ascii_digit()))
        .collect()
}

fn match_and_score_fields(question: &str, query_terms: &[String], fields: &[&str]) -> Option<f32> {
    let haystack = fields.join(" ").to_ascii_lowercase();
    let q_lower = question.trim().to_ascii_lowercase();
    let exact = !q_lower.is_empty() && haystack.contains(&q_lower);
    if !exact && query_terms.is_empty() {
        return None;
    }
    let matched_terms = query_terms
        .iter()
        .filter(|t| haystack.contains(t.as_str()))
        .count();
    if !exact && matched_terms == 0 {
        return None;
    }
    Some(score_lexical_fallback(question, query_terms, fields, exact))
}

/// Calibrated lexical fallback score strictly in `(0.0005..=0.0045)` so genuine embedded
/// SQLite FTS5 hybrid RRF scores (`~0.012..=0.0164`) retain primary ranking authority.
fn score_lexical_fallback(
    question: &str,
    query_terms: &[String],
    fields: &[&str],
    exact_match: bool,
) -> f32 {
    let haystack = fields.join(" ").to_ascii_lowercase();
    let ratio = if query_terms.is_empty() {
        if exact_match || haystack.contains(&question.to_ascii_lowercase()) {
            1.0
        } else {
            0.25
        }
    } else {
        let hits = query_terms
            .iter()
            .filter(|t| haystack.contains(t.as_str()))
            .count();
        (hits as f32) / (query_terms.len() as f32)
    };
    let exact_bonus = if exact_match { 0.0015 } else { 0.0 };
    (0.0005 + 0.0025 * ratio + exact_bonus).min(0.0045)
}

fn clip_str(s: &str, max_chars: usize) -> String {
    let trimmed = s.trim();
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_string();
    }
    let head: String = trimmed.chars().take(max_chars.saturating_sub(1)).collect();
    format!("{head}…")
}

fn format_epoch_iso(epoch: i64) -> Option<String> {
    if epoch <= 0 {
        return None;
    }
    DateTime::<Utc>::from_timestamp(epoch, 0).map(|dt| dt.to_rfc3339())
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
