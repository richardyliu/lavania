//! Lavania Rust Core — SQLite OLTP Store, SQLite FTS5 + Vector Hybrid Search Index,
//! Legacy Python `index.db` Read Bridge, and Scoped Visitor Access Store.

pub mod access_store;
pub mod legacy_reader;
pub mod search_index;
pub mod sqlite;

use std::path::Path;

use chrono::{DateTime, NaiveDateTime, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use access_store::{
    hash_token, verify_token_hash, AccessAuditEntry, AccessStore, TOKEN_PREFIX,
};
pub use legacy_reader::LegacyIndexReader;
pub use search_index::{
    deterministic_hash_embed, LocalSearchIndex, DEFAULT_CACHE_MB, DEFAULT_EMBED_DIM,
    NAMESPACE_EVENTS, NAMESPACE_MEMORIES,
};
pub use sqlite::{AudioTranscriptRecord, EventRecord, GuardStatEntry, MemoryRecord, SqliteStore};

/// Errors returned by the Lavania storage subsystem.
#[derive(Debug, Error)]
pub enum StoreError {
    /// SQLite error.
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// Local search index error.
    #[error("search index error: {0}")]
    SearchIndex(String),
    /// Access policy denied the operation.
    #[error("access denied: {0}")]
    AccessDenied(String),
    /// I/O error.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// Serialization error.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    /// Record not found.
    #[error("not found: {0}")]
    NotFound(String),
}

/// Normalized timeline/evidence item returned across SQLite and legacy DB.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimelineItem {
    pub id: String,
    pub evidence_id: String,
    pub timestamp: String,
    pub ts_epoch: i64,
    pub source_type: String,
    pub domain: String,
    pub app_name: Option<String>,
    pub window_title: Option<String>,
    pub url_domain: Option<String>,
    pub speaker: Option<String>,
    pub summary: String,
    pub excerpt: String,
}

/// Verifiable evidence record with surrounding timeline context.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceContext {
    pub evidence_id: String,
    pub source_type: String,
    pub timestamp: Option<String>,
    pub app_name: Option<String>,
    pub window_title: Option<String>,
    pub url_domain: Option<String>,
    pub speaker: Option<String>,
    pub title: String,
    pub excerpt: String,
    pub surrounding_events: Vec<TimelineItem>,
}

/// Document payload indexed inside the local SQLite FTS5 + vector search index.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LavaniaDoc {
    pub id: String,
    pub text: String,
    pub vector: Option<Vec<f32>>,
    pub domain: String,
    pub source_type: String,
    pub app_name: String,
    pub ts_epoch: i64,
    pub payload_json: serde_json::Value,
}

/// Hybrid search request against the local SQLite FTS5 + vector search index.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SearchRequest {
    pub query_text: String,
    pub query_vector: Option<Vec<f32>>,
    pub allowed_domains: Option<Vec<String>>,
    pub source_types: Option<Vec<String>>,
    pub app_filter: Option<String>,
    pub since_epoch: Option<i64>,
    pub top_k: usize,
}

/// Single hybrid search hit returned by the local search index.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchHit {
    pub id: String,
    pub score: f32,
    pub domain: String,
    pub source_type: String,
    pub app_name: String,
    pub ts_epoch: i64,
    pub excerpt: String,
    pub payload_json: serde_json::Value,
}

/// Local SQLite FTS5 search index status report.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SearchIndexStatus {
    pub db_path: String,
    pub backend: String,
    pub namespaces: Vec<String>,
    pub document_count: u64,
    pub cache_budget_mb: usize,
}

/// Scoped agent access policy record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentAccessPolicy {
    pub agent_id: String,
    pub display_name: String,
    pub allowed_domains: Vec<String>,
    pub allow_receipts: bool,
    pub allow_writes: bool,
    pub max_lookback_days: Option<i64>,
    pub status: String,
}

/// Scoped access verification outcome.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessDecision {
    pub allowed: bool,
    pub agent_id: Option<String>,
    pub reason: String,
    pub allowed_domains: Option<Vec<String>>,
    pub allow_receipts: bool,
    pub max_lookback_days: Option<i64>,
}

/// Returns the default local SQLite search index status for `data_root`.
pub fn default_search_index_status(data_root: &Path) -> SearchIndexStatus {
    SearchIndexStatus {
        db_path: data_root.join("search_index.db").display().to_string(),
        backend: "sqlite_fts5_hybrid".to_string(),
        namespaces: vec![NAMESPACE_EVENTS.to_string(), NAMESPACE_MEMORIES.to_string()],
        document_count: 0,
        cache_budget_mb: DEFAULT_CACHE_MB,
    }
}

/// Parses an RFC 3339, ISO-8601, SQLite timestamp, or integer Unix epoch string into UTC seconds.
pub(crate) fn parse_timestamp_epoch(raw: &str) -> Option<i64> {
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
        "%Y-%m-%d",
    ] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(trimmed, fmt) {
            return Some(Utc.from_utc_datetime(&naive).timestamp());
        }
    }
    if let Ok(date) = chrono::NaiveDate::parse_from_str(trimmed, "%Y-%m-%d") {
        if let Some(naive) = date.and_hms_opt(0, 0, 0) {
            return Some(Utc.from_utc_datetime(&naive).timestamp());
        }
    }
    trimmed.parse::<i64>().ok()
}

/// Formats a UTC Unix timestamp in seconds as RFC 3339.
pub(crate) fn format_epoch_rfc3339(epoch: i64) -> String {
    DateTime::<Utc>::from_timestamp(epoch, 0)
        .unwrap_or_else(Utc::now)
        .to_rfc3339()
}

/// Clips text safely on a UTF-8 character boundary for concise summaries.
pub(crate) fn clip_text(text: &str, max_chars: usize) -> String {
    let cleaned = text.trim();
    if cleaned.chars().count() <= max_chars {
        return cleaned.to_string();
    }
    let prefix: String = cleaned.chars().take(max_chars.saturating_sub(1)).collect();
    format!("{prefix}…")
}

/// Extracts the host/domain portion from a URL string without pulling in a full URL parser.
pub(crate) fn extract_url_domain(raw_url: Option<&str>) -> Option<String> {
    let raw = raw_url?.trim();
    if raw.is_empty() {
        return None;
    }
    let without_scheme = raw.split_once("://").map(|(_, rest)| rest).unwrap_or(raw);
    let authority = without_scheme.split('/').next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("");
    let host = host_port
        .split(':')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if host.is_empty() {
        None
    } else {
        Some(host)
    }
}
