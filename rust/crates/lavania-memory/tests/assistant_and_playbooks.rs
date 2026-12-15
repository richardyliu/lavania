//! Comprehensive integration tests for `lavania-memory`:
//! - Hybrid `AskEngine` (Local SQLite FTS5 + SQLite v1 + Legacy `index.db` provenance, Roaring Bitmap
//!   filtering, cross-domain link detection, Sovereign Local Liquid AI LFM edge, and Firewalled Cloud zero-leak
//!   synthesis + local rehydration)
//! - `BriefAndAutoListEngine` (Daily Brief compilation/persistence + Auto-List extraction & strict
//!   preservation of user `done` / `dismissed` statuses across subsequent refreshes)
//! - `PlaybookRunner` (4 built-in templates, CRUD, toggle, real execution against local SQLite +
//!   SQLite FTS5 memory, and redacted `.lavania-playbook.json` export/import round-trip)

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{TimeZone, Utc};
use lavania_edge::{CloudResponse, EdgeError, MockEdgeBackend};
use lavania_memory::ask::{
    AskEngine, AskRequest, CloudSynthesisTransport, FirewalledCloudContext, NAMESPACE_AUDIO,
};
use lavania_memory::brief::BriefAndAutoListEngine;
use lavania_memory::playbooks::{
    PlaybookRunner, PlaybookUpsert, BUILTIN_PLAYBOOK_IDS, PLAYBOOK_SCHEMA_VERSION,
};
use lavania_memory::MemoryError;
use lavania_privacy::{
    FirewallConfig, LocalPiiExtractor, PiiSpan, PrivacyError, PrivacyFirewall, PseudonymVault,
    ScrubbedPayload,
};
use lavania_store::{
    AudioTranscriptRecord, EventRecord, LavaniaDoc, LegacyIndexReader, LocalSearchIndex,
    MemoryRecord, SqliteStore, NAMESPACE_EVENTS, NAMESPACE_MEMORIES,
};
use parking_lot::Mutex;
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use tempfile::TempDir;

struct TestHarness {
    tmp: TempDir,
    sqlite: Arc<SqliteStore>,
    search_index: Arc<LocalSearchIndex>,
}

impl TestHarness {
    fn new() -> Self {
        let tmp = TempDir::new().expect("create tempdir");
        let sqlite = Arc::new(
            SqliteStore::open(&tmp.path().join("lavania.db")).expect("open v1 sqlite store"),
        );
        let search_index = Arc::new(
            LocalSearchIndex::open_default(tmp.path()).expect("open local SQLite FTS5 store"),
        );
        Self {
            tmp,
            sqlite,
            search_index,
        }
    }

    fn create_legacy_index(&self) -> Arc<LegacyIndexReader> {
        let legacy_path = self.tmp.path().join("index.db");
        let conn = Connection::open(&legacy_path).expect("create legacy index.db");
        conn.execute_batch(
            r#"
            CREATE TABLE captures (
                id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                app_name TEXT,
                window_title TEXT,
                focused_value TEXT,
                visible_text TEXT,
                url TEXT
            );
            CREATE TABLE calendar_events (
                id TEXT PRIMARY KEY,
                calendar_name TEXT NOT NULL,
                title TEXT NOT NULL,
                start_at TEXT NOT NULL,
                end_at TEXT NOT NULL,
                location TEXT,
                notes TEXT
            );
            "#,
        )
        .expect("init legacy schema");

        let now_iso = Utc::now().to_rfc3339();
        conn.execute(
            r#"
            INSERT INTO captures (id, timestamp, app_name, window_title, focused_value, visible_text, url)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            "#,
            params![
                "leg_cap_01",
                now_iso,
                "Safari",
                "Quantum Telemetry Architecture RFC",
                "Reviewed Quantum Telemetry legacy benchmark results from Q3",
                "Quantum Telemetry legacy benchmark notes",
                "https://docs.example.com/quantum-telemetry"
            ],
        )
        .expect("insert legacy capture");
        drop(conn);

        Arc::new(LegacyIndexReader::open_readonly(&legacy_path).expect("open legacy readonly"))
    }
}

/// Recording cloud transport strictly accepting `&ScrubbedPayload` to prove zero raw leaks.
struct RecordingCloudTransport {
    observed_payloads: Mutex<Vec<String>>,
    reply_template: String,
}

impl RecordingCloudTransport {
    fn new(reply_template: impl Into<String>) -> Self {
        Self {
            observed_payloads: Mutex::new(Vec::new()),
            reply_template: reply_template.into(),
        }
    }

    fn observed(&self) -> Vec<String> {
        self.observed_payloads.lock().clone()
    }
}

#[async_trait]
impl CloudSynthesisTransport for RecordingCloudTransport {
    async fn send_scrubbed(
        &self,
        payload: &ScrubbedPayload,
        model: &str,
    ) -> Result<CloudResponse, EdgeError> {
        self.observed_payloads
            .lock()
            .push(payload.as_str().to_string());
        Ok(CloudResponse {
            content: self.reply_template.clone(),
            model: model.to_string(),
        })
    }
}

/// Deterministic local L1 PII extractor for offline firewalled-cloud & export tests.
struct StaticPiiExtractor {
    spans: Vec<(&'static str, &'static str)>,
}

impl LocalPiiExtractor for StaticPiiExtractor {
    fn extract_spans(&self, text: &str) -> Result<Vec<PiiSpan>, PrivacyError> {
        let mut out = Vec::new();
        for &(entity_type, value) in &self.spans {
            if let Some(pos) = text.find(value) {
                out.push(PiiSpan {
                    start: pos,
                    end: pos + value.len(),
                    entity_type: entity_type.to_string(),
                    value: value.to_string(),
                });
            }
        }
        Ok(out)
    }
}

#[tokio::test]
async fn test_ask_hybrid_sqlite_fts5_ranking_roaring_filters_legacy_merge_and_dedup() {
    let h = TestHarness::new();
    let legacy = h.create_legacy_index();

    let now = Utc::now();
    let now_iso = now.to_rfc3339();
    let now_epoch = now.timestamp();
    let old_epoch = now_epoch - 60 * 86_400; // 60 days ago

    // 1. Insert primary work event in both SQLite and SQLite FTS5 (verifies deduplication + SQLite FTS5 ranking).
    h.sqlite
        .insert_event(&EventRecord {
            id: "evt_search_01".to_string(),
            ts: now_iso.clone(),
            ts_epoch: now_epoch,
            source_type: "capture".to_string(),
            domain: "work".to_string(),
            app_name: Some("Zed".to_string()),
            window_title: Some("search_index.rs".to_string()),
            url_domain: Some("github.com".to_string()),
            speaker: None,
            text_scrubbed:
                "Implemented SQLite FTS5 RaBitQ vector quantization and Roaring Bitmap attribute filters for Lavania"
                    .to_string(),
            metadata_json: json!({}),
            indexed_in_search: true,
        })
        .expect("insert event");

    h.search_index
        .upsert_document(
            NAMESPACE_EVENTS,
            LavaniaDoc {
                id: "capture:evt_search_01".to_string(),
                text: "Implemented SQLite FTS5 RaBitQ vector quantization and Roaring Bitmap attribute filters for Lavania"
                    .to_string(),
                vector: None,
                domain: "work".to_string(),
                source_type: "capture".to_string(),
                app_name: "Zed".to_string(),
                ts_epoch: now_epoch,
                payload_json: json!({
                    "title": "SQLite FTS5 RaBitQ Implementation",
                    "window_title": "search_index.rs",
                    "url_domain": "github.com",
                    "timestamp": now_iso,
                }),
            },
        )
        .await
        .expect("upsert search_index event");

    // 2. Insert a second SQLite FTS5 document in a different domain ("personal") to verify Roaring Bitmap domain filtering.
    h.search_index
        .upsert_document(
            NAMESPACE_MEMORIES,
            LavaniaDoc {
                id: "memory:mem_personal_01".to_string(),
                text: "Personal grocery reminder unrelated to RaBitQ quantization".to_string(),
                vector: None,
                domain: "personal".to_string(),
                source_type: "memory".to_string(),
                app_name: "Notes".to_string(),
                ts_epoch: now_epoch,
                payload_json: json!({
                    "title": "Grocery List",
                    "timestamp": now_iso,
                }),
            },
        )
        .await
        .expect("upsert personal memory");

    // 3. Insert an old work memory outside a 7-day lookback to verify `since_epoch` filtering.
    h.search_index
        .upsert_document(
            NAMESPACE_MEMORIES,
            LavaniaDoc {
                id: "memory:mem_old_01".to_string(),
                text: "Archived SQLite FTS5 RaBitQ prototype notes from two months ago".to_string(),
                vector: None,
                domain: "work".to_string(),
                source_type: "memory".to_string(),
                app_name: "Memory".to_string(),
                ts_epoch: old_epoch,
                payload_json: json!({
                    "title": "Archived Prototype",
                }),
            },
        )
        .await
        .expect("upsert old memory");

    // 4. Insert an audio transcript in SQLite FTS5 `lavania_audio` + SQLite `audio_transcripts`.
    h.sqlite
        .insert_audio_transcript(&AudioTranscriptRecord {
            id: "aud_01".to_string(),
            session_id: "sess_01".to_string(),
            started_at: now_iso.clone(),
            ended_at: now_iso.clone(),
            ts_epoch: now_epoch,
            source_kind: "meeting_system".to_string(),
            title: "Rust Core Architecture Sync".to_string(),
            speaker: "Alex".to_string(),
            language: "en".to_string(),
            transcript_text: "Confirmed RaBitQ hybrid search latency stays under 5ms locally."
                .to_string(),
            engine: "mock".to_string(),
            confidence: 0.96,
            duration_seconds: 18.0,
            created_at: now_iso.clone(),
        })
        .expect("insert audio");

    h.search_index
        .upsert_document(
            NAMESPACE_AUDIO,
            LavaniaDoc {
                id: "aud_01".to_string(),
                text: "Rust Core Architecture Sync Alex: Confirmed RaBitQ hybrid search latency stays under 5ms locally."
                    .to_string(),
                vector: None,
                domain: "audio".to_string(),
                source_type: "audio".to_string(),
                app_name: "Audio".to_string(),
                ts_epoch: now_epoch,
                payload_json: json!({
                    "title": "Rust Core Architecture Sync",
                    "speaker": "Alex",
                    "timestamp": now_iso,
                }),
            },
        )
        .await
        .expect("upsert search_index audio");

    let engine = AskEngine::new(Arc::clone(&h.sqlite), Arc::clone(&h.search_index))
        .with_legacy(Some(Arc::clone(&legacy)));

    // Query with domain filter ["work"] and days = 7: should exclude "personal", "audio", and old memory.
    let work_only = engine
        .ask(AskRequest {
            question: "SQLite FTS5 RaBitQ Roaring Bitmap".to_string(),
            days: Some(7),
            allowed_domains: Some(vec!["work".to_string()]),
            source_types: None,
            app_filter: None,
            top_k: Some(8),
            include_chains: true,
            allow_cloud: false,
            cloud_model: None,
            since_epoch: None,
        })
        .await
        .expect("ask work only");

    assert_eq!(work_only.mode, "local_hybrid");
    assert_eq!(work_only.redactions_applied, 0);
    assert!(
        !work_only.citations.is_empty(),
        "expected SQLite FTS5 work citation"
    );
    assert_eq!(work_only.citations[0].evidence_id, "capture:evt_search_01");
    assert_eq!(work_only.citations[0].app_name.as_deref(), Some("Zed"));
    assert_eq!(
        work_only.citations[0].window_title.as_deref(),
        Some("search_index.rs")
    );
    assert_eq!(
        work_only.citations[0].url_domain.as_deref(),
        Some("github.com")
    );
    assert!(work_only.citations[0].score > 0.0);
    // Deduplication check: `capture:evt_search_01` must appear exactly once despite living in both SQLite FTS5 & SQLite.
    let dup_count = work_only
        .citations
        .iter()
        .filter(|c| c.evidence_id == "capture:evt_search_01")
        .count();
    assert_eq!(dup_count, 1, "duplicate evidence_id must be deduplicated");
    assert!(
        work_only
            .citations
            .iter()
            .all(|c| c.domain == "work" && c.evidence_id != "memory:mem_old_01"),
        "Roaring Bitmap domain & since_epoch filters must exclude personal and expired entries"
    );

    // Query targeting legacy `index.db` item confirms seamless fallback merge.
    let legacy_res = engine
        .ask(AskRequest {
            question: "Quantum Telemetry legacy benchmark".to_string(),
            days: Some(7),
            include_chains: true,
            ..Default::default()
        })
        .await
        .expect("ask legacy");
    assert!(
        legacy_res
            .citations
            .iter()
            .any(|c| c.evidence_id == "capture:leg_cap_01"),
        "expected legacy index.db citation merged into AskEngine results"
    );

    // Query filtering strictly to source_type = ["audio"] returns the speaker provenance.
    let audio_res = engine
        .ask(AskRequest {
            question: "RaBitQ hybrid search latency".to_string(),
            days: Some(7),
            source_types: Some(vec!["audio".to_string()]),
            include_chains: false,
            ..Default::default()
        })
        .await
        .expect("ask audio");
    assert_eq!(audio_res.citations.len(), 1);
    assert_eq!(audio_res.citations[0].evidence_id, "audio:aud_01");
    assert_eq!(audio_res.citations[0].speaker.as_deref(), Some("Alex"));
    assert!(audio_res.cross_domain_links.is_empty());
}

#[tokio::test]
async fn test_ask_cross_domain_link_detection_audio_calendar_and_ide() {
    let h = TestHarness::new();
    let meeting_dt = Utc.with_ymd_and_hms(2026, 12, 15, 10, 0, 0).unwrap();
    let meeting_epoch = meeting_dt.timestamp();
    let ide_epoch = meeting_epoch + 20 * 60; // 20 minutes after meeting start

    // 1. Calendar event at 10:00
    h.sqlite
        .insert_event(&EventRecord {
            id: "cal_compaction_01".to_string(),
            ts: meeting_dt.to_rfc3339(),
            ts_epoch: meeting_epoch,
            source_type: "calendar".to_string(),
            domain: "calendar".to_string(),
            app_name: Some("Calendar".to_string()),
            window_title: Some("Compactor Pipeline Review".to_string()),
            url_domain: None,
            speaker: None,
            text_scrubbed:
                "Calendar meeting: Compactor Pipeline Review covering SQLite FTS5 staging branches"
                    .to_string(),
            metadata_json: json!({}),
            indexed_in_search: true,
        })
        .expect("insert calendar event");

    // 2. Audio transcript at 10:05
    let audio_dt = Utc.with_ymd_and_hms(2026, 12, 15, 10, 5, 0).unwrap();
    h.sqlite
        .insert_audio_transcript(&AudioTranscriptRecord {
            id: "aud_compaction_01".to_string(),
            session_id: "sess_compaction".to_string(),
            started_at: audio_dt.to_rfc3339(),
            ended_at: audio_dt.to_rfc3339(),
            ts_epoch: audio_dt.timestamp(),
            source_kind: "meeting_system".to_string(),
            title: "Compactor Pipeline Review".to_string(),
            speaker: "Jordan".to_string(),
            language: "en".to_string(),
            transcript_text:
                "We agreed to add SQLite FTS5 staging branches to the compactor pipeline this sprint."
                    .to_string(),
            engine: "mock".to_string(),
            confidence: 0.95,
            duration_seconds: 24.0,
            created_at: audio_dt.to_rfc3339(),
        })
        .expect("insert audio transcript");

    // 3. IDE work session at 10:20
    let ide_dt = Utc.with_ymd_and_hms(2026, 12, 15, 10, 20, 0).unwrap();
    h.sqlite
        .insert_event(&EventRecord {
            id: "cap_ide_01".to_string(),
            ts: ide_dt.to_rfc3339(),
            ts_epoch: ide_epoch,
            source_type: "capture".to_string(),
            domain: "work".to_string(),
            app_name: Some("Zed".to_string()),
            window_title: Some("rust/crates/lavania-memory/src/compactor.rs".to_string()),
            url_domain: None,
            speaker: None,
            text_scrubbed:
                "Implementing SQLite FTS5 staging branches inside the compactor pipeline commit path"
                    .to_string(),
            metadata_json: json!({}),
            indexed_in_search: false,
        })
        .expect("insert ide capture");

    let engine = AskEngine::new(Arc::clone(&h.sqlite), Arc::clone(&h.search_index));
    let response = engine
        .ask(AskRequest {
            question: "compactor pipeline SQLite FTS5 staging".to_string(),
            include_chains: true,
            top_k: Some(8),
            ..Default::default()
        })
        .await
        .expect("ask cross domain");

    assert!(
        response.citations.len() >= 3,
        "expected audio, calendar, and IDE citations, got {}",
        response.citations.len()
    );
    assert!(
        !response.cross_domain_links.is_empty(),
        "expected detected cross_domain_links"
    );
    let link = &response.cross_domain_links[0];
    assert_eq!(link.kind, "meeting_to_work");
    assert!(link.sources.contains(&"audio".to_string()));
    assert!(link.sources.contains(&"calendar".to_string()));
    assert!(link.sources.contains(&"capture".to_string()));
    assert!(
        link.shared_keywords
            .iter()
            .any(|kw| kw == "compactor" || kw == "sqlite_fts5" || kw == "staging"),
        "expected shared domain keywords on link, got {:?}",
        link.shared_keywords
    );
}

#[tokio::test]
async fn test_ask_sovereign_local_edge_and_firewalled_cloud_zero_leak_rehydration() {
    let h = TestHarness::new();
    let now_iso = Utc::now().to_rfc3339();
    let now_epoch = Utc::now().timestamp();

    let test_secret = "sk-test-1234567890abcdef1234567890";
    let test_email = "alice.smith@example.com";
    let test_person = "Dr. Elena Vance";

    h.sqlite
        .insert_event(&EventRecord {
            id: "evt_priv_01".to_string(),
            ts: now_iso.clone(),
            ts_epoch: now_epoch,
            source_type: "capture".to_string(),
            domain: "work".to_string(),
            app_name: Some("Mail".to_string()),
            window_title: Some("Release Coordination".to_string()),
            url_domain: None,
            speaker: None,
            text_scrubbed: format!(
                "Coordinated release sign-off with {test_person} ({test_email}) using temporary token {test_secret}"
            ),
            metadata_json: json!({}),
            indexed_in_search: false,
        })
        .expect("insert event");

    // 1. Sovereign Local Edge synthesis (Liquid AI LFM mock).
    let edge_ok = Arc::new(MockEdgeBackend::with_json_response(json!({
        "answer": "Local Liquid AI LFM synthesis confirms release sign-off was coordinated [1]."
    })));
    let edge_engine =
        AskEngine::new(Arc::clone(&h.sqlite), Arc::clone(&h.search_index)).with_edge(Some(edge_ok));
    let edge_res = edge_engine
        .ask(AskRequest {
            question: "release sign-off".to_string(),
            include_chains: true,
            ..Default::default()
        })
        .await
        .expect("edge ask");
    assert_eq!(edge_res.mode, "local_edge");
    assert!(edge_res.answer.contains("Local Liquid AI LFM synthesis"));

    // 2. Failing edge falls back cleanly to deterministic offline synthesis (`local_hybrid`).
    let edge_fail = Arc::new(MockEdgeBackend::failing("lfm server offline"));
    let fallback_engine = AskEngine::new(Arc::clone(&h.sqlite), Arc::clone(&h.search_index))
        .with_edge(Some(edge_fail));
    let fallback_res = fallback_engine
        .ask(AskRequest {
            question: "release sign-off".to_string(),
            include_chains: true,
            ..Default::default()
        })
        .await
        .expect("fallback ask");
    assert_eq!(fallback_res.mode, "local_hybrid");
    assert!(fallback_res.answer.contains("verifiable local evidence"));

    // 3. Firewalled Cloud Fail-Closed check: missing L1 extractor MUST block cloud egress.
    let fail_closed_fw = Arc::new(
        PrivacyFirewall::with_in_memory_vault(FirewallConfig::default()).expect("firewall"),
    );
    let blocked_transport = Arc::new(RecordingCloudTransport::new("should never run"));
    let blocked_cloud = FirewalledCloudContext::with_transport(
        fail_closed_fw,
        Arc::clone(&blocked_transport) as Arc<dyn CloudSynthesisTransport>,
        "cloud-model-test",
    );
    let blocked_engine = AskEngine::new(Arc::clone(&h.sqlite), Arc::clone(&h.search_index))
        .with_cloud(Some(blocked_cloud));
    let err = blocked_engine
        .ask(AskRequest {
            question: "release sign-off".to_string(),
            allow_cloud: true,
            ..Default::default()
        })
        .await
        .expect_err("fail-closed firewall without L1 extractor must block egress");
    assert!(
        matches!(
            err,
            MemoryError::Privacy(PrivacyError::FailClosedBlocked(_))
        ),
        "expected FailClosedBlocked, got {err:?}"
    );
    assert!(
        blocked_transport.observed().is_empty(),
        "cloud transport must NEVER be invoked when firewall blocks"
    );

    // 4. Firewalled Cloud Zero-Leak Synthesis + Local Rehydration.
    let firewall = Arc::new(
        PrivacyFirewall::with_in_memory_vault(FirewallConfig::default()).expect("firewall"),
    );
    let extractor = Arc::new(StaticPiiExtractor {
        spans: vec![("PERSON", test_person), ("EMAIL", test_email)],
    });
    let transport = Arc::new(RecordingCloudTransport::new(
        "Summary: [PERSON_1] at [EMAIL_1] coordinated the release sign-off with [SECRET_REDACTED] [1].",
    ));
    let cloud_ctx = FirewalledCloudContext::with_transport(
        Arc::clone(&firewall),
        Arc::clone(&transport) as Arc<dyn CloudSynthesisTransport>,
        "cloud-model-test",
    )
    .with_pii_extractor(extractor);

    let cloud_engine = AskEngine::new(Arc::clone(&h.sqlite), Arc::clone(&h.search_index))
        .with_cloud(Some(cloud_ctx));
    let cloud_res = cloud_engine
        .ask(AskRequest {
            question: "Who coordinated release sign-off?".to_string(),
            allow_cloud: true,
            include_chains: true,
            ..Default::default()
        })
        .await
        .expect("firewalled cloud ask");

    assert_eq!(cloud_res.mode, "firewalled_cloud");
    assert!(
        cloud_res.redactions_applied >= 3,
        "expected L0 secret + L1/L2 person & email redactions, got {}",
        cloud_res.redactions_applied
    );

    // Verify ZERO raw secret or PII crossed the cloud boundary.
    let sent = transport.observed();
    assert_eq!(sent.len(), 1);
    let wire_payload = &sent[0];
    assert!(
        !wire_payload.contains(test_secret),
        "raw API key leaked to cloud!"
    );
    assert!(
        !wire_payload.contains(test_person),
        "raw person name leaked to cloud!"
    );
    assert!(
        !wire_payload.contains(test_email),
        "raw email leaked to cloud!"
    );
    assert!(wire_payload.contains("[SECRET_REDACTED]"));
    assert!(wire_payload.contains("[PERSON_1]"));
    assert!(wire_payload.contains("[EMAIL_1]"));

    // Verify local rehydration restored person & email while hard secret stays permanently masked.
    assert!(cloud_res.answer.contains(test_person));
    assert!(cloud_res.answer.contains(test_email));
    assert!(cloud_res.answer.contains("[SECRET_REDACTED]"));
    assert!(!cloud_res.answer.contains(test_secret));
}

#[tokio::test]
async fn test_daily_brief_generation_persistence_and_swiftui_wire_shape() {
    let h = TestHarness::new();
    let target_date = "2026-12-15";
    let morning = Utc.with_ymd_and_hms(2026, 12, 15, 9, 30, 0).unwrap();
    let midday = Utc.with_ymd_and_hms(2026, 12, 15, 13, 0, 0).unwrap();
    let afternoon = Utc.with_ymd_and_hms(2026, 12, 15, 16, 15, 0).unwrap();

    h.sqlite
        .insert_event(&EventRecord {
            id: "brief_ev_01".to_string(),
            ts: morning.to_rfc3339(),
            ts_epoch: morning.timestamp(),
            source_type: "capture".to_string(),
            domain: "work".to_string(),
            app_name: Some("Zed".to_string()),
            window_title: Some("lavania-memory/src/ask.rs".to_string()),
            url_domain: None,
            speaker: None,
            text_scrubbed:
                "Shipped AskEngine hybrid retrieval and decided to keep SQLite FTS5 RRF scores primary"
                    .to_string(),
            metadata_json: json!({}),
            indexed_in_search: true,
        })
        .expect("insert event 1");

    h.sqlite
        .insert_event(&EventRecord {
            id: "brief_ev_02".to_string(),
            ts: midday.to_rfc3339(),
            ts_epoch: midday.timestamp(),
            source_type: "calendar".to_string(),
            domain: "calendar".to_string(),
            app_name: Some("Calendar".to_string()),
            window_title: Some("Phase 3 Architecture Sync".to_string()),
            url_domain: None,
            speaker: None,
            text_scrubbed:
                "Phase 3 Architecture Sync — blocker: waiting on DMG signing certificate"
                    .to_string(),
            metadata_json: json!({}),
            indexed_in_search: false,
        })
        .expect("insert event 2");

    h.sqlite
        .insert_event(&EventRecord {
            id: "brief_ev_03".to_string(),
            ts: afternoon.to_rfc3339(),
            ts_epoch: afternoon.timestamp(),
            source_type: "capture".to_string(),
            domain: "work".to_string(),
            app_name: Some("Zed".to_string()),
            window_title: Some("lavania-memory/src/brief.rs".to_string()),
            url_domain: None,
            speaker: None,
            text_scrubbed: "TODO: Verify Daily Brief SQLite persistence across restarts"
                .to_string(),
            metadata_json: json!({}),
            indexed_in_search: false,
        })
        .expect("insert event 3");

    h.sqlite
        .upsert_memory(&MemoryRecord {
            id: "mem_brief_01".to_string(),
            path: "memory/work.md".to_string(),
            domain: "work".to_string(),
            title: "Lavania Phase 3 Milestone".to_string(),
            content: "Completed core hybrid Ask and Daily Brief engines in pure Rust.".to_string(),
            confidence: 0.94,
            valid_from: morning.to_rfc3339(),
            valid_until: None,
            updated_at: afternoon.to_rfc3339(),
        })
        .expect("upsert memory");

    h.sqlite
        .insert_audio_transcript(&AudioTranscriptRecord {
            id: "aud_brief_01".to_string(),
            session_id: "sess_brief".to_string(),
            started_at: midday.to_rfc3339(),
            ended_at: midday.to_rfc3339(),
            ts_epoch: midday.timestamp(),
            source_kind: "meeting_system".to_string(),
            title: "Phase 3 Architecture Sync".to_string(),
            speaker: "Taylor".to_string(),
            language: "en".to_string(),
            transcript_text: "Approved shipping pure native lavania-rs in the macOS bundle."
                .to_string(),
            engine: "mock".to_string(),
            confidence: 0.97,
            duration_seconds: 15.0,
            created_at: midday.to_rfc3339(),
        })
        .expect("insert audio");

    let engine = BriefAndAutoListEngine::new(Arc::clone(&h.sqlite)).expect("init brief engine");
    let brief = engine
        .generate_brief(target_date, Some(h.search_index.as_ref()), None, None)
        .await
        .expect("generate daily brief");

    assert_eq!(brief.date, target_date);
    assert_eq!(brief.period_kind, "daily");
    assert_eq!(brief.period_key, target_date);
    assert!(!brief.summary.is_empty());
    assert!(!brief.highlights.is_empty());
    assert!(!brief.focus_areas.is_empty());
    assert!(!brief.meetings.is_empty());
    assert!(!brief.decisions.is_empty());
    assert!(!brief.blockers.is_empty());
    assert!(!brief.open_loops.is_empty());
    assert!(!brief.citations.is_empty());
    assert_eq!(brief.stats.total_events, 3);
    assert_eq!(brief.stats.total_memories, 1);
    assert_eq!(brief.stats.total_audio_segments, 1);
    assert!(brief
        .markdown
        .contains("# Lavania daily Brief (2026-12-15)"));

    // Verify persistence across a brand-new engine handle reading SQLite `daily_briefs`.
    let reopened = BriefAndAutoListEngine::new(Arc::clone(&h.sqlite)).expect("reopen brief engine");
    let by_date = reopened
        .get_brief_for_date(target_date)
        .expect("get_brief_for_date")
        .expect("persisted brief must exist");
    assert_eq!(by_date.id, brief.id);
    assert_eq!(by_date.summary, brief.summary);

    let latest = reopened
        .get_latest_brief()
        .expect("get_latest_brief")
        .expect("latest brief must exist");
    assert_eq!(latest.id, brief.id);

    // Verify SwiftUI `BriefPayload` snake_case wire compatibility.
    let wire: Value = serde_json::to_value(&brief).expect("serialize brief");
    for required_key in [
        "id",
        "period_kind",
        "period_key",
        "summary",
        "accomplishments",
        "decisions",
        "blockers",
        "time_breakdown",
        "citations",
        "generated_at",
        "markdown",
    ] {
        assert!(
            wire.get(required_key).is_some(),
            "BriefPayload missing SwiftUI key '{required_key}'"
        );
    }
}

#[test]
fn test_autolist_extraction_and_strict_status_preservation_across_refreshes() {
    let h = TestHarness::new();
    let now = Utc::now();
    let now_iso = now.to_rfc3339();
    let now_epoch = now.timestamp();
    let upcoming_epoch = now_epoch + 3_600; // 1 hour from now

    h.sqlite
        .insert_event(&EventRecord {
            id: "al_ev_01".to_string(),
            ts: now_iso.clone(),
            ts_epoch: now_epoch,
            source_type: "capture".to_string(),
            domain: "work".to_string(),
            app_name: Some("Zed".to_string()),
            window_title: Some("BENCHMARKS.md".to_string()),
            url_domain: None,
            speaker: None,
            text_scrubbed: "TODO: Benchmark SQLite FTS5 RaBitQ latency under 10k vectors today"
                .to_string(),
            metadata_json: json!({}),
            indexed_in_search: false,
        })
        .expect("insert todo event");

    h.sqlite
        .insert_event(&EventRecord {
            id: "al_ev_02".to_string(),
            ts: now_iso.clone(),
            ts_epoch: now_epoch,
            source_type: "capture".to_string(),
            domain: "work".to_string(),
            app_name: Some("Slack".to_string()),
            window_title: Some("#release".to_string()),
            url_domain: None,
            speaker: None,
            text_scrubbed: "Action item: Send Phase 3 release checklist to QA before Friday"
                .to_string(),
            metadata_json: json!({}),
            indexed_in_search: false,
        })
        .expect("insert action item event");

    h.sqlite
        .insert_event(&EventRecord {
            id: "al_ev_03".to_string(),
            ts: now_iso.clone(),
            ts_epoch: now_epoch,
            source_type: "capture".to_string(),
            domain: "work".to_string(),
            app_name: Some("Notes".to_string()),
            window_title: Some("Sprint Notes".to_string()),
            url_domain: None,
            speaker: None,
            text_scrubbed: "We need to verify zero-Python DMG size after packaging".to_string(),
            metadata_json: json!({}),
            indexed_in_search: false,
        })
        .expect("insert need-to event");

    h.sqlite
        .insert_event(&EventRecord {
            id: "al_cal_01".to_string(),
            ts: chrono::DateTime::<Utc>::from_timestamp(upcoming_epoch, 0)
                .unwrap()
                .to_rfc3339(),
            ts_epoch: upcoming_epoch,
            source_type: "calendar".to_string(),
            domain: "calendar".to_string(),
            app_name: Some("Calendar".to_string()),
            window_title: Some("Quarterly Product Review".to_string()),
            url_domain: None,
            speaker: None,
            text_scrubbed: "Quarterly Product Review agenda discussion".to_string(),
            metadata_json: json!({}),
            indexed_in_search: false,
        })
        .expect("insert upcoming calendar event");

    h.sqlite
        .insert_audio_transcript(&AudioTranscriptRecord {
            id: "al_aud_01".to_string(),
            session_id: "sess_al".to_string(),
            started_at: now_iso.clone(),
            ended_at: now_iso.clone(),
            ts_epoch: now_epoch,
            source_kind: "meeting_system".to_string(),
            title: "Design Sync".to_string(),
            speaker: "Morgan".to_string(),
            language: "en".to_string(),
            transcript_text: "Please follow up on Constellation dark-graphite theme polish"
                .to_string(),
            engine: "mock".to_string(),
            confidence: 0.94,
            duration_seconds: 10.0,
            created_at: now_iso.clone(),
        })
        .expect("insert audio transcript");

    let engine = BriefAndAutoListEngine::new(Arc::clone(&h.sqlite)).expect("init autolist engine");

    // First refresh extracts all 5 actionable items with status = "todo".
    let first = engine
        .refresh_autolist(None, Some(7))
        .expect("first refresh");
    assert_eq!(first.added, 5, "expected 5 actionable items extracted");
    assert_eq!(first.total_open, 5);
    assert!(first.items.iter().all(|i| i.status == "todo"));

    // Mark item 0 as "done" and item 1 as "dismissed".
    let done_id = first.items[0].id.clone();
    let dismissed_id = first.items[1].id.clone();

    let updated_done = engine
        .update_item_status(&done_id, "done")
        .expect("mark done");
    assert_eq!(updated_done.status, "done");

    let updated_dismissed = engine
        .update_item_status(&dismissed_id, "dismissed")
        .expect("mark dismissed");
    assert_eq!(updated_dismissed.status, "dismissed");

    // Invalid status must be rejected.
    let bad = engine.update_item_status(&done_id, "invalid_state");
    assert!(matches!(bad, Err(MemoryError::InvalidInput(_))));

    // Second refresh over the exact same data must add 0 new items AND preserve done/dismissed!
    let second = engine
        .refresh_autolist(None, Some(7))
        .expect("second refresh");
    assert_eq!(second.added, 0);
    assert_eq!(second.preserved_existing, 5);
    assert_eq!(second.total_open, 3);

    let after_second = engine.list_autolist(None).expect("list all");
    assert_eq!(after_second.open_count, 3);
    assert_eq!(after_second.done_count, 1);
    assert_eq!(after_second.dismissed_count, 1);

    let done_item = after_second
        .items
        .iter()
        .find(|i| i.id == done_id)
        .expect("done item still present");
    assert_eq!(
        done_item.status, "done",
        "done status must survive refresh_autolist"
    );

    let dismissed_item = after_second
        .items
        .iter()
        .find(|i| i.id == dismissed_id)
        .expect("dismissed item still present");
    assert_eq!(
        dismissed_item.status, "dismissed",
        "dismissed status must survive refresh_autolist"
    );

    // Add one brand-new actionable event and refresh a third time.
    h.sqlite
        .insert_event(&EventRecord {
            id: "al_ev_04".to_string(),
            ts: now_iso,
            ts_epoch: now_epoch + 10,
            source_type: "capture".to_string(),
            domain: "work".to_string(),
            app_name: Some("Zed".to_string()),
            window_title: Some("README.md".to_string()),
            url_domain: None,
            speaker: None,
            text_scrubbed: "TODO: Publish updated architecture diagram in README".to_string(),
            metadata_json: json!({}),
            indexed_in_search: false,
        })
        .expect("insert new todo event");

    let third = engine
        .refresh_autolist(None, Some(7))
        .expect("third refresh");
    assert_eq!(third.added, 1);
    assert_eq!(third.total_open, 4);

    // Verify status filter compatibility for both "open" (SwiftUI) and "done" / "dismissed".
    assert_eq!(engine.list_autolist(Some("open")).unwrap().items.len(), 4);
    assert_eq!(engine.list_autolist(Some("done")).unwrap().items.len(), 1);
    assert_eq!(
        engine.list_autolist(Some("dismissed")).unwrap().items.len(),
        1
    );
}

#[tokio::test]
async fn test_playbook_seeding_crud_toggle_and_real_local_execution() {
    let h = TestHarness::new();
    let now_iso = Utc::now().to_rfc3339();
    let now_epoch = Utc::now().timestamp();

    // Seed real local memory in SQLite + SQLite FTS5 for playbook execution.
    h.sqlite
        .insert_event(&EventRecord {
            id: "pb_ev_01".to_string(),
            ts: now_iso.clone(),
            ts_epoch: now_epoch,
            source_type: "capture".to_string(),
            domain: "work".to_string(),
            app_name: Some("Zed".to_string()),
            window_title: Some("playbooks.rs".to_string()),
            url_domain: None,
            speaker: None,
            text_scrubbed:
                "Completed PlaybookRunner CRUD and portable .lavania-playbook.json redaction pipeline"
                    .to_string(),
            metadata_json: json!({}),
            indexed_in_search: true,
        })
        .expect("insert event");

    h.search_index
        .upsert_document(
            NAMESPACE_MEMORIES,
            LavaniaDoc {
                id: "memory:pb_mem_01".to_string(),
                text: "Shipped deterministic standup automation powered by local SQLite and SQLite FTS5"
                    .to_string(),
                vector: None,
                domain: "work".to_string(),
                source_type: "memory".to_string(),
                app_name: "Memory".to_string(),
                ts_epoch: now_epoch,
                payload_json: json!({
                    "title": "Standup Automation Shipped",
                    "timestamp": now_iso,
                }),
            },
        )
        .await
        .expect("upsert search_index memory");

    let runner = PlaybookRunner::new(Arc::clone(&h.sqlite)).expect("init playbook runner");

    // 1. Verify all 4 built-in templates were seeded idempotently.
    let list = runner
        .list_playbooks(Some("builtin"))
        .expect("list builtin playbooks");
    assert_eq!(list.total, 4);
    for expected_id in BUILTIN_PLAYBOOK_IDS {
        assert!(
            list.playbooks.iter().any(|p| p.id == *expected_id),
            "missing seeded built-in playbook '{expected_id}'"
        );
    }
    // Re-seeding is idempotent (0 newly inserted rows).
    assert_eq!(runner.seed_builtin_playbooks().expect("re-seed"), 0);

    // 2. Toggle off -> running disabled playbook must fail cleanly -> toggle back on.
    let disabled = runner
        .toggle_playbook("daily-standup", false)
        .expect("disable playbook");
    assert!(!disabled.enabled);

    let disabled_err = runner
        .run_playbook("daily-standup", Some(h.search_index.as_ref()), None, None)
        .await
        .expect_err("disabled playbook must not execute");
    assert!(matches!(disabled_err, MemoryError::InvalidInput(_)));

    let enabled = runner
        .toggle_playbook("daily-standup", true)
        .expect("enable playbook");
    assert!(enabled.enabled);

    // 3. Real execution against local SQLite + SQLite FTS5 memory.
    let run = runner
        .run_playbook("daily-standup", Some(h.search_index.as_ref()), None, None)
        .await
        .expect("run daily-standup");
    assert_eq!(run.playbook_id, "daily-standup");
    assert_eq!(run.status, "completed");
    assert!(run.evidence_count >= 2);
    assert!(run.output_markdown.contains("Daily Standup Preparation"));
    assert!(
        run.output_markdown.contains("Standup Automation Shipped")
            || run.output_markdown.contains("PlaybookRunner")
    );

    // Verify run_count, last_run_at, last_status, and run history persisted in SQLite.
    let reloaded = runner
        .get_playbook("daily-standup")
        .expect("get playbook")
        .expect("playbook exists");
    assert_eq!(reloaded.run_count, 1);
    assert_eq!(reloaded.last_status.as_deref(), Some("completed"));
    assert!(reloaded.last_run_at.is_some());
    assert!(reloaded.last_output.is_some());

    let history = runner.list_runs("daily-standup", 10).expect("list runs");
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].run_id, run.run_id);

    // 4. Custom playbook upsert & delete.
    let custom = runner
        .upsert_playbook(PlaybookUpsert {
            id: Some("custom-audit".to_string()),
            title: "Custom Release Audit".to_string(),
            description: "Verify release artifacts before tagging.".to_string(),
            steps: vec!["Check cargo test results.".to_string()],
            ..Default::default()
        })
        .expect("upsert custom");
    assert_eq!(custom.id, "custom-audit");
    assert_eq!(custom.source_kind, "custom");
    assert!(runner.delete_playbook("custom-audit").expect("delete"));
    assert!(runner
        .get_playbook("custom-audit")
        .expect("get deleted")
        .is_none());
}

#[test]
fn test_playbook_portable_export_import_roundtrip_zero_secrets_pii_or_home_paths() {
    let h = TestHarness::new();
    let runner = PlaybookRunner::new(Arc::clone(&h.sqlite)).expect("init runner");
    let vault = PseudonymVault::in_memory().expect("init vault");

    // Generate real L2 pseudonym tokens to ensure `redact_irreversible()` wipes them too.
    let person_tok = vault
        .pseudonymize("Elena Vance", "PERSON")
        .expect("pseudonymize person");
    let org_tok = vault
        .pseudonymize("Acme Labs", "ORG")
        .expect("pseudonymize org");

    let secret_key = "sk-test-99887766554433221100aabbccdd";
    let email = "alice.smith@example.com";
    let phone = "+1-555-234-5678";
    let posix_home = "/Users/tester/Documents/private-roadmap.md";
    let win_home = r"C:\Users\tester\Desktop\notes.txt";

    // Upsert a playbook polluted with secrets, emails, phones, home paths, and L2 placeholders.
    let created = runner
        .upsert_playbook(PlaybookUpsert {
            id: Some("../../Dirty Playbook!!".to_string()),
            title: format!("Release Check for {person_tok} at {org_tok}"),
            description: format!(
                "Inspect {posix_home} and {win_home}; email {email} or call {phone}"
            ),
            triggers: vec!["release check".to_string()],
            tools: vec!["lavania_search".to_string()],
            steps: vec![
                format!("Never commit key {secret_key} from {posix_home}"),
                format!("Notify {person_tok} ({email}) once verified."),
            ],
            expected_output: format!("Clean report approved by {org_tok}."),
            troubleshooting: vec![format!("Rotate {secret_key} if exposed.")],
            lookback_days: Some(5),
            ..Default::default()
        })
        .expect("upsert dirty playbook");

    // Verify ID slug sanitization prevented path traversal.
    assert_eq!(created.id, "dirty-playbook");
    assert!(!created.id.contains(".."));
    assert!(!created.id.contains('/'));

    // Export to `.lavania-playbook.json` with L0 strict + L2 irreversible redaction.
    let exported = runner
        .export_playbook(&created.id, &vault)
        .expect("export playbook");

    assert_eq!(exported.playbook.schema_version, PLAYBOOK_SCHEMA_VERSION);
    assert!(exported.redaction_report.safe_to_share);
    assert!(
        exported.redaction_report.redacted_count >= 7,
        "expected >= 7 redactions, got {}",
        exported.redaction_report.redacted_count
    );
    assert!(exported
        .redaction_report
        .categories
        .iter()
        .any(|c| c == "home_path"));
    assert!(exported
        .redaction_report
        .categories
        .iter()
        .any(|c| c == "email"));
    assert!(exported
        .redaction_report
        .categories
        .iter()
        .any(|c| c == "phone"));
    assert!(exported
        .redaction_report
        .categories
        .iter()
        .any(|c| c == "l2_placeholder"));

    // Assert ZERO secrets, PII, personal home paths, or L2 tokens survive anywhere in the JSON!
    let json_text = &exported.json;
    for forbidden in [
        secret_key,
        email,
        phone,
        "/Users/tester",
        r"C:\Users\tester",
        person_tok.as_str(),
        org_tok.as_str(),
    ] {
        assert!(
            !json_text.contains(forbidden),
            "exported .lavania-playbook.json leaked forbidden string '{forbidden}':\n{json_text}"
        );
    }
    assert!(json_text.contains("[SECRET_REDACTED]"));
    assert!(json_text.contains("[REDACTED]"));

    // Round-trip import into a completely separate fresh SQLite database.
    let h2 = TestHarness::new();
    let runner2 = PlaybookRunner::new(Arc::clone(&h2.sqlite)).expect("init target runner");
    let imported = runner2
        .import_playbook(&exported.json)
        .expect("import exported playbook");
    assert_eq!(imported.playbook.id, "dirty-playbook");
    assert_eq!(imported.playbook.source_kind, "imported");
    assert_eq!(imported.playbook.steps.len(), 2);
    assert!(imported.redaction_report.safe_to_share);

    let persisted = runner2
        .get_playbook("dirty-playbook")
        .expect("fetch imported")
        .expect("imported playbook persisted");
    assert_eq!(persisted.source_kind, "imported");
    assert_eq!(persisted.lookback_days, 5);

    // SwiftUI compatibility: `schema_version: 1` integer payload also imports cleanly.
    let swift_doc = exported.playbook.to_swift_shareable();
    let swift_json = serde_json::to_string(&swift_doc).expect("serialize swift shareable");
    let swift_imp = runner2
        .import_playbook(&swift_json)
        .expect("import swift shareable");
    assert_eq!(swift_imp.playbook.source_kind, "imported");

    // Validation tests: unknown schema version, empty title, and empty steps MUST be rejected.
    let bad_schema = runner2.import_playbook(
        r#"{"schema_version":"lavania.playbook.v99","title":"Bad","steps":["step 1"]}"#,
    );
    assert!(matches!(bad_schema, Err(MemoryError::InvalidInput(_))));

    let empty_title = runner2.import_playbook(
        r#"{"schema_version":"lavania.playbook.v1","title":"   ","steps":["step 1"]}"#,
    );
    assert!(matches!(empty_title, Err(MemoryError::InvalidInput(_))));

    let empty_steps = runner2.import_playbook(
        r#"{"schema_version":"lavania.playbook.v1","title":"Valid Title","steps":[]}"#,
    );
    assert!(matches!(empty_steps, Err(MemoryError::InvalidInput(_))));
}
