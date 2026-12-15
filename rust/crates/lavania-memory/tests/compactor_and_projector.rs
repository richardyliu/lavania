//! Integration tests for Lavania Rust Core Stage 2 (`MemoryCompactor`) and Stage 3 (`MemoryProjector`).

use std::sync::Arc;

use async_trait::async_trait;
use chrono::Utc;
use lavania_edge::{CloudResponse, EdgeError, EdgeInferenceBackend, MockEdgeBackend};
use lavania_memory::compactor::{
    CloudChatTransport, CompactionConfig, CompactionMode, MemoryCompactor,
};
use lavania_memory::projector::{BuildStatus, MemoryProjector, HUMAN_MD_MANAGED_MARKER};
use lavania_memory::MemoryError;
use lavania_privacy::{
    FirewallConfig, LocalPiiExtractor, PiiSpan, PrivacyError, PrivacyFirewall, ScrubbedPayload,
};
use lavania_store::{
    AudioTranscriptRecord, EventRecord, LocalSearchIndex, MemoryRecord, SearchRequest, SqliteStore,
    NAMESPACE_MEMORIES,
};
use parking_lot::Mutex;
use serde_json::json;
use tempfile::TempDir;

fn make_event(
    id: &str,
    ts_epoch: i64,
    domain: &str,
    app: &str,
    title: &str,
    text: &str,
) -> EventRecord {
    let ts = chrono::DateTime::<Utc>::from_timestamp(ts_epoch, 0)
        .unwrap_or_else(Utc::now)
        .to_rfc3339();
    EventRecord {
        id: id.to_string(),
        ts,
        ts_epoch,
        source_type: "screen".to_string(),
        domain: domain.to_string(),
        app_name: Some(app.to_string()),
        window_title: Some(title.to_string()),
        url_domain: Some("docs.example.com".to_string()),
        speaker: None,
        text_scrubbed: text.to_string(),
        metadata_json: json!({}),
        indexed_in_search: false,
    }
}

fn make_audio(
    id: &str,
    ts_epoch: i64,
    title: &str,
    speaker: &str,
    text: &str,
) -> AudioTranscriptRecord {
    let ts = chrono::DateTime::<Utc>::from_timestamp(ts_epoch, 0)
        .unwrap_or_else(Utc::now)
        .to_rfc3339();
    AudioTranscriptRecord {
        id: id.to_string(),
        session_id: "sess_audio_1".to_string(),
        started_at: ts.clone(),
        ended_at: ts.clone(),
        ts_epoch,
        source_kind: "microphone".to_string(),
        title: title.to_string(),
        speaker: speaker.to_string(),
        language: "en".to_string(),
        transcript_text: text.to_string(),
        engine: "local".to_string(),
        confidence: 0.92,
        duration_seconds: 42.0,
        created_at: ts,
    }
}

struct StaticPiiExtractor {
    targets: Vec<(&'static str, &'static str)>,
}

impl LocalPiiExtractor for StaticPiiExtractor {
    fn extract_spans(&self, text: &str) -> Result<Vec<PiiSpan>, PrivacyError> {
        let mut spans = Vec::new();
        for (entity_type, value) in &self.targets {
            if let Some(pos) = text.find(value) {
                spans.push(PiiSpan {
                    start: pos,
                    end: pos + value.len(),
                    entity_type: (*entity_type).to_string(),
                    value: (*value).to_string(),
                });
            }
        }
        Ok(spans)
    }
}

struct CapturingCloudTransport {
    captured_payloads: Mutex<Vec<String>>,
    response_builder: Box<dyn Fn(&str) -> String + Send + Sync>,
}

impl CapturingCloudTransport {
    fn new<F>(f: F) -> Self
    where
        F: Fn(&str) -> String + Send + Sync + 'static,
    {
        Self {
            captured_payloads: Mutex::new(Vec::new()),
            response_builder: Box::new(f),
        }
    }

    fn captured(&self) -> Vec<String> {
        self.captured_payloads.lock().clone()
    }
}

#[async_trait]
impl CloudChatTransport for CapturingCloudTransport {
    async fn send_chat(
        &self,
        payload: &ScrubbedPayload,
        model: &str,
    ) -> Result<CloudResponse, EdgeError> {
        let outbound = payload.as_str().to_string();
        self.captured_payloads.lock().push(outbound.clone());
        Ok(CloudResponse {
            content: (self.response_builder)(&outbound),
            model: model.to_string(),
        })
    }
}

#[tokio::test]
async fn sovereign_local_compaction_with_mock_edge_backend_is_atomic_and_idempotent() {
    let dir = TempDir::new().expect("tempdir");
    let sqlite = Arc::new(SqliteStore::open(&dir.path().join("lavania.db")).expect("sqlite"));

    sqlite
        .insert_event(&make_event(
            "ev_1",
            1_735_000_100,
            "work",
            "Zed",
            "Lavania Rust Core",
            "Implemented Stage 2 compactor and SQLite FTS5 memory indexing.",
        ))
        .expect("insert ev_1");
    sqlite
        .insert_audio_transcript(&make_audio(
            "aud_1",
            1_735_000_200,
            "Architecture Sync",
            "Alex",
            "Agreed to ship the zero-Python native macOS bundle this week.",
        ))
        .expect("insert aud_1");

    let mock_delta = json!({
        "memories": [
            {
                "topic_key": "lavania-rust-core-release",
                "domain": "work",
                "title": "Lavania Rust Core Stage 2 Progress",
                "content": "Completed Stage 2 structured compactor and native macOS bundle plan.",
                "confidence": 0.91,
                "evidence_ids": ["screen:ev_1", "audio:aud_1"]
            }
        ],
        "graph_nodes": [
            {
                "id": "face_rust_core",
                "layer": "face",
                "domain": "work",
                "title": "Rust Core Engineering",
                "content": "Focused engineering execution on Lavania native Rust runtime.",
                "confidence": 0.89,
                "evidence_ids": ["screen:ev_1"]
            },
            {
                "id": "vol_work_eng",
                "layer": "volume",
                "domain": "work",
                "title": "Work Engineering Cluster",
                "content": "Primary software architecture and systems engineering cluster.",
                "confidence": 0.9,
                "evidence_ids": ["screen:ev_1", "audio:aud_1"]
            }
        ],
        "graph_edges": [
            {
                "src_node_id": "Lavania Rust Core Stage 2 Progress",
                "dst_node_id": "face_rust_core",
                "relation": "belongs_to",
                "confidence": 0.9,
                "evidence_ids": ["screen:ev_1"]
            },
            {
                "src_node_id": "face_rust_core",
                "dst_node_id": "vol_work_eng",
                "relation": "belongs_to",
                "confidence": 0.9,
                "evidence_ids": ["screen:ev_1"]
            }
        ]
    });

    let edge: Arc<dyn EdgeInferenceBackend> =
        Arc::new(MockEdgeBackend::with_json_response(mock_delta));
    let compactor = MemoryCompactor::new(Arc::clone(&sqlite), None, CompactionConfig::default())
        .expect("compactor")
        .with_edge_backend(edge);

    let report = compactor.run_once().await.expect("run_once");
    assert_eq!(report.mode, CompactionMode::SovereignLocal);
    assert_eq!(report.execution_path, "lfm_local");
    assert_eq!(report.events_processed, 1);
    assert_eq!(report.audio_processed, 1);
    assert_eq!(report.memories_inserted, 1);
    assert_eq!(report.memories_deduplicated, 0);
    assert_eq!(report.memories_superseded, 0);
    assert!(report.graph_nodes_upserted >= 3);
    assert_eq!(report.graph_edges_upserted, 2);

    let memories = sqlite.list_memories(None, 20).expect("list_memories");
    assert_eq!(memories.len(), 1);
    assert_eq!(memories[0].title, "Lavania Rust Core Stage 2 Progress");
    assert!(memories[0].valid_until.is_none());

    // Second pass with no new rows must be an idempotent no-op.
    let second = compactor.run_once().await.expect("second run_once");
    assert_eq!(second.execution_path, "noop");
    assert_eq!(second.events_processed, 0);
    assert_eq!(second.audio_processed, 0);
    assert_eq!(second.memories_inserted, 0);
}

#[tokio::test]
async fn deterministic_offline_compaction_groups_and_falls_back_cleanly() {
    let dir = TempDir::new().expect("tempdir");
    let sqlite = Arc::new(SqliteStore::open(&dir.path().join("lavania.db")).expect("sqlite"));

    // Two events in same (work, Zed, 30m window) -> grouped into one memory.
    sqlite
        .insert_event(&make_event(
            "ev_w1",
            1_735_010_000,
            "work",
            "Zed",
            "SQLite FTS5 Integration",
            "Configured Roaring Bitmap domain filter on lavania_memories.",
        ))
        .expect("insert ev_w1");
    sqlite
        .insert_event(&make_event(
            "ev_w2",
            1_735_010_120,
            "work",
            "Zed",
            "SQLite FTS5 Integration",
            "Verified hybrid RRF fusion latency under 5 milliseconds.",
        ))
        .expect("insert ev_w2");
    // Distinct domain & audio transcript -> separate group.
    sqlite
        .insert_audio_transcript(&make_audio(
            "aud_p1",
            1_735_010_300,
            "Design Review",
            "Jordan",
            "Keep the Constellation dark graphite palette clean and legible.",
        ))
        .expect("insert aud_p1");

    // Attach a failing edge backend to prove graceful fallback to deterministic local compactor.
    let failing_edge: Arc<dyn EdgeInferenceBackend> =
        Arc::new(MockEdgeBackend::failing("local edge server offline"));
    let compactor = MemoryCompactor::new(Arc::clone(&sqlite), None, CompactionConfig::default())
        .expect("compactor")
        .with_edge_backend(failing_edge);

    let report = compactor.run_once().await.expect("deterministic fallback");
    assert_eq!(report.execution_path, "deterministic_local");
    assert_eq!(report.events_processed, 2);
    assert_eq!(report.audio_processed, 1);
    assert_eq!(report.memories_inserted, 2);
    assert!(report.graph_nodes_upserted >= 4);
    assert!(report.graph_edges_upserted >= 2);

    let work_mems = sqlite
        .list_memories(Some("work"), 10)
        .expect("list work memories");
    assert_eq!(work_mems.len(), 1);
    assert!(work_mems[0].content.contains("Roaring Bitmap"));
    assert!(work_mems[0].content.contains("hybrid RRF fusion"));

    let audio_mems = sqlite
        .list_memories(Some("audio"), 10)
        .expect("list audio memories");
    assert_eq!(audio_mems.len(), 1);
    assert!(audio_mems[0].content.contains("Constellation"));
}

#[tokio::test]
async fn hybrid_cloud_compaction_enforces_zero_leak_and_local_rehydration() {
    let dir = TempDir::new().expect("tempdir");
    let sqlite = Arc::new(SqliteStore::open(&dir.path().join("lavania.db")).expect("sqlite"));

    let synthetic_api_key = format!("sk-test-{}", "0123456789abcdef1234");
    let raw_email = "alice.tester@example.com";
    let raw_person = "Alice Tester";

    sqlite
        .insert_event(&make_event(
            "ev_cloud_1",
            1_735_020_000,
            "work",
            "Mail",
            "Partner Sync",
            &format!(
                "Synced with {raw_person} ({raw_email}) about Q4 milestone; rotated key {synthetic_api_key}."
            ),
        ))
        .expect("insert ev_cloud_1");

    let firewall = Arc::new(
        PrivacyFirewall::with_in_memory_vault(FirewallConfig::default()).expect("firewall"),
    );
    let extractor: Arc<dyn LocalPiiExtractor> = Arc::new(StaticPiiExtractor {
        targets: vec![("PERSON", raw_person), ("EMAIL", raw_email)],
    });

    // Fail-closed test: missing L1 extractor must block outbound egress before touching cloud.
    let blocked_transport = Arc::new(CapturingCloudTransport::new(|_| "{}".to_string()));
    let blocked_compactor = MemoryCompactor::new(
        Arc::clone(&sqlite),
        None,
        CompactionConfig {
            mode: CompactionMode::HybridCloud,
            ..Default::default()
        },
    )
    .expect("blocked compactor")
    .with_cloud_transport(
        Arc::clone(&blocked_transport) as Arc<dyn CloudChatTransport>,
        Arc::clone(&firewall),
        None,
    );
    let err = blocked_compactor
        .run_once()
        .await
        .expect_err("missing L1 extractor must fail closed");
    assert!(
        matches!(
            err,
            MemoryError::Privacy(PrivacyError::FailClosedBlocked(_))
        ),
        "unexpected error: {err:?}"
    );
    assert!(
        blocked_transport.captured().is_empty(),
        "cloud transport must never be invoked when fail-closed blocks"
    );

    // Valid HybridCloud run: cloud receives ONLY ScrubbedPayload with placeholders & [SECRET_REDACTED].
    let cloud_transport = Arc::new(CapturingCloudTransport::new(|_scrubbed| {
        json!({
            "memories": [
                {
                    "topic_key": "q4-partner-sync",
                    "domain": "work",
                    "title": "Q4 Partner Sync with [PERSON_1]",
                    "content": "Coordinated Q4 milestone with [PERSON_1] ([EMAIL_1]); rotated [SECRET_REDACTED].",
                    "confidence": 0.9,
                    "evidence_ids": ["screen:ev_cloud_1"]
                }
            ],
            "graph_nodes": [],
            "graph_edges": []
        })
        .to_string()
    }));

    let compactor = MemoryCompactor::new(
        Arc::clone(&sqlite),
        None,
        CompactionConfig {
            mode: CompactionMode::HybridCloud,
            ..Default::default()
        },
    )
    .expect("hybrid compactor")
    .with_cloud_transport(
        Arc::clone(&cloud_transport) as Arc<dyn CloudChatTransport>,
        Arc::clone(&firewall),
        Some(extractor),
    );

    let report = compactor.run_once().await.expect("hybrid cloud compaction");
    assert_eq!(report.mode, CompactionMode::HybridCloud);
    assert_eq!(report.execution_path, "hybrid_cloud");
    assert_eq!(report.memories_inserted, 1);

    // Verify ZERO raw secret or raw PII ever crossed the cloud boundary.
    let outbound_messages = cloud_transport.captured();
    assert_eq!(outbound_messages.len(), 1);
    let wire_payload = &outbound_messages[0];
    assert!(
        !wire_payload.contains(&synthetic_api_key),
        "raw API key leaked to cloud!"
    );
    assert!(
        !wire_payload.contains(raw_person),
        "raw person name leaked to cloud!"
    );
    assert!(
        !wire_payload.contains(raw_email),
        "raw email leaked to cloud!"
    );
    assert!(wire_payload.contains("[SECRET_REDACTED]"));
    assert!(wire_payload.contains("[PERSON_1]"));
    assert!(wire_payload.contains("[EMAIL_1]"));

    // Verify local rehydration restored PII locally while keeping hard secret redacted.
    let memories = sqlite.list_memories(Some("work"), 10).expect("memories");
    assert_eq!(memories.len(), 1);
    assert!(memories[0].title.contains(raw_person));
    assert!(memories[0].content.contains(raw_person));
    assert!(memories[0].content.contains(raw_email));
    assert!(!memories[0].content.contains(&synthetic_api_key));
    assert!(memories[0].content.contains("[SECRET_REDACTED]"));
}

#[tokio::test]
async fn temporal_reconciliation_deduplicates_and_supersedes_with_valid_until_and_evolution_line() {
    let dir = TempDir::new().expect("tempdir");
    let sqlite = Arc::new(SqliteStore::open(&dir.path().join("lavania.db")).expect("sqlite"));

    // Pass 1: initial claim.
    sqlite
        .insert_event(&make_event(
            "ev_t1",
            1_735_030_000,
            "work",
            "Notes",
            "Launch Plan",
            "Target launch date is October 15.",
        ))
        .expect("insert ev_t1");

    let edge_v1: Arc<dyn EdgeInferenceBackend> =
        Arc::new(MockEdgeBackend::with_json_response(json!({
            "memories": [
                {
                    "topic_key": "q4-launch-date",
                    "domain": "work",
                    "title": "Q4 Launch Date",
                    "content": "Target launch date is October 15.",
                    "confidence": 0.85,
                    "evidence_ids": ["screen:ev_t1"]
                }
            ],
            "graph_nodes": [],
            "graph_edges": []
        })));
    let c1 = MemoryCompactor::new(Arc::clone(&sqlite), None, CompactionConfig::default())
        .expect("c1")
        .with_edge_backend(edge_v1);
    let r1 = c1.run_once().await.expect("r1");
    assert_eq!(r1.memories_inserted, 1);
    assert_eq!(r1.memories_superseded, 0);

    // Pass 2: exact duplicate claim -> deduplicated cleanly.
    sqlite
        .insert_event(&make_event(
            "ev_t2",
            1_735_031_000,
            "work",
            "Notes",
            "Launch Plan",
            "Target launch date is October 15.",
        ))
        .expect("insert ev_t2");
    let edge_dup: Arc<dyn EdgeInferenceBackend> =
        Arc::new(MockEdgeBackend::with_json_response(json!({
            "memories": [
                {
                    "topic_key": "q4-launch-date",
                    "domain": "work",
                    "title": "Q4 Launch Date",
                    "content": "Target launch date is October 15.",
                    "confidence": 0.88,
                    "evidence_ids": ["screen:ev_t2"]
                }
            ],
            "graph_nodes": [],
            "graph_edges": []
        })));
    let c2 = MemoryCompactor::new(Arc::clone(&sqlite), None, CompactionConfig::default())
        .expect("c2")
        .with_edge_backend(edge_dup);
    let r2 = c2.run_once().await.expect("r2");
    assert_eq!(r2.memories_deduplicated, 1);
    assert_eq!(r2.memories_inserted, 0);
    assert_eq!(r2.memories_superseded, 0);

    // Pass 3: superseding claim on the same topic_key -> closes old record (`valid_until = Some`).
    sqlite
        .insert_event(&make_event(
            "ev_t3",
            1_735_032_000,
            "work",
            "Notes",
            "Launch Plan Update",
            "Launch date moved to November 2 after final QA.",
        ))
        .expect("insert ev_t3");
    let edge_v2: Arc<dyn EdgeInferenceBackend> =
        Arc::new(MockEdgeBackend::with_json_response(json!({
            "memories": [
                {
                    "topic_key": "q4-launch-date",
                    "domain": "work",
                    "title": "Q4 Launch Date",
                    "content": "Target launch date moved to November 2 after final QA.",
                    "confidence": 0.94,
                    "evidence_ids": ["screen:ev_t3"]
                }
            ],
            "graph_nodes": [],
            "graph_edges": []
        })));
    let c3 = MemoryCompactor::new(Arc::clone(&sqlite), None, CompactionConfig::default())
        .expect("c3")
        .with_edge_backend(edge_v2);
    let r3 = c3.run_once().await.expect("r3");
    assert_eq!(r3.memories_superseded, 1);
    assert_eq!(r3.memories_inserted, 1);

    let all_memories = sqlite
        .list_memories(Some("work"), 10)
        .expect("all_memories");
    assert_eq!(all_memories.len(), 2);
    let active: Vec<&MemoryRecord> = all_memories
        .iter()
        .filter(|m| m.valid_until.is_none())
        .collect();
    let historical: Vec<&MemoryRecord> = all_memories
        .iter()
        .filter(|m| m.valid_until.is_some())
        .collect();
    assert_eq!(active.len(), 1);
    assert_eq!(historical.len(), 1);
    assert!(active[0].content.contains("November 2"));
    assert!(historical[0].content.contains("October 15"));
    assert!(historical[0].valid_until.is_some());

    // Constellation projection must expose the vertical `evolution` (`supersedes`) line
    // and mark the historical point `is_latest == false`, `status == "shadow"`.
    let firewall =
        PrivacyFirewall::with_in_memory_vault(FirewallConfig::default()).expect("firewall");
    let graph =
        MemoryProjector::project_constellation_graph(&sqlite, &firewall).expect("project graph");
    assert_eq!(graph.stats.evolution_lines, 1);
    let evo_line = graph
        .lines
        .iter()
        .find(|l| l.kind == "evolution")
        .expect("evolution line");
    assert_eq!(evo_line.predicate, "supersedes");
    assert!(graph
        .points
        .iter()
        .any(|p| !p.is_latest && p.status == "shadow" && p.valid_until.is_some()));
    assert!(graph
        .points
        .iter()
        .any(|p| p.is_latest && p.status == "active" && !p.supersedes.is_empty()));
}

#[tokio::test]
async fn sqlite_fts5_memories_searchability_and_cow_staging_branch_promotion() {
    let dir = TempDir::new().expect("tempdir");
    let sqlite = Arc::new(SqliteStore::open(&dir.path().join("lavania.db")).expect("sqlite"));
    let search_index = Arc::new(LocalSearchIndex::open_default(dir.path()).expect("search_index"));

    // Pass 1: bootstrap `lavania_memories` without CoW staging.
    sqlite
        .insert_event(&make_event(
            "ev_f1",
            1_735_040_000,
            "work",
            "Terminal",
            "Benchmark Suite",
            "Measured local SQLite FTS5 memory hybrid query latency at 1.2 milliseconds.",
        ))
        .expect("insert ev_f1");

    let compactor_direct = MemoryCompactor::new(
        Arc::clone(&sqlite),
        Some(Arc::clone(&search_index)),
        CompactionConfig {
            use_cow_staging: false,
            ..Default::default()
        },
    )
    .expect("compactor_direct");

    let r1 = compactor_direct.run_once().await.expect("r1");
    assert_eq!(r1.indexed_documents_upserted, 1);
    assert!(!r1.used_cow_staging);

    // Pass 2: enable SQLite FTS5 CoW staging branch (`lavania_memories` -> `lavania_memories_stage` -> verify -> promote).
    sqlite
        .insert_event(&make_event(
            "ev_f2",
            1_735_045_000,
            "personal",
            "Notes",
            "Reading List",
            "Planned weekend reading on distributed systems and deterministic storage engines.",
        ))
        .expect("insert ev_f2");

    let compactor_cow = MemoryCompactor::new(
        Arc::clone(&sqlite),
        Some(Arc::clone(&search_index)),
        CompactionConfig {
            use_cow_staging: true,
            ..Default::default()
        },
    )
    .expect("compactor_cow");

    let r2 = compactor_cow.run_once().await.expect("r2");
    assert_eq!(r2.indexed_documents_upserted, 1);
    assert!(r2.used_cow_staging);

    // Verify staging branch was cleaned up after promotion.
    let status = search_index.status().expect("search_index status");
    assert!(status.namespaces.contains(&NAMESPACE_MEMORIES.to_string()));
    assert!(!status
        .namespaces
        .contains(&"lavania_memories_stage".to_string()));

    // Verify Roaring Bitmap filtered hybrid search works over `lavania_memories`.
    let work_hits = search_index
        .hybrid_search(
            NAMESPACE_MEMORIES,
            SearchRequest {
                query_text: "SQLite FTS5 latency".to_string(),
                allowed_domains: Some(vec!["work".to_string()]),
                source_types: Some(vec!["memory".to_string()]),
                top_k: 5,
                ..Default::default()
            },
        )
        .await
        .expect("search work memories");
    assert!(!work_hits.is_empty());
    assert_eq!(work_hits[0].domain, "work");
    assert_eq!(work_hits[0].source_type, "memory");

    let personal_hits = search_index
        .hybrid_search(
            NAMESPACE_MEMORIES,
            SearchRequest {
                query_text: "distributed systems reading".to_string(),
                allowed_domains: Some(vec!["personal".to_string()]),
                source_types: Some(vec!["memory".to_string()]),
                top_k: 5,
                ..Default::default()
            },
        )
        .await
        .expect("search personal memories");
    assert!(!personal_hits.is_empty());
    assert_eq!(personal_hits[0].domain, "personal");
    assert_eq!(personal_hits[0].source_type, "memory");
}

#[tokio::test]
async fn markdown_projection_writes_0600_human_and_domain_files_with_required_sections() {
    let dir = TempDir::new().expect("tempdir");
    let sqlite = Arc::new(SqliteStore::open(&dir.path().join("lavania.db")).expect("sqlite"));

    let synthetic_secret = format!("sk-test-{}", "fedcba98765432109876");
    sqlite
        .insert_event(&make_event(
            "ev_md_1",
            1_735_050_000,
            "work",
            "Zed",
            "Release Checklist",
            &format!("Finalized native macOS signing checklist; ignored {synthetic_secret}."),
        ))
        .expect("insert ev_md_1");
    sqlite
        .insert_audio_transcript(&make_audio(
            "aud_md_1",
            1_735_050_500,
            "Weekly Planning",
            "Sam",
            "Prioritized offline Constellation performance improvements.",
        ))
        .expect("insert aud_md_1");

    let compactor = MemoryCompactor::new(Arc::clone(&sqlite), None, CompactionConfig::default())
        .expect("compactor");
    compactor.run_once().await.expect("compact");

    let report = MemoryProjector::project_markdown(dir.path(), &sqlite).expect("project_markdown");
    assert_eq!(report.human_md_path, dir.path().join("HUMAN.md"));
    assert!(report.human_md_path.is_file());
    assert!(report
        .domain_files
        .contains(&dir.path().join("memory/work.md")));
    assert!(report
        .domain_files
        .contains(&dir.path().join("memory/audio.md")));

    let human_md = std::fs::read_to_string(&report.human_md_path).expect("read HUMAN.md");
    assert!(human_md.contains(HUMAN_MD_MANAGED_MARKER));
    assert!(human_md.contains("## Identity & Focus"));
    assert!(human_md.contains("## Active Projects"));
    assert!(human_md.contains("## Key Entities & Relationships"));
    assert!(human_md.contains("## Recent Highlights"));
    assert!(human_md.contains("## Privacy & Ownership Footer"));
    assert!(
        !human_md.contains(&synthetic_secret),
        "raw secret must never appear in HUMAN.md"
    );

    let work_md = std::fs::read_to_string(dir.path().join("memory/work.md")).expect("read work.md");
    assert!(work_md.contains("## Active Memories"));
    assert!(work_md.contains("Release Checklist"));
    assert!(!work_md.contains(&synthetic_secret));

    let audio_md =
        std::fs::read_to_string(dir.path().join("memory/audio.md")).expect("read audio.md");
    assert!(audio_md.contains("Weekly Planning"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let human_mode = std::fs::metadata(&report.human_md_path)
            .expect("human meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(human_mode, 0o600, "HUMAN.md must have 0600 permissions");

        for domain_file in &report.domain_files {
            let mode = std::fs::metadata(domain_file)
                .expect("domain meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                mode,
                0o600,
                "domain markdown file {} must have 0600 permissions",
                domain_file.display()
            );
        }
    }
}

#[tokio::test]
async fn constellation_projection_applies_mandatory_l0_and_l2_irreversible_redaction() {
    let dir = TempDir::new().expect("tempdir");
    let sqlite = Arc::new(SqliteStore::open(&dir.path().join("lavania.db")).expect("sqlite"));
    let firewall =
        PrivacyFirewall::with_in_memory_vault(FirewallConfig::default()).expect("firewall");

    // Empty database -> BuildStatus::NotBuilt with zero layers.
    let empty_graph =
        MemoryProjector::project_constellation_graph(&sqlite, &firewall).expect("empty graph");
    assert_eq!(empty_graph.build_status, BuildStatus::NotBuilt);
    assert!(empty_graph.root.is_none());
    assert_eq!(empty_graph.stats.roots, 0);

    // Seed memories containing raw secret, email, phone, home path, and L2 placeholders.
    let raw_key = format!("sk-test-{}", "99887766554433221100");
    let raw_email = "bob.reviewer@example.com";
    let raw_phone = "555-867-5309";
    let raw_home_path = "/Users/tester/private/notes.md";
    let now = Utc::now().to_rfc3339();

    sqlite
        .upsert_memory(&MemoryRecord {
            id: "mem_sensitive_1".to_string(),
            path: "memory/work.md".to_string(),
            domain: "work".to_string(),
            title: format!("Review with [PERSON_1] at [ORG_2] ({raw_email})"),
            content: format!(
                "Discussed {raw_home_path} with [PERSON_1], callback {raw_phone}, key {raw_key}."
            ),
            confidence: 0.9,
            valid_from: now.clone(),
            valid_until: None,
            updated_at: now.clone(),
        })
        .expect("upsert sensitive memory 1");

    sqlite
        .upsert_memory(&MemoryRecord {
            id: "mem_sensitive_2".to_string(),
            path: "memory/personal.md".to_string(),
            domain: "personal".to_string(),
            title: "Morning Focus Routine".to_string(),
            content: "Two hours of deep work before checking email.".to_string(),
            confidence: 0.86,
            valid_from: now.clone(),
            valid_until: None,
            updated_at: now,
        })
        .expect("upsert sensitive memory 2");

    let summary =
        MemoryProjector::project_all(dir.path(), &sqlite, &firewall).expect("project_all");
    assert_eq!(summary.build_status, BuildStatus::Complete);
    assert_eq!(summary.points, 2);
    assert!(summary.faces >= 2);
    assert!(summary.volumes >= 2);
    assert_eq!(summary.root_count, 1);
    assert!(summary.graph.root.is_some());
    assert!(summary.graph.stats.redactions_applied > 0);
    assert!(summary.human_md_path.is_file());

    // Serialize the entire 5-layer graph + viewer envelope + share card and assert zero leaks.
    let graph_json = serde_json::to_string(&summary.graph).expect("serialize graph");
    for forbidden in [
        raw_key.as_str(),
        raw_email,
        raw_phone,
        "/Users/tester",
        "[PERSON_1]",
        "[ORG_2]",
    ] {
        assert!(
            !graph_json.contains(forbidden),
            "forbidden token '{forbidden}' leaked into Constellation JSON: {graph_json}"
        );
    }
    assert!(graph_json.contains("[SECRET_REDACTED]"));
    assert!(graph_json.contains("[REDACTED]"));

    // Verify viewer.js envelope and share-card payload structure.
    let envelope = summary.graph.to_viewer_envelope();
    assert!(envelope["generated_at"].as_str().is_some());
    assert!(envelope["model"]["points"].is_array());
    assert!(envelope["model"]["lines"].is_array());
    assert!(envelope["model"]["faces"].is_array());
    assert!(envelope["model"]["volumes"].is_array());
    assert!(envelope["model"]["root"].is_object());
    assert_eq!(envelope["model"]["build_status"], "complete");

    let share_card = summary.graph.to_share_card_payload();
    assert!(share_card["generated_at"].as_str().is_some());
    assert!(share_card["model"]["faces"].is_array());
    assert!(share_card["model"]["volumes"].is_array());
    assert!(share_card["model"]["root"].is_object());
    assert!(share_card["model"].get("points").is_none());
}
