use lavania_store::{
    deterministic_hash_embed, LavaniaDoc, LocalSearchIndex, SearchRequest, NAMESPACE_EVENTS,
};
use serde_json::json;
use tempfile::TempDir;

#[test]
fn deterministic_hash_embed_is_repeatable_and_unit_normalized() {
    let a = deterministic_hash_embed("Rust SQLite FTS5 hybrid search", 64);
    let b = deterministic_hash_embed("Rust SQLite FTS5 hybrid search", 64);
    assert_eq!(a, b);
    let norm: f32 = a.iter().map(|x| x * x).sum::<f32>().sqrt();
    assert!((norm - 1.0).abs() < 1e-4);
}

#[tokio::test]
async fn local_search_index_hybrid_filters_snapshots_and_optimize() {
    let dir = TempDir::new().unwrap();
    let idx = LocalSearchIndex::open_default(dir.path()).unwrap();

    idx.upsert_documents(
        NAMESPACE_EVENTS,
        vec![
            LavaniaDoc {
                id: "ev-1".to_string(),
                text: "Deploying Liquid AI LFM local extraction sidecar".to_string(),
                vector: None,
                domain: "work".to_string(),
                source_type: "ax".to_string(),
                app_name: "VSCode".to_string(),
                ts_epoch: 1_700_000_100,
                payload_json: json!({"tag": "lfm"}),
            },
            LavaniaDoc {
                id: "ev-2".to_string(),
                text: "Weekend family dinner reservation notes".to_string(),
                vector: None,
                domain: "personal".to_string(),
                source_type: "ax".to_string(),
                app_name: "Notes".to_string(),
                ts_epoch: 1_700_000_200,
                payload_json: json!({"tag": "personal"}),
            },
        ],
    )
    .await
    .unwrap();

    let hits = idx
        .hybrid_search(
            NAMESPACE_EVENTS,
            SearchRequest {
                query_text: "Liquid AI LFM".to_string(),
                allowed_domains: Some(vec!["work".to_string()]),
                top_k: 5,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].id, "ev-1");

    // Snapshot isolation
    idx.snapshot_namespace(NAMESPACE_EVENTS, "stage_ns")
        .await
        .unwrap();
    idx.upsert_document(
        "stage_ns",
        LavaniaDoc {
            id: "ev-stage".to_string(),
            text: "Isolated staging entry".to_string(),
            vector: None,
            domain: "work".to_string(),
            source_type: "memory".to_string(),
            app_name: "Lavania".to_string(),
            ts_epoch: 1_700_000_300,
            payload_json: json!({}),
        },
    )
    .await
    .unwrap();

    let main_hits = idx
        .hybrid_search(
            NAMESPACE_EVENTS,
            SearchRequest {
                query_text: "Isolated staging".to_string(),
                top_k: 5,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(main_hits.iter().all(|h| h.id != "ev-stage"));

    assert!(idx.optimize_namespace(NAMESPACE_EVENTS).await.unwrap());
    let status = idx.status().unwrap();
    assert_eq!(status.backend, "sqlite_fts5_hybrid");
    assert!(status.namespaces.contains(&NAMESPACE_EVENTS.to_string()));
    assert!(status.namespaces.contains(&"stage_ns".to_string()));

    idx.delete_namespace("stage_ns").await.unwrap();
    let status_after = idx.status().unwrap();
    assert!(!status_after.namespaces.contains(&"stage_ns".to_string()));
}

#[tokio::test]
async fn local_search_index_supports_external_dense_vectors() {
    let dir = TempDir::new().unwrap();
    let idx = LocalSearchIndex::open_default(dir.path()).unwrap();

    idx.upsert_documents(
        NAMESPACE_EVENTS,
        vec![
            LavaniaDoc {
                id: "v-a".to_string(),
                text: "alpha".to_string(),
                vector: Some(vec![1.0, 0.0, 0.0, 0.0]),
                domain: "work".to_string(),
                source_type: "memory".to_string(),
                app_name: "Lavania".to_string(),
                ts_epoch: 100,
                payload_json: json!({}),
            },
            LavaniaDoc {
                id: "v-b".to_string(),
                text: "beta".to_string(),
                vector: Some(vec![0.0, 1.0, 0.0, 0.0]),
                domain: "work".to_string(),
                source_type: "memory".to_string(),
                app_name: "Lavania".to_string(),
                ts_epoch: 200,
                payload_json: json!({}),
            },
        ],
    )
    .await
    .unwrap();

    let hits = idx
        .hybrid_search(
            NAMESPACE_EVENTS,
            SearchRequest {
                query_text: String::new(),
                query_vector: Some(vec![0.99, 0.01, 0.0, 0.0]),
                top_k: 2,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(hits[0].id, "v-a");
}
