//! Integration and unit test suite for `lavania-edge`.

use lavania_edge::cloud::{send_to_cloud, CloudClient, CloudResponse};
use lavania_edge::hardware::{
    classify_hardware, detect_hardware, parse_proc_cpuinfo_brand, parse_proc_meminfo_bytes,
    HardwareTier,
};
use lavania_edge::sidecar::{
    validate_loopback_url, EdgeInferenceBackend, LocalEdgeHttpBackend, LocalLfmPiiExtractor,
    MockEdgeBackend,
};
use lavania_edge::EdgeError;
use lavania_privacy::{LocalPiiExtractor, PrivacyError, ScrubbedPayload};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const GIB: u64 = 1024 * 1024 * 1024;

#[test]
fn hardware_tier_classification_covers_s_m_l_xl() {
    let tier_s = classify_hardware("macos", "aarch64", "Apple M1", 8, 8 * GIB);
    assert_eq!(tier_s.tier, HardwareTier::S);
    assert_eq!(tier_s.recommended_edge_model, "LFM2-350M-Extract-Q4_K_M");
    assert_eq!(tier_s.recommended_edge_backend, "llama-server");
    assert_eq!(tier_s.search_cache_mb, 32);
    assert_eq!(tier_s.recommended_asr, "apple_speech");

    let tier_m = classify_hardware("linux", "x86_64", "AMD Ryzen 7", 16, 16 * GIB);
    assert_eq!(tier_m.tier, HardwareTier::M);
    assert_eq!(tier_m.recommended_edge_model, "LFM2-350M-Extract-Q4_K_M");
    assert_eq!(tier_m.search_cache_mb, 64);
    assert_eq!(tier_m.recommended_asr, "sherpa_onnx/SenseVoice-Small");

    let tier_s_linux = classify_hardware("linux", "aarch64", "", 0, 4 * GIB);
    assert_eq!(tier_s_linux.tier, HardwareTier::S);
    assert_eq!(tier_s_linux.cpu_brand, "Unknown");
    assert_eq!(tier_s_linux.cpu_cores, 1);
    assert_eq!(tier_s_linux.recommended_asr, "sherpa_onnx/Moonshine-Tiny");

    let tier_l = classify_hardware("macos", "aarch64", "Apple M3 Pro", 12, 24 * GIB);
    assert_eq!(tier_l.tier, HardwareTier::L);
    assert_eq!(tier_l.recommended_edge_model, "LFM2.5-1.2B-Instruct-4bit");
    assert_eq!(tier_l.recommended_edge_backend, "mlx-lm");
    assert_eq!(tier_l.search_cache_mb, 128);
    assert_eq!(tier_l.recommended_asr, "apple_speech");

    let tier_xl_32 = classify_hardware("macos", "aarch64", "Apple M2 Max", 12, 32 * GIB);
    assert_eq!(tier_xl_32.tier, HardwareTier::XL);
    assert_eq!(
        tier_xl_32.recommended_edge_model,
        "LFM2.5-1.2B-Instruct-4bit"
    );
    assert_eq!(tier_xl_32.search_cache_mb, 256);

    let tier_xl_36 = classify_hardware("macos", "aarch64", "Apple M4 Max", 14, 36 * GIB);
    assert_eq!(tier_xl_36.tier, HardwareTier::XL);
    assert!((tier_xl_36.total_ram_gb - 36.0).abs() < 1e-6);
}

#[test]
fn linux_proc_parsers_extract_meminfo_and_cpuinfo() {
    let meminfo = "MemTotal:       33554432 kB\nMemFree:        12345678 kB\n";
    assert_eq!(parse_proc_meminfo_bytes(meminfo), Some(32 * GIB));
    assert_eq!(parse_proc_meminfo_bytes("NoMemTotalHere: 123\n"), None);

    let cpuinfo = "processor\t: 0\nmodel name\t: AMD EPYC 9654\n";
    assert_eq!(
        parse_proc_cpuinfo_brand(cpuinfo).as_deref(),
        Some("AMD EPYC 9654")
    );
}

#[test]
fn live_host_detect_hardware_succeeds() {
    let profile = detect_hardware();
    assert!(!profile.os.is_empty());
    assert!(!profile.arch.is_empty());
    assert!(!profile.cpu_brand.is_empty());
    assert!(profile.cpu_cores >= 1);
    assert!(profile.total_ram_gb > 0.0);

    #[cfg(target_os = "macos")]
    {
        assert_eq!(profile.os, "macos");
        assert_eq!(profile.recommended_asr, "apple_speech");
        if profile.total_ram_gb >= 32.0 {
            assert_eq!(profile.tier, HardwareTier::XL);
            assert_eq!(profile.recommended_edge_model, "LFM2.5-1.2B-Instruct-4bit");
        }
    }
}

#[test]
fn loopback_url_guard_allows_loopback_and_rejects_remote_hosts() {
    for allowed in [
        "http://127.0.0.1",
        "http://127.0.0.1:8080",
        "http://localhost",
        "http://localhost:11434",
        "http://LOCALHOST:9000",
        "http://[::1]",
        "http://[::1]:8080",
        "https://127.0.0.1:8443",
    ] {
        assert!(
            validate_loopback_url(allowed).is_ok(),
            "expected loopback URL to be allowed: {allowed}"
        );
        assert!(
            LocalEdgeHttpBackend::new(allowed, "LFM2-350M-Extract-Q4_K_M").is_ok(),
            "expected LocalEdgeHttpBackend::new to accept {allowed}"
        );
    }

    for rejected in [
        "https://api.openai.com",
        "http://192.168.1.10:8080",
        "http://10.0.0.5:8080",
        "http://evil.localhost.com",
        "http://localhost.evil.com:8080",
        "http://0.0.0.0:8080",
        "http://127.0.0.2:8080",
        "http://127.0.0.1@example.com:8080",
        "ftp://127.0.0.1:8080",
        "file:///etc/passwd",
        "not-a-valid-url",
    ] {
        let err = LocalEdgeHttpBackend::new(rejected, "LFM2-350M-Extract-Q4_K_M").unwrap_err();
        assert!(
            matches!(err, EdgeError::NonLoopbackUrl(_)),
            "expected NonLoopbackUrl for {rejected}, got {err:?}"
        );
    }
}

async fn spawn_mock_sidecar_server(
    chat_body: String,
    embed_body: String,
    health_status: &'static str,
) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");

    tokio::spawn(async move {
        for _ in 0..3 {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 8192];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let first_line = req.lines().next().unwrap_or("");

            let (status, body) = if first_line.starts_with("GET /health") {
                (health_status, r#"{"status":"ok"}"#.to_string())
            } else if first_line.starts_with("POST /v1/chat/completions") {
                ("200 OK", chat_body.clone())
            } else if first_line.starts_with("POST /v1/embeddings") {
                ("200 OK", embed_body.clone())
            } else {
                ("404 Not Found", r#"{"error":"not found"}"#.to_string())
            };

            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });

    format!("http://{addr}")
}

#[tokio::test]
async fn local_edge_http_backend_round_trips_over_local_loopback() {
    let chat_envelope = json!({
        "choices": [{
            "message": {
                "content": "```json\n{\"spans\":[{\"entity_type\":\"PERSON\",\"value\":\"Alice\",\"start\":0,\"end\":5}]}\n```"
            }
        }]
    })
    .to_string();
    let embed_envelope = json!({
        "data": [{ "embedding": [0.25, 0.5, 0.75] }]
    })
    .to_string();

    let base_url = spawn_mock_sidecar_server(chat_envelope, embed_envelope, "200 OK").await;
    let backend =
        LocalEdgeHttpBackend::new(&base_url, "LFM2-350M-Extract-Q4_K_M").expect("loopback ok");

    assert!(backend.health().await.expect("health"));

    let chat_val = backend
        .chat_json("system", "Alice met Bob")
        .await
        .expect("chat_json");
    assert_eq!(chat_val["spans"][0]["value"], "Alice");

    let emb = backend.embed("Alice met Bob").await.expect("embed");
    assert_eq!(emb, vec![0.25, 0.5, 0.75]);
}

#[test]
fn lfm_pii_extractor_parses_valid_spans_and_resolves_offsets() {
    let backend = MockEdgeBackend::with_json_response(json!({
        "spans": [
            { "entity_type": "PERSON", "value": "Jane Doe", "start": 8, "end": 16 },
            { "entity_type": "ORG", "value": "Acme Corp", "start": 0, "end": 0 }
        ]
    }));
    let extractor = LocalLfmPiiExtractor::new(backend);
    let text = "Contact Jane Doe at Acme Corp today.";

    let spans = extractor.extract_spans(text).expect("valid spans");
    assert_eq!(spans.len(), 2);
    assert_eq!(spans[0].entity_type, "PERSON");
    assert_eq!(spans[0].value, "Jane Doe");
    assert_eq!((spans[0].start, spans[0].end), (8, 16));
    assert_eq!(spans[1].entity_type, "ORG");
    assert_eq!(spans[1].value, "Acme Corp");
    assert_eq!((spans[1].start, spans[1].end), (20, 29));
}

#[test]
fn lfm_pii_extractor_fails_closed_on_backend_error_or_malformed_json() {
    let failing = LocalLfmPiiExtractor::new(MockEdgeBackend::failing("connection refused"));
    let err = failing.extract_spans("Alice Smith").unwrap_err();
    assert!(matches!(err, PrivacyError::FailClosedBlocked(_)));

    let missing_spans = LocalLfmPiiExtractor::new(MockEdgeBackend::with_json_response(json!({
        "unexpected": true
    })));
    let err = missing_spans.extract_spans("Alice Smith").unwrap_err();
    assert!(matches!(err, PrivacyError::FailClosedBlocked(_)));

    let malformed_span = LocalLfmPiiExtractor::new(MockEdgeBackend::with_json_response(json!({
        "spans": [{ "entity_type": "PERSON" }]
    })));
    let err = malformed_span.extract_spans("Alice Smith").unwrap_err();
    assert!(matches!(err, PrivacyError::FailClosedBlocked(_)));

    let out_of_bounds = LocalLfmPiiExtractor::new(MockEdgeBackend::with_json_response(json!({
        "spans": [{ "entity_type": "PERSON", "value": "Alice", "start": 0, "end": 999 }]
    })));
    let err = out_of_bounds.extract_spans("Alice").unwrap_err();
    assert!(matches!(err, PrivacyError::FailClosedBlocked(_)));
}

#[tokio::test]
async fn lfm_pii_extractor_works_inside_current_thread_tokio_runtime() {
    let extractor = LocalLfmPiiExtractor::new(MockEdgeBackend::with_json_response(json!({
        "spans": [{ "entity_type": "EMAIL", "value": "alice@example.com" }]
    })));
    let spans = extractor
        .extract_spans("Email alice@example.com")
        .expect("extract inside current_thread runtime");
    assert_eq!(spans.len(), 1);
    assert_eq!(spans[0].start, 6);
    assert_eq!(spans[0].end, 23);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lfm_pii_extractor_works_inside_multi_thread_tokio_runtime() {
    let extractor = LocalLfmPiiExtractor::new(MockEdgeBackend::with_json_response(json!({
        "spans": [{ "entity_type": "PERSON", "value": "Bob" }]
    })));
    let spans = extractor
        .extract_spans("Hello Bob")
        .expect("extract inside multi_thread runtime");
    assert_eq!(spans.len(), 1);
    assert_eq!(spans[0].value, "Bob");
}

#[test]
fn cloud_client_redacts_api_key_in_debug_and_validates_config() {
    let secret_key = "sk-test-synthetic-api-key-12345";
    let client = CloudClient::new("https://api.openai.com/v1/chat/completions", secret_key)
        .expect("valid cloud client");
    let debug_str = format!("{client:?}");
    assert!(!debug_str.contains(secret_key));
    assert!(debug_str.contains("[REDACTED]"));

    let mock = CloudClient::new_mock();
    assert!(format!("{mock:?}").contains("mock"));

    assert!(CloudClient::new("ftp://api.openai.com", secret_key).is_err());
    assert!(CloudClient::new("https://api.openai.com", "   ").is_err());
}

#[test]
fn cloud_egress_signatures_accept_only_scrubbed_payload() {
    async fn _witness(
        client: &CloudClient,
        payload: &ScrubbedPayload,
    ) -> Result<CloudResponse, EdgeError> {
        let _ = client.send_chat(payload, "gpt-4o-mini").await?;
        send_to_cloud(client, payload, "gpt-4o-mini").await
    }
    let _ = _witness;
}
