//! Transparent LLM Egress Security Proxy Routes:
//! - `POST /v1/chat/completions` (OpenAI-compatible, JSON & SSE streaming rehydration)
//! - `POST /v1/messages` (Anthropic Messages API compatible)
//!
//! Every outbound message passes:
//! 1. `GuardSentinel` scan (indirect prompt injection, exfiltration directives, Base64/Hex secrets)
//! 2. `RawText -> PrivacyFirewall::prepare_outbound() -> ScrubbedPayload` (L0 + Watchlist + L1 + L2)
//! 3. Upstream forwarding using ONLY verified `ScrubbedPayload::as_str()`
//! 4. Local inbound rehydration (`vault.rehydrate` or `StreamingRehydrator` for SSE)
//! 5. Immutable SHA-256 hash-chained + Ed25519 signed receipt appended to `SignedAuditLedger`.

use axum::body::Body;
use axum::extract::State;
use axum::http::header::{HeaderName, HeaderValue, CONTENT_TYPE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use bytes::Bytes;
use futures_util::stream;
use lavania_privacy::{RawText, ScrubbedPayload};
use lavania_store::{AuditEventInput, SignedAuditLedger};
use serde_json::{json, Value};

use crate::auth::{ApiError, CallerAuth};
use crate::state::GuardState;

pub fn router() -> Router<GuardState> {
    Router::new()
        .route("/v1/chat/completions", post(proxy_openai_chat))
        .route("/v1/messages", post(proxy_anthropic_messages))
}

struct ScrubStats {
    l0_hits: usize,
    l1_hits: usize,
    watchlist_hits: usize,
}

async fn scrub_and_scan_text(
    state: &GuardState,
    actor_id: &str,
    target: &str,
    raw_str: &str,
    stats: &mut ScrubStats,
) -> Result<ScrubbedPayload, ApiError> {
    // 1. Scan for indirect prompt injection, exfiltration directives, and obfuscated secrets.
    let scan = state
        .sentinel
        .scan(raw_str, target)
        .await
        .map_err(|e| ApiError::fail_closed(format!("sentinel scan failed closed: {e}")))?;

    if scan.verdict.is_blocked() {
        let _ = state.audit.append(AuditEventInput {
            actor_id: actor_id.to_string(),
            action: "llm_egress".to_string(),
            target: target.to_string(),
            decision: format!("blocked_{}", scan.verdict.as_str()),
            l0_redactions: stats.l0_hits,
            l1_redactions: stats.l1_hits,
            watchlist_hits: stats.watchlist_hits,
            injection_verdict: scan.verdict.as_str().to_string(),
            payload_sha256: SignedAuditLedger::sha256_hex(raw_str.as_bytes()),
            detail: format!("signals={:?}", scan.matched_signals),
        });
        return Err(ApiError::forbidden(
            "egress_security_blocked",
            format!(
                "Lavania Guard blocked outbound payload: {} ({:?})",
                scan.verdict.as_str(),
                scan.matched_signals
            ),
        ));
    }

    // 2. Run L0 -> Watchlist -> L1 -> L2 fail-closed firewall.
    let raw = RawText::new(raw_str);
    let extractor = state.pii_extractor.as_deref();
    let scrubbed = state
        .firewall
        .prepare_outbound(&raw, extractor)
        .map_err(|e| {
            let _ = state.audit.append(AuditEventInput {
                actor_id: actor_id.to_string(),
                action: "llm_egress".to_string(),
                target: target.to_string(),
                decision: "blocked_fail_closed".to_string(),
                l0_redactions: stats.l0_hits,
                l1_redactions: stats.l1_hits,
                watchlist_hits: stats.watchlist_hits,
                injection_verdict: scan.verdict.as_str().to_string(),
                payload_sha256: SignedAuditLedger::sha256_hex(raw_str.as_bytes()),
                detail: e.to_string(),
            });
            ApiError::fail_closed(e.to_string())
        })?;

    stats.l0_hits += scrubbed.l0_hits();
    stats.l1_hits += scrubbed.l1_hits();
    if !state.firewall.watchlist_entries().is_empty() && scrubbed.redaction_count() > 0 {
        stats.watchlist_hits += scrubbed.l1_hits();
    }
    Ok(scrubbed)
}

/// Transparent OpenAI `/v1/chat/completions` egress proxy supporting JSON & SSE streaming.
async fn proxy_openai_chat(
    State(state): State<GuardState>,
    caller: CallerAuth,
    headers: HeaderMap,
    Json(mut payload): Json<Value>,
) -> Result<Response, ApiError> {
    let model = payload
        .get("model")
        .and_then(|v| v.as_str())
        .unwrap_or("gpt-4o-mini")
        .to_string();
    let is_stream = payload
        .get("stream")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let mut stats = ScrubStats {
        l0_hits: 0,
        l1_hits: 0,
        watchlist_hits: 0,
    };

    let mut last_scrubbed_user = String::new();
    if let Some(messages) = payload.get_mut("messages").and_then(|v| v.as_array_mut()) {
        for msg in messages.iter_mut() {
            if let Some(content) = msg.get("content").and_then(|v| v.as_str()) {
                let scrubbed = scrub_and_scan_text(
                    &state,
                    &caller.actor_id,
                    "openai/chat/completions",
                    content,
                    &mut stats,
                )
                .await?;
                last_scrubbed_user = scrubbed.as_str().to_string();
                msg["content"] = Value::String(scrubbed.as_str().to_string());
            }
        }
    }

    let outbound_bytes = serde_json::to_vec(&payload)
        .map_err(|e| ApiError::internal(format!("serialize scrubbed payload: {e}")))?;
    let payload_hash = SignedAuditLedger::sha256_hex(&outbound_bytes);

    let receipt = state
        .audit
        .append(AuditEventInput {
            actor_id: caller.actor_id.clone(),
            action: "llm_egress".to_string(),
            target: format!("openai/{model}"),
            decision: "allowed_scrubbed".to_string(),
            l0_redactions: stats.l0_hits,
            l1_redactions: stats.l1_hits,
            watchlist_hits: stats.watchlist_hits,
            injection_verdict: "benign".to_string(),
            payload_sha256: payload_hash,
            detail: format!("stream={is_stream}"),
        })
        .map_err(|e| ApiError::internal(format!("audit ledger append: {e}")))?;

    // Forward to real upstream if configured; otherwise run deterministic local mock upstream.
    if let Some(ref upstream_base) = state.config.openai_upstream {
        let url = format!("{}/chat/completions", upstream_base.trim_end_matches('/'));
        let mut req = state.http_client.post(&url).json(&payload);
        if let Some(upstream_key) = headers
            .get("x-upstream-api-key")
            .and_then(|v| v.to_str().ok())
        {
            req = req.bearer_auth(upstream_key);
        }
        let upstream_resp = req
            .send()
            .await
            .map_err(|e| ApiError::fail_closed(format!("upstream OpenAI error: {e}")))?;
        let status = StatusCode::from_u16(upstream_resp.status().as_u16())
            .unwrap_or(StatusCode::BAD_GATEWAY);
        let mut body: Value = upstream_resp
            .json()
            .await
            .map_err(|e| ApiError::internal(format!("parse upstream OpenAI response: {e}")))?;
        rehydrate_openai_json(&state, &mut body)?;
        return Ok(attach_audit_headers(
            (status, Json(body)).into_response(),
            receipt.seq,
            &receipt.entry_hash,
        ));
    }

    // Deterministic offline mock upstream (proves end-to-end scrub + split-chunk SSE rehydration).
    if is_stream {
        // Split the scrubbed reply into tiny 2-char chunks so placeholders like `[MNPI_1]`
        // are guaranteed to cross chunk boundaries, exercising `StreamingRehydrator`.
        let raw_reply = format!("Processed safely: {last_scrubbed_user}");
        let mut rehydrator = state.firewall.streaming_rehydrator();
        let mut sse_frames: Vec<Result<Bytes, std::io::Error>> = Vec::new();
        let chars: Vec<char> = raw_reply.chars().collect();
        for piece in chars.chunks(2) {
            let chunk_str: String = piece.iter().collect();
            let rehydrated = rehydrator
                .push(&chunk_str)
                .map_err(|e| ApiError::internal(e.to_string()))?;
            if !rehydrated.is_empty() {
                let frame = json!({
                    "id": format!("chatcmpl-{}", receipt.event_id),
                    "object": "chat.completion.chunk",
                    "model": model,
                    "choices": [{"index": 0, "delta": {"content": rehydrated}, "finish_reason": null}]
                });
                sse_frames.push(Ok(Bytes::from(format!("data: {frame}\n\n"))));
            }
        }
        let tail = rehydrator
            .finish()
            .map_err(|e| ApiError::internal(e.to_string()))?;
        if !tail.is_empty() {
            let frame = json!({
                "id": format!("chatcmpl-{}", receipt.event_id),
                "object": "chat.completion.chunk",
                "model": model,
                "choices": [{"index": 0, "delta": {"content": tail}, "finish_reason": "stop"}]
            });
            sse_frames.push(Ok(Bytes::from(format!("data: {frame}\n\n"))));
        }
        sse_frames.push(Ok(Bytes::from("data: [DONE]\n\n")));

        let mut resp = Response::new(Body::from_stream(stream::iter(sse_frames)));
        resp.headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("text/event-stream"));
        return Ok(attach_audit_headers(resp, receipt.seq, &receipt.entry_hash));
    }

    let mut mock_body = json!({
        "id": format!("chatcmpl-{}", receipt.event_id),
        "object": "chat.completion",
        "model": model,
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": format!("Processed safely: {last_scrubbed_user}")
            },
            "finish_reason": "stop"
        }],
        "lavania_guard": {
            "upstream_received_scrubbed": last_scrubbed_user,
            "l0_redactions": stats.l0_hits,
            "l1_redactions": stats.l1_hits,
            "audit_seq": receipt.seq,
            "audit_entry_hash": receipt.entry_hash,
        }
    });
    rehydrate_openai_json(&state, &mut mock_body)?;
    Ok(attach_audit_headers(
        Json(mock_body).into_response(),
        receipt.seq,
        &receipt.entry_hash,
    ))
}

/// Transparent Anthropic `/v1/messages` egress proxy with outbound scrubbing & local rehydration.
async fn proxy_anthropic_messages(
    State(state): State<GuardState>,
    caller: CallerAuth,
    headers: HeaderMap,
    Json(mut payload): Json<Value>,
) -> Result<Response, ApiError> {
    let model = payload
        .get("model")
        .and_then(|v| v.as_str())
        .unwrap_or("claude-sonnet-4-20250514")
        .to_string();

    let mut stats = ScrubStats {
        l0_hits: 0,
        l1_hits: 0,
        watchlist_hits: 0,
    };

    if let Some(sys) = payload.get("system").and_then(|v| v.as_str()) {
        let scrubbed = scrub_and_scan_text(
            &state,
            &caller.actor_id,
            "anthropic/messages/system",
            sys,
            &mut stats,
        )
        .await?;
        payload["system"] = Value::String(scrubbed.as_str().to_string());
    }

    let mut last_scrubbed_user = String::new();
    if let Some(messages) = payload.get_mut("messages").and_then(|v| v.as_array_mut()) {
        for msg in messages.iter_mut() {
            if let Some(content) = msg.get("content").and_then(|v| v.as_str()) {
                let scrubbed = scrub_and_scan_text(
                    &state,
                    &caller.actor_id,
                    "anthropic/messages",
                    content,
                    &mut stats,
                )
                .await?;
                last_scrubbed_user = scrubbed.as_str().to_string();
                msg["content"] = Value::String(scrubbed.as_str().to_string());
            } else if let Some(blocks) = msg.get_mut("content").and_then(|v| v.as_array_mut()) {
                for block in blocks.iter_mut() {
                    if let Some(txt) = block.get("text").and_then(|v| v.as_str()) {
                        let scrubbed = scrub_and_scan_text(
                            &state,
                            &caller.actor_id,
                            "anthropic/messages",
                            txt,
                            &mut stats,
                        )
                        .await?;
                        last_scrubbed_user = scrubbed.as_str().to_string();
                        block["text"] = Value::String(scrubbed.as_str().to_string());
                    }
                }
            }
        }
    }

    let outbound_bytes = serde_json::to_vec(&payload)
        .map_err(|e| ApiError::internal(format!("serialize anthropic payload: {e}")))?;
    let receipt = state
        .audit
        .append(AuditEventInput {
            actor_id: caller.actor_id.clone(),
            action: "llm_egress".to_string(),
            target: format!("anthropic/{model}"),
            decision: "allowed_scrubbed".to_string(),
            l0_redactions: stats.l0_hits,
            l1_redactions: stats.l1_hits,
            watchlist_hits: stats.watchlist_hits,
            injection_verdict: "benign".to_string(),
            payload_sha256: SignedAuditLedger::sha256_hex(&outbound_bytes),
            detail: "anthropic_messages_proxy".to_string(),
        })
        .map_err(|e| ApiError::internal(format!("audit ledger append: {e}")))?;

    if let Some(ref upstream_base) = state.config.anthropic_upstream {
        let url = format!("{}/v1/messages", upstream_base.trim_end_matches('/'));
        let mut req = state.http_client.post(&url).json(&payload);
        if let Some(upstream_key) = headers
            .get("x-upstream-api-key")
            .and_then(|v| v.to_str().ok())
        {
            req = req.header("x-api-key", upstream_key);
        }
        if let Some(ver) = headers
            .get("anthropic-version")
            .and_then(|v| v.to_str().ok())
        {
            req = req.header("anthropic-version", ver);
        }
        let upstream_resp = req
            .send()
            .await
            .map_err(|e| ApiError::fail_closed(format!("upstream Anthropic error: {e}")))?;
        let status = StatusCode::from_u16(upstream_resp.status().as_u16())
            .unwrap_or(StatusCode::BAD_GATEWAY);
        let mut body: Value = upstream_resp
            .json()
            .await
            .map_err(|e| ApiError::internal(format!("parse upstream Anthropic response: {e}")))?;
        rehydrate_anthropic_json(&state, &mut body)?;
        return Ok(attach_audit_headers(
            (status, Json(body)).into_response(),
            receipt.seq,
            &receipt.entry_hash,
        ));
    }

    let mut mock_body = json!({
        "id": format!("msg_{}", receipt.event_id),
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": [{
            "type": "text",
            "text": format!("Anthropic scrubbed echo: {last_scrubbed_user}")
        }],
        "lavania_guard": {
            "upstream_received_scrubbed": last_scrubbed_user,
            "l0_redactions": stats.l0_hits,
            "l1_redactions": stats.l1_hits,
            "audit_seq": receipt.seq,
            "audit_entry_hash": receipt.entry_hash,
        }
    });
    rehydrate_anthropic_json(&state, &mut mock_body)?;
    Ok(attach_audit_headers(
        Json(mock_body).into_response(),
        receipt.seq,
        &receipt.entry_hash,
    ))
}

fn rehydrate_openai_json(state: &GuardState, body: &mut Value) -> Result<(), ApiError> {
    if let Some(choices) = body.get_mut("choices").and_then(|v| v.as_array_mut()) {
        for choice in choices {
            if let Some(content) = choice
                .get("message")
                .and_then(|m| m.get("content"))
                .and_then(|c| c.as_str())
            {
                let restored = state
                    .firewall
                    .rehydrate(content)
                    .map_err(|e| ApiError::internal(e.to_string()))?;
                choice["message"]["content"] = Value::String(restored);
            }
        }
    }
    Ok(())
}

fn rehydrate_anthropic_json(state: &GuardState, body: &mut Value) -> Result<(), ApiError> {
    if let Some(blocks) = body.get_mut("content").and_then(|v| v.as_array_mut()) {
        for block in blocks {
            if let Some(text) = block.get("text").and_then(|v| v.as_str()) {
                let restored = state
                    .firewall
                    .rehydrate(text)
                    .map_err(|e| ApiError::internal(e.to_string()))?;
                block["text"] = Value::String(restored);
            }
        }
    }
    Ok(())
}

fn attach_audit_headers(mut resp: Response, seq: i64, entry_hash: &str) -> Response {
    if let Ok(v) = HeaderValue::from_str(&seq.to_string()) {
        resp.headers_mut()
            .insert(HeaderName::from_static("x-lavania-audit-seq"), v);
    }
    if let Ok(v) = HeaderValue::from_str(entry_hash) {
        resp.headers_mut()
            .insert(HeaderName::from_static("x-lavania-audit-hash"), v);
    }
    resp
}
