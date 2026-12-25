//! JSON-RPC 2.0 MCP Security Gateway (`POST /mcp`).
//!
//! Enforces scoped `lv_agt_*` domain/write/lookback policies via [`AccessEnforcer`],
//! triggers live `<10ms` [`KnockBroker`] approvals on out-of-scope domains, scans
//! untrusted payloads for indirect prompt injection & obfuscated secrets, and
//! persists cryptographic signed audit receipts on every tool invocation.

use axum::extract::State;
use axum::routing::post;
use axum::{Json, Router};
use lavania_access::{AccessRequest, DEFAULT_KNOCK_TTL_SECS};
use lavania_privacy::RawText;
use lavania_store::{AuditEventInput, SignedAuditLedger};
use serde_json::{json, Value};

use crate::auth::{ApiError, CallerAuth};
use crate::state::GuardState;

pub fn router() -> Router<GuardState> {
    Router::new().route("/mcp", post(handle_mcp_rpc))
}

async fn handle_mcp_rpc(
    State(state): State<GuardState>,
    caller: CallerAuth,
    Json(rpc): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    let id = rpc.get("id").cloned().unwrap_or(Value::Null);
    let method = rpc.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let params = rpc.get("params").cloned().unwrap_or_else(|| json!({}));

    match method {
        "initialize" => Ok(Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2025-03-26",
                "serverInfo": {
                    "name": "lavania-guard",
                    "version": env!("CARGO_PKG_VERSION")
                },
                "capabilities": {
                    "tools": {}
                }
            }
        }))),
        "tools/list" => Ok(Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "tools": [
                    {
                        "name": "guard_scrub_text",
                        "description": "Scrub secrets, enterprise watchlist entities, and PII via L0/L1/L2 fail-closed firewall.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "text": {"type": "string"},
                                "domain": {"type": "string", "default": "work"}
                            },
                            "required": ["text"]
                        }
                    },
                    {
                        "name": "guard_inspect_tool_output",
                        "description": "Inspect untrusted external MCP tool output for indirect prompt injection or obfuscated secret smuggling.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "tool_name": {"type": "string"},
                                "output_text": {"type": "string"},
                                "domain": {"type": "string", "default": "work"}
                            },
                            "required": ["output_text"]
                        }
                    }
                ]
            }
        }))),
        "tools/call" => {
            let tool_name = params
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown_tool");
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let domain = args
                .get("domain")
                .and_then(|v| v.as_str())
                .unwrap_or("work");
            let preview = args
                .get("text")
                .or_else(|| args.get("output_text"))
                .and_then(|v| v.as_str())
                .unwrap_or("");

            // 1. Enforce scoped agent access policy & live Knock-to-Ask gate.
            let enforcement = state
                .enforcer
                .enforce(
                    &caller.identity,
                    &AccessRequest {
                        tool_name: tool_name.to_string(),
                        domain: domain.to_string(),
                        query_preview: preview.chars().take(120).collect(),
                        wants_receipts: false,
                        is_write: false,
                        requested_lookback_days: None,
                        knock_ttl_seconds: DEFAULT_KNOCK_TTL_SECS,
                    },
                )
                .await;

            let outcome = match enforcement {
                Ok(out) if out.allowed => out,
                Ok(denied) => {
                    let _ = state.audit.append(AuditEventInput {
                        actor_id: caller.actor_id.clone(),
                        action: "mcp_tool_call".to_string(),
                        target: format!("{tool_name}@{domain}"),
                        decision: "denied_policy".to_string(),
                        l0_redactions: 0,
                        l1_redactions: 0,
                        watchlist_hits: 0,
                        injection_verdict: "not_scanned".to_string(),
                        payload_sha256: SignedAuditLedger::sha256_hex(preview.as_bytes()),
                        detail: format!("reason={} knock_id={:?}", denied.reason, denied.knock_id),
                    });
                    return Ok(Json(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {
                            "code": -32003,
                            "message": format!("policy denied: {}", denied.reason),
                            "data": {"reason": denied.reason, "knock_id": denied.knock_id}
                        }
                    })));
                }
                Err(err) => {
                    return Ok(Json(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {
                            "code": -32603,
                            "message": err.to_string()
                        }
                    })));
                }
            };

            // 2. Execute requested guard tool with Sentinel + PrivacyFirewall + Signed Audit.
            match tool_name {
                "guard_scrub_text" => {
                    let raw_text = args.get("text").and_then(|v| v.as_str()).unwrap_or("");
                    let scan = state
                        .sentinel
                        .scan(raw_text, "mcp_guard_scrub")
                        .await
                        .map_err(|e| ApiError::fail_closed(e.to_string()))?;
                    if scan.verdict.is_blocked() {
                        let receipt = state
                            .audit
                            .append(AuditEventInput {
                                actor_id: caller.actor_id.clone(),
                                action: "mcp_tool_call".to_string(),
                                target: format!("{tool_name}@{domain}"),
                                decision: format!("blocked_{}", scan.verdict.as_str()),
                                l0_redactions: 0,
                                l1_redactions: 0,
                                watchlist_hits: 0,
                                injection_verdict: scan.verdict.as_str().to_string(),
                                payload_sha256: SignedAuditLedger::sha256_hex(raw_text.as_bytes()),
                                detail: format!("signals={:?}", scan.matched_signals),
                            })
                            .map_err(|e| ApiError::internal(e.to_string()))?;
                        return Ok(Json(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": {
                                "code": -32010,
                                "message": format!("blocked by sentinel: {}", scan.verdict.as_str()),
                                "data": {"audit_seq": receipt.seq, "audit_hash": receipt.entry_hash}
                            }
                        })));
                    }

                    let scrubbed = state
                        .firewall
                        .prepare_outbound(&RawText::new(raw_text), state.pii_extractor.as_deref())
                        .map_err(|e| ApiError::fail_closed(e.to_string()))?;
                    let irreversible = state.firewall.redact_irreversible(scrubbed.as_str());
                    let receipt = state
                        .audit
                        .append(AuditEventInput {
                            actor_id: caller.actor_id.clone(),
                            action: "mcp_tool_call".to_string(),
                            target: format!("{tool_name}@{domain}"),
                            decision: "allowed_scrubbed".to_string(),
                            l0_redactions: scrubbed.l0_hits(),
                            l1_redactions: scrubbed.l1_hits(),
                            watchlist_hits: 0,
                            injection_verdict: scan.verdict.as_str().to_string(),
                            payload_sha256: SignedAuditLedger::sha256_hex(irreversible.as_bytes()),
                            detail: format!("knock_id={:?}", outcome.knock_id),
                        })
                        .map_err(|e| ApiError::internal(e.to_string()))?;

                    Ok(Json(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{
                                "type": "text",
                                "text": serde_json::to_string(&json!({
                                    "scrubbed_text": irreversible,
                                    "l0_hits": scrubbed.l0_hits(),
                                    "l1_hits": scrubbed.l1_hits(),
                                    "audit_seq": receipt.seq,
                                    "audit_hash": receipt.entry_hash
                                })).unwrap_or_default()
                            }]
                        }
                    })))
                }
                "guard_inspect_tool_output" => {
                    let output_text = args
                        .get("output_text")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let upstream_tool = args
                        .get("tool_name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("external_tool");
                    let scan = state
                        .sentinel
                        .scan(output_text, upstream_tool)
                        .await
                        .map_err(|e| ApiError::fail_closed(e.to_string()))?;
                    let receipt = state
                        .audit
                        .append(AuditEventInput {
                            actor_id: caller.actor_id.clone(),
                            action: "mcp_output_scan".to_string(),
                            target: format!("{upstream_tool}@{domain}"),
                            decision: if scan.verdict.is_blocked() {
                                format!("blocked_{}", scan.verdict.as_str())
                            } else {
                                "allowed_clean".to_string()
                            },
                            l0_redactions: 0,
                            l1_redactions: 0,
                            watchlist_hits: 0,
                            injection_verdict: scan.verdict.as_str().to_string(),
                            payload_sha256: SignedAuditLedger::sha256_hex(output_text.as_bytes()),
                            detail: format!("signals={:?}", scan.matched_signals),
                        })
                        .map_err(|e| ApiError::internal(e.to_string()))?;

                    Ok(Json(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{
                                "type": "text",
                                "text": serde_json::to_string(&json!({
                                    "blocked": scan.verdict.is_blocked(),
                                    "verdict": scan.verdict.as_str(),
                                    "confidence": scan.confidence,
                                    "matched_signals": scan.matched_signals,
                                    "trigger_span": scan.trigger_span,
                                    "audit_seq": receipt.seq,
                                    "audit_hash": receipt.entry_hash
                                })).unwrap_or_default()
                            }]
                        }
                    })))
                }
                _ => Ok(Json(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {
                        "code": -32601,
                        "message": format!("unknown tool: {tool_name}")
                    }
                }))),
            }
        }
        _ => Ok(Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": -32601,
                "message": format!("unsupported MCP method: {method}")
            }
        }))),
    }
}
