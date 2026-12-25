//! Lavania Guard Admin Control Plane & CISO Cryptographic Audit Endpoints.

use axum::extract::{Path, Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use lavania_access::{PolicyUpsert, ResolveAction};
use lavania_privacy::{RawText, WatchlistEntry};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::{ok_json, ApiError, OwnerAuth};
use crate::state::{ApiEnvelope, GuardState};

pub fn router() -> Router<GuardState> {
    Router::new()
        .route("/health", get(health))
        .route("/guard/status", get(guard_status))
        .route("/guard/privacy/test", post(privacy_test))
        .route("/guard/scan", post(sentinel_scan))
        .route("/guard/watchlist", get(get_watchlist).put(put_watchlist))
        .route("/guard/vault/purge", post(purge_vault))
        .route("/guard/policies", get(list_policies).post(upsert_policy))
        .route("/guard/policies/{id}/token", post(issue_policy_token))
        .route("/guard/policies/{id}/revoke", post(revoke_policy))
        .route("/guard/knocks", get(list_knocks))
        .route("/guard/knocks/{id}/decide", post(decide_knock))
        .route("/guard/audit", get(list_audit))
        .route("/guard/audit/verify", get(verify_audit_chain))
}

async fn health(State(state): State<GuardState>) -> Json<ApiEnvelope<Value>> {
    ok_json(json!({
        "service": "lavania-guard",
        "version": env!("CARGO_PKG_VERSION"),
        "status": "ok",
        "audit_public_key_b64": state.audit.public_key_b64(),
    }))
}

async fn guard_status(
    State(state): State<GuardState>,
    _owner: OwnerAuth,
) -> Result<Json<ApiEnvelope<Value>>, ApiError> {
    let audit_verify = state
        .audit
        .verify_chain()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let policies = state
        .policies
        .list_policies()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(ok_json(json!({
        "service": "lavania-guard",
        "version": env!("CARGO_PKG_VERSION"),
        "firewall": state.firewall.config(),
        "watchlist_entries": state.firewall.watchlist_entries().len(),
        "vault_entries": state.firewall.vault().entry_count(),
        "policy_count": policies.len(),
        "edge_backend": if state.config.edge_url.is_some() { "loopback_lfm" } else { "deterministic_only" },
        "edge_model": state.config.edge_model,
        "hardware_tier": format!("{:?}", state.hardware.tier),
        "audit_chain": audit_verify,
    })))
}

#[derive(Debug, Deserialize)]
struct TextRequest {
    text: String,
    #[serde(default = "default_context")]
    context: String,
}

fn default_context() -> String {
    "manual_test".to_string()
}

async fn privacy_test(
    State(state): State<GuardState>,
    _owner: OwnerAuth,
    Json(req): Json<TextRequest>,
) -> Result<Json<ApiEnvelope<Value>>, ApiError> {
    let scan = state
        .sentinel
        .scan(&req.text, &req.context)
        .await
        .map_err(|e| ApiError::fail_closed(e.to_string()))?;
    let scrubbed = state
        .firewall
        .prepare_outbound(&RawText::new(&req.text), state.pii_extractor.as_deref())
        .map_err(|e| ApiError::fail_closed(e.to_string()))?;
    let rehydrated = state
        .firewall
        .rehydrate(scrubbed.as_str())
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let irreversible = state.firewall.redact_irreversible(scrubbed.as_str());

    Ok(ok_json(json!({
        "scrubbed_text": scrubbed.as_str(),
        "irreversible_export": irreversible,
        "rehydrated_local": rehydrated,
        "l0_hits": scrubbed.l0_hits(),
        "l1_hits": scrubbed.l1_hits(),
        "redaction_count": scrubbed.redaction_count(),
        "sentinel": scan,
    })))
}

async fn sentinel_scan(
    State(state): State<GuardState>,
    _owner: OwnerAuth,
    Json(req): Json<TextRequest>,
) -> Result<Json<ApiEnvelope<Value>>, ApiError> {
    let scan = state
        .sentinel
        .scan(&req.text, &req.context)
        .await
        .map_err(|e| ApiError::fail_closed(e.to_string()))?;
    Ok(ok_json(json!(scan)))
}

async fn get_watchlist(
    State(state): State<GuardState>,
    _owner: OwnerAuth,
) -> Json<ApiEnvelope<Vec<WatchlistEntry>>> {
    ok_json(state.firewall.watchlist_entries())
}

#[derive(Debug, Deserialize)]
struct PutWatchlistRequest {
    entries: Vec<WatchlistEntry>,
}

async fn put_watchlist(
    State(state): State<GuardState>,
    _owner: OwnerAuth,
    Json(req): Json<PutWatchlistRequest>,
) -> Result<Json<ApiEnvelope<Value>>, ApiError> {
    let count = state
        .firewall
        .set_watchlist(req.entries.clone())
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    state
        .persist_watchlist(&req.entries)
        .map_err(ApiError::internal)?;
    Ok(ok_json(json!({ "updated": true, "count": count })))
}

async fn purge_vault(
    State(state): State<GuardState>,
    _owner: OwnerAuth,
) -> Result<Json<ApiEnvelope<Value>>, ApiError> {
    let purged = state.firewall.vault().purge();
    Ok(ok_json(
        json!({ "purged": true, "entries_removed": purged }),
    ))
}

async fn list_policies(
    State(state): State<GuardState>,
    _owner: OwnerAuth,
) -> Result<Json<ApiEnvelope<Value>>, ApiError> {
    let policies = state
        .policies
        .list_policies()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(ok_json(json!(policies)))
}

async fn upsert_policy(
    State(state): State<GuardState>,
    _owner: OwnerAuth,
    Json(req): Json<PolicyUpsert>,
) -> Result<Json<ApiEnvelope<Value>>, ApiError> {
    let record = state
        .policies
        .upsert_policy(req)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    Ok(ok_json(json!(record)))
}

async fn issue_policy_token(
    State(state): State<GuardState>,
    _owner: OwnerAuth,
    Path(agent_id): Path<String>,
) -> Result<Json<ApiEnvelope<Value>>, ApiError> {
    let issued = state
        .policies
        .issue_scoped_token(&agent_id)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    Ok(ok_json(json!({
        "agent_id": issued.agent_id,
        "token": issued.expose_raw(),
        "token_prefix": issued.token_prefix,
        "created_at": issued.created_at,
    })))
}

async fn revoke_policy(
    State(state): State<GuardState>,
    _owner: OwnerAuth,
    Path(agent_id): Path<String>,
) -> Result<Json<ApiEnvelope<Value>>, ApiError> {
    let revoked = state
        .policies
        .revoke_scoped_token(&agent_id)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    Ok(ok_json(json!(revoked)))
}

async fn list_knocks(
    State(state): State<GuardState>,
    _owner: OwnerAuth,
) -> Result<Json<ApiEnvelope<Value>>, ApiError> {
    let pending = state
        .knocks
        .list_pending_knocks()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(ok_json(json!(pending)))
}

#[derive(Debug, Deserialize)]
struct DecideKnockRequest {
    decision: String,
}

async fn decide_knock(
    State(state): State<GuardState>,
    _owner: OwnerAuth,
    Path(knock_id): Path<String>,
    Json(req): Json<DecideKnockRequest>,
) -> Result<Json<ApiEnvelope<Value>>, ApiError> {
    let decision = match req.decision.trim().to_ascii_lowercase().as_str() {
        "approved_once" | "approve_once" | "approve" => ResolveAction::ApprovedOnce,
        "approved_domain" | "approve_domain" => ResolveAction::ApprovedDomain,
        "denied" | "deny" => ResolveAction::Denied,
        other => {
            return Err(ApiError::bad_request(format!(
                "invalid decision '{other}'; expected approved_once, approved_domain, or denied"
            )));
        }
    };
    let rec = state
        .knocks
        .resolve_knock(&knock_id, decision)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    Ok(ok_json(json!(rec)))
}

#[derive(Debug, Deserialize)]
struct AuditQuery {
    #[serde(default = "default_limit")]
    limit: usize,
    actor: Option<String>,
}

fn default_limit() -> usize {
    50
}

async fn list_audit(
    State(state): State<GuardState>,
    _owner: OwnerAuth,
    Query(q): Query<AuditQuery>,
) -> Result<Json<ApiEnvelope<Value>>, ApiError> {
    let rows = state
        .audit
        .list_recent(q.limit, q.actor.as_deref())
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(ok_json(json!(rows)))
}

async fn verify_audit_chain(
    State(state): State<GuardState>,
    _owner: OwnerAuth,
) -> Result<Json<ApiEnvelope<Value>>, ApiError> {
    let report = state
        .audit
        .verify_chain()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(ok_json(json!(report)))
}
