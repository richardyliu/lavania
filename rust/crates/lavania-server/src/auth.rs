//! Constant-time Bearer token extractors separating Owner control-plane auth
//! from Scoped Agent (`lv_agt_*`) proxy & MCP auth.

use axum::extract::FromRequestParts;
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use lavania_access::AuthIdentity;
use serde::Serialize;
use serde_json::json;

use crate::state::{ApiEnvelope, GuardState};

/// Structured HTTP API error response.
#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
}

impl ApiError {
    pub fn unauthorized(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            code: "unauthorized",
            message: msg.into(),
        }
    }

    pub fn forbidden(code: &'static str, msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            code,
            message: msg.into(),
        }
    }

    pub fn bad_request(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            code: "bad_request",
            message: msg.into(),
        }
    }

    pub fn fail_closed(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            code: "fail_closed_blocked",
            message: msg.into(),
        }
    }

    pub fn internal(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            code: "internal_error",
            message: msg.into(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = json!({
            "ok": false,
            "error": {
                "code": self.code,
                "message": self.message,
            }
        });
        (self.status, Json(body)).into_response()
    }
}

/// Helper wrapping a serializable payload in `{ "ok": true, "data": ... }`.
pub fn ok_json<T: Serialize>(data: T) -> Json<ApiEnvelope<T>> {
    Json(ApiEnvelope { ok: true, data })
}

fn extract_bearer_token(parts: &Parts) -> Option<String> {
    let raw = parts.headers.get(AUTHORIZATION)?.to_str().ok()?;
    let token = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))?
        .trim();
    if token.is_empty() {
        None
    } else {
        Some(token.to_string())
    }
}

/// Extractor requiring the Owner administrative bearer token (rejects scoped agent tokens with 403).
#[derive(Debug, Clone)]
pub struct OwnerAuth;

impl FromRequestParts<GuardState> for OwnerAuth {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &GuardState,
    ) -> Result<Self, Self::Rejection> {
        let token = extract_bearer_token(parts)
            .ok_or_else(|| ApiError::unauthorized("missing Authorization: Bearer token"))?;
        match state
            .policies
            .authenticate_bearer(&token, state.owner_token())
        {
            Ok(AuthIdentity::Owner) => Ok(OwnerAuth),
            Ok(AuthIdentity::Visitor(_)) => Err(ApiError::forbidden(
                "owner_required",
                "scoped agent tokens cannot access admin control-plane endpoints",
            )),
            Err(_) => Err(ApiError::unauthorized("invalid bearer token")),
        }
    }
}

/// Extractor accepting either the Owner token or a valid scoped `lv_agt_*` agent token.
#[derive(Debug, Clone)]
pub struct CallerAuth {
    pub identity: AuthIdentity,
    pub actor_id: String,
}

impl FromRequestParts<GuardState> for CallerAuth {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &GuardState,
    ) -> Result<Self, Self::Rejection> {
        // Also support Anthropic `x-api-key` header for seamless drop-in Anthropic SDK proxying.
        let token = extract_bearer_token(parts)
            .or_else(|| {
                parts
                    .headers
                    .get("x-api-key")
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .ok_or_else(|| ApiError::unauthorized("missing Bearer or x-api-key token"))?;

        match state
            .policies
            .authenticate_bearer(&token, state.owner_token())
        {
            Ok(AuthIdentity::Owner) => Ok(CallerAuth {
                identity: AuthIdentity::Owner,
                actor_id: "owner".to_string(),
            }),
            Ok(AuthIdentity::Visitor(policy)) => Ok(CallerAuth {
                actor_id: policy.agent_id.clone(),
                identity: AuthIdentity::Visitor(policy),
            }),
            Err(_) => Err(ApiError::unauthorized(
                "invalid, revoked, or expired agent token",
            )),
        }
    }
}
