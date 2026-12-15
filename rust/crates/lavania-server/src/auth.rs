//! Owner-only control-plane authentication via `lavania_access::PolicyStore`,
//! scoped visitor rejection (`403`), standard `{ "success": true, "data": ... }`
//! response envelopes, and `10 MiB` body limits.

use axum::extract::{DefaultBodyLimit, FromRequestParts};
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use lavania_access::{AccessError, AuthIdentity};
use lavania_capture::CaptureError;
use secrecy::ExposeSecret;
use serde::Serialize;
use tower_http::limit::RequestBodyLimitLayer;

use crate::state::{AppState, ServerError, MAX_BODY_BYTES};

/// Canonical error message returned when a scoped `lv_agt_*` token hits any control-plane route.
pub const VISITOR_CONTROL_PLANE_FORBIDDEN_MSG: &str =
    "Scoped visitor tokens cannot access the desktop control plane";

/// Standard Lavania control-plane JSON response envelope decoded by `LavaniaAPIClient`.
#[derive(Debug, Serialize)]
pub struct ApiEnvelope<T: Serialize> {
    pub success: bool,
    pub data: T,
}

/// Standard Lavania error JSON envelope decoded by `LavaniaAPIClient.extractErrorDetail`.
#[derive(Debug, Serialize)]
pub struct ApiErrorEnvelope {
    pub success: bool,
    pub error: String,
}

/// Wrap `data` in `{ "success": true, "data": ... }`.
pub fn ok_json<T: Serialize>(data: T) -> Json<ApiEnvelope<T>> {
    Json(ApiEnvelope {
        success: true,
        data,
    })
}

/// Typed HTTP error that always serializes to `{ "success": false, "error": "..." }`.
#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub message: String,
}

impl ApiError {
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }

    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, message)
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, message)
    }

    pub fn service_unavailable(message: impl Into<String>) -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, message)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(ApiErrorEnvelope {
                success: false,
                error: self.message,
            }),
        )
            .into_response()
    }
}

impl From<ServerError> for ApiError {
    fn from(err: ServerError) -> Self {
        Self::internal(err.to_string())
    }
}

impl From<AccessError> for ApiError {
    fn from(err: AccessError) -> Self {
        match err {
            AccessError::Unauthorized(msg) => Self::unauthorized(msg),
            AccessError::Forbidden(msg) => Self::forbidden(msg),
            AccessError::NotFound(msg) => Self::not_found(msg),
            AccessError::InvalidInput(msg) => Self::bad_request(msg),
            other => Self::internal(other.to_string()),
        }
    }
}

impl From<CaptureError> for ApiError {
    fn from(err: CaptureError) -> Self {
        match err {
            CaptureError::InvalidInput(msg) => Self::bad_request(msg),
            CaptureError::Unavailable(msg) => Self::service_unavailable(msg),
            other => Self::internal(other.to_string()),
        }
    }
}

impl From<lavania_store::StoreError> for ApiError {
    fn from(err: lavania_store::StoreError) -> Self {
        match err {
            lavania_store::StoreError::NotFound(msg) => Self::not_found(msg),
            lavania_store::StoreError::AccessDenied(msg) => Self::forbidden(msg),
            other => Self::internal(other.to_string()),
        }
    }
}

impl From<lavania_privacy::PrivacyError> for ApiError {
    fn from(err: lavania_privacy::PrivacyError) -> Self {
        match err {
            lavania_privacy::PrivacyError::InvalidInput(msg) => Self::bad_request(msg),
            lavania_privacy::PrivacyError::PortableVaultError(msg) => Self::bad_request(msg),
            other => Self::internal(other.to_string()),
        }
    }
}

impl From<lavania_memory::MemoryError> for ApiError {
    fn from(err: lavania_memory::MemoryError) -> Self {
        match err {
            lavania_memory::MemoryError::InvalidInput(msg) => Self::bad_request(msg),
            lavania_memory::MemoryError::NotFound(msg) => Self::not_found(msg),
            other => Self::internal(other.to_string()),
        }
    }
}

/// Axum extractor enforcing Owner-Only authentication for all desktop control-plane routes.
///
/// Delegates constant-time verification to `lavania_access::PolicyStore::authenticate_bearer`:
/// - `AuthIdentity::Owner` -> allowed
/// - `AuthIdentity::Visitor(_)` (`lv_agt_*`) -> `403 Forbidden`
/// - Missing, invalid, or revoked bearer -> `401 Unauthorized`
#[derive(Debug, Clone, Copy)]
pub struct OwnerAuth;

impl FromRequestParts<AppState> for OwnerAuth {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let Some(raw_header) = parts.headers.get(AUTHORIZATION) else {
            return Err(ApiError::unauthorized("Missing Authorization bearer token"));
        };
        let Ok(header_str) = raw_header.to_str() else {
            return Err(ApiError::unauthorized(
                "Invalid Authorization header encoding",
            ));
        };
        let Some(token) = parse_bearer_token(header_str) else {
            return Err(ApiError::unauthorized(
                "Authorization header must use 'Bearer <token>' format",
            ));
        };

        match state
            .policies
            .authenticate_bearer(token, state.owner_token.expose_secret())
        {
            Ok(AuthIdentity::Owner) => Ok(OwnerAuth),
            Ok(AuthIdentity::Visitor(_)) => {
                Err(ApiError::forbidden(VISITOR_CONTROL_PLANE_FORBIDDEN_MSG))
            }
            Err(AccessError::Forbidden(msg)) => Err(ApiError::forbidden(msg)),
            Err(_) => Err(ApiError::unauthorized("Invalid owner bearer token")),
        }
    }
}

/// Extract a trimmed Bearer token from an `Authorization` header value.
pub fn parse_bearer_token(header: &str) -> Option<&str> {
    let trimmed = header.trim();
    let mut parts = trimmed.splitn(2, char::is_whitespace);
    let scheme = parts.next()?;
    let token = parts.next()?.trim();
    if scheme.eq_ignore_ascii_case("bearer") && !token.is_empty() {
        Some(token)
    } else {
        None
    }
}

/// Returns the Axum extractor body limit (`10 MiB`).
pub fn default_body_limit() -> DefaultBodyLimit {
    DefaultBodyLimit::max(MAX_BODY_BYTES)
}

/// Returns the Tower HTTP body limit layer (`10 MiB`, returning `413 Payload Too Large`).
pub fn request_body_limit_layer() -> RequestBodyLimitLayer {
    RequestBodyLimitLayer::new(MAX_BODY_BYTES)
}
