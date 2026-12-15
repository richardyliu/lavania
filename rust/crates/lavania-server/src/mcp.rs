//! Unified Scoped MCP JSON-RPC 2.0 Server (`POST /mcp` and stdio `lavania-rs mcp`).
//!
//! Both HTTP (`POST /mcp`) and stdio (`serve_mcp_stdio`) share 100% of the exact
//! same JSON-RPC 2.0 dispatcher (`handle_jsonrpc_request` / `handle_jsonrpc_message`),
//! policy enforcement path, local SQLite FTS5 + SQLite + legacy hybrid search,
//! and mandatory L0 secret/PII scrubbing.

use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::extract::rejection::JsonRejection;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use chrono::{DateTime, NaiveDate, NaiveDateTime, TimeZone, Utc};
use lavania_access::{
    infer_domain, AccessEnforcer, AccessError, AccessRequest, AuthIdentity, EnforcementOutcome,
    KnockBroker, PolicyStore,
};
use lavania_store::{
    EvidenceContext, LavaniaDoc, LegacyIndexReader, LocalSearchIndex, MemoryRecord, SearchHit,
    SearchRequest, SqliteStore, StoreError, TimelineItem, NAMESPACE_EVENTS, NAMESPACE_MEMORIES,
};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use ulid::Ulid;

use crate::{is_loopback_host, AppState};

/// MCP protocol version advertised during `initialize`.
pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

/// Environment variable storing the local owner bearer token (matches SwiftUI `LavaniaAPIClient`).
pub const OWNER_TOKEN_ENV_KEY: &str = "LAVANIA_LOCAL_API_TOKEN";

/// Default knock timeout in seconds when an agent triggers a live Knock-to-Ask request.
pub const DEFAULT_KNOCK_TTL_SECONDS: u64 = 60;

const JSONRPC_PARSE_ERROR: i64 = -32700;
const JSONRPC_INVALID_REQUEST: i64 = -32600;
const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;
const JSONRPC_INVALID_PARAMS: i64 = -32602;
const JSONRPC_INTERNAL_ERROR: i64 = -32603;

/// Errors returned by the MCP server subsystem.
#[derive(Debug, Error)]
pub enum McpError {
    /// Storage error from SQLite, local SQLite FTS5, or legacy reader.
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    /// Access control or authentication error.
    #[error("access error: {0}")]
    Access(#[from] AccessError),
    /// Filesystem or transport I/O error.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON serialization/deserialization error.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    /// Invalid configuration or request.
    #[error("invalid request: {0}")]
    InvalidRequest(String),
}

/// Shared runtime backing both `POST /mcp` HTTP and `lavania-rs mcp` stdio transports.
#[derive(Clone)]
pub struct McpRuntime {
    pub data_dir: PathBuf,
    pub sqlite: Arc<SqliteStore>,
    pub legacy: Option<Arc<LegacyIndexReader>>,
    pub search_index: Arc<LocalSearchIndex>,
    pub policies: PolicyStore,
    pub knocks: KnockBroker,
    pub enforcer: AccessEnforcer,
    pub owner_token: SecretString,
}

impl fmt::Debug for McpRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpRuntime")
            .field("data_dir", &self.data_dir)
            .field("has_legacy", &self.legacy.is_some())
            .field("owner_token", &"[REDACTED]")
            .finish()
    }
}

impl McpRuntime {
    /// Construct an [`McpRuntime`] from pre-initialized store and access handles.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        data_dir: PathBuf,
        sqlite: Arc<SqliteStore>,
        legacy: Option<Arc<LegacyIndexReader>>,
        search_index: Arc<LocalSearchIndex>,
        policies: PolicyStore,
        knocks: KnockBroker,
        enforcer: AccessEnforcer,
        owner_token: SecretString,
    ) -> Self {
        Self {
            data_dir,
            sqlite,
            legacy,
            search_index,
            policies,
            knocks,
            enforcer,
            owner_token,
        }
    }

    /// Open SQLite, optional legacy `index.db`, hardware-scaled local SQLite FTS5,
    /// and access components rooted at `data_dir`.
    pub fn open(data_dir: PathBuf, owner_token: SecretString) -> Result<Self, McpError> {
        fs::create_dir_all(&data_dir)?;
        let sqlite = Arc::new(SqliteStore::open(&data_dir.join("lavania.db"))?);
        let legacy_path = data_dir.join("index.db");
        let legacy = if legacy_path.is_file() {
            match LegacyIndexReader::open_readonly(&legacy_path) {
                Ok(reader) => Some(Arc::new(reader)),
                Err(err) => {
                    tracing::warn!(
                        path = %legacy_path.display(),
                        error = %err,
                        "failed to open legacy index.db read-only; continuing with v1 SQLite only"
                    );
                    None
                }
            }
        } else {
            None
        };

        let hw = lavania_edge::detect_hardware();
        let search_index = Arc::new(LocalSearchIndex::open(&data_dir, hw.search_cache_mb)?);
        let policies = PolicyStore::new(Arc::clone(&sqlite));
        let knocks = KnockBroker::new(policies.clone());
        let enforcer = AccessEnforcer::new(policies.clone(), knocks.clone());

        Ok(Self::new(
            data_dir,
            sqlite,
            legacy,
            search_index,
            policies,
            knocks,
            enforcer,
            owner_token,
        ))
    }

    /// Build an [`McpRuntime`] sharing the exact live store, [`PolicyStore`], [`KnockBroker`],
    /// and [`AccessEnforcer`] instances held by [`AppState`].
    pub fn from_app_state(state: &AppState) -> Self {
        Self {
            data_dir: state.data_dir.clone(),
            sqlite: Arc::clone(&state.sqlite),
            legacy: state.legacy.clone(),
            search_index: Arc::clone(&state.search_index),
            policies: state.policies.clone(),
            knocks: state.knocks.clone(),
            enforcer: state.enforcer.clone(),
            owner_token: state.owner_token.clone(),
        }
    }
}

impl From<&AppState> for McpRuntime {
    fn from(state: &AppState) -> Self {
        Self::from_app_state(state)
    }
}

/// Load `LAVANIA_LOCAL_API_TOKEN` from the process environment or `<data_dir>/env`,
/// generating and persisting a fresh 256-bit OS-CSPRNG token (`0600` on Unix) if none exists.
pub fn load_or_init_owner_token(data_dir: &Path) -> Result<SecretString, McpError> {
    crate::state::load_or_create_owner_token(data_dir).map_err(|err| match err {
        crate::ServerError::Io(e) => McpError::Io(e),
        crate::ServerError::Store(e) => McpError::Store(e),
        crate::ServerError::Access(e) => McpError::Access(e),
        crate::ServerError::Json(e) => McpError::Json(e),
        other => McpError::InvalidRequest(other.to_string()),
    })
}

/// Authenticate a local stdio MCP caller from optional `--token` / `--agent-id` flags.
///
/// - Neither token nor agent_id -> `AuthIdentity::Owner`.
/// - Token matching `owner_token` -> `AuthIdentity::Owner`.
/// - Token starting with `lv_agt_` -> verified `AuthIdentity::Visitor(policy)` (also checks
///   `agent_id` match when both are supplied).
/// - Agent ID without token -> loads policy only when no `token_hash` is required.
pub fn resolve_stdio_identity(
    runtime: &McpRuntime,
    token: Option<&str>,
    agent_id: Option<&str>,
) -> Result<AuthIdentity, AccessError> {
    let cleaned_token = token.map(str::trim).filter(|s| !s.is_empty());
    let cleaned_agent = agent_id.map(str::trim).filter(|s| !s.is_empty());

    if cleaned_token.is_none() && cleaned_agent.is_none() {
        return Ok(AuthIdentity::Owner);
    }

    if let Some(raw_token) = cleaned_token {
        let identity = authenticate_bearer_runtime(runtime, raw_token)?;
        if let (AuthIdentity::Visitor(ref policy), Some(expected_agent)) =
            (&identity, cleaned_agent)
        {
            if policy.agent_id != expected_agent {
                return Err(AccessError::Unauthorized(format!(
                    "agent_id '{expected_agent}' does not match token owner '{}'",
                    policy.agent_id
                )));
            }
        }
        return Ok(identity);
    }

    let req_agent = cleaned_agent.unwrap_or_default();
    let Some(policy) = runtime.policies.get_policy(req_agent)? else {
        return Err(AccessError::NotFound(format!(
            "agent policy '{req_agent}' not found"
        )));
    };
    if policy.has_token {
        return Err(AccessError::Unauthorized(
            "scoped token required for this agent policy".to_string(),
        ));
    }
    runtime.policies.authenticate_policy_by_id(req_agent)
}

/// Build an Axum router exposing `POST /mcp` backed by a standalone `Arc<McpRuntime>`.
pub fn mcp_router(runtime: Arc<McpRuntime>) -> Router {
    Router::new()
        .route("/mcp", post(mcp_http_handler))
        .with_state(runtime)
}

/// Build an Axum sub-router exposing `POST /mcp` directly on the shared [`AppState`].
///
/// Mounted inside [`crate::build_router`] so `POST /mcp` shares the exact same live
/// `PolicyStore`, `KnockBroker`, and `AccessEnforcer` as `/desktop/access/knocks/*`.
pub fn mcp_state_router() -> Router<AppState> {
    Router::new().route("/mcp", post(mcp_http_handler_from_state))
}

/// Validate that a bind host is loopback (`127.0.0.1`, `::1`, `localhost`) unless explicitly overridden.
pub fn validate_bind_host(host: &str, allow_non_loopback: bool) -> Result<(), McpError> {
    if allow_non_loopback || is_loopback_host(host) {
        return Ok(());
    }
    Err(McpError::InvalidRequest(format!(
        "refusing to bind non-loopback host '{}' without --allow-non-loopback",
        host.trim()
    )))
}

/// Axum handler for `POST /mcp` wired directly to the unified [`AppState`].
pub async fn mcp_http_handler_from_state(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<Value>, JsonRejection>,
) -> Response {
    let runtime = McpRuntime::from_app_state(&state);
    handle_mcp_http_inner(&runtime, headers, payload).await
}

/// Axum handler for `POST /mcp` wired to a standalone `Arc<McpRuntime>`.
///
/// Accepts EITHER the local owner bearer token OR a valid scoped `lv_agt_*` visitor token.
/// Rejects missing or invalid credentials with HTTP `401 Unauthorized`.
pub async fn mcp_http_handler(
    State(runtime): State<Arc<McpRuntime>>,
    headers: HeaderMap,
    payload: Result<Json<Value>, JsonRejection>,
) -> Response {
    handle_mcp_http_inner(&runtime, headers, payload).await
}

async fn handle_mcp_http_inner(
    runtime: &McpRuntime,
    headers: HeaderMap,
    payload: Result<Json<Value>, JsonRejection>,
) -> Response {
    let Some(token) = extract_bearer_token(&headers) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "success": false,
                "error": "missing Authorization Bearer token"
            })),
        )
            .into_response();
    };

    let identity = match authenticate_bearer_runtime(runtime, token) {
        Ok(id) => id,
        Err(err) => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "success": false,
                    "error": err.to_string()
                })),
            )
                .into_response();
        }
    };

    let Json(req) = match payload {
        Ok(json_body) => json_body,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(jsonrpc_error(
                    Value::Null,
                    JSONRPC_PARSE_ERROR,
                    &format!("invalid JSON body: {err}"),
                )),
            )
                .into_response();
        }
    };

    match handle_jsonrpc_message(runtime, &identity, req).await {
        Some(resp) => (StatusCode::OK, Json(resp)).into_response(),
        None => StatusCode::ACCEPTED.into_response(),
    }
}

/// Run the newline-delimited JSON-RPC 2.0 MCP server over arbitrary async `reader`/`writer` streams.
///
/// Writes strict single-line JSON responses to `writer`; all diagnostics go to `tracing` (`stderr`).
pub async fn serve_mcp_stdio<R, W>(
    runtime: Arc<McpRuntime>,
    identity: AuthIdentity,
    mut reader: R,
    mut writer: W,
) -> Result<(), McpError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut line = String::new();
    loop {
        line.clear();
        let bytes_read = reader.read_line(&mut line).await?;
        if bytes_read == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let response = match serde_json::from_str::<Value>(trimmed) {
            Ok(req) => handle_jsonrpc_message(&runtime, &identity, req).await,
            Err(err) => Some(jsonrpc_error(
                Value::Null,
                JSONRPC_PARSE_ERROR,
                &format!("parse error: {err}"),
            )),
        };

        if let Some(resp) = response {
            let encoded = serde_json::to_string(&resp)?;
            writer.write_all(encoded.as_bytes()).await?;
            writer.write_all(b"\n").await?;
            writer.flush().await?;
        }
    }
    Ok(())
}

/// Run the MCP stdio transport bound directly to process `stdin` and `stdout`.
pub async fn serve_mcp_stdio_process(
    runtime: Arc<McpRuntime>,
    identity: AuthIdentity,
) -> Result<(), McpError> {
    let stdin = BufReader::new(tokio::io::stdin());
    let stdout = tokio::io::stdout();
    serve_mcp_stdio(runtime, identity, stdin, stdout).await
}

/// Backward-compatible helper returning a standard MCP `initialize` response payload.
pub fn stub_initialize_response(id: Value) -> Value {
    jsonrpc_result(id, initialize_result_payload())
}

/// Handle a JSON-RPC 2.0 request and always produce a JSON-RPC 2.0 response object.
pub async fn handle_jsonrpc_request(
    runtime: &McpRuntime,
    identity: &AuthIdentity,
    req: Value,
) -> Value {
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    match dispatch_jsonrpc_inner(runtime, identity, req, false).await {
        Some(resp) => resp,
        None => jsonrpc_result(id, json!({})),
    }
}

/// Handle a JSON-RPC 2.0 message, returning `None` for notifications (no `"id"` field).
pub async fn handle_jsonrpc_message(
    runtime: &McpRuntime,
    identity: &AuthIdentity,
    req: Value,
) -> Option<Value> {
    dispatch_jsonrpc_inner(runtime, identity, req, true).await
}

async fn dispatch_jsonrpc_inner(
    runtime: &McpRuntime,
    identity: &AuthIdentity,
    req: Value,
    suppress_notifications: bool,
) -> Option<Value> {
    let Some(obj) = req.as_object() else {
        return Some(jsonrpc_error(
            Value::Null,
            JSONRPC_INVALID_REQUEST,
            "JSON-RPC request must be a JSON object",
        ));
    };

    let has_id = obj.contains_key("id");
    let id = obj.get("id").cloned().unwrap_or(Value::Null);

    let jsonrpc = obj.get("jsonrpc").and_then(Value::as_str);
    if jsonrpc != Some("2.0") {
        return Some(jsonrpc_error(
            id,
            JSONRPC_INVALID_REQUEST,
            "unsupported or missing jsonrpc version (expected \"2.0\")",
        ));
    }

    let Some(method) = obj
        .get("method")
        .and_then(Value::as_str)
        .filter(|m| !m.trim().is_empty())
    else {
        return Some(jsonrpc_error(
            id,
            JSONRPC_INVALID_REQUEST,
            "missing or invalid method name",
        ));
    };

    let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));

    if suppress_notifications
        && !has_id
        && (method == "notifications/initialized" || method == "notifications/cancelled")
    {
        tracing::debug!(method, "received MCP notification");
        return None;
    }

    let resp = match method {
        "initialize" => jsonrpc_result(id, initialize_result_payload()),
        "notifications/initialized" | "ping" => jsonrpc_result(id, json!({})),
        "tools/list" => jsonrpc_result(id, json!({ "tools": mcp_tool_schemas() })),
        "tools/call" => handle_tools_call(runtime, identity, id, params).await,
        other => jsonrpc_error(
            id,
            JSONRPC_METHOD_NOT_FOUND,
            &format!("unknown MCP method '{other}'"),
        ),
    };

    if suppress_notifications && !has_id {
        None
    } else {
        Some(resp)
    }
}

fn initialize_result_payload() -> Value {
    json!({
        "protocolVersion": MCP_PROTOCOL_VERSION,
        "serverInfo": {
            "name": "lavania-rs",
            "version": env!("CARGO_PKG_VERSION"),
        },
        "capabilities": {
            "tools": {}
        }
    })
}

/// Return JSON schemas for all 6 Lavania MCP tools.
pub fn mcp_tool_schemas() -> Vec<Value> {
    vec![
        json!({
            "name": "lavania_search",
            "description": "Hybrid semantic + BM25 + SQLite search across personal events and memories scoped to caller access policy.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Natural-language or keyword search query."
                    },
                    "domain": {
                        "type": "string",
                        "description": "Optional domain scope (e.g. work, personal, calendar, health, audio)."
                    },
                    "sources": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional source filters (ax, ocr, calendar, audio, memory)."
                    },
                    "since": {
                        "type": "string",
                        "description": "Optional lower time bound (e.g. 30m, 2h, 7d, 2026-12-14, RFC 3339, or epoch seconds)."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 100,
                        "default": 10,
                        "description": "Maximum number of ranked hits to return."
                    }
                },
                "required": ["query"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "lavania_timeline",
            "description": "List chronological personal timeline events scoped to policy domains and lookback window.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "since": {
                        "type": "string",
                        "description": "Optional lower time bound (e.g. 4h, 7d, ISO-8601, or epoch seconds)."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 200,
                        "default": 30,
                        "description": "Maximum number of timeline events to return."
                    },
                    "app": {
                        "type": "string",
                        "description": "Optional application name filter."
                    },
                    "source": {
                        "type": "string",
                        "description": "Optional source type filter (ax, ocr, calendar, audio, file)."
                    },
                    "domain": {
                        "type": "string",
                        "description": "Optional domain scope filter."
                    }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "lavania_evidence",
            "description": "Inspect a verifiable evidence record and its surrounding ±N minute timeline context (requires allow_receipts).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "evidence_id": {
                        "type": "string",
                        "description": "Verifiable evidence or event identifier (e.g. ax:evt_01J... or evt_01J...)."
                    },
                    "window_minutes": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 120,
                        "default": 5,
                        "description": "Half-width window in minutes for surrounding timeline events."
                    },
                    "domain": {
                        "type": "string",
                        "description": "Optional expected domain scope."
                    }
                },
                "required": ["evidence_id"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "lavania_ask",
            "description": "Local-only context Q&A grounded in local SQLite FTS5 + SQLite retrieval with verifiable provenance citations.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "question": {
                        "type": "string",
                        "description": "Natural-language question about personal work or memory context."
                    },
                    "domain": {
                        "type": "string",
                        "description": "Optional domain scope (e.g. work, personal, calendar, health, audio)."
                    },
                    "since": {
                        "type": "string",
                        "description": "Optional lower time bound."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 50,
                        "default": 8,
                        "description": "Maximum number of provenance citations to gather."
                    }
                },
                "required": ["question"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "lavania_list_memories",
            "description": "List compiled personal memories from SQLite and optional HUMAN.md sections scoped to policy domains.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "domain": {
                        "type": "string",
                        "description": "Optional domain filter."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 200,
                        "default": 50,
                        "description": "Maximum number of compiled memories to return."
                    },
                    "include_human_md": {
                        "type": "boolean",
                        "default": true,
                        "description": "Whether to include parsed sections from <data_dir>/HUMAN.md when present."
                    }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "lavania_write_memory",
            "description": "Persist a compiled memory into SQLite + local SQLite FTS5 (requires allow_writes; supports optional zero-copy SQLite FTS5 CoW sandbox_branch).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "title": {
                        "type": "string",
                        "description": "Concise title for the memory entry."
                    },
                    "content": {
                        "type": "string",
                        "description": "Memory body text (automatically L0-scrubbed before persistence)."
                    },
                    "domain": {
                        "type": "string",
                        "default": "work",
                        "description": "Domain classification (e.g. work, personal, calendar, health, audio)."
                    },
                    "path": {
                        "type": "string",
                        "description": "Optional logical memory path (defaults to memories/<domain>.md)."
                    },
                    "confidence": {
                        "type": "number",
                        "minimum": 0.0,
                        "maximum": 1.0,
                        "default": 0.85,
                        "description": "Confidence score in [0.0, 1.0]."
                    },
                    "id": {
                        "type": "string",
                        "description": "Optional explicit memory ID (defaults to a fresh ULID)."
                    },
                    "sandbox_branch": {
                        "type": "string",
                        "description": "Optional zero-copy SQLite FTS5 CoW branch namespace for isolated speculative writes."
                    }
                },
                "required": ["title", "content"],
                "additionalProperties": false
            }
        }),
    ]
}

#[derive(Debug, Deserialize)]
struct ToolsCallParams {
    name: String,
    #[serde(default = "default_json_object")]
    arguments: Value,
}

fn default_json_object() -> Value {
    json!({})
}

async fn handle_tools_call(
    runtime: &McpRuntime,
    identity: &AuthIdentity,
    id: Value,
    params: Value,
) -> Value {
    let parsed: ToolsCallParams = match serde_json::from_value(params) {
        Ok(p) => p,
        Err(err) => {
            return jsonrpc_error(
                id,
                JSONRPC_INVALID_PARAMS,
                &format!("invalid tools/call params: {err}"),
            );
        }
    };

    if !parsed.arguments.is_object() {
        return jsonrpc_error(
            id,
            JSONRPC_INVALID_PARAMS,
            "tools/call params.arguments must be a JSON object",
        );
    }

    let result = match parsed.name.as_str() {
        "lavania_search" => tool_lavania_search(runtime, identity, parsed.arguments).await,
        "lavania_timeline" => tool_lavania_timeline(runtime, identity, parsed.arguments).await,
        "lavania_evidence" => tool_lavania_evidence(runtime, identity, parsed.arguments).await,
        "lavania_ask" => tool_lavania_ask(runtime, identity, parsed.arguments).await,
        "lavania_list_memories" => {
            tool_lavania_list_memories(runtime, identity, parsed.arguments).await
        }
        "lavania_write_memory" => {
            tool_lavania_write_memory(runtime, identity, parsed.arguments).await
        }
        unknown => {
            return jsonrpc_error(
                id,
                JSONRPC_INVALID_PARAMS,
                &format!("unknown MCP tool '{unknown}'"),
            );
        }
    };

    match result {
        Ok(ToolExecution::Ok(payload)) => jsonrpc_result(id, mcp_tool_ok(payload)),
        Ok(ToolExecution::Denied(payload)) => jsonrpc_result(id, mcp_tool_error(payload)),
        Err(McpError::InvalidRequest(msg)) => jsonrpc_error(id, JSONRPC_INVALID_PARAMS, &msg),
        Err(err) => jsonrpc_error(id, JSONRPC_INTERNAL_ERROR, &err.to_string()),
    }
}

enum ToolExecution {
    Ok(Value),
    Denied(Value),
}

#[derive(Debug, Deserialize)]
struct SearchToolArgs {
    query: String,
    #[serde(default)]
    domain: Option<String>,
    #[serde(default)]
    sources: Vec<String>,
    #[serde(default)]
    since: Option<String>,
    #[serde(default = "default_search_limit")]
    limit: usize,
}

fn default_search_limit() -> usize {
    10
}

async fn tool_lavania_search(
    runtime: &McpRuntime,
    identity: &AuthIdentity,
    raw_args: Value,
) -> Result<ToolExecution, McpError> {
    let args: SearchToolArgs = serde_json::from_value(raw_args)
        .map_err(|e| McpError::InvalidRequest(format!("invalid lavania_search args: {e}")))?;
    let query = args.query.trim();
    if query.is_empty() {
        return Err(McpError::InvalidRequest(
            "query must not be empty".to_string(),
        ));
    }
    let limit = args.limit.clamp(1, 100);
    let sources: Vec<String> = args
        .sources
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let since_epoch = args
        .since
        .as_deref()
        .map(parse_since_param)
        .transpose()
        .map_err(McpError::InvalidRequest)?;

    let requested_domain =
        infer_requested_domain(args.domain.as_deref(), &sources, identity, "work");
    let access_req = AccessRequest {
        domain: requested_domain.clone(),
        tool_name: "lavania_search".to_string(),
        query_preview: lavania_privacy::scrub_l0(query).scrubbed_text,
        is_write: false,
        wants_receipts: false,
        requested_lookback_days: since_to_lookback_days(since_epoch),
        knock_ttl_seconds: DEFAULT_KNOCK_TTL_SECONDS,
    };

    let outcome = enforce_access(runtime, identity, &access_req).await?;
    if !outcome.allowed {
        return Ok(ToolExecution::Denied(denied_payload(
            "lavania_search",
            &requested_domain,
            &outcome,
        )));
    }

    let allowed_domains = effective_allowed_domains(
        runtime,
        identity,
        args.domain.as_deref(),
        &requested_domain,
        &outcome,
    );
    let effective_since = effective_since_epoch(since_epoch, outcome.effective_lookback_days);
    let restrict_receipts = !outcome.allow_receipts;

    let hits = execute_hybrid_search(
        runtime,
        query,
        &sources,
        allowed_domains.as_deref(),
        effective_since,
        limit,
        restrict_receipts,
    )
    .await?;

    Ok(ToolExecution::Ok(json!({
        "tool": "lavania_search",
        "query": lavania_privacy::scrub_l0(query).scrubbed_text,
        "domain": requested_domain,
        "since_epoch": effective_since,
        "allow_receipts": outcome.allow_receipts,
        "knock_id": outcome.knock_id,
        "count": hits.len(),
        "hits": hits,
    })))
}

#[derive(Debug, Deserialize)]
struct TimelineToolArgs {
    #[serde(default)]
    since: Option<String>,
    #[serde(default = "default_timeline_limit")]
    limit: usize,
    #[serde(default)]
    app: Option<String>,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    domain: Option<String>,
}

fn default_timeline_limit() -> usize {
    30
}

async fn tool_lavania_timeline(
    runtime: &McpRuntime,
    identity: &AuthIdentity,
    raw_args: Value,
) -> Result<ToolExecution, McpError> {
    let args: TimelineToolArgs = serde_json::from_value(raw_args)
        .map_err(|e| McpError::InvalidRequest(format!("invalid lavania_timeline args: {e}")))?;
    let limit = args.limit.clamp(1, 200);
    let since_epoch = args
        .since
        .as_deref()
        .map(parse_since_param)
        .transpose()
        .map_err(McpError::InvalidRequest)?;
    let app_filter = args
        .app
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let source_filter = args
        .source
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    let sources: Vec<String> = source_filter.iter().cloned().collect();
    let requested_domain =
        infer_requested_domain(args.domain.as_deref(), &sources, identity, "work");
    let preview = format!(
        "timeline app={} source={}",
        app_filter.as_deref().unwrap_or("*"),
        source_filter.as_deref().unwrap_or("*")
    );
    let access_req = AccessRequest {
        domain: requested_domain.clone(),
        tool_name: "lavania_timeline".to_string(),
        query_preview: lavania_privacy::scrub_l0(&preview).scrubbed_text,
        is_write: false,
        wants_receipts: false,
        requested_lookback_days: since_to_lookback_days(since_epoch),
        knock_ttl_seconds: DEFAULT_KNOCK_TTL_SECONDS,
    };

    let outcome = enforce_access(runtime, identity, &access_req).await?;
    if !outcome.allowed {
        return Ok(ToolExecution::Denied(denied_payload(
            "lavania_timeline",
            &requested_domain,
            &outcome,
        )));
    }

    let allowed_domains = effective_allowed_domains(
        runtime,
        identity,
        args.domain.as_deref(),
        &requested_domain,
        &outcome,
    );
    let effective_since = effective_since_epoch(since_epoch, outcome.effective_lookback_days);
    let restrict_receipts = !outcome.allow_receipts;

    let fetch_limit = limit.saturating_mul(3).max(limit);
    let mut merged: Vec<TimelineItem> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for item in runtime.sqlite.list_timeline(
        effective_since,
        fetch_limit,
        app_filter.as_deref(),
        source_filter.as_deref(),
    )? {
        if !domain_allowed(&item.domain, allowed_domains.as_deref()) {
            continue;
        }
        if seen.insert(item.evidence_id.clone()) {
            merged.push(scrub_timeline_item(item, restrict_receipts));
        }
    }

    if let Some(ref legacy) = runtime.legacy {
        for item in legacy.list_timeline(
            effective_since,
            fetch_limit,
            app_filter.as_deref(),
            source_filter.as_deref(),
        )? {
            if !domain_allowed(&item.domain, allowed_domains.as_deref()) {
                continue;
            }
            if seen.insert(item.evidence_id.clone()) {
                merged.push(scrub_timeline_item(item, restrict_receipts));
            }
        }
    }

    merged.sort_by(|a, b| b.ts_epoch.cmp(&a.ts_epoch).then_with(|| a.id.cmp(&b.id)));
    merged.truncate(limit);

    Ok(ToolExecution::Ok(json!({
        "tool": "lavania_timeline",
        "domain": requested_domain,
        "since_epoch": effective_since,
        "allow_receipts": outcome.allow_receipts,
        "knock_id": outcome.knock_id,
        "count": merged.len(),
        "items": merged,
    })))
}

#[derive(Debug, Deserialize)]
struct EvidenceToolArgs {
    evidence_id: String,
    #[serde(default = "default_window_minutes")]
    window_minutes: i64,
    #[serde(default)]
    domain: Option<String>,
}

fn default_window_minutes() -> i64 {
    5
}

async fn tool_lavania_evidence(
    runtime: &McpRuntime,
    identity: &AuthIdentity,
    raw_args: Value,
) -> Result<ToolExecution, McpError> {
    let args: EvidenceToolArgs = serde_json::from_value(raw_args)
        .map_err(|e| McpError::InvalidRequest(format!("invalid lavania_evidence args: {e}")))?;
    let evidence_id = args.evidence_id.trim();
    if evidence_id.is_empty() {
        return Err(McpError::InvalidRequest(
            "evidence_id must not be empty".to_string(),
        ));
    }
    let window_minutes = args.window_minutes.clamp(0, 120);

    let requested_domain = infer_requested_domain(args.domain.as_deref(), &[], identity, "work");
    let access_req = AccessRequest {
        domain: requested_domain.clone(),
        tool_name: "lavania_evidence".to_string(),
        query_preview: format!("evidence:{evidence_id}"),
        is_write: false,
        wants_receipts: true,
        requested_lookback_days: None,
        knock_ttl_seconds: DEFAULT_KNOCK_TTL_SECONDS,
    };

    let outcome = enforce_access(runtime, identity, &access_req).await?;
    if !outcome.allowed {
        return Ok(ToolExecution::Denied(denied_payload(
            "lavania_evidence",
            &requested_domain,
            &outcome,
        )));
    }
    if !outcome.allow_receipts {
        let receipt_denied = EnforcementOutcome {
            allowed: false,
            reason: "receipts_not_allowed".to_string(),
            allow_receipts: false,
            effective_lookback_days: outcome.effective_lookback_days,
            knock_id: outcome.knock_id,
        };
        return Ok(ToolExecution::Denied(denied_payload(
            "lavania_evidence",
            &requested_domain,
            &receipt_denied,
        )));
    }

    let mut found = runtime
        .sqlite
        .get_evidence_context(evidence_id, window_minutes)?;
    if found.is_none() {
        if let Some(ref legacy) = runtime.legacy {
            found = legacy.get_evidence_context(evidence_id, window_minutes)?;
        }
    }

    let Some(mut evidence) = found else {
        return Ok(ToolExecution::Denied(json!({
            "allowed": true,
            "error": "not_found",
            "message": format!("evidence '{evidence_id}' not found"),
        })));
    };

    let allowed_domains = effective_allowed_domains(
        runtime,
        identity,
        args.domain.as_deref(),
        &requested_domain,
        &outcome,
    );
    let inferred_source_domain = map_source_to_domain(&evidence.source_type);
    if let Some(dom) = inferred_source_domain {
        if !domain_allowed(dom, allowed_domains.as_deref()) {
            let domain_denied = EnforcementOutcome {
                allowed: false,
                reason: format!("domain_not_allowed:{dom}"),
                allow_receipts: outcome.allow_receipts,
                effective_lookback_days: outcome.effective_lookback_days,
                knock_id: outcome.knock_id,
            };
            return Ok(ToolExecution::Denied(denied_payload(
                "lavania_evidence",
                dom,
                &domain_denied,
            )));
        }
    }

    let effective_since = effective_since_epoch(None, outcome.effective_lookback_days);
    evidence.surrounding_events.retain(|item| {
        let within_domain = domain_allowed(&item.domain, allowed_domains.as_deref());
        let within_lookback = effective_since.is_none_or(|floor| item.ts_epoch >= floor);
        within_domain && within_lookback
    });

    let scrubbed = scrub_evidence_context(evidence);
    Ok(ToolExecution::Ok(json!({
        "tool": "lavania_evidence",
        "window_minutes": window_minutes,
        "allow_receipts": true,
        "knock_id": outcome.knock_id,
        "evidence": scrubbed,
    })))
}

#[derive(Debug, Deserialize)]
struct AskToolArgs {
    question: String,
    #[serde(default)]
    domain: Option<String>,
    #[serde(default)]
    since: Option<String>,
    #[serde(default = "default_ask_limit")]
    limit: usize,
}

fn default_ask_limit() -> usize {
    8
}

#[derive(Debug, Serialize)]
struct AskCitation {
    id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    evidence_id: Option<String>,
    source_type: String,
    domain: String,
    app_name: String,
    ts_epoch: i64,
    score: f32,
    excerpt: String,
}

async fn tool_lavania_ask(
    runtime: &McpRuntime,
    identity: &AuthIdentity,
    raw_args: Value,
) -> Result<ToolExecution, McpError> {
    let args: AskToolArgs = serde_json::from_value(raw_args)
        .map_err(|e| McpError::InvalidRequest(format!("invalid lavania_ask args: {e}")))?;
    let question = args.question.trim();
    if question.is_empty() {
        return Err(McpError::InvalidRequest(
            "question must not be empty".to_string(),
        ));
    }
    let limit = args.limit.clamp(1, 50);
    let since_epoch = args
        .since
        .as_deref()
        .map(parse_since_param)
        .transpose()
        .map_err(McpError::InvalidRequest)?;

    let requested_domain = infer_requested_domain(args.domain.as_deref(), &[], identity, "work");
    let scrubbed_question = lavania_privacy::scrub_l0(question).scrubbed_text;
    let access_req = AccessRequest {
        domain: requested_domain.clone(),
        tool_name: "lavania_ask".to_string(),
        query_preview: scrubbed_question.clone(),
        is_write: false,
        wants_receipts: false,
        requested_lookback_days: since_to_lookback_days(since_epoch),
        knock_ttl_seconds: DEFAULT_KNOCK_TTL_SECONDS,
    };

    let outcome = enforce_access(runtime, identity, &access_req).await?;
    if !outcome.allowed {
        return Ok(ToolExecution::Denied(denied_payload(
            "lavania_ask",
            &requested_domain,
            &outcome,
        )));
    }

    let allowed_domains = effective_allowed_domains(
        runtime,
        identity,
        args.domain.as_deref(),
        &requested_domain,
        &outcome,
    );
    let effective_since = effective_since_epoch(since_epoch, outcome.effective_lookback_days);
    let restrict_receipts = !outcome.allow_receipts;

    let mut hits = execute_hybrid_search(
        runtime,
        question,
        &[],
        allowed_domains.as_deref(),
        effective_since,
        limit,
        restrict_receipts,
    )
    .await?;

    // Also inspect compiled SQLite memories for keyword matches if headroom remains.
    let q_lower = question.to_ascii_lowercase();
    let keywords: Vec<&str> = q_lower
        .split(|c: char| !c.is_alphanumeric())
        .filter(|tok| tok.len() >= 3)
        .collect();
    if let Ok(memories) = runtime.sqlite.list_memories(None, 100) {
        let mut seen: HashSet<String> = hits.iter().map(|h| h.id.clone()).collect();
        for mem in memories {
            if !domain_allowed(&mem.domain, allowed_domains.as_deref()) {
                continue;
            }
            let haystack = format!("{} {}", mem.title, mem.content).to_ascii_lowercase();
            let matched = haystack.contains(&q_lower)
                || (!keywords.is_empty() && keywords.iter().any(|k| haystack.contains(k)));
            if matched && seen.insert(mem.id.clone()) {
                let excerpt = lavania_privacy::scrub_l0(&format!("{}: {}", mem.title, mem.content))
                    .scrubbed_text;
                hits.push(SearchHit {
                    id: mem.id.clone(),
                    score: 0.45,
                    domain: mem.domain,
                    source_type: "memory".to_string(),
                    app_name: "Lavania Memory".to_string(),
                    ts_epoch: parse_iso_epoch_opt(&mem.updated_at)
                        .unwrap_or_else(|| Utc::now().timestamp()),
                    excerpt,
                    payload_json: if restrict_receipts {
                        Value::Null
                    } else {
                        json!({ "path": mem.path, "confidence": mem.confidence })
                    },
                });
            }
        }
    }

    hits.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| b.ts_epoch.cmp(&a.ts_epoch))
    });
    hits.truncate(limit);

    let citations: Vec<AskCitation> = hits
        .iter()
        .enumerate()
        .map(|(idx, hit)| AskCitation {
            id: format!("cite_{}", idx + 1),
            evidence_id: if restrict_receipts {
                None
            } else {
                Some(hit.id.clone())
            },
            source_type: hit.source_type.clone(),
            domain: hit.domain.clone(),
            app_name: if restrict_receipts {
                lavania_privacy::scrub_l0(&hit.app_name).scrubbed_text
            } else {
                hit.app_name.clone()
            },
            ts_epoch: hit.ts_epoch,
            score: hit.score,
            excerpt: hit.excerpt.clone(),
        })
        .collect();

    let answer = if citations.is_empty() {
        format!(
            "No matching local evidence was found within your permitted scope for: \"{scrubbed_question}\"."
        )
    } else {
        let mut lines = Vec::with_capacity(citations.len() + 1);
        lines.push(format!(
            "Grounded local context ({} citation(s)) for \"{}\":",
            citations.len(),
            scrubbed_question
        ));
        for cite in citations.iter().take(5) {
            lines.push(format!(
                "- [{} | {} | {}] {}",
                cite.id, cite.domain, cite.source_type, cite.excerpt
            ));
        }
        lines.join("\n")
    };

    Ok(ToolExecution::Ok(json!({
        "tool": "lavania_ask",
        "question": scrubbed_question,
        "domain": requested_domain,
        "since_epoch": effective_since,
        "allow_receipts": outcome.allow_receipts,
        "receipts_redacted": restrict_receipts,
        "knock_id": outcome.knock_id,
        "answer": answer,
        "count": citations.len(),
        "citations": citations,
    })))
}

#[derive(Debug, Deserialize)]
struct ListMemoriesToolArgs {
    #[serde(default)]
    domain: Option<String>,
    #[serde(default = "default_list_memories_limit")]
    limit: usize,
    #[serde(default = "default_true")]
    include_human_md: bool,
}

fn default_list_memories_limit() -> usize {
    50
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Serialize)]
struct HumanMdSection {
    heading: String,
    body: String,
}

async fn tool_lavania_list_memories(
    runtime: &McpRuntime,
    identity: &AuthIdentity,
    raw_args: Value,
) -> Result<ToolExecution, McpError> {
    let args: ListMemoriesToolArgs = serde_json::from_value(raw_args).map_err(|e| {
        McpError::InvalidRequest(format!("invalid lavania_list_memories args: {e}"))
    })?;
    let limit = args.limit.clamp(1, 200);
    let requested_domain = infer_requested_domain(args.domain.as_deref(), &[], identity, "work");
    let access_req = AccessRequest {
        domain: requested_domain.clone(),
        tool_name: "lavania_list_memories".to_string(),
        query_preview: format!("list_memories domain={requested_domain}"),
        is_write: false,
        wants_receipts: false,
        requested_lookback_days: None,
        knock_ttl_seconds: DEFAULT_KNOCK_TTL_SECONDS,
    };

    let outcome = enforce_access(runtime, identity, &access_req).await?;
    if !outcome.allowed {
        return Ok(ToolExecution::Denied(denied_payload(
            "lavania_list_memories",
            &requested_domain,
            &outcome,
        )));
    }

    let allowed_domains = effective_allowed_domains(
        runtime,
        identity,
        args.domain.as_deref(),
        &requested_domain,
        &outcome,
    );
    let fetch_limit = limit.saturating_mul(3).max(limit);
    let domain_filter = args
        .domain
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "*");

    let mut memories: Vec<MemoryRecord> = runtime
        .sqlite
        .list_memories(domain_filter, fetch_limit)?
        .into_iter()
        .filter(|m| domain_allowed(&m.domain, allowed_domains.as_deref()))
        .map(|mut m| {
            m.title = lavania_privacy::scrub_l0(&m.title).scrubbed_text;
            m.content = lavania_privacy::scrub_l0(&m.content).scrubbed_text;
            m
        })
        .collect();
    memories.truncate(limit);

    let human_md_sections = if args.include_human_md {
        load_human_md_sections(&runtime.data_dir, allowed_domains.as_deref())
    } else {
        Vec::new()
    };

    Ok(ToolExecution::Ok(json!({
        "tool": "lavania_list_memories",
        "domain": requested_domain,
        "allow_receipts": outcome.allow_receipts,
        "knock_id": outcome.knock_id,
        "count": memories.len(),
        "memories": memories,
        "human_md_sections": human_md_sections,
    })))
}

#[derive(Debug, Deserialize)]
struct WriteMemoryToolArgs {
    title: String,
    content: String,
    #[serde(default = "default_work_domain")]
    domain: String,
    #[serde(default)]
    path: Option<String>,
    #[serde(default = "default_confidence")]
    confidence: f64,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    sandbox_branch: Option<String>,
}

fn default_work_domain() -> String {
    "work".to_string()
}

fn default_confidence() -> f64 {
    0.85
}

async fn tool_lavania_write_memory(
    runtime: &McpRuntime,
    identity: &AuthIdentity,
    raw_args: Value,
) -> Result<ToolExecution, McpError> {
    let args: WriteMemoryToolArgs = serde_json::from_value(raw_args)
        .map_err(|e| McpError::InvalidRequest(format!("invalid lavania_write_memory args: {e}")))?;
    let raw_title = args.title.trim();
    let raw_content = args.content.trim();
    if raw_title.is_empty() || raw_content.is_empty() {
        return Err(McpError::InvalidRequest(
            "both title and content must be non-empty".to_string(),
        ));
    }

    let domain = args.domain.trim().to_ascii_lowercase();
    let domain = if domain.is_empty() {
        "work".to_string()
    } else {
        domain
    };

    let scrubbed_title = lavania_privacy::scrub_l0(raw_title).scrubbed_text;
    let scrubbed_content = lavania_privacy::scrub_l0(raw_content).scrubbed_text;

    let access_req = AccessRequest {
        domain: domain.clone(),
        tool_name: "lavania_write_memory".to_string(),
        query_preview: scrubbed_title.clone(),
        is_write: true,
        wants_receipts: false,
        requested_lookback_days: None,
        knock_ttl_seconds: DEFAULT_KNOCK_TTL_SECONDS,
    };

    let outcome = enforce_access(runtime, identity, &access_req).await?;
    if !outcome.allowed {
        return Ok(ToolExecution::Denied(denied_payload(
            "lavania_write_memory",
            &domain,
            &outcome,
        )));
    }

    let memory_id = args
        .id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("mem_{}", Ulid::generate()));
    let path = args
        .path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("memories/{domain}.md"));
    let confidence = args.confidence.clamp(0.0, 1.0);
    let now = Utc::now();
    let now_rfc3339 = now.to_rfc3339();
    let now_epoch = now.timestamp();

    let record = MemoryRecord {
        id: memory_id.clone(),
        path: path.clone(),
        domain: domain.clone(),
        title: scrubbed_title.clone(),
        content: scrubbed_content.clone(),
        confidence,
        valid_from: now_rfc3339.clone(),
        valid_until: None,
        updated_at: now_rfc3339.clone(),
    };

    let index_doc = LavaniaDoc {
        id: memory_id.clone(),
        text: format!("{scrubbed_title}\n{scrubbed_content}"),
        vector: None,
        domain: domain.clone(),
        source_type: "memory".to_string(),
        app_name: "Lavania Memory".to_string(),
        ts_epoch: now_epoch,
        payload_json: json!({
            "id": memory_id,
            "path": path,
            "title": scrubbed_title,
            "confidence": confidence,
            "updated_at": now_rfc3339,
        }),
    };

    let sandbox_branch = args
        .sandbox_branch
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let (target_namespace, branched, persisted_to_sqlite) = if let Some(branch) = sandbox_branch {
        validate_branch_name(branch)?;
        let status = runtime.search_index.status()?;
        let has_base = status.namespaces.iter().any(|ns| ns == NAMESPACE_MEMORIES);
        let has_branch = status.namespaces.iter().any(|ns| ns == branch);
        if has_base && !has_branch {
            runtime
                .search_index
                .snapshot_namespace(NAMESPACE_MEMORIES, branch)
                .await?;
        }
        runtime
            .search_index
            .upsert_document(branch, index_doc)
            .await?;
        (branch.to_string(), true, false)
    } else {
        runtime.sqlite.upsert_memory(&record)?;
        runtime
            .search_index
            .upsert_document(NAMESPACE_MEMORIES, index_doc)
            .await?;
        (NAMESPACE_MEMORIES.to_string(), false, true)
    };

    Ok(ToolExecution::Ok(json!({
        "tool": "lavania_write_memory",
        "written": true,
        "id": record.id,
        "domain": record.domain,
        "path": record.path,
        "title": record.title,
        "namespace": target_namespace,
        "branched": branched,
        "persisted_to_sqlite": persisted_to_sqlite,
        "knock_id": outcome.knock_id,
    })))
}

async fn execute_hybrid_search(
    runtime: &McpRuntime,
    query: &str,
    sources: &[String],
    allowed_domains: Option<&[String]>,
    effective_since: Option<i64>,
    limit: usize,
    restrict_receipts: bool,
) -> Result<Vec<SearchHit>, McpError> {
    let mut merged: Vec<SearchHit> = Vec::new();
    let mut seen_ids: HashSet<String> = HashSet::new();

    // 1. Local SQLite FTS5 hybrid search across `lavania_events` and `lavania_memories`.
    let search_req = SearchRequest {
        query_text: query.to_string(),
        query_vector: None,
        allowed_domains: allowed_domains.map(|d| d.to_vec()),
        source_types: if sources.is_empty() {
            None
        } else {
            Some(sources.to_vec())
        },
        app_filter: None,
        since_epoch: effective_since,
        top_k: limit,
    };

    for ns in [NAMESPACE_EVENTS, NAMESPACE_MEMORIES] {
        match runtime
            .search_index
            .hybrid_search(ns, search_req.clone())
            .await
        {
            Ok(ns_hits) => {
                for hit in ns_hits {
                    if !domain_allowed(&hit.domain, allowed_domains) {
                        continue;
                    }
                    if seen_ids.insert(hit.id.clone()) {
                        merged.push(scrub_search_hit(hit, restrict_receipts));
                    }
                }
            }
            Err(err) => {
                tracing::warn!(
                    namespace = ns,
                    error = %err,
                    "local SQLite FTS5 search skipped for namespace"
                );
            }
        }
    }

    // 2. Clean v1 SQLite OLTP text search supplement.
    let fetch_limit = limit.saturating_mul(3).max(limit);
    let sqlite_items = runtime
        .sqlite
        .search_events_text(query, effective_since, fetch_limit)?;
    for (idx, item) in sqlite_items.into_iter().enumerate() {
        if !domain_allowed(&item.domain, allowed_domains) {
            continue;
        }
        if !source_matches(&item.source_type, sources) {
            continue;
        }
        if seen_ids.insert(item.evidence_id.clone()) {
            let score = 0.5 / (1.0 + idx as f32 * 0.05);
            merged.push(scrub_search_hit(
                timeline_item_to_hit(item, score),
                restrict_receipts,
            ));
        }
    }

    // 3. Optional legacy Python `index.db` bridge supplement.
    if let Some(ref legacy) = runtime.legacy {
        let legacy_items = legacy.search_text(query, effective_since, fetch_limit)?;
        for (idx, item) in legacy_items.into_iter().enumerate() {
            if !domain_allowed(&item.domain, allowed_domains) {
                continue;
            }
            if !source_matches(&item.source_type, sources) {
                continue;
            }
            if seen_ids.insert(item.evidence_id.clone()) {
                let score = 0.4 / (1.0 + idx as f32 * 0.05);
                merged.push(scrub_search_hit(
                    timeline_item_to_hit(item, score),
                    restrict_receipts,
                ));
            }
        }
    }

    merged.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| b.ts_epoch.cmp(&a.ts_epoch))
    });
    merged.truncate(limit);
    Ok(merged)
}

/// Authenticate an HTTP `Authorization: Bearer <token>` against Owner OR scoped `lv_agt_*` Visitor
/// using the live constant-time [`PolicyStore::authenticate_bearer`].
pub fn authenticate_bearer_runtime(
    runtime: &McpRuntime,
    token: &str,
) -> Result<AuthIdentity, AccessError> {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return Err(AccessError::Unauthorized("empty bearer token".to_string()));
    }
    runtime
        .policies
        .authenticate_bearer(trimmed, runtime.owner_token.expose_secret())
}

/// Enforce an [`AccessRequest`] against an [`AuthIdentity`] via the live [`AccessEnforcer`]
/// (which reloads live policy state, triggers async `KnockBroker` approvals when configured,
/// and records mandatory `agent_access_audit` entries).
async fn enforce_access(
    runtime: &McpRuntime,
    identity: &AuthIdentity,
    req: &AccessRequest,
) -> Result<EnforcementOutcome, AccessError> {
    runtime.enforcer.enforce(identity, req).await
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    let trimmed = raw.trim();
    if trimmed.len() <= 7 {
        return None;
    }
    let (scheme, token) = trimmed.split_at(7);
    if scheme.eq_ignore_ascii_case("bearer ") {
        let cleaned = token.trim();
        if !cleaned.is_empty() {
            return Some(cleaned);
        }
    }
    None
}

fn infer_requested_domain(
    explicit_domain: Option<&str>,
    sources: &[String],
    identity: &AuthIdentity,
    fallback: &str,
) -> String {
    if let Some(dom) = explicit_domain
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "*")
    {
        return dom.to_ascii_lowercase();
    }
    for src in sources {
        if let Some(mapped) = map_source_to_domain(src) {
            return mapped.to_string();
        }
    }
    let fallback_concrete = if fallback.trim().is_empty() || fallback == "*" {
        infer_domain("lavania_search", "")
    } else {
        fallback
    };
    match identity {
        AuthIdentity::Owner => fallback_concrete.to_string(),
        AuthIdentity::Visitor(policy) => policy
            .allowed_domains
            .iter()
            .find(|d| d.as_str() != "*")
            .cloned()
            .unwrap_or_else(|| fallback_concrete.to_string()),
    }
}

fn map_source_to_domain(source: &str) -> Option<&'static str> {
    match source.trim().to_ascii_lowercase().as_str() {
        "calendar" | "calendar_events" => Some("calendar"),
        "health" | "health_events" => Some("health"),
        "audio" | "audio_transcripts" => Some("audio"),
        "work" => Some("work"),
        "personal" => Some("personal"),
        _ => None,
    }
}

fn effective_allowed_domains(
    runtime: &McpRuntime,
    identity: &AuthIdentity,
    explicit_domain: Option<&str>,
    requested_domain: &str,
    outcome: &EnforcementOutcome,
) -> Option<Vec<String>> {
    if let Some(explicit) = explicit_domain
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "*")
    {
        return Some(vec![explicit.to_ascii_lowercase()]);
    }

    match identity {
        AuthIdentity::Owner => None,
        AuthIdentity::Visitor(policy) => {
            // Reload live policy so `approved_domain` knock expansions apply immediately.
            let live_domains = runtime
                .policies
                .get_policy(&policy.agent_id)
                .ok()
                .flatten()
                .map(|p| p.allowed_domains)
                .unwrap_or_else(|| policy.allowed_domains.clone());

            if live_domains.iter().any(|d| d == "*") {
                return None;
            }
            let mut domains = live_domains;
            // If a one-shot knock approved a specific requested domain, include it for this call.
            if outcome.allowed
                && requested_domain != "*"
                && !domains
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(requested_domain))
            {
                domains.push(requested_domain.to_string());
            }
            Some(domains)
        }
    }
}

fn domain_allowed(domain: &str, allowed_domains: Option<&[String]>) -> bool {
    let Some(allowed) = allowed_domains else {
        return true;
    };
    if allowed.iter().any(|d| d == "*") {
        return true;
    }
    allowed.iter().any(|d| d.eq_ignore_ascii_case(domain))
}

fn source_matches(item_source: &str, filters: &[String]) -> bool {
    if filters.is_empty() || filters.iter().any(|s| s.eq_ignore_ascii_case("all")) {
        return true;
    }
    let normalized = item_source.trim().to_ascii_lowercase();
    filters.iter().any(|f| {
        let f_norm = f.trim().to_ascii_lowercase();
        normalized == f_norm
            || (f_norm == "captures" && (normalized == "capture" || normalized == "ax"))
            || (f_norm == "capture" && normalized == "ax")
    })
}

fn effective_since_epoch(
    requested_since: Option<i64>,
    effective_lookback_days: Option<i64>,
) -> Option<i64> {
    let floor = effective_lookback_days.map(|days| {
        let secs = days.max(0).saturating_mul(86_400);
        Utc::now().timestamp().saturating_sub(secs)
    });
    match (requested_since, floor) {
        (Some(req), Some(min_epoch)) => Some(req.max(min_epoch)),
        (Some(req), None) => Some(req),
        (None, Some(min_epoch)) => Some(min_epoch),
        (None, None) => None,
    }
}

fn since_to_lookback_days(since_epoch: Option<i64>) -> Option<i64> {
    let since = since_epoch?;
    let delta_secs = Utc::now().timestamp().saturating_sub(since).max(0);
    Some((delta_secs + 86_399) / 86_400)
}

fn timeline_item_to_hit(item: TimelineItem, score: f32) -> SearchHit {
    let excerpt = if !item.excerpt.trim().is_empty() {
        item.excerpt.clone()
    } else {
        item.summary.clone()
    };
    SearchHit {
        id: item.evidence_id.clone(),
        score,
        domain: item.domain.clone(),
        source_type: item.source_type.clone(),
        app_name: item.app_name.clone().unwrap_or_default(),
        ts_epoch: item.ts_epoch,
        excerpt,
        payload_json: json!({
            "id": item.id,
            "evidence_id": item.evidence_id,
            "timestamp": item.timestamp,
            "window_title": item.window_title,
            "url_domain": item.url_domain,
            "speaker": item.speaker,
            "summary": item.summary,
        }),
    }
}

fn scrub_search_hit(mut hit: SearchHit, restrict_receipts: bool) -> SearchHit {
    hit.excerpt = lavania_privacy::scrub_l0(&hit.excerpt).scrubbed_text;
    hit.app_name = lavania_privacy::scrub_l0(&hit.app_name).scrubbed_text;
    if restrict_receipts {
        hit.payload_json = Value::Null;
    }
    hit
}

fn scrub_timeline_item(mut item: TimelineItem, restrict_receipts: bool) -> TimelineItem {
    item.excerpt = lavania_privacy::scrub_l0(&item.excerpt).scrubbed_text;
    item.summary = lavania_privacy::scrub_l0(&item.summary).scrubbed_text;
    if let Some(title) = item.window_title.take() {
        item.window_title = if restrict_receipts {
            None
        } else {
            Some(lavania_privacy::scrub_l0(&title).scrubbed_text)
        };
    }
    if restrict_receipts {
        item.url_domain = None;
    }
    item
}

fn scrub_evidence_context(mut ctx: EvidenceContext) -> EvidenceContext {
    ctx.excerpt = lavania_privacy::scrub_l0(&ctx.excerpt).scrubbed_text;
    ctx.title = lavania_privacy::scrub_l0(&ctx.title).scrubbed_text;
    if let Some(title) = ctx.window_title.take() {
        ctx.window_title = Some(lavania_privacy::scrub_l0(&title).scrubbed_text);
    }
    ctx.surrounding_events = ctx
        .surrounding_events
        .into_iter()
        .map(|item| scrub_timeline_item(item, false))
        .collect();
    ctx
}

fn load_human_md_sections(
    data_dir: &Path,
    allowed_domains: Option<&[String]>,
) -> Vec<HumanMdSection> {
    let path = data_dir.join("HUMAN.md");
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut sections = Vec::new();
    let mut current_heading = String::from("Overview");
    let mut current_lines: Vec<String> = Vec::new();

    let flush = |heading: &str, lines: &[String], out: &mut Vec<HumanMdSection>| {
        let body = lines.join("\n").trim().to_string();
        if body.is_empty() {
            return;
        }
        let heading_scrubbed = lavania_privacy::scrub_l0(heading).scrubbed_text;
        let body_scrubbed = lavania_privacy::scrub_l0(&body).scrubbed_text;
        let lower_heading = heading_scrubbed.to_ascii_lowercase();
        let section_domain = if lower_heading.contains("health") {
            "health"
        } else if lower_heading.contains("personal") {
            "personal"
        } else if lower_heading.contains("calendar") {
            "calendar"
        } else {
            "work"
        };
        if domain_allowed(section_domain, allowed_domains) {
            out.push(HumanMdSection {
                heading: heading_scrubbed,
                body: body_scrubbed,
            });
        }
    };

    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("## ") {
            flush(&current_heading, &current_lines, &mut sections);
            current_heading = rest.trim().to_string();
            current_lines.clear();
        } else {
            current_lines.push(line.to_string());
        }
    }
    flush(&current_heading, &current_lines, &mut sections);
    sections
}

fn validate_branch_name(branch: &str) -> Result<(), McpError> {
    if branch == NAMESPACE_MEMORIES || branch == NAMESPACE_EVENTS {
        return Err(McpError::InvalidRequest(format!(
            "sandbox_branch must not overwrite primary namespace '{branch}'"
        )));
    }
    if branch.len() > 96
        || !branch
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(McpError::InvalidRequest(format!(
            "invalid sandbox_branch '{branch}'; use ASCII alphanumerics, '_', or '-'"
        )));
    }
    Ok(())
}

fn denied_payload(tool: &str, domain: &str, outcome: &EnforcementOutcome) -> Value {
    json!({
        "tool": tool,
        "allowed": false,
        "error": "access_denied",
        "domain": domain,
        "reason": outcome.reason,
        "knock_id": outcome.knock_id,
    })
}

fn mcp_tool_ok(payload: Value) -> Value {
    let text = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string());
    json!({
        "content": [
            {
                "type": "text",
                "text": text,
            }
        ],
        "structuredContent": payload,
        "isError": false,
    })
}

fn mcp_tool_error(payload: Value) -> Value {
    let text = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string());
    json!({
        "content": [
            {
                "type": "text",
                "text": text,
            }
        ],
        "structuredContent": payload,
        "isError": true,
    })
}

fn jsonrpc_result(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn jsonrpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        }
    })
}

fn parse_since_param(input: &str) -> Result<i64, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("since value must not be empty".to_string());
    }
    if trimmed.chars().all(|c| c.is_ascii_digit()) {
        return trimmed
            .parse::<i64>()
            .map_err(|_| format!("invalid Unix epoch timestamp: '{trimmed}'"));
    }
    if let Some(epoch) = parse_iso_epoch_opt(trimmed) {
        return Ok(epoch);
    }
    // Parse relative durations like `30m`, `2h`, `7d`, `2w`.
    if trimmed.len() >= 2 && !trimmed.contains('-') && !trimmed.contains(':') {
        let (num_part, unit_part) = trimmed.split_at(trimmed.len() - 1);
        if let Ok(amount) = num_part.trim().parse::<f64>() {
            if amount.is_finite() && amount > 0.0 {
                let multiplier = match unit_part.to_ascii_lowercase().as_str() {
                    "s" => Some(1.0),
                    "m" => Some(60.0),
                    "h" => Some(3_600.0),
                    "d" => Some(86_400.0),
                    "w" => Some(604_800.0),
                    _ => None,
                };
                if let Some(mult) = multiplier {
                    let secs = (amount * mult).round() as i64;
                    return Ok(Utc::now().timestamp().saturating_sub(secs));
                }
            }
        }
    }
    Err(format!(
        "could not parse since '{trimmed}'; expected relative duration (30m, 2h, 7d) or ISO-8601 timestamp"
    ))
}

fn parse_iso_epoch_opt(raw: &str) -> Option<i64> {
    if let Ok(dt) = DateTime::parse_from_rfc3339(raw) {
        return Some(dt.timestamp());
    }
    if let Ok(date) = NaiveDate::parse_from_str(raw, "%Y-%m-%d") {
        return date
            .and_hms_opt(0, 0, 0)
            .map(|dt| Utc.from_utc_datetime(&dt).timestamp());
    }
    for fmt in [
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
    ] {
        if let Ok(ndt) = NaiveDateTime::parse_from_str(raw, fmt) {
            return Some(Utc.from_utc_datetime(&ndt).timestamp());
        }
    }
    None
}
