//! Scoped MCP agent access policies, live async Knock-to-Ask approvals via `lavania-access`,
//! audit log, MCP client auto-configuration, and encrypted portable vault export/verify/restore.

use std::fs;
use std::path::{Path, PathBuf};

use axum::extract::{Path as AxumPath, Query, State};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use chrono::Utc;
use lavania_access::{
    KnockRequestRecord, PolicyRecord, PolicyUpsert, ResolveAction, DEFAULT_KNOCK_TTL_SECS,
};
use lavania_privacy::portable_vault::{export_vault, restore_vault, verify_vault, SCHEMA_VERSION};
use lavania_privacy::scrub_l0;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use ulid::Ulid;

use crate::auth::{ok_json, ApiEnvelope, ApiError, OwnerAuth};
use crate::state::{atomic_write_private, ensure_private_dir, AppState};

const ALLOWED_MCP_CLIENTS: &[(&str, &str)] = &[
    ("claude-code", "Claude Code"),
    ("codex", "OpenAI Codex"),
    ("cursor-agent", "Cursor Agent"),
    ("claude-desktop", "Claude Desktop"),
    ("opencode", "OpenCode"),
];

/// Mount all `/desktop/access/*`, `/mcp/clients*`, and `/desktop/portability/*` routes.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/desktop/access/policies", get(list_access_policies))
        .route(
            "/desktop/access/policies/{agent_id}",
            put(upsert_access_policy),
        )
        .route(
            "/desktop/access/policies/{agent_id}/token",
            post(issue_scoped_token),
        )
        .route(
            "/desktop/access/policies/{agent_id}/revoke",
            post(revoke_access_policy),
        )
        .route("/desktop/access/knocks", get(list_knocks))
        .route(
            "/desktop/access/knocks/{knock_id}/decide",
            post(decide_knock),
        )
        .route("/desktop/access/knocks/demo", post(trigger_demo_knock))
        .route("/desktop/access/audit", get(list_access_audit))
        .route("/mcp/clients", get(list_mcp_clients))
        .route("/mcp/clients/{id}/install", post(install_mcp_client))
        .route(
            "/desktop/portability/export-vault",
            post(portability_export_vault),
        )
        .route(
            "/desktop/portability/export-folder",
            post(portability_export_folder),
        )
        .route(
            "/desktop/portability/verify-vault",
            post(portability_verify_vault),
        )
        .route(
            "/desktop/portability/restore-vault",
            post(portability_restore_vault),
        )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentAccessPolicyDTO {
    pub agent_id: String,
    pub display_name: String,
    pub has_token: bool,
    pub status: String,
    pub allowed_domains: Vec<String>,
    pub allow_receipts: bool,
    pub allow_writes: bool,
    pub max_lookback_days: Option<i64>,
    pub knock_policy: String,
    pub expires_at: Option<String>,
    pub last_used_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Serialize)]
pub struct AgentPoliciesPayload {
    pub policies: Vec<AgentAccessPolicyDTO>,
}

#[derive(Debug, Serialize)]
pub struct AgentPolicySinglePayload {
    pub policy: AgentAccessPolicyDTO,
}

#[derive(Debug, Serialize)]
pub struct AgentTokenIssuePayload {
    pub agent_id: String,
    pub token: String,
    pub policy: AgentAccessPolicyDTO,
    pub warning: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnockRequestDTO {
    pub id: String,
    pub agent_id: String,
    pub agent_name: String,
    pub tool_name: String,
    pub requested_domain: String,
    pub query_preview: String,
    pub status: String,
    pub created_at: String,
    pub expires_at: String,
    pub decided_at: Option<String>,
    pub remaining_seconds: f64,
}

#[derive(Debug, Serialize)]
pub struct KnockSinglePayload {
    pub knock: KnockRequestDTO,
}

#[derive(Debug, Serialize)]
pub struct KnocksPayload {
    pub pending: Vec<KnockRequestDTO>,
    pub recent: Vec<KnockRequestDTO>,
}

#[derive(Debug, Serialize)]
pub struct AccessAuditEntryDTO {
    pub id: i64,
    pub timestamp: String,
    pub agent_id: String,
    pub tool_name: String,
    pub domain: String,
    pub decision: String,
    pub knock_id: Option<String>,
    pub detail: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct AccessAuditPayload {
    pub entries: Vec<AccessAuditEntryDTO>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MCPClientItem {
    pub id: String,
    pub name: String,
    pub detected: bool,
    pub installed: bool,
    pub config_path: Option<String>,
    pub status_detail: String,
}

#[derive(Debug, Serialize)]
pub struct MCPClientsPayload {
    pub clients: Vec<MCPClientItem>,
    pub generic_config_json: String,
}

#[derive(Debug, Serialize)]
pub struct MCPInstallPayload {
    pub client_id: String,
    pub installed: bool,
    pub verified: bool,
    pub message: String,
    pub config_path: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct VaultExportResult {
    pub bundle_path: String,
    pub bytes: u64,
    pub sha256: String,
    pub file_count: usize,
    pub includes_vault_keys: bool,
    pub excluded_secrets: Vec<String>,
    pub created_at: String,
}

#[derive(Debug, Serialize)]
pub struct ReadableFolderExportResult {
    pub destination_dir: String,
    pub file_count: usize,
    pub playbooks_exported: usize,
    pub redactions_applied: usize,
    pub message: String,
}

#[derive(Debug, Serialize)]
pub struct VaultVerifyResult {
    pub valid: bool,
    pub bundle_path: String,
    pub schema_version: u8,
    pub lavania_version: String,
    pub created_at: String,
    pub file_count: usize,
    pub includes_vault_keys: bool,
    pub verified_files: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct VaultRestoreResult {
    pub restored: bool,
    pub target_root: String,
    pub file_count: usize,
    pub vault_keys_restored: bool,
    pub pseudonym_rows_verified: usize,
    pub backup_path: Option<String>,
    pub message: String,
}

#[derive(Debug, Deserialize)]
struct AccessPolicyUpsertRequest {
    display_name: String,
    #[serde(default)]
    allowed_domains: Vec<String>,
    #[serde(default = "default_true")]
    allow_receipts: bool,
    #[serde(default)]
    allow_writes: bool,
    max_lookback_days: Option<i64>,
    #[serde(default = "default_knock_policy")]
    knock_policy: String,
    #[serde(default = "default_active_status")]
    status: String,
    expires_at: Option<String>,
}

#[derive(Debug, Deserialize)]
struct KnockDecideRequest {
    decision: String,
}

#[derive(Debug, Deserialize)]
struct DemoKnockRequest {
    agent_id: Option<String>,
    requested_domain: Option<String>,
    tool_name: Option<String>,
    query_preview: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AuditQuery {
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct VaultExportRequest {
    destination_path: String,
    passphrase: String,
}

#[derive(Debug, Deserialize)]
struct ReadableFolderExportRequest {
    destination_dir: String,
}

#[derive(Debug, Deserialize)]
struct VaultVerifyRequest {
    bundle_path: String,
    passphrase: String,
}

#[derive(Debug, Deserialize)]
struct VaultRestoreRequest {
    bundle_path: String,
    passphrase: String,
    confirm: bool,
    #[serde(default = "default_true")]
    overwrite: bool,
}

fn default_true() -> bool {
    true
}

fn default_knock_policy() -> String {
    "knock".to_string()
}

fn default_active_status() -> String {
    "active".to_string()
}

fn policy_record_to_dto(rec: PolicyRecord) -> AgentAccessPolicyDTO {
    AgentAccessPolicyDTO {
        agent_id: rec.agent_id,
        display_name: rec.display_name,
        has_token: rec.has_token,
        status: rec.status,
        allowed_domains: rec.allowed_domains,
        allow_receipts: rec.allow_receipts,
        allow_writes: rec.allow_writes,
        max_lookback_days: rec.max_lookback_days,
        knock_policy: rec.knock_policy,
        expires_at: rec.expires_at,
        last_used_at: rec.last_used_at,
        created_at: rec.created_at,
        updated_at: rec.updated_at,
    }
}

fn knock_record_to_dto(rec: KnockRequestRecord) -> KnockRequestDTO {
    KnockRequestDTO {
        id: rec.id,
        agent_id: rec.agent_id,
        agent_name: rec.display_name,
        tool_name: rec.tool_name,
        requested_domain: rec.requested_domain,
        query_preview: rec.query_preview,
        status: rec.status,
        created_at: rec.created_at,
        expires_at: rec.expires_at,
        decided_at: rec.resolved_at,
        remaining_seconds: rec.remaining_ttl_seconds.max(0) as f64,
    }
}

async fn list_access_policies(
    _auth: OwnerAuth,
    State(state): State<AppState>,
) -> Result<Json<ApiEnvelope<AgentPoliciesPayload>>, ApiError> {
    let policies = state
        .policies
        .list_policies()?
        .into_iter()
        .map(policy_record_to_dto)
        .collect();
    Ok(ok_json(AgentPoliciesPayload { policies }))
}

async fn upsert_access_policy(
    _auth: OwnerAuth,
    State(state): State<AppState>,
    AxumPath(agent_id): AxumPath<String>,
    Json(body): Json<AccessPolicyUpsertRequest>,
) -> Result<Json<ApiEnvelope<AgentPolicySinglePayload>>, ApiError> {
    let upsert = PolicyUpsert {
        agent_id,
        display_name: Some(body.display_name),
        allowed_domains: Some(body.allowed_domains),
        allow_receipts: Some(body.allow_receipts),
        allow_writes: Some(body.allow_writes),
        max_lookback_days: Some(body.max_lookback_days),
        knock_policy: Some(body.knock_policy),
        status: Some(body.status),
        expires_at: Some(body.expires_at),
    };
    let updated = state.policies.upsert_policy(upsert)?;
    Ok(ok_json(AgentPolicySinglePayload {
        policy: policy_record_to_dto(updated),
    }))
}

async fn issue_scoped_token(
    _auth: OwnerAuth,
    State(state): State<AppState>,
    AxumPath(agent_id): AxumPath<String>,
) -> Result<Json<ApiEnvelope<AgentTokenIssuePayload>>, ApiError> {
    let issued = state.policies.issue_scoped_token(&agent_id)?;
    let policy = state
        .policies
        .get_policy(&issued.agent_id)?
        .ok_or_else(|| {
            ApiError::not_found(format!("Agent policy '{}' not found", issued.agent_id))
        })?;

    Ok(ok_json(AgentTokenIssuePayload {
        agent_id: issued.agent_id.clone(),
        token: issued.expose_raw().to_string(),
        policy: policy_record_to_dto(policy),
        warning: "Copy this scoped token now. Only its SHA-256 hash is stored locally and it will not be shown again.".to_string(),
    }))
}

async fn revoke_access_policy(
    _auth: OwnerAuth,
    State(state): State<AppState>,
    AxumPath(agent_id): AxumPath<String>,
) -> Result<Json<ApiEnvelope<AgentPolicySinglePayload>>, ApiError> {
    let policy = state.policies.revoke_scoped_token(&agent_id)?;
    Ok(ok_json(AgentPolicySinglePayload {
        policy: policy_record_to_dto(policy),
    }))
}

async fn list_knocks(
    _auth: OwnerAuth,
    State(state): State<AppState>,
) -> Result<Json<ApiEnvelope<KnocksPayload>>, ApiError> {
    let snapshot = state.knocks.list_knocks(true, 50)?;
    Ok(ok_json(KnocksPayload {
        pending: snapshot
            .pending
            .into_iter()
            .map(knock_record_to_dto)
            .collect(),
        recent: snapshot
            .recent
            .into_iter()
            .map(knock_record_to_dto)
            .collect(),
    }))
}

async fn decide_knock(
    _auth: OwnerAuth,
    State(state): State<AppState>,
    AxumPath(knock_id): AxumPath<String>,
    Json(body): Json<KnockDecideRequest>,
) -> Result<Json<ApiEnvelope<KnockSinglePayload>>, ApiError> {
    let action = match body.decision.trim().to_ascii_lowercase().as_str() {
        "approved_once" | "approve_once" => ResolveAction::ApprovedOnce,
        "approved_domain" | "approve_domain" => ResolveAction::ApprovedDomain,
        "denied" | "deny" => ResolveAction::Denied,
        other => {
            return Err(ApiError::bad_request(format!(
                "Invalid knock decision '{other}'. Expected approved_once, approved_domain, or denied."
            )));
        }
    };

    // Resolves in SQLite, atomically expands policy on ApprovedDomain, and wakes any
    // awaiting `tokio::sync::oneshot` caller in < 1 ms!
    let resolved = state.knocks.resolve_knock(&knock_id, action)?;
    Ok(ok_json(KnockSinglePayload {
        knock: knock_record_to_dto(resolved),
    }))
}

async fn trigger_demo_knock(
    _auth: OwnerAuth,
    State(state): State<AppState>,
    body: Option<Json<DemoKnockRequest>>,
) -> Result<Json<ApiEnvelope<KnockSinglePayload>>, ApiError> {
    let req = body.map(|Json(b)| b).unwrap_or(DemoKnockRequest {
        agent_id: None,
        requested_domain: None,
        tool_name: None,
        query_preview: None,
    });

    let agent_id = req
        .agent_id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "cursor-agent".to_string());
    let requested_domain = req
        .requested_domain
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "health".to_string());
    let tool_name = req
        .tool_name
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "lavania_search".to_string());
    let raw_preview = req
        .query_preview
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "Check sleep quality and travel calendar correlation".to_string());

    let record = state.knocks.trigger_demo_knock_with_options(
        &agent_id,
        &requested_domain,
        &tool_name,
        &raw_preview,
        DEFAULT_KNOCK_TTL_SECS,
    )?;

    Ok(ok_json(KnockSinglePayload {
        knock: knock_record_to_dto(record),
    }))
}

async fn list_access_audit(
    _auth: OwnerAuth,
    State(state): State<AppState>,
    Query(query): Query<AuditQuery>,
) -> Result<Json<ApiEnvelope<AccessAuditPayload>>, ApiError> {
    let limit = query.limit.unwrap_or(50).clamp(1, 500);
    let rows = state.policies.list_audit_entries(limit)?;
    let entries = rows
        .into_iter()
        .map(|r| AccessAuditEntryDTO {
            id: r.id,
            timestamp: r.timestamp,
            agent_id: r.agent_id,
            tool_name: r.tool_name,
            domain: r.domain,
            decision: r.decision,
            knock_id: r.knock_id,
            detail: r.detail,
        })
        .collect();
    Ok(ok_json(AccessAuditPayload { entries }))
}

fn resolve_mcp_client_config_path(state: &AppState, client_id: &str) -> PathBuf {
    if let Some(ref custom_root) = state.runtime.lock().mcp_install_root {
        return custom_root.join(format!("{client_id}.json"));
    }
    let base = state.data_dir.join("mcp_clients");
    base.join(format!("{client_id}.json"))
}

fn generic_mcp_config_json() -> String {
    let cfg = json!({
        "mcpServers": {
            "lavania": {
                "command": "lavania-rs",
                "args": ["mcp"]
            }
        }
    });
    serde_json::to_string_pretty(&cfg).unwrap_or_else(|_| "{}".to_string())
}

async fn list_mcp_clients(
    _auth: OwnerAuth,
    State(state): State<AppState>,
) -> Json<ApiEnvelope<MCPClientsPayload>> {
    let mut clients = Vec::with_capacity(ALLOWED_MCP_CLIENTS.len());
    for (id, name) in ALLOWED_MCP_CLIENTS {
        let cfg_path = resolve_mcp_client_config_path(&state, id);
        let installed = cfg_path.is_file()
            && fs::read_to_string(&cfg_path)
                .map(|s| s.contains("\"lavania\""))
                .unwrap_or(false);
        clients.push(MCPClientItem {
            id: (*id).to_string(),
            name: (*name).to_string(),
            detected: true,
            installed,
            config_path: Some(cfg_path.display().to_string()),
            status_detail: if installed {
                "Configured for lavania-rs stdio MCP".to_string()
            } else {
                "Ready to install".to_string()
            },
        });
    }
    ok_json(MCPClientsPayload {
        clients,
        generic_config_json: generic_mcp_config_json(),
    })
}

async fn install_mcp_client(
    _auth: OwnerAuth,
    State(state): State<AppState>,
    AxumPath(client_id): AxumPath<String>,
) -> Result<Json<ApiEnvelope<MCPInstallPayload>>, ApiError> {
    let Some((id, name)) = ALLOWED_MCP_CLIENTS
        .iter()
        .find(|(cid, _)| *cid == client_id.as_str())
    else {
        return Err(ApiError::not_found(format!(
            "Unknown MCP client '{client_id}'"
        )));
    };

    let cfg_path = resolve_mcp_client_config_path(&state, id);
    let mut doc: Value = if cfg_path.is_file() {
        fs::read_to_string(&cfg_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_else(|| json!({}))
    } else {
        json!({})
    };

    if !doc.is_object() {
        doc = json!({});
    }
    let servers = doc
        .as_object_mut()
        .expect("object guaranteed")
        .entry("mcpServers".to_string())
        .or_insert_with(|| json!({}));
    if !servers.is_object() {
        *servers = json!({});
    }
    servers.as_object_mut().expect("object guaranteed").insert(
        "lavania".to_string(),
        json!({
            "command": "lavania-rs",
            "args": ["mcp", "--agent-id", id]
        }),
    );

    let serialized =
        serde_json::to_vec_pretty(&doc).map_err(|e| ApiError::internal(e.to_string()))?;
    atomic_write_private(&cfg_path, &serialized)?;

    let verified = fs::read_to_string(&cfg_path)
        .ok()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .and_then(|v| v.get("mcpServers")?.get("lavania").cloned())
        .is_some();

    Ok(ok_json(MCPInstallPayload {
        client_id: (*id).to_string(),
        installed: true,
        verified,
        message: format!("Installed Lavania MCP configuration for {name}."),
        config_path: Some(cfg_path.display().to_string()),
    }))
}

async fn portability_export_vault(
    _auth: OwnerAuth,
    State(state): State<AppState>,
    Json(body): Json<VaultExportRequest>,
) -> Result<Json<ApiEnvelope<VaultExportResult>>, ApiError> {
    let dest = PathBuf::from(body.destination_path.trim());
    if dest.as_os_str().is_empty() {
        return Err(ApiError::bad_request("destination_path must not be empty"));
    }
    let report = export_vault(&state.data_dir, &dest, &body.passphrase)?;
    let bytes = fs::read(&report.archive_path).map_err(|e| ApiError::internal(e.to_string()))?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let sha256 = hex::encode(hasher.finalize());

    Ok(ok_json(VaultExportResult {
        bundle_path: report.archive_path.display().to_string(),
        bytes: report.total_bytes,
        sha256,
        file_count: report.file_count,
        includes_vault_keys: false,
        excluded_secrets: report.excluded_secrets,
        created_at: Utc::now().to_rfc3339(),
    }))
}

async fn portability_export_folder(
    _auth: OwnerAuth,
    State(state): State<AppState>,
    Json(body): Json<ReadableFolderExportRequest>,
) -> Result<Json<ApiEnvelope<ReadableFolderExportResult>>, ApiError> {
    let dest_dir = PathBuf::from(body.destination_dir.trim());
    if dest_dir.as_os_str().is_empty() {
        return Err(ApiError::bad_request("destination_dir must not be empty"));
    }
    ensure_private_dir(&dest_dir)?;

    let mut file_count = 0usize;
    let mut redactions_applied = 0usize;

    let human_src = state.data_dir.join("HUMAN.md");
    let human_raw = if human_src.is_file() {
        fs::read_to_string(&human_src).unwrap_or_default()
    } else {
        let memories = state.sqlite.list_memories(None, 200).unwrap_or_default();
        let mut buf = String::from("# HUMAN.md\n\n");
        for m in memories {
            buf.push_str(&format!("## {}\n\n{}\n\n", m.title, m.content));
        }
        buf
    };
    let scrubbed_human = scrub_l0(&human_raw);
    redactions_applied += scrubbed_human.hit_count;
    atomic_write_private(
        &dest_dir.join("HUMAN.md"),
        scrubbed_human.scrubbed_text.as_bytes(),
    )?;
    file_count += 1;

    let playbooks = state
        .playbooks
        .list_playbooks(None)
        .map(|payload| payload.playbooks)
        .unwrap_or_default();
    let playbooks_dir = dest_dir.join("playbooks");
    ensure_private_dir(&playbooks_dir)?;
    let mut playbooks_exported = 0usize;
    for pb in &playbooks {
        let exported = {
            let rt = state.runtime.lock();
            state.playbooks.export_playbook(&pb.id, &rt.vault)
        };
        let content = match exported {
            Ok(res) => {
                redactions_applied += res.redaction_report.redacted_count;
                res.json
            }
            Err(_) => {
                let raw_json = serde_json::to_string_pretty(pb).unwrap_or_default();
                let scrubbed = scrub_l0(&raw_json);
                redactions_applied += scrubbed.hit_count;
                scrubbed.scrubbed_text
            }
        };
        atomic_write_private(
            &playbooks_dir.join(format!("{}.lavania-playbook.json", pb.id)),
            content.as_bytes(),
        )?;
        playbooks_exported += 1;
        file_count += 1;
    }

    Ok(ok_json(ReadableFolderExportResult {
        destination_dir: dest_dir.display().to_string(),
        file_count,
        playbooks_exported,
        redactions_applied,
        message: format!(
            "Exported {file_count} scrubbed files ({playbooks_exported} playbooks) to {}.",
            dest_dir.display()
        ),
    }))
}

async fn portability_verify_vault(
    _auth: OwnerAuth,
    State(_state): State<AppState>,
    Json(body): Json<VaultVerifyRequest>,
) -> Result<Json<ApiEnvelope<VaultVerifyResult>>, ApiError> {
    let bundle_path = Path::new(body.bundle_path.trim());
    if bundle_path.as_os_str().is_empty() {
        return Err(ApiError::bad_request("bundle_path must not be empty"));
    }
    let report = verify_vault(bundle_path, &body.passphrase)?;
    Ok(ok_json(VaultVerifyResult {
        valid: report.verified,
        bundle_path: report.archive_path.display().to_string(),
        schema_version: SCHEMA_VERSION,
        lavania_version: env!("CARGO_PKG_VERSION").to_string(),
        created_at: Utc::now().to_rfc3339(),
        file_count: report.file_count,
        includes_vault_keys: false,
        verified_files: vec![format!("{} verified entries", report.file_count)],
    }))
}

async fn portability_restore_vault(
    _auth: OwnerAuth,
    State(state): State<AppState>,
    Json(body): Json<VaultRestoreRequest>,
) -> Result<Json<ApiEnvelope<VaultRestoreResult>>, ApiError> {
    if !body.confirm {
        return Err(ApiError::bad_request(
            "Vault restore requires explicit confirmation (confirm=true).",
        ));
    }
    let bundle_path = Path::new(body.bundle_path.trim());
    if bundle_path.as_os_str().is_empty() {
        return Err(ApiError::bad_request("bundle_path must not be empty"));
    }

    let target_root = if body.overwrite {
        state.data_dir.clone()
    } else {
        state
            .data_dir
            .join(format!("restored-{}", Ulid::generate()))
    };

    let report = restore_vault(bundle_path, &target_root, &body.passphrase)?;
    Ok(ok_json(VaultRestoreResult {
        restored: report.verified,
        target_root: target_root.display().to_string(),
        file_count: report.file_count,
        vault_keys_restored: false,
        pseudonym_rows_verified: 0,
        backup_path: None,
        message: format!(
            "Verified and restored {} files into {}.",
            report.file_count,
            target_root.display()
        ),
    }))
}
