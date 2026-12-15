//! Product surface routes: Ask Lavania (`lavania_memory::ask::AskEngine`),
//! Evidence inspection, Daily Brief & Auto-List (`lavania_memory::brief::BriefAndAutoListEngine`),
//! Playbook Hub (`lavania_memory::playbooks::PlaybookRunner`), Data Sources,
//! Onboarding, Agent CLI shim, and Opt-In Local Audio.

use std::fs;
use std::path::{Path, PathBuf};

use axum::extract::{Path as AxumPath, Query, State};
use axum::routing::{delete, get, patch, post, put};
use axum::{Json, Router};
use chrono::Utc;
use lavania_capture::{AudioImportRequest as CaptureAudioImportRequest, AudioSegment, AudioStatus};
use lavania_memory::ask::{AskRequest as MemoryAskRequest, AskResponse as AskResponsePayload};
use lavania_memory::brief::{
    AutoListItem, AutoListPayload, AutoListRefreshResult as AutoListRefreshPayload, DailyBrief,
};
use lavania_memory::playbooks::{
    PlaybookImportResult as PlaybookImportPayload, PlaybookRecord, PlaybookRunResult,
    PlaybookUpsert, PlaybooksListPayload, PortablePlaybookDocument, RedactionReport,
    SwiftShareablePlaybookDocument,
};
use lavania_privacy::scrub_l0;
use lavania_store::{
    AudioTranscriptRecord, EventRecord, EvidenceContext, LavaniaDoc, NAMESPACE_EVENTS,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use ulid::Ulid;

use crate::auth::{ok_json, ApiEnvelope, ApiError, OwnerAuth};
use crate::routes::privacy_edge::build_hardware_payload;
use crate::state::{
    atomic_write_private, ensure_private_dir, AppState, AudioPreferenceRecord, OnboardingRecord,
};

/// Mount all Wave 1 + Wave 3 product routes under `/desktop/*`.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/desktop/ask", post(ask_lavania))
        .route(
            "/desktop/evidence/{*evidence_id}",
            get(get_evidence_context),
        )
        .route("/desktop/brief", get(get_brief))
        .route("/desktop/brief/generate", post(generate_brief))
        .route("/desktop/autolist", get(get_autolist))
        .route("/desktop/autolist/refresh", post(refresh_autolist))
        .route("/desktop/autolist/{id}", patch(update_autolist_item))
        .route(
            "/desktop/playbooks",
            get(list_playbooks).post(create_playbook),
        )
        .route("/desktop/playbooks/import", post(import_playbook))
        .route(
            "/desktop/playbooks/{id}",
            put(update_playbook).delete(delete_playbook),
        )
        .route("/desktop/playbooks/{id}/toggle", post(toggle_playbook))
        .route("/desktop/playbooks/{id}/run", post(run_playbook))
        .route("/desktop/playbooks/{id}/export", post(export_playbook))
        .route("/desktop/sources", get(get_data_sources))
        .route("/desktop/sources/import", post(import_source_folder))
        .route("/desktop/sources/calendar/sync", post(sync_calendar))
        .route("/desktop/onboarding/state", get(get_onboarding_state))
        .route("/desktop/onboarding/complete", post(complete_onboarding))
        .route("/desktop/onboarding/reset", post(reset_onboarding))
        .route(
            "/desktop/agent-cli/install-shim",
            post(install_agent_cli_shim),
        )
        .route("/desktop/audio/status", get(get_audio_status))
        .route("/desktop/audio/toggle", post(toggle_audio))
        .route("/desktop/audio/import", post(import_audio))
        .route("/desktop/audio/transcripts", get(list_audio_transcripts))
        .route(
            "/desktop/audio/transcripts/{id}",
            delete(delete_audio_transcript),
        )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimelineEventDTO {
    pub evidence_id: String,
    pub source_type: String,
    pub timestamp: Option<String>,
    pub app_name: Option<String>,
    pub window_title: Option<String>,
    pub url_domain: Option<String>,
    pub summary: String,
    pub excerpt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceContextDTO {
    pub evidence_id: String,
    pub source_type: String,
    pub timestamp: Option<String>,
    pub app_name: Option<String>,
    pub window_title: Option<String>,
    pub url_domain: Option<String>,
    pub speaker: Option<String>,
    pub title: String,
    pub excerpt: String,
    pub surrounding_events: Vec<TimelineEventDTO>,
}

#[derive(Debug, Serialize)]
pub struct PlaybookExportPayload {
    pub playbook: SwiftShareablePlaybookDocument,
    pub portable_playbook: PortablePlaybookDocument,
    pub portable_json: String,
    pub redaction_report: RedactionReport,
}

#[derive(Debug, Serialize)]
pub struct PlaybookDeletePayload {
    pub deleted: bool,
    pub id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObsidianVaultInfo {
    pub name: String,
    pub path: String,
    pub markdown_files: usize,
    pub imported: bool,
}

#[derive(Debug, Serialize)]
pub struct DataSourcesPayload {
    pub obsidian_vaults: Vec<ObsidianVaultInfo>,
    pub notion_detected: bool,
    pub notion_import_count: usize,
    pub total_imported_docs: usize,
    pub calendar_permission: String,
    pub calendar_events_count: usize,
    pub calendar_last_synced_at: Option<String>,
    pub health_events_count: usize,
    pub ios_companion_connected: bool,
    pub ios_companion_events_count: usize,
}

#[derive(Debug, Serialize)]
pub struct SourceImportPayload {
    pub source_kind: String,
    pub path: String,
    pub imported_files: usize,
    pub skipped_files: usize,
    pub message: String,
}

#[derive(Debug, Serialize)]
pub struct CalendarSyncPayload {
    pub synced_count: usize,
    pub total_events: usize,
    pub permission_status: String,
    pub redacted_notes_count: usize,
    pub synced_at: String,
}

#[derive(Debug, Serialize)]
pub struct OnboardingStateDTO {
    pub completed: bool,
    pub completed_at: Option<String>,
    pub skipped_cloud_setup: bool,
    pub first_ask_completed: bool,
    pub shim_installed: bool,
    pub hardware_summary: String,
    pub accessibility_granted: bool,
    pub edge_ready: bool,
    pub capture_running: bool,
}

#[derive(Debug, Serialize)]
pub struct AgentCliShimResultDTO {
    pub installed: bool,
    pub shim_path: String,
    pub claude_md_snippet: String,
    pub cursor_rules_snippet: String,
    pub raycast_script: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalAudioStatusDTO {
    pub enabled: bool,
    pub active_engine: String,
    pub available_engines: Vec<String>,
    pub recommended_model: String,
    pub vad_enabled: bool,
    pub transcript_count: usize,
    pub total_duration_seconds: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AudioTranscriptDTO {
    pub id: String,
    pub session_id: String,
    pub started_at: String,
    pub ended_at: String,
    pub source_kind: String,
    pub title: String,
    pub speaker: String,
    pub language: String,
    pub transcript_text: String,
    pub engine: String,
    pub confidence: f64,
    pub duration_seconds: f64,
    pub created_at: String,
}

#[derive(Debug, Serialize)]
pub struct AudioImportResultDTO {
    pub session_id: String,
    pub engine: String,
    pub inserted_count: usize,
    pub duration_seconds: f64,
    pub transcripts: Vec<AudioTranscriptDTO>,
}

#[derive(Debug, Serialize)]
pub struct AudioTranscriptsPayload {
    pub transcripts: Vec<AudioTranscriptDTO>,
}

#[derive(Debug, Serialize)]
pub struct AudioTranscriptDeletePayload {
    pub deleted: bool,
    pub id: String,
}

#[derive(Debug, Deserialize)]
struct AskRequest {
    question: String,
    days: Option<i64>,
    sources: Option<Vec<String>>,
    #[serde(default = "default_true")]
    include_chains: bool,
    #[serde(default)]
    allow_cloud: bool,
    cloud_model: Option<String>,
}

#[derive(Debug, Deserialize)]
struct EvidenceQuery {
    window_minutes: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct BriefQuery {
    period_kind: Option<String>,
    period_key: Option<String>,
}

#[derive(Debug, Deserialize)]
struct BriefGenerateRequest {
    period_kind: Option<String>,
    period_key: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AutoListQuery {
    status: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AutoListRefreshRequest {
    days: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct AutoListUpdateRequest {
    status: String,
}

#[derive(Debug, Deserialize)]
struct PlaybooksQuery {
    source_kind: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PlaybookUpdateRequest {
    title: Option<String>,
    description: Option<String>,
    triggers: Option<Vec<String>>,
    tools: Option<Vec<String>>,
    steps: Option<Vec<String>>,
    expected_output: Option<String>,
    troubleshooting: Option<Vec<String>>,
    enabled: Option<bool>,
    lookback_days: Option<i64>,
    query_hint: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PlaybookToggleRequest {
    enabled: bool,
}

#[derive(Debug, Deserialize)]
struct SourceImportRequest {
    path: String,
    source_kind: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CalendarSyncRequest {
    days_back: Option<i64>,
    days_forward: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct OnboardingCompleteRequest {
    #[serde(default = "default_true")]
    skipped_cloud_setup: bool,
    #[serde(default)]
    first_ask_completed: bool,
}

#[derive(Debug, Deserialize)]
struct AudioToggleRequest {
    enabled: bool,
    engine: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AudioImportRequest {
    file_path: Option<String>,
    title: Option<String>,
    source_kind: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AudioTranscriptsQuery {
    limit: Option<usize>,
}

fn default_true() -> bool {
    true
}

fn normalize_autolist_item(mut item: AutoListItem) -> AutoListItem {
    item.status = item.status_for_ui().to_string();
    item
}

// MARK: - Ask Lavania & Verifiable Evidence

async fn ask_lavania(
    _auth: OwnerAuth,
    State(state): State<AppState>,
    Json(body): Json<AskRequest>,
) -> Result<Json<ApiEnvelope<AskResponsePayload>>, ApiError> {
    let question = body.question.trim();
    if question.is_empty() {
        return Err(ApiError::bad_request("question must not be empty"));
    }

    let response = state
        .ask_engine
        .ask(MemoryAskRequest {
            question: question.to_string(),
            days: body.days,
            since_epoch: None,
            allowed_domains: None,
            source_types: body.sources,
            app_filter: None,
            top_k: None,
            include_chains: body.include_chains,
            allow_cloud: body.allow_cloud,
            cloud_model: body.cloud_model,
        })
        .await?;

    Ok(ok_json(response))
}

fn evidence_to_dto(ctx: EvidenceContext) -> EvidenceContextDTO {
    EvidenceContextDTO {
        evidence_id: ctx.evidence_id,
        source_type: ctx.source_type,
        timestamp: ctx.timestamp,
        app_name: ctx.app_name,
        window_title: ctx.window_title,
        url_domain: ctx.url_domain,
        speaker: ctx.speaker,
        title: ctx.title,
        excerpt: ctx.excerpt,
        surrounding_events: ctx
            .surrounding_events
            .into_iter()
            .map(|ev| TimelineEventDTO {
                evidence_id: ev.evidence_id,
                source_type: ev.source_type,
                timestamp: Some(ev.timestamp),
                app_name: ev.app_name,
                window_title: ev.window_title,
                url_domain: ev.url_domain,
                summary: ev.summary,
                excerpt: ev.excerpt,
            })
            .collect(),
    }
}

async fn get_evidence_context(
    _auth: OwnerAuth,
    State(state): State<AppState>,
    AxumPath(evidence_id): AxumPath<String>,
    Query(query): Query<EvidenceQuery>,
) -> Result<Json<ApiEnvelope<EvidenceContextDTO>>, ApiError> {
    let trimmed = evidence_id.trim();
    if trimmed.is_empty() || trimmed.contains("..") || trimmed.contains('\\') {
        return Err(ApiError::bad_request("Invalid evidence identifier"));
    }
    let window_minutes = query.window_minutes.unwrap_or(5).clamp(0, 120);

    if let Some(ctx) = state.sqlite.get_evidence_context(trimmed, window_minutes)? {
        return Ok(ok_json(evidence_to_dto(ctx)));
    }
    if let Some(ref legacy) = state.legacy {
        if let Some(ctx) = legacy.get_evidence_context(trimmed, window_minutes)? {
            return Ok(ok_json(evidence_to_dto(ctx)));
        }
    }

    Err(ApiError::not_found(format!(
        "Evidence item '{trimmed}' not found"
    )))
}

// MARK: - Daily Brief & Auto-List

async fn get_brief(
    _auth: OwnerAuth,
    State(state): State<AppState>,
    Query(query): Query<BriefQuery>,
) -> Result<Json<ApiEnvelope<DailyBrief>>, ApiError> {
    let period_kind = query
        .period_kind
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "daily".to_string());
    let period_key = query
        .period_key
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| Utc::now().format("%Y-%m-%d").to_string());

    if let Some(existing) = state
        .brief_engine
        .get_brief_for_period(&period_kind, &period_key)?
    {
        return Ok(ok_json(existing));
    }

    let generated = state
        .brief_engine
        .generate_period_brief(
            &period_kind,
            &period_key,
            Some(state.search_index.as_ref()),
            state.legacy.as_deref(),
            None,
        )
        .await?;
    Ok(ok_json(generated))
}

async fn generate_brief(
    _auth: OwnerAuth,
    State(state): State<AppState>,
    body: Option<Json<BriefGenerateRequest>>,
) -> Result<Json<ApiEnvelope<DailyBrief>>, ApiError> {
    let req = body.map(|Json(b)| b).unwrap_or(BriefGenerateRequest {
        period_kind: None,
        period_key: None,
    });
    let period_kind = req
        .period_kind
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "daily".to_string());
    let period_key = req
        .period_key
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| Utc::now().format("%Y-%m-%d").to_string());

    let brief = state
        .brief_engine
        .generate_period_brief(
            &period_kind,
            &period_key,
            Some(state.search_index.as_ref()),
            state.legacy.as_deref(),
            None,
        )
        .await?;
    Ok(ok_json(brief))
}

async fn get_autolist(
    _auth: OwnerAuth,
    State(state): State<AppState>,
    Query(query): Query<AutoListQuery>,
) -> Result<Json<ApiEnvelope<AutoListPayload>>, ApiError> {
    let mut payload = state.brief_engine.list_autolist(query.status.as_deref())?;
    payload.items = payload
        .items
        .into_iter()
        .map(normalize_autolist_item)
        .collect();
    Ok(ok_json(payload))
}

async fn refresh_autolist(
    _auth: OwnerAuth,
    State(state): State<AppState>,
    body: Option<Json<AutoListRefreshRequest>>,
) -> Result<Json<ApiEnvelope<AutoListRefreshPayload>>, ApiError> {
    let days = body.and_then(|Json(b)| b.days).map(|d| d.clamp(1, 30));
    let mut refreshed = state
        .brief_engine
        .refresh_autolist(state.legacy.as_deref(), days)?;
    refreshed.items = refreshed
        .items
        .into_iter()
        .map(normalize_autolist_item)
        .collect();
    Ok(ok_json(refreshed))
}

async fn update_autolist_item(
    _auth: OwnerAuth,
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<AutoListUpdateRequest>,
) -> Result<Json<ApiEnvelope<AutoListItem>>, ApiError> {
    let updated = state.brief_engine.update_item_status(&id, &body.status)?;
    Ok(ok_json(normalize_autolist_item(updated)))
}

// MARK: - Playbook Hub

async fn list_playbooks(
    _auth: OwnerAuth,
    State(state): State<AppState>,
    Query(query): Query<PlaybooksQuery>,
) -> Result<Json<ApiEnvelope<PlaybooksListPayload>>, ApiError> {
    let payload = state
        .playbooks
        .list_playbooks(query.source_kind.as_deref())?;
    Ok(ok_json(payload))
}

async fn create_playbook(
    _auth: OwnerAuth,
    State(state): State<AppState>,
    Json(body): Json<PlaybookUpsert>,
) -> Result<Json<ApiEnvelope<PlaybookRecord>>, ApiError> {
    let created = state.playbooks.upsert_playbook(body)?;
    Ok(ok_json(created))
}

async fn update_playbook(
    _auth: OwnerAuth,
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<PlaybookUpdateRequest>,
) -> Result<Json<ApiEnvelope<PlaybookRecord>>, ApiError> {
    let Some(existing) = state.playbooks.get_playbook(&id)? else {
        return Err(ApiError::not_found(format!("Playbook '{id}' not found")));
    };

    let updated = state.playbooks.upsert_playbook(PlaybookUpsert {
        id: Some(existing.id),
        title: body.title.unwrap_or(existing.title),
        description: body.description.unwrap_or(existing.description),
        source_kind: Some(existing.source_kind),
        enabled: Some(body.enabled.unwrap_or(existing.enabled)),
        triggers: body.triggers.unwrap_or(existing.triggers),
        tools: body.tools.unwrap_or(existing.tools),
        steps: body.steps.unwrap_or(existing.steps),
        expected_output: body.expected_output.unwrap_or(existing.expected_output),
        troubleshooting: body.troubleshooting.unwrap_or(existing.troubleshooting),
        lookback_days: Some(body.lookback_days.unwrap_or(existing.lookback_days)),
        query_hint: Some(body.query_hint.unwrap_or(existing.query_hint)),
    })?;
    Ok(ok_json(updated))
}

async fn delete_playbook(
    _auth: OwnerAuth,
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<ApiEnvelope<PlaybookDeletePayload>>, ApiError> {
    let deleted = state.playbooks.delete_playbook(&id)?;
    if !deleted {
        return Err(ApiError::not_found(format!("Playbook '{id}' not found")));
    }
    Ok(ok_json(PlaybookDeletePayload { deleted: true, id }))
}

async fn toggle_playbook(
    _auth: OwnerAuth,
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<PlaybookToggleRequest>,
) -> Result<Json<ApiEnvelope<PlaybookRecord>>, ApiError> {
    let updated = state.playbooks.toggle_playbook(&id, body.enabled)?;
    Ok(ok_json(updated))
}

async fn run_playbook(
    _auth: OwnerAuth,
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<ApiEnvelope<PlaybookRunResult>>, ApiError> {
    let result = state
        .playbooks
        .run_playbook(
            &id,
            Some(state.search_index.as_ref()),
            state.legacy.as_deref(),
            None,
        )
        .await?;
    Ok(ok_json(result))
}

async fn export_playbook(
    _auth: OwnerAuth,
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<ApiEnvelope<PlaybookExportPayload>>, ApiError> {
    let exported = {
        let rt = state.runtime.lock();
        state.playbooks.export_playbook(&id, &rt.vault)?
    };
    let swift_doc = exported.playbook.to_swift_shareable();
    Ok(ok_json(PlaybookExportPayload {
        playbook: swift_doc,
        portable_playbook: exported.playbook,
        portable_json: exported.json,
        redaction_report: exported.redaction_report,
    }))
}

async fn import_playbook(
    _auth: OwnerAuth,
    State(state): State<AppState>,
    Json(doc): Json<Value>,
) -> Result<Json<ApiEnvelope<PlaybookImportPayload>>, ApiError> {
    let raw_json = serde_json::to_string(&doc)
        .map_err(|err| ApiError::bad_request(format!("Invalid playbook JSON: {err}")))?;
    let imported = state.playbooks.import_playbook(&raw_json)?;
    Ok(ok_json(imported))
}

// MARK: - Data Sources & Calendar Sync

async fn get_data_sources(
    _auth: OwnerAuth,
    State(state): State<AppState>,
) -> Json<ApiEnvelope<DataSourcesPayload>> {
    let settings = state.runtime.lock().settings.clone();
    let calendar_events_count = state
        .sqlite
        .list_timeline(None, 500, None, Some("calendar"))
        .map(|v| v.len())
        .unwrap_or(0);
    let health_events_count = state
        .sqlite
        .list_timeline(None, 500, None, Some("health"))
        .map(|v| v.len())
        .unwrap_or(0);

    ok_json(DataSourcesPayload {
        obsidian_vaults: Vec::new(),
        notion_detected: false,
        notion_import_count: 0,
        total_imported_docs: settings.total_imported_docs,
        calendar_permission: "authorized".to_string(),
        calendar_events_count,
        calendar_last_synced_at: settings.calendar_last_synced_at,
        health_events_count,
        ios_companion_connected: false,
        ios_companion_events_count: 0,
    })
}

async fn import_source_folder(
    _auth: OwnerAuth,
    State(state): State<AppState>,
    Json(body): Json<SourceImportRequest>,
) -> Result<Json<ApiEnvelope<SourceImportPayload>>, ApiError> {
    let raw_path = body.path.trim();
    if raw_path.is_empty() {
        return Err(ApiError::bad_request("path must not be empty"));
    }
    let root = PathBuf::from(raw_path);
    if !root.is_dir() {
        return Err(ApiError::bad_request(format!(
            "Import path is not an existing directory: {raw_path}"
        )));
    }
    let source_kind = body
        .source_kind
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "folder".to_string());

    let mut imported_files = 0usize;
    let mut skipped_files = 0usize;
    let mut files = Vec::new();
    collect_markdown_files(&root, &mut files, 100);

    let now_iso = Utc::now().to_rfc3339();
    let now_epoch = Utc::now().timestamp();

    for file_path in files {
        match fs::read_to_string(&file_path) {
            Ok(content) if !content.trim().is_empty() => {
                let scrubbed = scrub_l0(&content).scrubbed_text;
                let file_name = file_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("document.md")
                    .to_string();
                let id = format!("doc_{}", Ulid::generate());
                let event = EventRecord {
                    id: id.clone(),
                    ts: now_iso.clone(),
                    ts_epoch: now_epoch,
                    source_type: source_kind.clone(),
                    domain: "notes".to_string(),
                    app_name: Some("Import".to_string()),
                    window_title: Some(file_name.clone()),
                    url_domain: None,
                    speaker: None,
                    text_scrubbed: scrubbed.clone(),
                    metadata_json: json!({ "source_kind": source_kind, "title": file_name }),
                    indexed_in_search: true,
                };
                state.sqlite.insert_event(&event)?;
                let _ = state
                    .search_index
                    .upsert_document(
                        NAMESPACE_EVENTS,
                        LavaniaDoc {
                            id: format!("{source_kind}:{id}"),
                            text: scrubbed,
                            vector: None,
                            domain: "notes".to_string(),
                            source_type: source_kind.clone(),
                            app_name: "Import".to_string(),
                            ts_epoch: now_epoch,
                            payload_json: json!({
                                "title": file_name,
                                "window_title": file_name,
                                "timestamp": now_iso,
                            }),
                        },
                    )
                    .await;
                imported_files += 1;
            }
            _ => {
                skipped_files += 1;
            }
        }
    }

    let snapshot = {
        let mut rt = state.runtime.lock();
        rt.settings.total_imported_docs += imported_files;
        if !rt.settings.imported_sources.iter().any(|s| s == raw_path) {
            rt.settings.imported_sources.push(raw_path.to_string());
        }
        rt.settings.clone()
    };
    state.save_state_json("control_plane_settings.json", &snapshot)?;

    Ok(ok_json(SourceImportPayload {
        source_kind,
        path: raw_path.to_string(),
        imported_files,
        skipped_files,
        message: format!(
            "Imported {imported_files} scrubbed document(s), skipped {skipped_files}."
        ),
    }))
}

fn collect_markdown_files(dir: &Path, out: &mut Vec<PathBuf>, max_files: usize) {
    if out.len() >= max_files {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if out.len() >= max_files {
            break;
        }
        let path = entry.path();
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                collect_markdown_files(&path, out, max_files);
            } else if meta.is_file() {
                let ext = path
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(str::to_ascii_lowercase);
                if matches!(ext.as_deref(), Some("md" | "txt" | "markdown")) {
                    out.push(path);
                }
            }
        }
    }
}

async fn sync_calendar(
    _auth: OwnerAuth,
    State(state): State<AppState>,
    body: Option<Json<CalendarSyncRequest>>,
) -> Result<Json<ApiEnvelope<CalendarSyncPayload>>, ApiError> {
    let req = body.map(|Json(b)| b).unwrap_or(CalendarSyncRequest {
        days_back: Some(30),
        days_forward: Some(14),
    });
    let days_back = req.days_back.unwrap_or(30).clamp(0, 365);
    let _days_forward = req.days_forward.unwrap_or(14).clamp(0, 365);
    let since_epoch = Utc::now()
        .timestamp()
        .saturating_sub(days_back.saturating_mul(86_400));
    let synced_at = Utc::now().to_rfc3339();
    let total_events = state
        .sqlite
        .list_timeline(Some(since_epoch), 500, None, Some("calendar"))
        .map(|v| v.len())
        .unwrap_or(0);

    let snapshot = {
        let mut rt = state.runtime.lock();
        rt.settings.calendar_last_synced_at = Some(synced_at.clone());
        rt.settings.clone()
    };
    state.save_state_json("control_plane_settings.json", &snapshot)?;

    Ok(ok_json(CalendarSyncPayload {
        synced_count: 0,
        total_events,
        permission_status: "authorized".to_string(),
        redacted_notes_count: 0,
        synced_at,
    }))
}

// MARK: - Onboarding & Agent CLI Shim

fn build_onboarding_dto(state: &AppState) -> OnboardingStateDTO {
    let hw = build_hardware_payload(state);
    let cap = state.capture_supervisor.status();
    let (rec, edge_ready) = {
        let rt = state.runtime.lock();
        (
            rt.onboarding.clone(),
            rt.edge_healthy || rt.settings.edge_enabled,
        )
    };
    OnboardingStateDTO {
        completed: rec.completed,
        completed_at: rec.completed_at,
        skipped_cloud_setup: rec.skipped_cloud_setup,
        first_ask_completed: rec.first_ask_completed,
        shim_installed: rec.shim_installed,
        hardware_summary: format!(
            "{} ({:.0} GB RAM — {})",
            hw.chip_brand, hw.total_ram_gb, hw.tier_label
        ),
        accessibility_granted: true,
        edge_ready,
        capture_running: !cap.paused && (cap.running || state.config.enable_capture),
    }
}

async fn get_onboarding_state(
    _auth: OwnerAuth,
    State(state): State<AppState>,
) -> Json<ApiEnvelope<OnboardingStateDTO>> {
    ok_json(build_onboarding_dto(&state))
}

async fn complete_onboarding(
    _auth: OwnerAuth,
    State(state): State<AppState>,
    body: Option<Json<OnboardingCompleteRequest>>,
) -> Result<Json<ApiEnvelope<OnboardingStateDTO>>, ApiError> {
    let req = body.map(|Json(b)| b).unwrap_or(OnboardingCompleteRequest {
        skipped_cloud_setup: true,
        first_ask_completed: false,
    });
    let updated = {
        let mut rt = state.runtime.lock();
        rt.onboarding.completed = true;
        rt.onboarding.completed_at = Some(Utc::now().to_rfc3339());
        rt.onboarding.skipped_cloud_setup = req.skipped_cloud_setup;
        rt.onboarding.first_ask_completed = req.first_ask_completed;
        rt.onboarding.clone()
    };
    state.save_state_json("onboarding_state.json", &updated)?;
    Ok(ok_json(build_onboarding_dto(&state)))
}

async fn reset_onboarding(
    _auth: OwnerAuth,
    State(state): State<AppState>,
) -> Result<Json<ApiEnvelope<OnboardingStateDTO>>, ApiError> {
    let reset = OnboardingRecord::default();
    state.runtime.lock().onboarding = reset.clone();
    state.save_state_json("onboarding_state.json", &reset)?;
    Ok(ok_json(build_onboarding_dto(&state)))
}

async fn install_agent_cli_shim(
    _auth: OwnerAuth,
    State(state): State<AppState>,
) -> Result<Json<ApiEnvelope<AgentCliShimResultDTO>>, ApiError> {
    let bin_dir = state.config.data_dir.join("bin");
    ensure_private_dir(&bin_dir)?;
    let shim_path = bin_dir.join("lavania-agent");
    let script = "#!/bin/sh\nexec lavania-rs \"$@\"\n";
    atomic_write_private(&shim_path, script.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&shim_path, fs::Permissions::from_mode(0o700))
            .map_err(|e| ApiError::internal(e.to_string()))?;
    }

    let onboarding = {
        let mut rt = state.runtime.lock();
        rt.onboarding.shim_installed = true;
        rt.onboarding.clone()
    };
    state.save_state_json("onboarding_state.json", &onboarding)?;

    let shim_str = shim_path.display().to_string();
    Ok(ok_json(AgentCliShimResultDTO {
        installed: true,
        shim_path: shim_str.clone(),
        claude_md_snippet: format!(
            "## Lavania Local Context\nRun `{shim_str} search \"<query>\"` or call the `lavania` MCP server."
        ),
        cursor_rules_snippet: format!(
            "Use `{shim_str}` or the scoped `lavania` MCP tools to inspect local work context."
        ),
        raycast_script: format!(
            "#!/bin/bash\n# @raycast.title Ask Lavania\n{shim_str} search \"$1\"\n"
        ),
    }))
}

// MARK: - Opt-In Local Audio Connector (backed by `lavania_capture::LocalAudioManager`)

fn audio_status_to_dto(st: AudioStatus) -> LocalAudioStatusDTO {
    LocalAudioStatusDTO {
        enabled: st.enabled,
        active_engine: st.active_engine,
        available_engines: st.available_engines,
        recommended_model: st.recommended_model,
        vad_enabled: st.vad_enabled,
        transcript_count: st.transcript_count,
        total_duration_seconds: st.total_duration_seconds,
    }
}

fn audio_record_to_dto(rec: AudioTranscriptRecord) -> AudioTranscriptDTO {
    AudioTranscriptDTO {
        id: rec.id,
        session_id: rec.session_id,
        started_at: rec.started_at,
        ended_at: rec.ended_at,
        source_kind: rec.source_kind,
        title: rec.title,
        speaker: rec.speaker,
        language: rec.language,
        transcript_text: rec.transcript_text,
        engine: rec.engine,
        confidence: rec.confidence,
        duration_seconds: rec.duration_seconds,
        created_at: rec.created_at,
    }
}

async fn get_audio_status(
    _auth: OwnerAuth,
    State(state): State<AppState>,
) -> Json<ApiEnvelope<LocalAudioStatusDTO>> {
    ok_json(audio_status_to_dto(state.audio_manager.status()))
}

async fn toggle_audio(
    _auth: OwnerAuth,
    State(state): State<AppState>,
    Json(body): Json<AudioToggleRequest>,
) -> Result<Json<ApiEnvelope<LocalAudioStatusDTO>>, ApiError> {
    let status = state
        .audio_manager
        .toggle(body.enabled, body.engine.as_deref());
    let pref = AudioPreferenceRecord {
        enabled: status.enabled,
        engine: Some(status.active_engine.clone()),
    };
    state.save_state_json("audio_state.json", &pref)?;
    Ok(ok_json(audio_status_to_dto(status)))
}

async fn import_audio(
    _auth: OwnerAuth,
    State(state): State<AppState>,
    Json(body): Json<AudioImportRequest>,
) -> Result<Json<ApiEnvelope<AudioImportResultDTO>>, ApiError> {
    let source_kind = body
        .source_kind
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "file_import".to_string());
    let title = body
        .title
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "Imported Audio Session".to_string());
    let file_path = body
        .file_path
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);

    let mock_segments = if file_path.is_none() {
        let now = Utc::now();
        let ended = now + chrono::Duration::seconds(12);
        Some(vec![AudioSegment {
            started_at: now.to_rfc3339(),
            ended_at: ended.to_rfc3339(),
            speaker: "Speaker 1".to_string(),
            text: format!("Local audio session '{title}' recorded on device."),
            language: "en".to_string(),
            confidence: 0.96,
            duration_seconds: 12.0,
        }])
    } else {
        None
    };

    let result = state
        .audio_manager
        .import_audio(CaptureAudioImportRequest {
            file_path,
            title: Some(title),
            source_kind: Some(source_kind),
            language: Some("en".to_string()),
            engine: None,
            mock_segments,
        })
        .await?;

    Ok(ok_json(AudioImportResultDTO {
        session_id: result.session_id,
        engine: result.engine,
        inserted_count: result.inserted_count,
        duration_seconds: result.duration_seconds,
        transcripts: result
            .transcripts
            .into_iter()
            .map(audio_record_to_dto)
            .collect(),
    }))
}

async fn list_audio_transcripts(
    _auth: OwnerAuth,
    State(state): State<AppState>,
    Query(query): Query<AudioTranscriptsQuery>,
) -> Result<Json<ApiEnvelope<AudioTranscriptsPayload>>, ApiError> {
    let limit = query.limit.unwrap_or(30).clamp(1, 500);
    let rows = state.audio_manager.list_transcripts(limit)?;
    let transcripts = rows.into_iter().map(audio_record_to_dto).collect();
    Ok(ok_json(AudioTranscriptsPayload { transcripts }))
}

async fn delete_audio_transcript(
    _auth: OwnerAuth,
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<ApiEnvelope<AudioTranscriptDeletePayload>>, ApiError> {
    let trimmed = id.trim();
    if trimmed.is_empty() {
        return Err(ApiError::bad_request("transcript id must not be empty"));
    }

    let deleted = state.audio_manager.delete_transcript(trimmed).await?;
    if !deleted {
        return Err(ApiError::not_found(format!(
            "Audio transcript '{trimmed}' not found"
        )));
    }

    Ok(ok_json(AudioTranscriptDeletePayload {
        deleted: true,
        id: trimmed.to_string(),
    }))
}
