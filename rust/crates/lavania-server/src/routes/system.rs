//! System health, aggregated SwiftUI Desktop Overview, capture pause/resume, and OCR toggle.

use std::fs;

use axum::extract::State;
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use lavania_memory::projector::MemoryProjector;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::auth::{ok_json, ApiEnvelope, ApiError, OwnerAuth};
use crate::routes::privacy_edge::{
    build_edge_payload, build_hardware_payload, build_privacy_status_payload, EdgeStatusPayload,
    HardwareProfilePayload, PrivacyStatusPayload,
};
use crate::state::{atomic_write_private, AppState};

/// Mount `/health`, `/desktop/overview`, `/capture/pause`, `/capture/resume`, `/desktop/ocr/toggle`.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/health", get(health))
        .route("/desktop/overview", get(desktop_overview))
        .route("/capture/pause", post(pause_capture))
        .route("/capture/resume", post(resume_capture))
        .route("/desktop/ocr/toggle", post(toggle_ocr))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelCountsPayload {
    pub points: usize,
    pub lines: usize,
    pub faces: usize,
    pub volumes: usize,
    pub root: usize,
    pub last_build_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PermissionsPayload {
    pub accessibility: bool,
    pub screen_recording: bool,
    pub ocr_ready: bool,
    pub ocr_backend: String,
    pub ocr_state: String,
    pub ocr_enabled: bool,
    pub ocr_runtime_available: bool,
    pub ocr_models_available: bool,
    pub ocr_detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesktopOverview {
    pub daemon_running: bool,
    pub daemon_pid: Option<i64>,
    pub daemon_version: String,
    pub capture_state: String,
    pub capture_paused: bool,
    pub hardware: HardwareProfilePayload,
    pub edge: EdgeStatusPayload,
    pub privacy: PrivacyStatusPayload,
    pub model_counts: ModelCountsPayload,
    pub human_md_path: String,
    pub human_md_exists: bool,
    pub human_md_bytes: usize,
    pub permissions: PermissionsPayload,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureTogglePayload {
    pub capture_state: String,
    pub capture_paused: bool,
}

#[derive(Debug, Deserialize)]
struct OcrToggleRequest {
    enabled: bool,
}

async fn health() -> Json<Value> {
    Json(json!({
        "status": "ok",
        "daemon": "lavania-rs",
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

/// Build the SwiftUI-compatible [`PermissionsPayload`] reflecting local OCR and platform status.
pub fn build_permissions_payload(state: &AppState) -> PermissionsPayload {
    let capture_status = state.capture_supervisor.status();
    let ocr_enabled = capture_status.ocr_enabled || state.runtime.lock().settings.ocr_enabled;
    let is_macos = cfg!(target_os = "macos");
    let ocr_backend = if is_macos {
        "apple_vision"
    } else {
        "local_ocr"
    };
    PermissionsPayload {
        accessibility: true,
        screen_recording: true,
        ocr_ready: ocr_enabled,
        ocr_backend: ocr_backend.to_string(),
        ocr_state: if ocr_enabled {
            "ready".to_string()
        } else {
            "disabled".to_string()
        },
        ocr_enabled,
        ocr_runtime_available: is_macos,
        ocr_models_available: is_macos,
        ocr_detail: if ocr_enabled {
            "Local on-device OCR active".to_string()
        } else {
            "Disabled in capture settings".to_string()
        },
    }
}

/// Compute live 5-layer personal model counts from `MemoryProjector` (or latest cached projection).
pub fn compute_model_counts(state: &AppState) -> ModelCountsPayload {
    let (cached, last_build_at) = {
        let rt = state.runtime.lock();
        (
            rt.last_model_counts,
            rt.settings.model_last_build_at.clone(),
        )
    };

    if let Some(counts) = cached {
        return ModelCountsPayload {
            points: counts.points,
            lines: counts.lines,
            faces: counts.faces,
            volumes: counts.volumes,
            root: counts.root,
            last_build_at,
        };
    }

    let graph_opt = {
        let rt = state.runtime.lock();
        MemoryProjector::project_constellation_graph(&state.sqlite, &rt.vault).ok()
    };

    if let Some(graph) = graph_opt {
        return ModelCountsPayload {
            points: graph.stats.points,
            lines: graph.stats.lines,
            faces: graph.stats.faces,
            volumes: graph.stats.volumes,
            root: graph.stats.roots,
            last_build_at,
        };
    }

    ModelCountsPayload {
        points: 0,
        lines: 0,
        faces: 0,
        volumes: 0,
        root: 0,
        last_build_at,
    }
}

async fn desktop_overview(
    _auth: OwnerAuth,
    State(state): State<AppState>,
) -> Json<ApiEnvelope<DesktopOverview>> {
    let cap = state.capture_supervisor.status();
    let capture_paused = cap.paused;
    let capture_state = if capture_paused {
        "paused".to_string()
    } else if cap.running || state.config.enable_capture {
        "active".to_string()
    } else {
        "idle".to_string()
    };

    let human_md_path = state.data_dir.join("HUMAN.md");
    let (human_md_exists, human_md_bytes) = match fs::metadata(&human_md_path) {
        Ok(meta) if meta.is_file() => (true, meta.len() as usize),
        _ => (false, 0),
    };

    ok_json(DesktopOverview {
        daemon_running: true,
        daemon_pid: Some(i64::from(std::process::id())),
        daemon_version: env!("CARGO_PKG_VERSION").to_string(),
        capture_state,
        capture_paused,
        hardware: build_hardware_payload(&state),
        edge: build_edge_payload(&state),
        privacy: build_privacy_status_payload(&state),
        model_counts: compute_model_counts(&state),
        human_md_path: human_md_path.display().to_string(),
        human_md_exists,
        human_md_bytes,
        permissions: build_permissions_payload(&state),
    })
}

async fn pause_capture(
    _auth: OwnerAuth,
    State(state): State<AppState>,
) -> Result<Json<ApiEnvelope<CaptureTogglePayload>>, ApiError> {
    state.capture_supervisor.pause();
    let paused_flag = state.data_dir.join(".paused");
    let marker = format!("{}\n", Utc::now().to_rfc3339());
    atomic_write_private(&paused_flag, marker.as_bytes())?;
    Ok(ok_json(CaptureTogglePayload {
        capture_state: "paused".to_string(),
        capture_paused: true,
    }))
}

async fn resume_capture(
    _auth: OwnerAuth,
    State(state): State<AppState>,
) -> Json<ApiEnvelope<CaptureTogglePayload>> {
    state.capture_supervisor.resume();
    let paused_flag = state.data_dir.join(".paused");
    let _ = fs::remove_file(paused_flag);
    ok_json(CaptureTogglePayload {
        capture_state: "active".to_string(),
        capture_paused: false,
    })
}

async fn toggle_ocr(
    _auth: OwnerAuth,
    State(state): State<AppState>,
    Json(body): Json<OcrToggleRequest>,
) -> Result<Json<ApiEnvelope<PermissionsPayload>>, ApiError> {
    state.capture_supervisor.set_ocr_enabled(body.enabled);
    let snapshot = {
        let mut rt = state.runtime.lock();
        rt.settings.ocr_enabled = body.enabled;
        rt.settings.clone()
    };
    state.save_state_json("control_plane_settings.json", &snapshot)?;
    Ok(ok_json(build_permissions_payload(&state)))
}
