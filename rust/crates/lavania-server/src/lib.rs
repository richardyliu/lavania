//! Lavania Rust Core — Unified Axum 0.8 Desktop Control Plane, Constellation Viewer & Scoped MCP Server.

pub mod auth;
pub mod mcp;
pub mod routes;
pub mod state;

use std::time::Duration;

use axum::routing::get;
use axum::{Json, Router};
use lavania_memory::compactor::CompactionReport;
use lavania_memory::projector::{BuildStatus, MemoryProjector, ProjectionSummary};
use serde_json::json;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;
use tracing::{debug, info, warn};

pub use auth::{
    default_body_limit, ok_json, request_body_limit_layer, ApiEnvelope, ApiError, ApiErrorEnvelope,
    OwnerAuth, VISITOR_CONTROL_PLANE_FORBIDDEN_MSG,
};
pub use state::{
    atomic_write_private, ensure_private_dir, is_loopback_host, load_or_create_owner_token,
    resolve_assets_dir_from, AppState, ModelCountsSnapshot, ServerConfig, ServerError,
    BROWSER_SESSION_TTL_SECS, DEFAULT_COMPACT_INTERVAL_SECS, LOCAL_API_TOKEN_ENV_KEY,
    MAX_BODY_BYTES,
};

/// Build the unified Axum 0.8 router with owner-only control-plane routes, Constellation viewer,
/// and the mandatory `10 MiB` body size limit.
pub fn build_router(state: AppState) -> Router {
    routes::all_routes()
        .merge(mcp::mcp_state_router())
        .layer(default_body_limit())
        .layer(request_body_limit_layer())
        .with_state(state)
}

/// Outcome of a live Stage 2 compaction + Stage 3 projection build cycle.
#[derive(Debug, Clone)]
pub struct ModelBuildOutcome {
    pub compaction: CompactionReport,
    pub projection: ProjectionSummary,
}

struct BuildRunningGuard<'a>(&'a AppState);

impl Drop for BuildRunningGuard<'_> {
    fn drop(&mut self) {
        let mut rt = self.0.runtime.lock();
        if rt.model_build_running {
            rt.model_build_running = false;
            if rt.build_status == BuildStatus::Building {
                rt.build_status = BuildStatus::Degraded;
            }
        }
    }
}

/// Execute Stage 2 (`MemoryCompactor::run_once`) followed by Stage 3
/// (`MemoryProjector::project_all`), updating `HUMAN.md`, `memory/<domain>.md`,
/// local SQLite FTS5 `lavania_memories`, live geometry counts, and `control_plane_settings.json`.
///
/// Returns `Ok(None)` if another build is already in progress.
pub async fn run_model_build(state: &AppState) -> Result<Option<ModelBuildOutcome>, ServerError> {
    let acquired = {
        let mut rt = state.runtime.lock();
        if rt.model_build_running {
            false
        } else {
            rt.model_build_running = true;
            rt.build_status = BuildStatus::Building;
            true
        }
    };
    if !acquired {
        return Ok(None);
    }

    let _guard = BuildRunningGuard(state);

    let compaction = state.compactor.run_once().await?;
    let projection = {
        let rt = state.runtime.lock();
        MemoryProjector::project_all(&state.data_dir, &state.sqlite, &rt.vault)?
    };

    let settings_snapshot = {
        let mut rt = state.runtime.lock();
        rt.compaction_cycles = rt.compaction_cycles.saturating_add(1);
        rt.build_status = projection.build_status;
        rt.last_model_counts = Some(ModelCountsSnapshot {
            points: projection.points,
            lines: projection.lines,
            faces: projection.faces,
            volumes: projection.volumes,
            root: projection.root_count,
        });
        rt.settings.model_last_build_at = Some(projection.last_build_at.clone());
        rt.model_build_running = false;
        rt.settings.clone()
    };
    state.save_state_json("control_plane_settings.json", &settings_snapshot)?;

    Ok(Some(ModelBuildOutcome {
        compaction,
        projection,
    }))
}

/// Run a single periodic background memory compaction & projection cycle when capture is active
/// and no build is already in progress.
///
/// Returns `Ok(true)` if the cycle executed, or `Ok(false)` if skipped (capture paused or build
/// already in progress).
pub async fn run_compaction_cycle(state: &AppState) -> Result<bool, ServerError> {
    if state.capture_supervisor.status().paused || state.data_dir.join(".paused").is_file() {
        debug!("skipping periodic memory compaction while capture is paused");
        return Ok(false);
    }

    match run_model_build(state).await? {
        Some(outcome) => {
            debug!(
                events_processed = outcome.compaction.events_processed,
                memories_inserted = outcome.compaction.memories_inserted,
                points = outcome.projection.points,
                faces = outcome.projection.faces,
                "completed periodic memory compaction and projection"
            );
            Ok(true)
        }
        None => {
            debug!("skipping periodic memory compaction because a model build is already running");
            Ok(false)
        }
    }
}

/// Spawn the periodic background compaction task if `state.config.compact_interval_secs > 0`.
///
/// Returns `None` when periodic compaction is disabled (`compact_interval_secs == 0`).
pub fn spawn_background_compaction(state: AppState) -> Option<JoinHandle<()>> {
    let interval_secs = state.config.compact_interval_secs;
    if interval_secs == 0 {
        return None;
    }

    Some(tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
        ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
        // Consume the immediate first tick so startup stays instant.
        ticker.tick().await;

        loop {
            ticker.tick().await;
            if let Err(err) = run_compaction_cycle(&state).await {
                warn!(error = %err, "periodic background memory compaction failed");
            }
        }
    }))
}

/// Bind and serve the Lavania HTTP control plane.
///
/// Enforces loopback-only binding (`127.0.0.1`, `::1`, `localhost`) unless
/// `config.allow_non_loopback == true`.
pub async fn serve(config: ServerConfig) -> Result<(), ServerError> {
    if !config.allow_non_loopback && !is_loopback_host(&config.host) {
        return Err(ServerError::NonLoopbackBindRejected(config.host));
    }

    let bind_addr = format!("{}:{}", config.host, config.port);
    let state = AppState::from_config(config)?;
    let compaction_handle = spawn_background_compaction(state.clone());

    let listener = TcpListener::bind(&bind_addr).await?;
    let local_addr = listener.local_addr()?;
    info!(
        %local_addr,
        compact_interval_secs = state.config.compact_interval_secs,
        "lavania-server listening"
    );

    let serve_result = axum::serve(listener, build_router(state)).await;
    if let Some(handle) = compaction_handle {
        handle.abort();
    }
    serve_result?;
    Ok(())
}

/// Minimal health-only router retained for compatibility with early integration stubs.
pub fn build_stub_router() -> Router {
    Router::new().route("/health", get(|| async { Json(json!({ "status": "ok" })) }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[tokio::test]
    async fn background_compaction_respects_disable_and_pause_state() {
        let tmp = TempDir::new().expect("tempdir");

        // 1. `compact_interval_secs == 0` disables spawning.
        let disabled_cfg = ServerConfig {
            data_dir: tmp.path().join("disabled"),
            compact_interval_secs: 0,
            ..ServerConfig::default()
        };
        let disabled_state =
            AppState::with_owner_token(disabled_cfg, "lv_own_test_compaction_disabled")
                .expect("state");
        assert!(spawn_background_compaction(disabled_state).is_none());

        // 2. Active interval skips while paused and executes once resumed.
        let active_cfg = ServerConfig {
            data_dir: tmp.path().join("active"),
            compact_interval_secs: 1,
            ..ServerConfig::default()
        };
        let state =
            AppState::with_owner_token(active_cfg, "lv_own_test_compaction_active").expect("state");
        state.capture_supervisor.pause();

        assert!(
            !run_compaction_cycle(&state).await.expect("paused cycle"),
            "compaction must skip while capture is paused"
        );
        assert_eq!(state.runtime.lock().compaction_cycles, 0);

        let handle =
            spawn_background_compaction(state.clone()).expect("background compaction spawned");
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert_eq!(
            state.runtime.lock().compaction_cycles,
            0,
            "background ticks must skip while capture is paused"
        );

        state.capture_supervisor.resume();
        tokio::time::sleep(Duration::from_millis(1300)).await;
        let cycles = state.runtime.lock().compaction_cycles;
        handle.abort();
        assert!(
            cycles >= 1,
            "background compaction must run once capture is resumed (cycles={cycles})"
        );
    }
}
