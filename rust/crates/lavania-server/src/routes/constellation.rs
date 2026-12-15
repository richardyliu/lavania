//! Constellation 3D Personal Model viewer routes:
//! - `POST /auth/browser-bootstrap` (Owner-only session token issuance)
//! - `GET /model/{session}/` (Offline HTML shell with `<base href="/model/{session}/">`)
//! - `GET /model/{session}/assets/{*path}` (Strict allowlist + traversal/symlink guard)
//! - `GET /model/{session}/graph` (Live L0-redacted 5-layer graph JSON)
//! - `POST /desktop/model/build` (Owner-only model build trigger)

use std::fs;
use std::path::Component;

use axum::extract::{Path as AxumPath, Query, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, REFERRER_POLICY, X_CONTENT_TYPE_OPTIONS};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use lavania_memory::projector::MemoryProjector;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::auth::{ok_json, ApiEnvelope, ApiError, OwnerAuth};
use crate::run_model_build;
use crate::state::{is_valid_session_syntax, AppState, BROWSER_SESSION_TTL_SECS};

/// Strict allowlist of offline Constellation viewer assets under `resources/model_assets/`.
pub const ALLOWED_MODEL_ASSETS: &[&str] = &[
    "evidence.mjs",
    "explore.mjs",
    "onboarding.css",
    "onboarding.js",
    "palette.mjs",
    "three.module.js",
    "layout.mjs",
    "share.mjs",
    "viewer.css",
    "viewer.js",
    "jsm/controls/OrbitControls.js",
    "jsm/renderers/CSS2DRenderer.js",
];

const MODEL_VIEWER_HTML_TEMPLATE: &str = r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Lavania Personal Model</title>
  <base href="__LAVANIA_MODEL_BASE__">
  <link rel="icon" href="data:,">
  <link rel="stylesheet" href="assets/viewer.css">
  <script type="importmap">
  {"imports": {
    "three": "./assets/three.module.js",
    "three/addons/": "./assets/jsm/"
  }}
  </script>
</head>
<body>
  <main id="viewer" aria-label="Lavania personal model explorer">
    <div id="line-explorer" class="line-explorer" hidden>
      <label for="line-select">Open a model line</label>
      <select id="line-select">
        <option value="">Choose a relationship...</option>
      </select>
    </div>
    <div id="canvas"></div>
    <header class="topbar">
      <div class="brand-tools">
        <div class="brand">
          <span class="brand-mark" aria-hidden="true"><i></i><i></i><i></i></span>
          <span class="brand-lockup">
            <strong>Lavania</strong>
            <span>Personal Model</span>
          </span>
        </div>
        <button id="open-search" class="search-trigger" type="button" aria-haspopup="dialog" aria-controls="model-search-panel" title="Find in your model">
          <span aria-hidden="true">&#8981;</span><b>Find in your model</b><kbd>Cmd+K</kbd>
        </button>
      </div>
      <div class="layers" role="group" aria-label="Visible model layers">
        <button type="button" data-layer="points" aria-pressed="true" title="Toggle Points"><i></i><span>Points</span><small id="layer-count-points" aria-hidden="true">0</small></button>
        <button type="button" data-layer="lines" aria-pressed="true" title="Toggle Lines"><i></i><span>Lines</span><small id="layer-count-lines" aria-hidden="true">0</small></button>
        <button type="button" data-layer="faces" aria-pressed="true" title="Toggle Faces"><i></i><span>Faces</span><small id="layer-count-faces" aria-hidden="true">0</small></button>
        <button type="button" data-layer="volumes" aria-pressed="true" title="Toggle Volumes"><i></i><span>Volumes</span><small id="layer-count-volumes" aria-hidden="true">0</small></button>
        <button type="button" data-layer="root" aria-pressed="true" title="Toggle Root"><i></i><span>Root</span><small id="layer-count-root" aria-hidden="true">0</small></button>
      </div>
      <div class="view-actions">
        <span class="privacy-badge"><i aria-hidden="true"></i>Local only</span>
        <button id="human-card" class="share-button" type="button" aria-label="Export your HUMAN.md Card" disabled>
          <span aria-hidden="true">H</span><b>Card</b>
        </button>
        <button id="share-x" class="share-button" type="button" aria-label="Share your constellation" disabled>
          <span aria-hidden="true">X</span><b>Share</b>
        </button>
        <div class="zoom-controls" role="group" aria-label="Zoom controls">
          <button id="zoom-out" class="icon-button" type="button" aria-label="Zoom out">-</button>
          <button id="zoom-reset" class="zoom-value" type="button" aria-label="Reset zoom to 100 percent">100%</button>
          <button id="zoom-in" class="icon-button" type="button" aria-label="Zoom in">+</button>
        </div>
        <button id="rotate" class="icon-button action-button" type="button" aria-label="Toggle rotation" aria-pressed="false"><b>Orbit</b></button>
        <button id="reset" class="icon-button action-button" type="button" aria-label="Reset camera"><b>Frame</b></button>
      </div>
    </header>
    <section class="story" aria-labelledby="story-title">
      <p class="story-kicker"><span aria-hidden="true"></span>Live personal model</p>
      <h1 id="story-title">The shape<br><em>of you.</em></h1>
      <p id="model-identity" class="model-identity">A living map of what you notice, repeat, and become.</p>
      <p class="model-flow"><span>Observe</span><i></i><span>Connect</span><i></i><span>Understand</span></p>
    </section>
    <section id="status" class="status" aria-label="Model composition" aria-live="polite">
      <span class="status-loading">Loading your model...</span>
    </section>
    <section id="model-search-panel" class="search-panel" role="dialog" aria-modal="true" aria-labelledby="search-title" hidden>
      <div class="search-dialog">
        <header>
          <div>
            <p class="search-kicker">Local model explorer</p>
            <h2 id="search-title">Find a thought, pattern, or relation</h2>
          </div>
          <button id="close-search" class="icon-button" type="button" aria-label="Close model search">x</button>
        </header>
        <div class="search-field">
          <input id="model-search" type="search" role="combobox" autocomplete="off" spellcheck="false" placeholder="Search the local snapshot..." aria-autocomplete="list" aria-expanded="false" aria-controls="search-results">
          <kbd>ESC</kbd>
        </div>
        <p id="search-summary" class="search-summary" aria-live="polite">Showing the clearest parts of your model.</p>
        <div id="search-results" class="search-results" role="listbox" aria-label="Model search results"></div>
        <p id="search-empty" class="search-empty" hidden>No matching model object. Try a shorter phrase.</p>
      </div>
    </section>
    <aside id="detail" class="detail" aria-labelledby="detail-title" hidden>
      <button id="close-detail" class="icon-button close" type="button" aria-label="Close">x</button>
      <p class="detail-eyebrow"><span id="detail-kind" class="detail-kind"></span><span id="detail-provenance">Evidence-backed</span></p>
      <div class="focus-note" role="note">
        <span><b>Focused neighborhood</b><small>Navigation view</small></span>
        <button id="clear-focus" type="button">Show all</button>
      </div>
      <h1 id="detail-title" class="detail-claim"></h1>
      <textarea id="detail-claim-input" class="detail-claim detail-claim-input" rows="1" maxlength="4000" hidden></textarea>
      <p id="detail-hint" class="detail-hint" hidden></p>
      <p id="detail-status" class="detail-status" role="status"></p>
      <div id="detail-meta" class="detail-meta"></div>
      <div id="detail-summary" class="detail-summary"></div>
      <details id="detail-evidence-fold" class="detail-fold">
        <summary><span>Evidence</span><b id="detail-evidence-count" class="detail-fold-count"></b></summary>
        <nav id="evidence-breadcrumbs" class="evidence-breadcrumbs" aria-label="Evidence drill-down"></nav>
        <div id="detail-receipts" class="detail-receipts"></div>
      </details>
      <details id="detail-history-fold" class="detail-fold">
        <summary><span>History</span><b id="detail-history-count" class="detail-fold-count"></b></summary>
        <div id="detail-history-list" class="detail-receipts"></div>
      </details>
      <div id="detail-actions" class="detail-actions" hidden>
        <button id="detail-reject" class="detail-reject" type="button">This is wrong about me</button>
      </div>
    </aside>
    <div id="empty" class="empty" hidden>
      <strong>No model yet</strong>
      <span>Keep the daemon running, then build the personal model.</span>
    </div>
    <div id="error" class="error" role="alert" hidden></div>
    <div id="edit-alert" class="error edit-alert" role="alert" hidden></div>
    <div id="share-notice" class="share-notice" role="status" aria-live="polite" hidden>
      <div><strong>HUMAN.md Card downloaded</strong><small>Detected secrets, PII, paths, and raw receipts were excluded.</small></div>
    </div>
    <footer class="timeline">
      <button id="play" class="icon-button" type="button" aria-label="Play model history" aria-pressed="false">&#9654;</button>
      <div class="timeline-copy"><strong>Model evolution</strong><label for="as-of">Travel through your history</label></div>
      <div class="timeline-track"><input id="as-of" type="range" min="0" max="100" step="1" value="100"></div>
      <output id="as-of-label" for="as-of">Now</output>
    </footer>
  </main>
  <script type="module" src="assets/viewer.js"></script>
</body>
</html>
"#;

/// Mount Constellation bootstrap, viewer HTML, static assets, live graph, and model build routes.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/auth/browser-bootstrap", post(browser_bootstrap))
        .route("/desktop/model/build", post(trigger_model_build))
        .route("/model/{session}", get(render_model_shell))
        .route("/model/{session}/", get(render_model_shell))
        .route("/model/{session}/assets/{*path}", get(serve_model_asset))
        .route("/model/{session}/graph", get(serve_model_graph))
        .route("/model/{session}/share-card", get(serve_share_card))
}

#[derive(Debug, Deserialize)]
struct BootstrapQuery {
    view: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct BrowserBootstrapPayload {
    pub bootstrap_url: String,
    pub expires_in_seconds: u64,
}

#[derive(Debug, Serialize)]
pub struct ModelBuildPayload {
    pub started: bool,
    pub message: String,
}

async fn browser_bootstrap(
    _auth: OwnerAuth,
    State(state): State<AppState>,
    Query(query): Query<BootstrapQuery>,
) -> Result<Response, ApiError> {
    if let Some(ref view) = query.view {
        if !matches!(view.as_str(), "model" | "onboarding") {
            return Err(ApiError::bad_request(format!(
                "Unsupported bootstrap view '{view}'"
            )));
        }
    }
    let session = state.issue_browser_session();
    let payload = ok_json(BrowserBootstrapPayload {
        bootstrap_url: format!("/model/{session}/"),
        expires_in_seconds: BROWSER_SESSION_TTL_SECS,
    });
    let mut response = payload.into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    Ok(response)
}

fn verify_session(state: &AppState, session: &str) -> Result<(), ApiError> {
    if !is_valid_session_syntax(session) || !state.is_valid_browser_session(session) {
        return Err(ApiError::unauthorized(
            "Invalid or expired Constellation browser session",
        ));
    }
    Ok(())
}

async fn render_model_shell(
    State(state): State<AppState>,
    AxumPath(session): AxumPath<String>,
) -> Result<Response, ApiError> {
    verify_session(&state, &session)?;
    let base_href = format!("/model/{session}/");
    let html = MODEL_VIEWER_HTML_TEMPLATE.replace("__LAVANIA_MODEL_BASE__", &base_href);

    let mut response = (StatusCode::OK, html).into_response();
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    response
        .headers_mut()
        .insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    Ok(response)
}

fn contains_traversal_attempt(raw_path: &str) -> bool {
    let lower = raw_path.to_ascii_lowercase();
    if raw_path.is_empty()
        || raw_path.contains('\0')
        || raw_path.contains('\\')
        || raw_path.starts_with('/')
        || raw_path.contains("..")
        || lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%00")
    {
        return true;
    }
    for comp in std::path::Path::new(raw_path).components() {
        match comp {
            Component::Normal(_) => {}
            _ => return true,
        }
    }
    false
}

async fn serve_model_asset(
    State(state): State<AppState>,
    AxumPath((session, asset_path)): AxumPath<(String, String)>,
) -> Result<Response, ApiError> {
    verify_session(&state, &session)?;

    if contains_traversal_attempt(&asset_path) {
        return Err(ApiError::forbidden("Path traversal rejected"));
    }

    if !ALLOWED_MODEL_ASSETS.contains(&asset_path.as_str()) {
        return Err(ApiError::not_found(format!(
            "Model asset '{asset_path}' is not in the allowlist"
        )));
    }

    let Some(assets_root) = state.resolve_assets_dir() else {
        return Err(ApiError::not_found(
            "Model assets directory is not configured or missing",
        ));
    };

    let canonical_root = fs::canonicalize(&assets_root)
        .map_err(|_| ApiError::not_found("Model assets directory unavailable"))?;
    let candidate = assets_root.join(&asset_path);

    // Block symlinks directly and verify canonicalized containment inside assets_root.
    let meta = fs::symlink_metadata(&candidate)
        .map_err(|_| ApiError::not_found(format!("Model asset '{asset_path}' not found")))?;
    if meta.file_type().is_symlink() {
        return Err(ApiError::forbidden("Symlink asset escape is not permitted"));
    }

    let canonical_candidate = fs::canonicalize(&candidate)
        .map_err(|_| ApiError::not_found(format!("Model asset '{asset_path}' not found")))?;
    if !canonical_candidate.starts_with(&canonical_root) {
        return Err(ApiError::forbidden(
            "Resolved asset path escapes model_assets root",
        ));
    }

    let bytes = fs::read(&canonical_candidate)
        .map_err(|_| ApiError::not_found(format!("Model asset '{asset_path}' unreadable")))?;

    let content_type = if asset_path.ends_with(".css") {
        "text/css; charset=utf-8"
    } else {
        "text/javascript; charset=utf-8"
    };

    let mut response = (StatusCode::OK, bytes).into_response();
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    response
        .headers_mut()
        .insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

async fn serve_model_graph(
    State(state): State<AppState>,
    AxumPath(session): AxumPath<String>,
) -> Result<Response, ApiError> {
    verify_session(&state, &session)?;
    let graph = {
        let rt = state.runtime.lock();
        MemoryProjector::project_constellation_graph(&state.sqlite, &rt.vault)?
    };
    let payload = graph.to_viewer_envelope();
    let mut response = Json(payload).into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

async fn serve_share_card(
    State(state): State<AppState>,
    AxumPath(session): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    verify_session(&state, &session)?;
    let graph = {
        let rt = state.runtime.lock();
        MemoryProjector::project_constellation_graph(&state.sqlite, &rt.vault)?
    };
    Ok(Json(graph.to_share_card_payload()))
}

async fn trigger_model_build(
    _auth: OwnerAuth,
    State(state): State<AppState>,
) -> Result<Json<ApiEnvelope<ModelBuildPayload>>, ApiError> {
    match run_model_build(&state).await? {
        None => Ok(ok_json(ModelBuildPayload {
            started: false,
            message: "A personal model build is already in progress.".to_string(),
        })),
        Some(outcome) => Ok(ok_json(ModelBuildPayload {
            started: true,
            message: format!(
                "Personal model rebuilt locally ({} points, {} lines, {} faces, {} volumes; {} event(s) compacted).",
                outcome.projection.points,
                outcome.projection.lines,
                outcome.projection.faces,
                outcome.projection.volumes,
                outcome.compaction.events_processed,
            ),
        })),
    }
}
