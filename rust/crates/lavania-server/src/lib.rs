//! Lavania Guard — Local/VPC MCP & Agent Egress Security Proxy Gateway (`lavania-server`).

pub mod auth;
pub mod routes;
pub mod state;

use std::net::{IpAddr, SocketAddr};

use axum::Router;
use tokio::net::TcpListener;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::trace::TraceLayer;

pub use state::{ApiEnvelope, GuardConfig, GuardState};

/// Maximum HTTP request body size (4 MiB).
pub const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Validate bind address, rejecting non-loopback hosts unless `allow_non_loopback` is `true`.
pub fn validate_bind_addr(
    host: &str,
    port: u16,
    allow_non_loopback: bool,
) -> Result<SocketAddr, String> {
    let ip: IpAddr = match host.trim() {
        "localhost" => "127.0.0.1".parse().expect("valid ipv4 loopback"),
        other => other
            .parse()
            .map_err(|e| format!("invalid bind IP '{other}': {e}"))?,
    };
    if !ip.is_loopback() && !allow_non_loopback {
        return Err(format!(
            "refusing non-loopback bind '{ip}' without explicit --allow-non-loopback flag"
        ));
    }
    Ok(SocketAddr::new(ip, port))
}

/// Build the complete Axum router for Lavania Guard.
pub fn build_router(state: GuardState) -> Router {
    routes::build_routes()
        .layer(RequestBodyLimitLayer::new(MAX_BODY_BYTES))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

/// Start the Lavania Guard HTTP/MCP security proxy server until Ctrl-C / SIGTERM.
pub async fn serve(config: GuardConfig) -> Result<(), String> {
    let addr = validate_bind_addr(&config.host, config.port, config.allow_non_loopback)?;
    let state = GuardState::init(config)?;
    let app = build_router(state);
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| format!("failed to bind {addr}: {e}"))?;
    tracing::info!(%addr, "lavania-guard listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .map_err(|e| format!("server error: {e}"))
}
