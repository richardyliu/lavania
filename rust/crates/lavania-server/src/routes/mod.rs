//! Lavania Guard HTTP router composition.

pub mod control;
pub mod mcp_proxy;
pub mod proxy;

use axum::Router;

use crate::state::GuardState;

/// Assemble all Guard routes (transparent LLM proxy, MCP gateway, admin control plane).
pub fn build_routes() -> Router<GuardState> {
    Router::new()
        .merge(control::router())
        .merge(proxy::router())
        .merge(mcp_proxy::router())
}
