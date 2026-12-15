//! Axum 0.8 route modules for the Lavania Desktop Control Plane & Constellation viewer.

pub mod constellation;
pub mod privacy_edge;
pub mod product;
pub mod sovereignty;
pub mod system;

use axum::Router;

use crate::state::AppState;

/// Combine all Lavania control-plane and Constellation route groups into one [`Router`].
pub fn all_routes() -> Router<AppState> {
    Router::new()
        .merge(system::router())
        .merge(privacy_edge::router())
        .merge(sovereignty::router())
        .merge(product::router())
        .merge(constellation::router())
}
