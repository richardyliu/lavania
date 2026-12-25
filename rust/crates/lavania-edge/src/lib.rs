//! Lavania Guard Edge & Egress Layer — Hardware Discriminator, Local Liquid AI LFM
//! Sidecar Bridge, Multi-Task Security Sentinel, and Compile-Time Zero-Leak Cloud Egress.

pub mod cloud;
pub mod hardware;
pub mod sentinel;
pub mod sidecar;

use thiserror::Error;

pub use cloud::{send_to_cloud, CloudClient, CloudResponse};
pub use hardware::{classify_hardware, detect_hardware, HardwareProfile, HardwareTier};
pub use sentinel::{GuardSentinel, SecurityVerdict, SentinelScanResult};
pub use sidecar::{
    validate_loopback_url, EdgeInferenceBackend, LocalEdgeHttpBackend, LocalLfmPiiExtractor,
    MockEdgeBackend,
};

/// Errors returned by the Lavania edge/cloud inference subsystem.
#[derive(Debug, Error)]
pub enum EdgeError {
    /// Non-loopback URL rejected for local edge sidecar inference.
    #[error("non-loopback edge URL rejected: {0}")]
    NonLoopbackUrl(String),
    /// HTTP transport or remote status failure.
    #[error("http error: {0}")]
    Http(String),
    /// Invalid response payload.
    #[error("invalid response: {0}")]
    InvalidResponse(String),
    /// Privacy boundary violation.
    #[error("privacy error: {0}")]
    Privacy(#[from] lavania_privacy::PrivacyError),
}
