//! Lavania Rust Core — 3-Stage Memory Pipeline, Verifiable Ask, Daily Brief, Auto-List & Playbooks.

pub mod ask;
pub mod brief;
pub mod compactor;
pub mod playbooks;
pub mod projector;

pub use ask::{AskCitation, AskEngine, AskRequest, AskResponse, CrossDomainLink};
pub use brief::{AutoListItem, AutoListPayload, BriefAndAutoListEngine, DailyBrief};
pub use compactor::{CompactionConfig, CompactionMode, CompactionReport, MemoryCompactor};
pub use playbooks::{PlaybookRecord, PlaybookRunResult, PlaybookRunner, PortablePlaybookDocument};
pub use projector::{BuildStatus, ConstellationGraph, MemoryProjector, ProjectionSummary};

use thiserror::Error;

/// Unified error type for `lavania-memory` operations.
#[derive(Debug, Error)]
pub enum MemoryError {
    #[error("storage error: {0}")]
    Store(#[from] lavania_store::StoreError),
    #[error("privacy error: {0}")]
    Privacy(#[from] lavania_privacy::PrivacyError),
    #[error("edge inference error: {0}")]
    Edge(#[from] lavania_edge::EdgeError),
    #[error("database error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("not found: {0}")]
    NotFound(String),
}
