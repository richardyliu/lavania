//! Lavania Rust Core — Event-Driven Capture Supervisor, macOS Swift Helper Bridge,
//! Cross-Platform Capture Traits, and Opt-In Local Audio Connector (`lavania-capture`).

pub mod audio;
pub mod macos;
pub mod supervisor;
pub mod traits;

use serde::{Deserialize, Serialize};
use thiserror::Error;

// Re-exports for ergonomic consumption by `lavania-server`, `lavania-cli`, and tests.
pub use audio::{
    is_audio_mock_enabled, AudioImportRequest, AudioImportResult, LocalAudioManager,
    MockAudioBackend, NAMESPACE_AUDIO,
};
pub use macos::{
    discover_helper, discover_helper_with_hints, is_internal_watcher_line,
    parse_ax_watcher_jsonl_line, parse_calendar_helper_jsonl, parse_vision_ocr_output,
    MacOsAxCaptureSource, MacOsCalendarBackend, MacOsVisionOcrBackend, AX_WATCHER_HELPER,
    CALENDAR_HELPER, VISION_OCR_HELPER,
};
pub use supervisor::{CaptureSupervisor, IngestOutcome};
pub use traits::{
    AudioBackend, AudioSegment, CalendarBackend, CalendarEvent, CaptureSource, OcrBackend,
};

#[cfg(not(target_os = "macos"))]
pub use traits::{
    UnsupportedAudioBackend, UnsupportedCalendarBackend, UnsupportedCaptureSource,
    UnsupportedOcrBackend,
};

/// Errors returned by the capture and local audio subsystem.
#[derive(Debug, Error)]
pub enum CaptureError {
    /// I/O or subprocess error.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// Store error.
    #[error("store error: {0}")]
    Store(#[from] lavania_store::StoreError),
    /// Privacy error.
    #[error("privacy error: {0}")]
    Privacy(#[from] lavania_privacy::PrivacyError),
    /// Feature unavailable on this platform or configuration.
    #[error("unavailable: {0}")]
    Unavailable(String),
    /// Invalid input.
    #[error("invalid input: {0}")]
    InvalidInput(String),
}

/// Raw capture event emitted by a platform helper or mock source.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawCaptureEvent {
    pub source_type: String,
    pub app_name: String,
    pub bundle_id: String,
    pub window_title: String,
    pub url_domain: String,
    pub is_private_window: bool,
    pub raw_text: String,
    pub timestamp: Option<String>,
}

/// Live status snapshot of [`CaptureSupervisor`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CaptureStatus {
    pub running: bool,
    pub paused: bool,
    pub ocr_enabled: bool,
    pub ingested_count: u64,
    pub skipped_count: u64,
}

/// Local opt-in audio subsystem status.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AudioStatus {
    pub enabled: bool,
    pub active_engine: String,
    pub available_engines: Vec<String>,
    pub recommended_model: String,
    pub vad_enabled: bool,
    pub transcript_count: usize,
    pub total_duration_seconds: f64,
}
