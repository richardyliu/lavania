//! Cross-platform capture, OCR, calendar, and local audio backend traits.
//!
//! Platform-native implementations live in [`crate::macos`] on macOS and degrade
//! cleanly to explicit [`CaptureError::Unavailable`] stubs on non-macOS targets
//! so the crate compiles and tests cleanly across platforms.

use std::path::Path;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::{CaptureError, RawCaptureEvent};

/// Normalized calendar event returned by a [`CalendarBackend`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalendarEvent {
    pub id: String,
    pub calendar_name: String,
    pub title: String,
    pub start_at: String,
    pub end_at: String,
    pub is_all_day: bool,
    pub location: Option<String>,
    pub notes: Option<String>,
    pub attendees_count: usize,
}

/// Single timestamped, speaker-attributed speech segment from a local [`AudioBackend`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AudioSegment {
    pub started_at: String,
    pub ended_at: String,
    pub speaker: String,
    pub text: String,
    pub language: String,
    pub confidence: f64,
    pub duration_seconds: f64,
}

/// Event-driven platform capture source (e.g., macOS Accessibility watcher or test mock).
#[async_trait]
pub trait CaptureSource: Send + Sync {
    /// Human-readable backend identifier.
    fn name(&self) -> &str;

    /// Begin streaming raw capture events into `tx` until stopped or the stream closes.
    async fn start(&self, tx: mpsc::Sender<RawCaptureEvent>) -> Result<(), CaptureError>;

    /// Request graceful termination of the underlying capture stream.
    async fn stop(&self) -> Result<(), CaptureError>;
}

/// Local on-device OCR backend (e.g., Apple Vision helper).
#[async_trait]
pub trait OcrBackend: Send + Sync {
    /// Human-readable backend identifier.
    fn name(&self) -> &str;

    /// Return `true` when the local OCR engine is ready for offline use.
    fn is_available(&self) -> bool;

    /// Extract visible text from an image file on disk.
    async fn extract_text(&self, image_path: &Path) -> Result<String, CaptureError>;
}

/// Strictly read-only local calendar sync backend (e.g., Apple EventKit helper).
#[async_trait]
pub trait CalendarBackend: Send + Sync {
    /// Return `true` when the local calendar helper is available on this host.
    fn is_available(&self) -> bool;

    /// Read upcoming calendar events within the next `days_ahead` days.
    async fn sync_upcoming(&self, days_ahead: u32) -> Result<Vec<CalendarEvent>, CaptureError>;
}

/// Pluggable local-only audio transcription backend (opt-in, zero cloud egress).
#[async_trait]
pub trait AudioBackend: Send + Sync {
    /// Human-readable engine identifier (e.g., `"apple_speech"`, `"sherpa_onnx"`, `"mock"`).
    fn name(&self) -> &str;

    /// Return `true` when this local backend can transcribe offline right now.
    fn is_available(&self) -> bool;

    /// Transcribe a local audio file completely offline into speaker-attributed segments.
    async fn transcribe_file(&self, path: &Path) -> Result<Vec<AudioSegment>, CaptureError>;
}

/// Non-macOS fallback capture source that cleanly reports platform unavailability.
#[cfg(not(target_os = "macos"))]
#[derive(Debug, Default, Clone)]
pub struct UnsupportedCaptureSource;

#[cfg(not(target_os = "macos"))]
#[async_trait]
impl CaptureSource for UnsupportedCaptureSource {
    fn name(&self) -> &str {
        "unsupported_capture_source"
    }

    async fn start(&self, _tx: mpsc::Sender<RawCaptureEvent>) -> Result<(), CaptureError> {
        Err(CaptureError::Unavailable(
            "native desktop capture source is only supported on macOS".to_string(),
        ))
    }

    async fn stop(&self) -> Result<(), CaptureError> {
        Ok(())
    }
}

/// Non-macOS fallback OCR backend that cleanly reports platform unavailability.
#[cfg(not(target_os = "macos"))]
#[derive(Debug, Default, Clone)]
pub struct UnsupportedOcrBackend;

#[cfg(not(target_os = "macos"))]
#[async_trait]
impl OcrBackend for UnsupportedOcrBackend {
    fn name(&self) -> &str {
        "unsupported_ocr_backend"
    }

    fn is_available(&self) -> bool {
        false
    }

    async fn extract_text(&self, _image_path: &Path) -> Result<String, CaptureError> {
        Err(CaptureError::Unavailable(
            "native Vision OCR backend is only supported on macOS".to_string(),
        ))
    }
}

/// Non-macOS fallback calendar backend that cleanly reports platform unavailability.
#[cfg(not(target_os = "macos"))]
#[derive(Debug, Default, Clone)]
pub struct UnsupportedCalendarBackend;

#[cfg(not(target_os = "macos"))]
#[async_trait]
impl CalendarBackend for UnsupportedCalendarBackend {
    fn is_available(&self) -> bool {
        false
    }

    async fn sync_upcoming(&self, _days_ahead: u32) -> Result<Vec<CalendarEvent>, CaptureError> {
        Err(CaptureError::Unavailable(
            "native EventKit calendar backend is only supported on macOS".to_string(),
        ))
    }
}

/// Non-macOS fallback audio backend that cleanly reports platform unavailability.
#[cfg(not(target_os = "macos"))]
#[derive(Debug, Default, Clone)]
pub struct UnsupportedAudioBackend;

#[cfg(not(target_os = "macos"))]
#[async_trait]
impl AudioBackend for UnsupportedAudioBackend {
    fn name(&self) -> &str {
        "unsupported_audio_backend"
    }

    fn is_available(&self) -> bool {
        false
    }

    async fn transcribe_file(&self, _path: &Path) -> Result<Vec<AudioSegment>, CaptureError> {
        Err(CaptureError::Unavailable(
            "native platform audio backend is unavailable on this OS".to_string(),
        ))
    }
}
