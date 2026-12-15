//! Opt-in local audio connector and transcription manager (`LocalAudioManager`).
//!
//! Strictly **OFF by default (`enabled = false`)**: zero microphone or system audio
//! capture runs until the owner explicitly toggles it on or imports a local audio file.
//! Every transcript segment and title passes through mandatory L0 secret scrubbing
//! (`lavania_privacy::scrub_l0`) BEFORE persistence to SQLite (`audio_transcripts`)
//! and local SQLite FTS5 (`lavania_audio` and `lavania_events`).

use std::collections::HashSet;
use std::env;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use lavania_edge::{detect_hardware, HardwareProfile, HardwareTier};
use lavania_privacy::scrub_l0;
use lavania_store::{
    AudioTranscriptRecord, LavaniaDoc, LocalSearchIndex, SqliteStore, StoreError, NAMESPACE_EVENTS,
};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tracing::debug;
use ulid::Ulid;

use crate::traits::{AudioBackend, AudioSegment};
use crate::{AudioStatus, CaptureError};

/// Dedicated local SQLite FTS5 namespace for scrubbed local audio transcripts.
pub const NAMESPACE_AUDIO: &str = "lavania_audio";

const SUPPORTED_AUDIO_EXTENSIONS: &[&str] = &["wav", "m4a", "mp3", "flac", "ogg", "aac", "caf"];
const VALID_ENGINES: &[&str] = &["auto", "apple_speech", "sherpa_onnx", "mock"];
const VALID_SOURCE_KINDS: &[&str] = &["meeting_system", "microphone", "file_import"];

/// Return `true` when deterministic offline mock audio mode is enabled via `LAVANIA_AUDIO_MOCK`.
pub fn is_audio_mock_enabled() -> bool {
    matches!(
        env::var("LAVANIA_AUDIO_MOCK")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "true" | "yes"
    )
}

/// Request payload for offline local audio import or deterministic mock import.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AudioImportRequest {
    /// Local `.wav`, `.m4a`, `.mp3`, `.flac`, `.ogg`, `.aac`, or `.caf` file path.
    pub file_path: Option<PathBuf>,
    /// Optional human-readable meeting or recording title.
    pub title: Option<String>,
    /// Source kind (`file_import`, `microphone`, or `meeting_system`).
    pub source_kind: Option<String>,
    /// Optional ISO language code (defaults to `"auto"`).
    pub language: Option<String>,
    /// Optional explicit engine override (`auto`, `apple_speech`, `sherpa_onnx`, `mock`).
    pub engine: Option<String>,
    /// Optional deterministic transcript segments for offline testing or pre-transcribed imports.
    pub mock_segments: Option<Vec<AudioSegment>>,
}

/// Result returned after importing and L0-scrubbing local audio segments.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AudioImportResult {
    pub session_id: String,
    pub engine: String,
    pub inserted_count: usize,
    pub duration_seconds: f64,
    pub l0_redactions: usize,
    pub transcripts: Vec<AudioTranscriptRecord>,
}

/// Deterministic offline [`AudioBackend`] used when `LAVANIA_AUDIO_MOCK=1` or `engine = "mock"`.
#[derive(Debug, Default, Clone)]
pub struct MockAudioBackend;

#[async_trait]
impl AudioBackend for MockAudioBackend {
    fn name(&self) -> &str {
        "mock"
    }

    fn is_available(&self) -> bool {
        true
    }

    async fn transcribe_file(&self, path: &Path) -> Result<Vec<AudioSegment>, CaptureError> {
        validate_audio_file(path)?;
        let bytes = tokio::fs::read(path).await?;
        let now = Utc::now();

        let (text, duration_seconds) = if bytes.len() >= 44 && &bytes[0..4] == b"RIFF" {
            let duration = parse_wav_duration(&bytes).unwrap_or(12.0);
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("recording");
            (
                format!("Local mock transcription for audio recording {stem}"),
                duration,
            )
        } else if let Ok(utf8) = std::str::from_utf8(&bytes) {
            let trimmed = utf8.trim();
            if trimmed.is_empty() {
                let stem = path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("recording");
                (
                    format!("Local mock transcription for audio recording {stem}"),
                    8.0,
                )
            } else {
                let duration = ((trimmed.split_whitespace().count() as f64) / 2.5).clamp(2.0, 60.0);
                (trimmed.to_string(), duration)
            }
        } else {
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("recording");
            let estimated = ((bytes.len() as f64) / 32_000.0).clamp(3.0, 300.0);
            (
                format!("Local mock transcription for audio recording {stem}"),
                estimated,
            )
        };

        let end = now + ChronoDuration::milliseconds((duration_seconds * 1000.0).round() as i64);
        Ok(vec![AudioSegment {
            started_at: now.to_rfc3339(),
            ended_at: end.to_rfc3339(),
            speaker: "Speaker 1".to_string(),
            text,
            language: "en".to_string(),
            confidence: 0.98,
            duration_seconds,
        }])
    }
}

/// Hardware-aware, opt-in local audio transcription manager.
#[derive(Clone)]
pub struct LocalAudioManager {
    sqlite: Arc<SqliteStore>,
    search_index: Arc<LocalSearchIndex>,
    hardware: HardwareProfile,
    enabled: Arc<AtomicBool>,
    active_engine: Arc<RwLock<String>>,
    backend: Option<Arc<dyn AudioBackend>>,
    deleted_ids: Arc<RwLock<HashSet<String>>>,
}

impl std::fmt::Debug for LocalAudioManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalAudioManager")
            .field("enabled", &self.enabled.load(Ordering::SeqCst))
            .field("active_engine", &*self.active_engine.read())
            .field("hardware_tier", &self.hardware.tier)
            .finish()
    }
}

impl LocalAudioManager {
    /// Create a new [`LocalAudioManager`] with local audio capture strictly **disabled** (`enabled = false`),
    /// deriving engine and model recommendations from [`lavania_edge::detect_hardware`].
    pub fn new(sqlite: Arc<SqliteStore>, search_index: Arc<LocalSearchIndex>) -> Self {
        Self::with_hardware_profile(sqlite, search_index, detect_hardware())
    }

    /// Construct a [`LocalAudioManager`] using an explicit [`HardwareProfile`] (useful for deterministic tests).
    pub fn with_hardware_profile(
        sqlite: Arc<SqliteStore>,
        search_index: Arc<LocalSearchIndex>,
        hardware: HardwareProfile,
    ) -> Self {
        let preferred_engine = recommended_engine_for(&hardware).to_string();
        Self {
            sqlite,
            search_index,
            hardware,
            enabled: Arc::new(AtomicBool::new(false)),
            active_engine: Arc::new(RwLock::new(preferred_engine)),
            backend: None,
            deleted_ids: Arc::new(RwLock::new(HashSet::new())),
        }
    }

    /// Attach a custom local [`AudioBackend`] implementation.
    pub fn with_backend(mut self, backend: Arc<dyn AudioBackend>) -> Self {
        self.backend = Some(backend);
        self
    }

    /// Return `true` if opt-in local audio capture is currently enabled.
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::SeqCst)
    }

    /// Return the detected host [`HardwareProfile`] guiding engine recommendations.
    pub fn hardware_profile(&self) -> &HardwareProfile {
        &self.hardware
    }

    /// Return current [`AudioStatus`] including hardware recommendations and persisted transcript totals.
    pub fn status(&self) -> AudioStatus {
        let transcripts = self.list_transcripts(10_000).unwrap_or_default();
        let transcript_count = transcripts.len();
        let total_duration_seconds: f64 = transcripts.iter().map(|t| t.duration_seconds).sum();

        AudioStatus {
            enabled: self.enabled.load(Ordering::SeqCst),
            active_engine: self.active_engine.read().clone(),
            available_engines: available_engines_for(&self.hardware, self.backend.as_deref()),
            recommended_model: recommended_model_for(&self.hardware),
            vad_enabled: true,
            transcript_count,
            total_duration_seconds,
        }
    }

    /// Toggle opt-in local audio capture and optionally switch the active local ASR engine.
    pub fn toggle(&self, enabled: bool, engine: Option<&str>) -> AudioStatus {
        self.enabled.store(enabled, Ordering::SeqCst);
        if let Some(raw_engine) = engine.map(str::trim).filter(|s| !s.is_empty()) {
            let normalized = raw_engine.to_ascii_lowercase();
            if normalized == "auto" {
                *self.active_engine.write() = recommended_engine_for(&self.hardware).to_string();
            } else if VALID_ENGINES.contains(&normalized.as_str()) {
                *self.active_engine.write() = normalized;
            }
        }
        self.status()
    }

    /// Import an offline local audio file (or explicit `mock_segments`), run mandatory L0 scrubbing
    /// over every segment and title, and dual-write into SQLite `audio_transcripts` and embedded
    /// SQLite FTS5 (`lavania_audio` and `lavania_events`).
    pub async fn import_audio(
        &self,
        req: AudioImportRequest,
    ) -> Result<AudioImportResult, CaptureError> {
        let requested_engine = req
            .engine
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);

        let (engine_used, raw_segments) = if let Some(segments) = req.mock_segments {
            if segments.is_empty() {
                return Err(CaptureError::InvalidInput(
                    "mock_segments cannot be empty".to_string(),
                ));
            }
            let engine = requested_engine.unwrap_or_else(|| "mock".to_string());
            (engine, segments)
        } else {
            let path = req.file_path.as_deref().ok_or_else(|| {
                CaptureError::InvalidInput(
                    "either file_path or mock_segments must be provided".to_string(),
                )
            })?;
            validate_audio_file(path)?;

            let active = self.active_engine.read().clone();
            let use_mock = is_audio_mock_enabled()
                || requested_engine.as_deref() == Some("mock")
                || active == "mock";

            if use_mock {
                let mock = MockAudioBackend;
                let segments = mock.transcribe_file(path).await?;
                ("mock".to_string(), segments)
            } else if let Some(ref backend) = self.backend {
                if !backend.is_available() {
                    return Err(CaptureError::Unavailable(format!(
                        "local audio backend '{}' is not available on this host",
                        backend.name()
                    )));
                }
                let segments = backend.transcribe_file(path).await?;
                (backend.name().to_string(), segments)
            } else {
                return Err(CaptureError::Unavailable(
                    "no local ASR backend binary is installed; configure Apple SpeechAnalyzer / sherpa-onnx or set LAVANIA_AUDIO_MOCK=1".to_string(),
                ));
            }
        };

        let raw_title = req
            .title
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .or_else(|| {
                req.file_path
                    .as_deref()
                    .and_then(|p| p.file_stem())
                    .and_then(|s| s.to_str())
                    .map(String::from)
            })
            .unwrap_or_else(|| "Local Audio Transcript".to_string());

        let scrubbed_title_res = scrub_l0(&raw_title);
        let clean_title = scrubbed_title_res.scrubbed_text;
        let mut total_l0_redactions = scrubbed_title_res.hit_count;

        let source_kind = req
            .source_kind
            .as_deref()
            .map(str::trim)
            .map(str::to_ascii_lowercase)
            .filter(|s| VALID_SOURCE_KINDS.contains(&s.as_str()))
            .unwrap_or_else(|| "file_import".to_string());

        let default_language = req
            .language
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("auto")
            .to_string();

        let session_id = Ulid::generate().to_string();
        let created_at = Utc::now().to_rfc3339();
        let mut persisted: Vec<AudioTranscriptRecord> = Vec::with_capacity(raw_segments.len());
        let mut total_duration = 0.0_f64;

        for seg in raw_segments {
            // Mandatory L0 scrubbing on EVERY segment text and speaker before persistence.
            let scrubbed_text_res = scrub_l0(&seg.text);
            let scrubbed_speaker_res = scrub_l0(&seg.speaker);
            total_l0_redactions += scrubbed_text_res.hit_count + scrubbed_speaker_res.hit_count;

            let clean_text = scrubbed_text_res.scrubbed_text.trim().to_string();
            if clean_text.is_empty() {
                continue;
            }
            let clean_speaker = {
                let s = scrubbed_speaker_res.scrubbed_text.trim();
                if s.is_empty() {
                    "Speaker 1".to_string()
                } else {
                    s.to_string()
                }
            };

            let (started_at, ts_epoch) = parse_or_now(&seg.started_at);
            let duration = seg.duration_seconds.max(0.0);
            let ended_at = if seg.ended_at.trim().is_empty() {
                let start_dt =
                    DateTime::<Utc>::from_timestamp(ts_epoch, 0).unwrap_or_else(Utc::now);
                (start_dt + ChronoDuration::milliseconds((duration * 1000.0).round() as i64))
                    .to_rfc3339()
            } else {
                seg.ended_at.trim().to_string()
            };
            let language = if seg.language.trim().is_empty() {
                default_language.clone()
            } else {
                seg.language.trim().to_string()
            };

            let transcript_id = Ulid::generate().to_string();
            let record = AudioTranscriptRecord {
                id: transcript_id.clone(),
                session_id: session_id.clone(),
                started_at,
                ended_at,
                ts_epoch,
                source_kind: source_kind.clone(),
                title: clean_title.clone(),
                speaker: clean_speaker.clone(),
                language,
                transcript_text: clean_text.clone(),
                engine: engine_used.clone(),
                confidence: seg.confidence.clamp(0.0, 1.0),
                duration_seconds: duration,
                created_at: created_at.clone(),
            };

            // 1. Persist scrubbed segment into SQLite `audio_transcripts`.
            self.sqlite.insert_audio_transcript(&record)?;

            // 2. Index scrubbed segment into local SQLite FTS5 (`lavania_audio` AND `lavania_events`).
            let searchable_text = format!("{clean_title}\n{clean_speaker}: {clean_text}");
            let payload_json = json!({
                "transcript_id": record.id,
                "session_id": record.session_id,
                "title": record.title,
                "speaker": record.speaker,
                "source_kind": record.source_kind,
                "engine": record.engine,
                "duration_seconds": record.duration_seconds,
            });

            let audio_doc = LavaniaDoc {
                id: record.id.clone(),
                text: searchable_text.clone(),
                vector: None,
                domain: "work".to_string(),
                source_type: "audio".to_string(),
                app_name: "Audio".to_string(),
                ts_epoch: record.ts_epoch,
                payload_json: payload_json.clone(),
            };
            self.search_index
                .upsert_document(NAMESPACE_AUDIO, audio_doc)
                .await?;

            let event_doc = LavaniaDoc {
                id: format!("audio:{}", record.id),
                text: searchable_text,
                vector: None,
                domain: "work".to_string(),
                source_type: "audio".to_string(),
                app_name: "Audio".to_string(),
                ts_epoch: record.ts_epoch,
                payload_json,
            };
            self.search_index
                .upsert_document(NAMESPACE_EVENTS, event_doc)
                .await?;

            total_duration += duration;
            persisted.push(record);
        }

        debug!(
            session_id = %session_id,
            inserted_count = persisted.len(),
            l0_redactions = total_l0_redactions,
            "imported L0-scrubbed local audio transcripts"
        );

        Ok(AudioImportResult {
            session_id,
            engine: engine_used,
            inserted_count: persisted.len(),
            duration_seconds: total_duration,
            l0_redactions: total_l0_redactions,
            transcripts: persisted,
        })
    }

    /// List persisted local audio transcripts ordered newest-first.
    pub fn list_transcripts(
        &self,
        limit: usize,
    ) -> Result<Vec<AudioTranscriptRecord>, CaptureError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let rows = self.sqlite.list_audio_transcripts(None, limit)?;
        let deleted = self.deleted_ids.read();
        if deleted.is_empty() {
            return Ok(rows);
        }
        Ok(rows
            .into_iter()
            .filter(|row| !deleted.contains(&row.id))
            .collect())
    }

    /// Delete a local audio transcript by ID from both SQLite (`audio_transcripts`)
    /// and local SQLite FTS5 (`lavania_audio` and `lavania_events`), returning `true` if deleted.
    pub async fn delete_transcript(&self, id: &str) -> Result<bool, CaptureError> {
        let trimmed = id.trim();
        if trimmed.is_empty() {
            return Err(CaptureError::InvalidInput(
                "transcript id cannot be empty".to_string(),
            ));
        }

        let deleted = if let Some(db_path) = self.sqlite.path() {
            let path_owned = db_path.to_path_buf();
            let id_owned = trimmed.to_string();
            let rows_affected =
                tokio::task::spawn_blocking(move || -> Result<usize, CaptureError> {
                    let conn =
                        rusqlite::Connection::open(&path_owned).map_err(StoreError::Sqlite)?;
                    conn.pragma_update(None, "busy_timeout", 5000i64)
                        .map_err(StoreError::Sqlite)?;
                    let count = conn
                        .execute(
                            "DELETE FROM audio_transcripts WHERE id = ?1",
                            rusqlite::params![id_owned],
                        )
                        .map_err(StoreError::Sqlite)?;
                    Ok(count)
                })
                .await
                .map_err(|e| CaptureError::Unavailable(format!("delete task join error: {e}")))??;
            rows_affected > 0
        } else {
            let exists = self
                .sqlite
                .list_audio_transcripts(None, 10_000)?
                .iter()
                .any(|row| row.id == trimmed);
            if exists {
                self.deleted_ids.write().insert(trimmed.to_string())
            } else {
                false
            }
        };

        if deleted {
            ignore_not_found(
                self.search_index
                    .delete_documents(NAMESPACE_AUDIO, vec![trimmed.to_string()])
                    .await,
            )?;
            ignore_not_found(
                self.search_index
                    .delete_documents(NAMESPACE_EVENTS, vec![format!("audio:{trimmed}")])
                    .await,
            )?;
        }

        Ok(deleted)
    }
}

fn ignore_not_found(res: Result<u64, StoreError>) -> Result<(), CaptureError> {
    match res {
        Ok(_) | Err(StoreError::NotFound(_)) => Ok(()),
        Err(err) => Err(CaptureError::Store(err)),
    }
}

fn validate_audio_file(path: &Path) -> Result<(), CaptureError> {
    if !path.is_file() {
        return Err(CaptureError::InvalidInput(format!(
            "audio file does not exist or is not a regular file: {}",
            path.display()
        )));
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if !SUPPORTED_AUDIO_EXTENSIONS.contains(&ext.as_str()) {
        return Err(CaptureError::InvalidInput(format!(
            "unsupported audio extension '.{ext}'; expected one of: {}",
            SUPPORTED_AUDIO_EXTENSIONS.join(", ")
        )));
    }
    Ok(())
}

fn parse_wav_duration(bytes: &[u8]) -> Option<f64> {
    if bytes.len() < 44 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WAVE" {
        return None;
    }
    let byte_rate = u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
    if byte_rate == 0 {
        return None;
    }
    let data_bytes = (bytes.len() - 44) as f64;
    let secs = data_bytes / f64::from(byte_rate);
    if secs.is_finite() && secs > 0.0 {
        Some(secs)
    } else {
        None
    }
}

fn parse_or_now(raw: &str) -> (String, i64) {
    let trimmed = raw.trim();
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        let utc = dt.with_timezone(&Utc);
        return (utc.to_rfc3339(), utc.timestamp());
    }
    let now = Utc::now();
    (now.to_rfc3339(), now.timestamp())
}

fn recommended_engine_for(profile: &HardwareProfile) -> &'static str {
    if profile.os.eq_ignore_ascii_case("macos") {
        "apple_speech"
    } else {
        "sherpa_onnx"
    }
}

fn recommended_model_for(profile: &HardwareProfile) -> String {
    if profile.os.eq_ignore_ascii_case("macos") {
        "Apple SpeechAnalyzer + Silero VAD".to_string()
    } else {
        match profile.tier {
            HardwareTier::S => "sherpa-onnx (Moonshine-Tiny) + Silero VAD".to_string(),
            HardwareTier::M | HardwareTier::L | HardwareTier::XL => {
                "sherpa-onnx (SenseVoice-Small) + Silero VAD".to_string()
            }
        }
    }
}

fn available_engines_for(
    profile: &HardwareProfile,
    custom_backend: Option<&dyn AudioBackend>,
) -> Vec<String> {
    let mut engines = Vec::new();
    if profile.os.eq_ignore_ascii_case("macos") {
        engines.push("apple_speech".to_string());
    }
    engines.push("sherpa_onnx".to_string());
    if let Some(backend) = custom_backend {
        let name = backend.name().to_string();
        if backend.is_available() && !engines.contains(&name) {
            engines.push(name);
        }
    }
    if is_audio_mock_enabled() && !engines.iter().any(|e| e == "mock") {
        engines.push("mock".to_string());
    }
    engines
}
