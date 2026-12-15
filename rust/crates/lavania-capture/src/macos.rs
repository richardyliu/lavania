//! Native macOS Swift helper discovery, JSONL parsers, and trait backends.
//!
//! Discovers compiled arm64 Swift helpers (`lavania-ax-watcher`, `lavania-vision-ocr`,
//! `lavania-calendar-helper`) across bundled `.app` `Helpers/`, repository `resources/`,
//! and `PATH`, while degrading cleanly when helpers are absent (e.g., headless CI).

use std::env;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use serde::Deserialize;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, Mutex, Notify};
use tracing::{debug, warn};

use crate::traits::{CalendarBackend, CalendarEvent, CaptureSource, OcrBackend};
use crate::{CaptureError, RawCaptureEvent};

/// Compiled macOS Accessibility watcher helper binary name.
pub const AX_WATCHER_HELPER: &str = "lavania-ax-watcher";
/// Compiled macOS Apple Vision OCR helper binary name.
pub const VISION_OCR_HELPER: &str = "lavania-vision-ocr";
/// Compiled macOS read-only EventKit calendar helper binary name.
pub const CALENDAR_HELPER: &str = "lavania-calendar-helper";

const MAX_OCR_IMAGE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_CALENDAR_DAYS_AHEAD: u32 = 3650;

/// Locate a compiled Swift helper binary in `<exe_dir>/../Helpers/`, `<repo>/resources/`, or `PATH`.
pub fn discover_helper(name: &str) -> Option<PathBuf> {
    discover_helper_with_hints(name, &[])
}

/// Locate a compiled Swift helper binary, checking `extra_dirs` first, followed by
/// `<exe_dir>/../Helpers/`, `<repo>/resources/`, and `PATH`.
pub fn discover_helper_with_hints(name: &str, extra_dirs: &[PathBuf]) -> Option<PathBuf> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.contains('/') || trimmed.contains('\\') {
        return None;
    }

    let mut candidates: Vec<PathBuf> = Vec::new();

    for dir in extra_dirs {
        candidates.push(dir.join(trimmed));
    }

    if let Ok(exe) = env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            // Bundled `.app` layout: `Contents/MacOS/lavania-rs` -> `Contents/Helpers/<name>`.
            if let Some(parent) = exe_dir.parent() {
                candidates.push(parent.join("Helpers").join(trimmed));
            }
            candidates.push(exe_dir.join(trimmed));
            collect_ancestor_resource_candidates(exe_dir, trimmed, &mut candidates);
        }
    }

    if let Ok(cwd) = env::current_dir() {
        collect_ancestor_resource_candidates(&cwd, trimmed, &mut candidates);
    }

    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            if !dir.as_os_str().is_empty() {
                candidates.push(dir.join(trimmed));
            }
        }
    }

    candidates.into_iter().find(|path| is_executable_file(path))
}

fn collect_ancestor_resource_candidates(base: &Path, name: &str, out: &mut Vec<PathBuf>) {
    let mut current = Some(base);
    for _ in 0..6 {
        let Some(dir) = current else {
            break;
        };
        out.push(dir.join("resources").join(name));
        out.push(
            dir.join("desktop")
                .join("LavaniaApp")
                .join(".build")
                .join("release")
                .join(name),
        );
        current = dir.parent();
    }
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Return `true` if a `lavania-ax-watcher` JSONL line represents internal watcher telemetry
/// (e.g., `_watcher_started`, `_interaction_tap_installed`) rather than a user capture event.
pub fn is_internal_watcher_line(line: &str) -> bool {
    let Ok(val) = serde_json::from_str::<Value>(line.trim()) else {
        return false;
    };
    val.get("event_type")
        .and_then(Value::as_str)
        .is_some_and(|kind| kind.starts_with('_'))
}

/// Parse a single JSONL line emitted by `lavania-ax-watcher` into a [`RawCaptureEvent`].
pub fn parse_ax_watcher_jsonl_line(line: &str) -> Result<RawCaptureEvent, CaptureError> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Err(CaptureError::InvalidInput(
            "empty ax-watcher JSONL line".to_string(),
        ));
    }

    let value: Value = serde_json::from_str(trimmed)
        .map_err(|e| CaptureError::InvalidInput(format!("invalid ax-watcher JSONL: {e}")))?;

    let obj = value.as_object().ok_or_else(|| {
        CaptureError::InvalidInput("ax-watcher JSONL line must be a JSON object".to_string())
    })?;

    let event_type = get_string(obj, &["event_type"]).unwrap_or_default();
    let source_type = get_string(obj, &["source_type"])
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if event_type.starts_with('_') {
                "ax_internal".to_string()
            } else {
                "ax".to_string()
            }
        });

    let app_name = get_string(obj, &["app_name", "app"]).unwrap_or_default();
    let bundle_id = get_string(obj, &["bundle_id", "bundleId"]).unwrap_or_default();
    let window_title =
        get_string(obj, &["window_title", "windowTitle", "title"]).unwrap_or_default();

    let url_domain = get_string(obj, &["url_domain", "urlDomain"])
        .filter(|s| !s.is_empty())
        .or_else(|| get_string(obj, &["url"]).and_then(|u| extract_domain_or_url(&u)))
        .unwrap_or_default();

    let is_private_window = obj
        .get("is_private_window")
        .or_else(|| obj.get("is_private"))
        .or_else(|| obj.get("isPrivateWindow"))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let raw_text = get_string(obj, &["raw_text", "text", "visible_text", "content"])
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            obj.get("element")
                .and_then(Value::as_object)
                .and_then(|el| get_string(el, &["value", "title"]))
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| {
            obj.get("details")
                .and_then(Value::as_object)
                .and_then(|det| get_string(det, &["text", "value", "title"]))
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or_else(|| {
            if !window_title.is_empty() {
                window_title.clone()
            } else if !app_name.is_empty() && !event_type.is_empty() {
                format!("{app_name}: {event_type}")
            } else {
                app_name.clone()
            }
        });

    let timestamp = get_string(obj, &["timestamp", "ts"]).filter(|s| !s.trim().is_empty());

    Ok(RawCaptureEvent {
        source_type,
        app_name,
        bundle_id,
        window_title,
        url_domain,
        is_private_window,
        raw_text,
        timestamp,
    })
}

fn get_string(obj: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<String> {
    for &key in keys {
        if let Some(val) = obj.get(key).and_then(Value::as_str) {
            return Some(val.to_string());
        }
    }
    None
}

fn extract_domain_or_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.to_string())
}

#[derive(Debug, Deserialize)]
struct VisionOcrOutput {
    ok: bool,
    #[serde(default)]
    texts: Vec<String>,
}

/// Parse the JSON payload emitted by `lavania-vision-ocr` into joined recognized text.
pub fn parse_vision_ocr_output(stdout: &str) -> Result<String, CaptureError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Err(CaptureError::InvalidInput(
            "empty output from lavania-vision-ocr".to_string(),
        ));
    }
    let parsed: VisionOcrOutput = serde_json::from_str(trimmed).map_err(|e| {
        CaptureError::InvalidInput(format!("invalid lavania-vision-ocr JSON output: {e}"))
    })?;
    if !parsed.ok {
        return Err(CaptureError::Unavailable(
            "lavania-vision-ocr reported ok=false".to_string(),
        ));
    }
    Ok(parsed
        .texts
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("\n"))
}

/// Parse JSONL lines emitted by `lavania-calendar-helper` into [`CalendarEvent`] records.
pub fn parse_calendar_helper_jsonl(stdout: &str) -> Result<Vec<CalendarEvent>, CaptureError> {
    let mut events = Vec::new();
    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let event: CalendarEvent = serde_json::from_str(line).map_err(|e| {
            CaptureError::InvalidInput(format!("invalid lavania-calendar-helper JSONL: {e}"))
        })?;
        events.push(event);
    }
    Ok(events)
}

/// Native macOS Accessibility capture source wrapping `lavania-ax-watcher`.
#[derive(Clone)]
pub struct MacOsAxCaptureSource {
    helper_path: Option<PathBuf>,
    child: Arc<Mutex<Option<Child>>>,
    stop_notify: Arc<Notify>,
    running: Arc<AtomicBool>,
}

impl std::fmt::Debug for MacOsAxCaptureSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MacOsAxCaptureSource")
            .field("helper_path", &self.helper_path)
            .field("running", &self.running.load(Ordering::SeqCst))
            .finish()
    }
}

impl MacOsAxCaptureSource {
    /// Auto-discover `lavania-ax-watcher` from bundle/repo/`PATH` locations.
    pub fn discover() -> Self {
        Self::with_helper_path(discover_helper(AX_WATCHER_HELPER))
    }

    /// Construct a source with an explicit optional helper binary path.
    pub fn with_helper_path(helper_path: Option<PathBuf>) -> Self {
        Self {
            helper_path,
            child: Arc::new(Mutex::new(None)),
            stop_notify: Arc::new(Notify::new()),
            running: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Return the discovered helper path if present.
    pub fn helper_path(&self) -> Option<&Path> {
        self.helper_path.as_deref()
    }

    /// Return `true` if running on macOS and the helper executable exists on disk.
    pub fn is_available(&self) -> bool {
        cfg!(target_os = "macos") && self.helper_path.as_deref().is_some_and(is_executable_file)
    }
}

#[async_trait]
impl CaptureSource for MacOsAxCaptureSource {
    fn name(&self) -> &str {
        "macos_ax_watcher"
    }

    async fn start(&self, tx: mpsc::Sender<RawCaptureEvent>) -> Result<(), CaptureError> {
        let Some(ref helper) = self.helper_path else {
            return Err(CaptureError::Unavailable(
                "lavania-ax-watcher helper binary not found".to_string(),
            ));
        };
        if !is_executable_file(helper) {
            return Err(CaptureError::Unavailable(format!(
                "lavania-ax-watcher helper is not executable: {}",
                helper.display()
            )));
        }

        let mut spawned = Command::new(helper)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;

        let stdout = spawned.stdout.take().ok_or_else(|| {
            CaptureError::Unavailable("failed to capture stdout from lavania-ax-watcher".into())
        })?;

        *self.child.lock().await = Some(spawned);
        self.running.store(true, Ordering::SeqCst);

        let mut lines = BufReader::new(stdout).lines();
        loop {
            tokio::select! {
                _ = self.stop_notify.notified() => {
                    debug!("MacOsAxCaptureSource received stop signal");
                    break;
                }
                line_res = lines.next_line() => {
                    match line_res {
                        Ok(Some(line)) => {
                            let trimmed = line.trim();
                            if trimmed.is_empty() || is_internal_watcher_line(trimmed) {
                                continue;
                            }
                            match parse_ax_watcher_jsonl_line(trimmed) {
                                Ok(event) => {
                                    if tx.send(event).await.is_err() {
                                        debug!("CaptureSupervisor receiver dropped; stopping watcher");
                                        break;
                                    }
                                }
                                Err(err) => {
                                    warn!(error = %err, "skipping malformed ax-watcher JSONL line");
                                }
                            }
                        }
                        Ok(None) => {
                            debug!("lavania-ax-watcher stdout reached EOF");
                            break;
                        }
                        Err(err) => {
                            self.running.store(false, Ordering::SeqCst);
                            let _ = self.stop().await;
                            return Err(CaptureError::Io(err));
                        }
                    }
                }
            }
        }

        self.running.store(false, Ordering::SeqCst);
        let _ = self.stop().await;
        Ok(())
    }

    async fn stop(&self) -> Result<(), CaptureError> {
        self.running.store(false, Ordering::SeqCst);
        self.stop_notify.notify_waiters();
        if let Some(mut child) = self.child.lock().await.take() {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
        Ok(())
    }
}

/// Native macOS Apple Vision OCR backend wrapping `lavania-vision-ocr`.
#[derive(Debug, Clone)]
pub struct MacOsVisionOcrBackend {
    helper_path: Option<PathBuf>,
}

impl MacOsVisionOcrBackend {
    /// Auto-discover `lavania-vision-ocr` from bundle/repo/`PATH` locations.
    pub fn discover() -> Self {
        Self::with_helper_path(discover_helper(VISION_OCR_HELPER))
    }

    /// Construct a backend with an explicit optional helper binary path.
    pub fn with_helper_path(helper_path: Option<PathBuf>) -> Self {
        Self { helper_path }
    }

    /// Return the discovered helper path if present.
    pub fn helper_path(&self) -> Option<&Path> {
        self.helper_path.as_deref()
    }
}

#[async_trait]
impl OcrBackend for MacOsVisionOcrBackend {
    fn name(&self) -> &str {
        "macos_vision_ocr"
    }

    fn is_available(&self) -> bool {
        cfg!(target_os = "macos") && self.helper_path.as_deref().is_some_and(is_executable_file)
    }

    async fn extract_text(&self, image_path: &Path) -> Result<String, CaptureError> {
        let Some(ref helper) = self.helper_path else {
            return Err(CaptureError::Unavailable(
                "lavania-vision-ocr helper binary not found".to_string(),
            ));
        };
        if !is_executable_file(helper) {
            return Err(CaptureError::Unavailable(format!(
                "lavania-vision-ocr helper is not executable: {}",
                helper.display()
            )));
        }

        let meta = tokio::fs::metadata(image_path).await?;
        if !meta.is_file() {
            return Err(CaptureError::InvalidInput(format!(
                "OCR image path is not a regular file: {}",
                image_path.display()
            )));
        }
        if meta.len() == 0 {
            return Err(CaptureError::InvalidInput(
                "OCR image file is empty".to_string(),
            ));
        }
        if meta.len() > MAX_OCR_IMAGE_BYTES {
            return Err(CaptureError::InvalidInput(
                "OCR image exceeds 64 MiB contract limit".to_string(),
            ));
        }

        let image_bytes = tokio::fs::read(image_path).await?;
        let mut child = Command::new(helper)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(&image_bytes).await?;
            stdin.shutdown().await?;
        }

        let output = child.wait_with_output().await?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(CaptureError::Unavailable(format!(
                "lavania-vision-ocr failed (exit {:?}): {}",
                output.status.code(),
                stderr
            )));
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        parse_vision_ocr_output(&stdout)
    }
}

/// Native macOS strictly read-only Apple Calendar backend wrapping `lavania-calendar-helper`.
#[derive(Debug, Clone)]
pub struct MacOsCalendarBackend {
    helper_path: Option<PathBuf>,
}

impl MacOsCalendarBackend {
    /// Auto-discover `lavania-calendar-helper` from bundle/repo/`PATH` locations.
    pub fn discover() -> Self {
        Self::with_helper_path(discover_helper(CALENDAR_HELPER))
    }

    /// Construct a backend with an explicit optional helper binary path.
    pub fn with_helper_path(helper_path: Option<PathBuf>) -> Self {
        Self { helper_path }
    }

    /// Return the discovered helper path if present.
    pub fn helper_path(&self) -> Option<&Path> {
        self.helper_path.as_deref()
    }

    /// Probe EventKit calendar authorization status without triggering a system prompt.
    pub async fn permission_status(&self) -> String {
        let Some(ref helper) = self.helper_path else {
            return "unavailable".to_string();
        };
        if !is_executable_file(helper) {
            return "unavailable".to_string();
        }
        let Ok(output) = Command::new(helper)
            .arg("--check-permission")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .await
        else {
            return "unavailable".to_string();
        };
        if !output.status.success() {
            return "unavailable".to_string();
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        serde_json::from_str::<Value>(stdout.trim())
            .ok()
            .and_then(|v| v.get("status").and_then(Value::as_str).map(String::from))
            .unwrap_or_else(|| "unavailable".to_string())
    }
}

#[async_trait]
impl CalendarBackend for MacOsCalendarBackend {
    fn is_available(&self) -> bool {
        cfg!(target_os = "macos") && self.helper_path.as_deref().is_some_and(is_executable_file)
    }

    async fn sync_upcoming(&self, days_ahead: u32) -> Result<Vec<CalendarEvent>, CaptureError> {
        let Some(ref helper) = self.helper_path else {
            return Err(CaptureError::Unavailable(
                "lavania-calendar-helper binary not found".to_string(),
            ));
        };
        if !is_executable_file(helper) {
            return Err(CaptureError::Unavailable(format!(
                "lavania-calendar-helper is not executable: {}",
                helper.display()
            )));
        }

        let clamped_days = days_ahead.min(MAX_CALENDAR_DAYS_AHEAD).to_string();
        let output = Command::new(helper)
            .args(["--days-back", "0", "--days-forward", &clamped_days])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .await?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(CaptureError::Unavailable(format!(
                "lavania-calendar-helper failed (exit {:?}): {}",
                output.status.code(),
                stderr
            )));
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        parse_calendar_helper_jsonl(&stdout)
    }
}
