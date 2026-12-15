//! Exit codes and structured error handling for `lavania-rs`.

use serde::Serialize;

/// Command completed successfully.
pub const EXIT_OK: i32 = 0;
/// Request was denied by a scoped agent access policy (`lv_agt_*`).
pub const EXIT_POLICY_DENIED: i32 = 2;
/// Generic runtime, I/O, storage, privacy, or argument parsing error.
pub const EXIT_ERROR: i32 = 3;

/// Structured CLI error with deterministic exit-code mapping.
#[derive(Debug)]
pub enum CliError {
    /// Scoped agent access policy denied the requested operation (exit code `2`).
    PolicyDenied {
        reason: String,
        agent_id: Option<String>,
        action: String,
    },
    /// Invalid user input or CLI argument (exit code `3`).
    InvalidInput(String),
    /// Requested resource (e.g., evidence ID) was not found (exit code `3`).
    NotFound(String),
    /// Privacy or portable vault operation failed (exit code `3`).
    Privacy(lavania_privacy::PrivacyError),
    /// Memory pipeline, brief, or playbook operation failed (exit code `3`).
    Memory(lavania_memory::MemoryError),
    /// Storage or local SQLite FTS5 operation failed (exit code `3`).
    Store(lavania_store::StoreError),
    /// Filesystem I/O failure (exit code `3`).
    Io(std::io::Error),
    /// JSON serialization failure (exit code `3`).
    Json(serde_json::Error),
    /// Operation not yet supported or unavailable (exit code `3`).
    Unavailable(String),
}

impl CliError {
    /// Return the exact process exit code for this error.
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::PolicyDenied { .. } => EXIT_POLICY_DENIED,
            Self::Store(lavania_store::StoreError::AccessDenied(_)) => EXIT_POLICY_DENIED,
            _ => EXIT_ERROR,
        }
    }

    /// Return a stable machine-readable error reason code.
    pub fn reason_code(&self) -> &'static str {
        match self {
            Self::PolicyDenied { .. } => "policy_denied",
            Self::Store(lavania_store::StoreError::AccessDenied(_)) => "policy_denied",
            Self::Store(lavania_store::StoreError::NotFound(_)) | Self::NotFound(_) => "not_found",
            Self::InvalidInput(_) => "invalid_input",
            Self::Privacy(_) => "privacy_error",
            Self::Memory(lavania_memory::MemoryError::NotFound(_)) => "not_found",
            Self::Memory(lavania_memory::MemoryError::InvalidInput(_)) => "invalid_input",
            Self::Memory(_) => "memory_error",
            Self::Store(_) => "store_error",
            Self::Io(_) => "io_error",
            Self::Json(_) => "json_error",
            Self::Unavailable(_) => "unavailable",
        }
    }

    /// Emit the error strictly to `stderr` (never polluting JSON `stdout`).
    pub fn emit_stderr(&self, json_mode: bool) {
        if json_mode {
            let (agent_id, action) = match self {
                Self::PolicyDenied {
                    agent_id, action, ..
                } => (agent_id.clone(), Some(action.clone())),
                _ => (None, None),
            };
            let envelope = ErrorEnvelope {
                ok: false,
                exit_code: self.exit_code(),
                reason: self.reason_code(),
                error: self.to_string(),
                agent_id,
                action,
            };
            match serde_json::to_string(&envelope) {
                Ok(serialized) => eprintln!("{serialized}"),
                Err(_) => eprintln!(
                    "{{\"ok\":false,\"exit_code\":{},\"reason\":\"{}\"}}",
                    self.exit_code(),
                    self.reason_code()
                ),
            }
        } else {
            eprintln!("Error: {self}");
        }
    }
}

#[derive(Debug, Serialize)]
struct ErrorEnvelope {
    ok: bool,
    exit_code: i32,
    reason: &'static str,
    error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    agent_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    action: Option<String>,
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PolicyDenied {
                reason,
                agent_id,
                action,
            } => {
                if let Some(id) = agent_id {
                    write!(
                        f,
                        "access policy denied for agent '{id}' on '{action}': {reason}"
                    )
                } else {
                    write!(f, "access policy denied on '{action}': {reason}")
                }
            }
            Self::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            Self::NotFound(msg) => write!(f, "not found: {msg}"),
            Self::Privacy(err) => write!(f, "{err}"),
            Self::Memory(err) => write!(f, "{err}"),
            Self::Store(err) => write!(f, "{err}"),
            Self::Io(err) => write!(f, "io error: {err}"),
            Self::Json(err) => write!(f, "json serialization error: {err}"),
            Self::Unavailable(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for CliError {}

impl From<lavania_privacy::PrivacyError> for CliError {
    fn from(value: lavania_privacy::PrivacyError) -> Self {
        Self::Privacy(value)
    }
}

impl From<lavania_memory::MemoryError> for CliError {
    fn from(value: lavania_memory::MemoryError) -> Self {
        match value {
            lavania_memory::MemoryError::InvalidInput(msg) => Self::InvalidInput(msg),
            lavania_memory::MemoryError::NotFound(msg) => Self::NotFound(msg),
            other => Self::Memory(other),
        }
    }
}

impl From<lavania_store::StoreError> for CliError {
    fn from(value: lavania_store::StoreError) -> Self {
        match value {
            lavania_store::StoreError::AccessDenied(reason) => Self::PolicyDenied {
                reason,
                agent_id: None,
                action: "store".to_string(),
            },
            lavania_store::StoreError::NotFound(msg) => Self::NotFound(msg),
            other => Self::Store(other),
        }
    }
}

impl From<std::io::Error> for CliError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<serde_json::Error> for CliError {
    fn from(value: serde_json::Error) -> Self {
        Self::Json(value)
    }
}
