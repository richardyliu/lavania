//! Compile-time zero-leak firewalled cloud egress.
//!
//! Every outbound cloud function accepts **only** `&lavania_privacy::ScrubbedPayload`,
//! making it a Rust compile error to pass raw `String`, `&str`, or `&lavania_privacy::RawText`
//! across the network boundary.

use std::fmt;
use std::time::Duration;

use lavania_privacy::ScrubbedPayload;
use serde::{Deserialize, Serialize};
use serde_json::json;
use url::Url;

use crate::EdgeError;

/// Structured response returned from a firewalled cloud LLM request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudResponse {
    pub content: String,
    pub model: String,
}

enum CloudTransport {
    Live {
        endpoint: Url,
        api_key: String,
        client: reqwest::Client,
    },
    Mock,
}

/// Firewalled cloud LLM client whose outbound methods accept ONLY [`ScrubbedPayload`].
pub struct CloudClient {
    transport: CloudTransport,
}

impl fmt::Debug for CloudClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.transport {
            CloudTransport::Live { endpoint, .. } => f
                .debug_struct("CloudClient")
                .field("mode", &"live")
                .field("endpoint", &endpoint.as_str())
                .field("api_key", &"[REDACTED]")
                .finish(),
            CloudTransport::Mock => f
                .debug_struct("CloudClient")
                .field("mode", &"mock")
                .field("api_key", &"[NONE]")
                .finish(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct CloudChatEnvelope {
    choices: Vec<CloudChatChoice>,
    #[serde(default)]
    model: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CloudChatChoice {
    message: CloudChatMessage,
}

#[derive(Debug, Deserialize)]
struct CloudChatMessage {
    content: Option<String>,
}

impl CloudClient {
    /// Construct a live firewalled cloud client targeting an OpenAI-compatible chat endpoint.
    ///
    /// The API key is stored privately and redacted in [`fmt::Debug`] output.
    pub fn new(endpoint: &str, api_key: impl Into<String>) -> Result<Self, EdgeError> {
        let trimmed = endpoint.trim();
        let parsed = Url::parse(trimmed)
            .map_err(|err| EdgeError::Http(format!("invalid cloud endpoint '{trimmed}': {err}")))?;

        match parsed.scheme() {
            "http" | "https" => {}
            scheme => {
                return Err(EdgeError::Http(format!(
                    "unsupported cloud endpoint scheme '{scheme}' (expected http or https)"
                )));
            }
        }

        let api_key = api_key.into();
        if api_key.trim().is_empty() {
            return Err(EdgeError::Http("cloud API key must not be empty".into()));
        }

        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(60))
            .build()
            .map_err(|err| EdgeError::Http(format!("failed to build cloud HTTP client: {err}")))?;

        Ok(Self {
            transport: CloudTransport::Live {
                endpoint: parsed,
                api_key,
                client,
            },
        })
    }

    /// Construct a deterministic offline mock client for unit and integration tests.
    pub fn new_mock() -> Self {
        Self {
            transport: CloudTransport::Mock,
        }
    }

    /// Send a verified [`ScrubbedPayload`] to the configured cloud model.
    ///
    /// Raw strings (`String`, `&str`) and [`lavania_privacy::RawText`] are rejected at compile time.
    pub async fn send_chat(
        &self,
        payload: &ScrubbedPayload,
        model: &str,
    ) -> Result<CloudResponse, EdgeError> {
        match &self.transport {
            CloudTransport::Mock => Ok(CloudResponse {
                content: payload.as_str().to_string(),
                model: model.to_string(),
            }),
            CloudTransport::Live {
                endpoint,
                api_key,
                client,
            } => {
                let target = resolve_chat_endpoint(endpoint)?;
                tracing::debug!(
                    model = model,
                    endpoint = %target,
                    redaction_count = payload.redaction_count(),
                    "sending scrubbed payload to cloud endpoint"
                );

                let body = json!({
                    "model": model,
                    "messages": [
                        { "role": "user", "content": payload.as_str() }
                    ],
                    "stream": false
                });

                let response = client
                    .post(target)
                    .bearer_auth(api_key)
                    .json(&body)
                    .send()
                    .await
                    .map_err(|err| EdgeError::Http(format!("cloud request failed: {err}")))?;

                let status = response.status();
                if !status.is_success() {
                    let err_body = response.text().await.unwrap_or_default();
                    return Err(EdgeError::Http(format!(
                        "cloud endpoint returned HTTP {status}: {err_body}"
                    )));
                }

                let envelope: CloudChatEnvelope = response.json().await.map_err(|err| {
                    EdgeError::InvalidResponse(format!("invalid cloud response JSON: {err}"))
                })?;

                let content = envelope
                    .choices
                    .into_iter()
                    .next()
                    .and_then(|c| c.message.content)
                    .ok_or_else(|| {
                        EdgeError::InvalidResponse(
                            "cloud response contained no assistant content".into(),
                        )
                    })?;

                Ok(CloudResponse {
                    content,
                    model: envelope.model.unwrap_or_else(|| model.to_string()),
                })
            }
        }
    }
}

fn resolve_chat_endpoint(base: &Url) -> Result<Url, EdgeError> {
    let path = base.path().trim_end_matches('/');
    if path.ends_with("/chat/completions") {
        return Ok(base.clone());
    }
    let trimmed = base.as_str().trim_end_matches('/');
    let joined = if path.ends_with("/v1") {
        format!("{trimmed}/chat/completions")
    } else {
        format!("{trimmed}/v1/chat/completions")
    };
    Url::parse(&joined)
        .map_err(|err| EdgeError::Http(format!("failed to build cloud chat URL '{joined}': {err}")))
}

/// Free-function alias for [`CloudClient::send_chat`] enforcing `&ScrubbedPayload` at compile time.
pub async fn send_to_cloud(
    client: &CloudClient,
    payload: &ScrubbedPayload,
    model: &str,
) -> Result<CloudResponse, EdgeError> {
    client.send_chat(payload, model).await
}
