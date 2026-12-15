//! Local Liquid AI LFM sidecar HTTP bridge (`llama-server` / `mlx_lm.server`) and L1 PII extractor.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use lavania_privacy::{LocalPiiExtractor, PiiSpan, PrivacyError};
use serde::Deserialize;
use serde_json::{json, Value};
use url::{Host, Url};

use crate::EdgeError;

const DEFAULT_PII_SYSTEM_PROMPT: &str = "You are a strict local PII detector. \
Return ONLY a JSON object of the form \
{\"spans\":[{\"entity_type\":\"PERSON|ORG|EMAIL|PHONE|LOCATION|ID\",\"value\":\"exact substring\",\"start\":0,\"end\":0}]}. \
Do not include commentary or markdown.";

/// Abstract edge inference backend for local Liquid AI LFM sidecars and deterministic test mocks.
#[async_trait]
pub trait EdgeInferenceBackend: Send + Sync {
    /// Execute a structured JSON chat completion against the local edge model.
    async fn chat_json(&self, system_prompt: &str, user_prompt: &str) -> Result<Value, EdgeError>;

    /// Generate a dense float32 embedding vector for local semantic retrieval.
    async fn embed(&self, text: &str) -> Result<Vec<f32>, EdgeError>;

    /// Check whether the local edge inference backend is healthy and reachable.
    async fn health(&self) -> Result<bool, EdgeError>;
}

/// Validate that a base URL strictly targets a local loopback interface (`127.0.0.1`, `localhost`, or `[::1]`).
pub fn validate_loopback_url(base_url: &str) -> Result<Url, EdgeError> {
    let trimmed = base_url.trim();
    let parsed = Url::parse(trimmed)
        .map_err(|err| EdgeError::NonLoopbackUrl(format!("invalid URL '{trimmed}': {err}")))?;

    match parsed.scheme() {
        "http" | "https" => {}
        scheme => {
            return Err(EdgeError::NonLoopbackUrl(format!(
                "unsupported scheme '{scheme}' in '{trimmed}' (only http/https loopback allowed)"
            )));
        }
    }

    let is_loopback = match parsed.host() {
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip == Ipv4Addr::LOCALHOST,
        Some(Host::Ipv6(ip)) => ip == Ipv6Addr::LOCALHOST,
        None => false,
    };

    if !is_loopback {
        return Err(EdgeError::NonLoopbackUrl(format!(
            "host in '{trimmed}' is not loopback (allowed: 127.0.0.1, localhost, [::1])"
        )));
    }

    Ok(parsed)
}

/// HTTP client talking exclusively to a local loopback OpenAI-compatible sidecar
/// (`llama-server` or `mlx_lm.server` running Liquid AI LFM models).
#[derive(Debug, Clone)]
pub struct LocalEdgeHttpBackend {
    base_url: Url,
    model: String,
    client: reqwest::Client,
}

impl LocalEdgeHttpBackend {
    /// Construct a new loopback-enforced local edge sidecar HTTP backend.
    pub fn new(base_url: &str, model: &str) -> Result<Self, EdgeError> {
        let parsed = validate_loopback_url(base_url)?;
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|err| EdgeError::Http(format!("failed to build HTTP client: {err}")))?;

        Ok(Self {
            base_url: parsed,
            model: model.to_string(),
            client,
        })
    }

    /// Return the validated loopback base URL.
    pub fn base_url(&self) -> &Url {
        &self.base_url
    }

    /// Return the configured edge model identifier.
    pub fn model(&self) -> &str {
        &self.model
    }

    fn endpoint(&self, path: &str) -> Result<Url, EdgeError> {
        let base = self.base_url.as_str().trim_end_matches('/');
        let suffix = path.trim_start_matches('/');
        let joined = format!("{base}/{suffix}");
        Url::parse(&joined).map_err(|err| {
            EdgeError::Http(format!("failed to construct endpoint '{joined}': {err}"))
        })
    }
}

#[derive(Debug, Deserialize)]
struct OpenAiChatResponse {
    choices: Vec<OpenAiChatChoice>,
}

#[derive(Debug, Deserialize)]
struct OpenAiChatChoice {
    message: OpenAiChatMessage,
}

#[derive(Debug, Deserialize)]
struct OpenAiChatMessage {
    content: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OpenAiEmbeddingResponse {
    data: Vec<OpenAiEmbeddingItem>,
}

#[derive(Debug, Deserialize)]
struct OpenAiEmbeddingItem {
    embedding: Vec<f32>,
}

fn strip_markdown_json_fence(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("```") {
        let rest = rest
            .strip_prefix("json")
            .or_else(|| rest.strip_prefix("JSON"))
            .unwrap_or(rest)
            .trim_start_matches(['\r', '\n']);
        if let Some(inner) = rest.strip_suffix("```") {
            return inner.trim();
        }
    }
    trimmed
}

#[async_trait]
impl EdgeInferenceBackend for LocalEdgeHttpBackend {
    async fn chat_json(&self, system_prompt: &str, user_prompt: &str) -> Result<Value, EdgeError> {
        let url = self.endpoint("/v1/chat/completions")?;
        tracing::debug!(model = %self.model, endpoint = %url, "sending local edge sidecar chat request");

        let body = json!({
            "model": self.model,
            "messages": [
                { "role": "system", "content": system_prompt },
                { "role": "user", "content": user_prompt }
            ],
            "temperature": 0.0,
            "repeat_penalty": 1.15,
            "stream": false
        });

        let response = self
            .client
            .post(url)
            .json(&body)
            .send()
            .await
            .map_err(|err| EdgeError::Http(format!("local edge chat request failed: {err}")))?;

        let status = response.status();
        if !status.is_success() {
            let text = response.text().await.unwrap_or_default();
            return Err(EdgeError::Http(format!(
                "local edge chat endpoint returned HTTP {status}: {text}"
            )));
        }

        let parsed: OpenAiChatResponse = response
            .json()
            .await
            .map_err(|err| EdgeError::InvalidResponse(format!("invalid chat envelope: {err}")))?;

        let content = parsed
            .choices
            .into_iter()
            .next()
            .and_then(|choice| choice.message.content)
            .ok_or_else(|| {
                EdgeError::InvalidResponse(
                    "local edge chat response contained no message content".into(),
                )
            })?;

        let cleaned = strip_markdown_json_fence(&content);
        serde_json::from_str::<Value>(cleaned).map_err(|err| {
            EdgeError::InvalidResponse(format!("local edge chat content is not valid JSON: {err}"))
        })
    }

    async fn embed(&self, text: &str) -> Result<Vec<f32>, EdgeError> {
        let url = self.endpoint("/v1/embeddings")?;
        tracing::debug!(model = %self.model, endpoint = %url, "sending local edge sidecar embed request");

        let body = json!({
            "model": self.model,
            "input": text
        });

        let response = self
            .client
            .post(url)
            .json(&body)
            .send()
            .await
            .map_err(|err| EdgeError::Http(format!("local edge embed request failed: {err}")))?;

        let status = response.status();
        if !status.is_success() {
            let err_text = response.text().await.unwrap_or_default();
            return Err(EdgeError::Http(format!(
                "local edge embed endpoint returned HTTP {status}: {err_text}"
            )));
        }

        let parsed: OpenAiEmbeddingResponse = response
            .json()
            .await
            .map_err(|err| EdgeError::InvalidResponse(format!("invalid embed envelope: {err}")))?;

        let vector = parsed
            .data
            .into_iter()
            .next()
            .map(|item| item.embedding)
            .ok_or_else(|| {
                EdgeError::InvalidResponse("local edge embed response contained no vectors".into())
            })?;

        if vector.is_empty() {
            return Err(EdgeError::InvalidResponse(
                "local edge embed response returned an empty vector".into(),
            ));
        }

        Ok(vector)
    }

    async fn health(&self) -> Result<bool, EdgeError> {
        let url = self.endpoint("/health")?;
        let response = self
            .client
            .get(url)
            .send()
            .await
            .map_err(|err| EdgeError::Http(format!("local edge health check failed: {err}")))?;
        Ok(response.status().is_success())
    }
}

/// Deterministic offline edge backend for unit and fail-closed testing.
#[derive(Debug, Clone)]
pub struct MockEdgeBackend {
    chat_result: Result<Value, String>,
    embed_result: Result<Vec<f32>, String>,
    health_result: Result<bool, String>,
}

impl Default for MockEdgeBackend {
    fn default() -> Self {
        Self {
            chat_result: Ok(json!({ "spans": [] })),
            embed_result: Ok(vec![0.5, 0.5, 0.5, 0.5]),
            health_result: Ok(true),
        }
    }
}

impl MockEdgeBackend {
    /// Construct a mock backend that returns a fixed JSON payload for `chat_json`.
    pub fn with_json_response(response: Value) -> Self {
        Self {
            chat_result: Ok(response),
            ..Self::default()
        }
    }

    /// Construct a mock backend that fails on every call (for fail-closed privacy tests).
    pub fn failing(reason: impl Into<String>) -> Self {
        let msg = reason.into();
        Self {
            chat_result: Err(msg.clone()),
            embed_result: Err(msg.clone()),
            health_result: Err(msg),
        }
    }

    /// Override the deterministic embedding vector returned by `embed`.
    pub fn with_embedding(mut self, embedding: Vec<f32>) -> Self {
        self.embed_result = Ok(embedding);
        self
    }

    /// Override the health status returned by `health`.
    pub fn with_health(mut self, healthy: bool) -> Self {
        self.health_result = Ok(healthy);
        self
    }
}

#[async_trait]
impl EdgeInferenceBackend for MockEdgeBackend {
    async fn chat_json(
        &self,
        _system_prompt: &str,
        _user_prompt: &str,
    ) -> Result<Value, EdgeError> {
        match &self.chat_result {
            Ok(val) => Ok(val.clone()),
            Err(msg) => Err(EdgeError::Http(msg.clone())),
        }
    }

    async fn embed(&self, _text: &str) -> Result<Vec<f32>, EdgeError> {
        match &self.embed_result {
            Ok(vec) => Ok(vec.clone()),
            Err(msg) => Err(EdgeError::Http(msg.clone())),
        }
    }

    async fn health(&self) -> Result<bool, EdgeError> {
        match &self.health_result {
            Ok(ok) => Ok(*ok),
            Err(msg) => Err(EdgeError::Http(msg.clone())),
        }
    }
}

/// L1 local semantic PII extractor powered by any [`EdgeInferenceBackend`] (e.g. Liquid AI LFM2-350M).
///
/// Implements [`lavania_privacy::LocalPiiExtractor`] with strict fail-closed semantics.
#[derive(Debug, Clone)]
pub struct LocalLfmPiiExtractor<B: EdgeInferenceBackend> {
    backend: Arc<B>,
    system_prompt: String,
}

impl<B: EdgeInferenceBackend> LocalLfmPiiExtractor<B> {
    /// Wrap an edge inference backend in a fail-closed L1 PII extractor.
    pub fn new(backend: B) -> Self {
        Self {
            backend: Arc::new(backend),
            system_prompt: DEFAULT_PII_SYSTEM_PROMPT.to_string(),
        }
    }

    /// Wrap an already-shared edge inference backend.
    pub fn from_arc(backend: Arc<B>) -> Self {
        Self {
            backend,
            system_prompt: DEFAULT_PII_SYSTEM_PROMPT.to_string(),
        }
    }

    /// Override the extraction system prompt.
    pub fn with_system_prompt(mut self, prompt: impl Into<String>) -> Self {
        self.system_prompt = prompt.into();
        self
    }

    /// Access the underlying edge backend.
    pub fn backend(&self) -> &B {
        &self.backend
    }
}

#[derive(Debug, Deserialize)]
struct RawPiiSpan {
    #[serde(default)]
    start: Option<usize>,
    #[serde(default)]
    end: Option<usize>,
    entity_type: String,
    value: String,
}

fn parse_pii_spans(text: &str, payload: &Value) -> Result<Vec<PiiSpan>, PrivacyError> {
    let items = if let Some(arr) = payload.as_array() {
        arr
    } else if let Some(obj) = payload.as_object() {
        if let Some(spans) = obj.get("spans").and_then(Value::as_array) {
            spans
        } else if let Some(entities) = obj.get("entities").and_then(Value::as_array) {
            entities
        } else {
            return Err(PrivacyError::FailClosedBlocked(
                "L1 PII response object missing 'spans' array".to_string(),
            ));
        }
    } else {
        return Err(PrivacyError::FailClosedBlocked(
            "L1 PII response must be a JSON object with 'spans' array or a JSON array".to_string(),
        ));
    };

    let mut spans = Vec::with_capacity(items.len());
    for item in items {
        let raw: RawPiiSpan = serde_json::from_value(item.clone()).map_err(|err| {
            PrivacyError::FailClosedBlocked(format!("malformed L1 PII span entry: {err}"))
        })?;

        let entity_type = raw.entity_type.trim().to_string();
        if entity_type.is_empty() || raw.value.is_empty() {
            return Err(PrivacyError::FailClosedBlocked(
                "L1 PII span contained empty entity_type or value".to_string(),
            ));
        }

        let (start, end) = match (raw.start, raw.end) {
            (Some(s), Some(e)) if s == 0 && e == 0 => {
                if let Some(pos) = text.find(&raw.value) {
                    (pos, pos + raw.value.len())
                } else {
                    (0, 0)
                }
            }
            (Some(s), Some(e)) => {
                if s > e || e > text.len() || !text.is_char_boundary(s) || !text.is_char_boundary(e)
                {
                    return Err(PrivacyError::FailClosedBlocked(format!(
                        "L1 PII span offsets [{s}..{e}] are out of bounds for input length {}",
                        text.len()
                    )));
                }
                (s, e)
            }
            (None, None) => {
                if let Some(pos) = text.find(&raw.value) {
                    (pos, pos + raw.value.len())
                } else {
                    (0, 0)
                }
            }
            _ => {
                return Err(PrivacyError::FailClosedBlocked(
                    "L1 PII span specified only one of start/end offsets".to_string(),
                ));
            }
        };

        spans.push(PiiSpan {
            start,
            end,
            entity_type,
            value: raw.value,
        });
    }

    Ok(spans)
}

fn run_edge_future<F, T>(future: F) -> Result<T, PrivacyError>
where
    F: std::future::Future<Output = Result<T, EdgeError>> + Send,
    T: Send,
{
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(|| handle.block_on(future))
                .map_err(|err| PrivacyError::FailClosedBlocked(format!("L1 backend failed: {err}")))
        }
        Ok(_) => std::thread::scope(|scope| {
            scope
                .spawn(move || {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .map_err(|err| {
                            PrivacyError::FailClosedBlocked(format!(
                                "failed to create L1 Tokio runtime: {err}"
                            ))
                        })?;
                    rt.block_on(future).map_err(|err| {
                        PrivacyError::FailClosedBlocked(format!("L1 backend failed: {err}"))
                    })
                })
                .join()
                .map_err(|_| {
                    PrivacyError::FailClosedBlocked(
                        "L1 PII extraction helper thread panicked".to_string(),
                    )
                })?
        }),
        Err(_) => {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|err| {
                    PrivacyError::FailClosedBlocked(format!(
                        "failed to create L1 Tokio runtime: {err}"
                    ))
                })?;
            rt.block_on(future)
                .map_err(|err| PrivacyError::FailClosedBlocked(format!("L1 backend failed: {err}")))
        }
    }
}

impl<B: EdgeInferenceBackend> LocalPiiExtractor for LocalLfmPiiExtractor<B> {
    fn extract_spans(&self, text: &str) -> Result<Vec<PiiSpan>, PrivacyError> {
        let json_response = run_edge_future(self.backend.chat_json(&self.system_prompt, text))?;
        parse_pii_spans(text, &json_response)
    }
}
