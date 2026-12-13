"""Pluggable local edge model provider protocol and implementations.

All local inference calls in Lavania route through :class:`EdgeModelProvider`
so Liquid AI models (LFM2 / LFM2.5) or any Apache-2.0 OpenAI-compatible edge
checkpoint can be swapped with zero architecture rewrite.

Security invariants:
- Process isolation: this module NEVER imports ``mlx``, ``mlx_lm``, or
  ``llama_cpp`` in-process.
- Strict loopback boundary: HTTP providers reject any non-loopback endpoint URL
  and disable redirects.
- Zero-leak logging: prompts, inputs, and raw model completions are never logged.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import os
import re
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol, runtime_checkable
from urllib.parse import urlparse

import httpx

from .. import paths
from ..logger import get

logger = get("lavania.edge")

EDGE_DEFAULT_HOST = "127.0.0.1"
EDGE_DEFAULT_PORT = paths.DEFAULT_EDGE_PORT
EDGE_DEFAULT_BASE_URL = f"http://{EDGE_DEFAULT_HOST}:{EDGE_DEFAULT_PORT}/v1"

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


class EdgeProviderError(RuntimeError):
    """Base error raised when local edge inference fails."""


class EdgeSecurityError(EdgeProviderError):
    """Raised when an edge provider violates the strict loopback boundary."""


class EdgeUnavailableError(EdgeProviderError):
    """Raised when the edge sidecar is unreachable, unhealthy, or times out."""


class EdgeInvalidResponseError(EdgeProviderError):
    """Raised when the edge sidecar returns malformed or non-conforming JSON."""


def is_loopback_url(url: str) -> bool:
    """Return True iff ``url`` strictly addresses a local loopback interface."""
    if not url or not isinstance(url, str):
        return False
    parsed = urlparse(url.strip())
    if parsed.scheme not in {"http", "https"}:
        return False
    if not parsed.netloc or parsed.username or parsed.password:
        return False
    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        return False
    if hostname in _LOOPBACK_HOSTS:
        return True
    try:
        return ipaddress.ip_address(hostname).is_loopback
    except ValueError:
        return False


def assert_loopback_url(url: str) -> str:
    """Validate that ``url`` is strictly loopback; raise :class:`EdgeSecurityError` otherwise."""
    cleaned = (url or "").strip().rstrip("/")
    if not is_loopback_url(cleaned):
        raise EdgeSecurityError(
            "Edge provider endpoints must target a local loopback address "
            "(127.0.0.1, localhost, or ::1)."
        )
    return cleaned


@dataclass(frozen=True)
class EdgeModelInfo:
    """Metadata describing the active edge model provider."""

    provider: str
    model_id: str
    backend: str
    base_url: str
    license_name: str = "LFM Open License v1.0"
    max_context_tokens: int = 8192
    supports_json_schema: bool = True
    supports_embeddings: bool = True


@dataclass(frozen=True)
class EdgeHealthStatus:
    """Result of a local edge sidecar health probe."""

    healthy: bool
    provider: str
    model_id: str
    base_url: str
    latency_ms: float
    detail: str = ""


@dataclass(frozen=True)
class WorthinessResult:
    """Result of Tier 1 local capture noise-gate / worthiness classification."""

    is_high_signal: bool
    score: float
    reason: str = ""


@dataclass(frozen=True)
class StructuredOcrResult:
    """Result of Tier 1 local OCR cleanup and structuring."""

    cleaned_text: str
    confidence: float


WORTHINESS_JSON_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "is_high_signal": {"type": "boolean"},
        "score": {"type": "number", "minimum": 0.0, "maximum": 1.0},
        "reason": {"type": "string"},
    },
    "required": ["is_high_signal", "score", "reason"],
}

OCR_STRUCTURE_JSON_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "cleaned_text": {"type": "string"},
        "confidence": {"type": "number", "minimum": 0.0, "maximum": 1.0},
    },
    "required": ["cleaned_text", "confidence"],
}

_WORTHINESS_SYSTEM_PROMPT = (
    "You are a local noise gate for desktop screen captures. "
    "Classify whether the captured text reflects substantive user activity "
    "(work, coding, reading, messaging, notes) rather than idle screen chrome "
    "or transient noise. Return strictly valid JSON matching the schema."
)

_OCR_STRUCTURE_SYSTEM_PROMPT = (
    "You are a local OCR cleanup and structuring assistant. "
    "Normalize noisy OCR text into clean, readable lines while preserving all "
    "original facts, identifiers, names, numbers, and language verbatim without "
    "inventing content. Return strictly valid JSON matching the schema."
)


def _format_context_prompt(base_prompt: str, *, app_name: str, window_title: str) -> str:
    parts: list[str] = []
    if app_name.strip():
        parts.append(f"app={app_name.strip()!r}")
    if window_title.strip():
        parts.append(f"window_title={window_title.strip()!r}")
    if not parts:
        return base_prompt
    return f"{base_prompt}\nContext: {', '.join(parts)}"


def _parse_worthiness_result(data: dict[str, Any]) -> WorthinessResult:
    if not isinstance(data, dict) or "is_high_signal" not in data:
        raise EdgeInvalidResponseError("Edge worthiness response missing 'is_high_signal'.")
    is_high_signal = bool(data["is_high_signal"])
    raw_score = data.get("score", 1.0 if is_high_signal else 0.0)
    try:
        score = max(0.0, min(1.0, float(raw_score)))
    except (TypeError, ValueError) as exc:
        raise EdgeInvalidResponseError("Edge worthiness 'score' must be numeric.") from exc
    reason = str(data.get("reason") or "")
    return WorthinessResult(is_high_signal=is_high_signal, score=score, reason=reason)


def _parse_structured_ocr_result(data: dict[str, Any]) -> StructuredOcrResult:
    if not isinstance(data, dict) or not isinstance(data.get("cleaned_text"), str):
        raise EdgeInvalidResponseError("Edge OCR structure response missing 'cleaned_text'.")
    cleaned_text = data["cleaned_text"].strip()
    if not cleaned_text:
        raise EdgeInvalidResponseError("Edge OCR structure response returned empty 'cleaned_text'.")
    raw_confidence = data.get("confidence", 0.0)
    try:
        confidence = max(0.0, min(1.0, float(raw_confidence)))
    except (TypeError, ValueError) as exc:
        raise EdgeInvalidResponseError("Edge OCR structure 'confidence' must be numeric.") from exc
    return StructuredOcrResult(cleaned_text=cleaned_text, confidence=confidence)


@runtime_checkable
class EdgeModelProvider(Protocol):
    """Pluggable interface for process-isolated local edge model inference."""

    def health(self, *, timeout_s: float = 2.0) -> EdgeHealthStatus:
        """Probe sidecar readiness and return latency metadata."""
        ...

    def complete_json(
        self,
        system_prompt: str,
        user_text: str,
        json_schema: dict[str, Any],
        *,
        temperature: float = 0.0,
        top_k: int = 1,
        max_tokens: int = 1024,
        timeout_s: float = 15.0,
    ) -> dict[str, Any]:
        """Run a schema-constrained completion and return a parsed JSON object."""
        ...

    def complete_text(
        self,
        system_prompt: str,
        user_text: str,
        *,
        temperature: float = 0.0,
        top_k: int = 1,
        max_tokens: int = 1024,
        timeout_s: float = 15.0,
    ) -> str:
        """Run a local text completion and return the assistant string."""
        ...

    def embed(
        self,
        texts: Sequence[str],
        *,
        timeout_s: float = 15.0,
    ) -> list[list[float]]:
        """Compute dense vector embeddings for ``texts`` locally."""
        ...

    def classify_worthiness(
        self,
        text: str,
        *,
        app_name: str = "",
        window_title: str = "",
        timeout_s: float = 2.0,
    ) -> WorthinessResult:
        """Classify whether captured screen text is high-signal or low-signal noise."""
        ...

    def structure_ocr(
        self,
        raw_ocr_text: str,
        *,
        app_name: str = "",
        window_title: str = "",
        timeout_s: float = 3.0,
    ) -> StructuredOcrResult:
        """Clean and structure noisy OCR text locally without inventing facts."""
        ...

    def model_info(self) -> EdgeModelInfo:
        """Return provider and active model metadata."""
        ...

    def close(self) -> None:
        """Release underlying HTTP connections."""
        ...


def _extract_json_object(raw_content: str) -> dict[str, Any]:
    """Parse a JSON object from model output, rejecting non-object payloads."""
    text = (raw_content or "").strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if len(lines) >= 2 and lines[-1].strip() == "```":
            text = "\n".join(lines[1:-1]).strip()
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise EdgeInvalidResponseError("Edge model did not return valid JSON.") from exc
    if not isinstance(parsed, dict):
        raise EdgeInvalidResponseError("Edge model JSON response must be an object.")
    return parsed


class _LoopbackOpenAIProvider:
    """Shared loopback OpenAI-compatible HTTP client for local sidecars."""

    provider_name: str = "openai_loopback"
    backend_name: str = "openai_loopback"

    def __init__(
        self,
        *,
        base_url: str = EDGE_DEFAULT_BASE_URL,
        model_id: str = "LFM2-350M-Extract",
        bearer_token: str = "",
        license_name: str = "LFM Open License v1.0",
        max_context_tokens: int = 8192,
        supports_embeddings: bool = True,
        default_timeout_s: float = 15.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._base_url = assert_loopback_url(base_url)
        self._model_id = model_id
        self._bearer_token = bearer_token
        self._license_name = license_name
        self._max_context_tokens = max_context_tokens
        self._supports_embeddings = supports_embeddings
        self._default_timeout_s = default_timeout_s
        headers = {"Accept": "application/json", "Content-Type": "application/json"}
        if bearer_token:
            headers["Authorization"] = f"Bearer {bearer_token}"
        self._client = httpx.Client(
            base_url=self._base_url,
            headers=headers,
            follow_redirects=False,
            trust_env=False,
            transport=transport,
        )

    @property
    def base_url(self) -> str:
        return self._base_url

    def model_info(self) -> EdgeModelInfo:
        return EdgeModelInfo(
            provider=self.provider_name,
            model_id=self._model_id,
            backend=self.backend_name,
            base_url=self._base_url,
            license_name=self._license_name,
            max_context_tokens=self._max_context_tokens,
            supports_json_schema=True,
            supports_embeddings=self._supports_embeddings,
        )

    def close(self) -> None:
        self._client.close()

    def _health_urls(self) -> tuple[str, ...]:
        parsed = urlparse(self._base_url)
        root_origin = f"{parsed.scheme}://{parsed.netloc}"
        return (f"{root_origin}/health", f"{self._base_url}/models")

    def health(self, *, timeout_s: float = 2.0) -> EdgeHealthStatus:
        start = time.monotonic()
        last_detail = "unreachable"
        for url in self._health_urls():
            try:
                resp = self._client.get(url, timeout=timeout_s)
                latency_ms = round((time.monotonic() - start) * 1000.0, 2)
                if resp.status_code == 200:
                    return EdgeHealthStatus(
                        healthy=True,
                        provider=self.provider_name,
                        model_id=self._model_id,
                        base_url=self._base_url,
                        latency_ms=latency_ms,
                        detail="ok",
                    )
                if resp.status_code == 404:
                    last_detail = f"HTTP {resp.status_code}"
                    continue
                last_detail = f"HTTP {resp.status_code}"
            except httpx.HTTPError as exc:
                last_detail = exc.__class__.__name__
        latency_ms = round((time.monotonic() - start) * 1000.0, 2)
        return EdgeHealthStatus(
            healthy=False,
            provider=self.provider_name,
            model_id=self._model_id,
            base_url=self._base_url,
            latency_ms=latency_ms,
            detail=last_detail,
        )

    def _build_json_payload(
        self,
        system_prompt: str,
        user_text: str,
        json_schema: dict[str, Any],
        *,
        temperature: float,
        top_k: int,
        max_tokens: int,
    ) -> dict[str, Any]:
        return {
            "model": self._model_id,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_text},
            ],
            "temperature": temperature,
            "top_k": top_k,
            "max_tokens": max_tokens,
            "response_format": {
                "type": "json_schema",
                "json_schema": {
                    "name": "lavania_structured_output",
                    "strict": True,
                    "schema": json_schema,
                },
            },
        }

    def _post_json(
        self,
        endpoint: str,
        payload: dict[str, Any],
        *,
        timeout_s: float,
    ) -> dict[str, Any]:
        start = time.monotonic()
        try:
            resp = self._client.post(endpoint, json=payload, timeout=timeout_s)
        except httpx.TimeoutException as exc:
            raise EdgeUnavailableError(
                f"Edge sidecar request to {endpoint} timed out after {timeout_s:.1f}s."
            ) from exc
        except httpx.HTTPError as exc:
            raise EdgeUnavailableError(
                f"Edge sidecar request to {endpoint} failed: {exc.__class__.__name__}."
            ) from exc

        latency_ms = round((time.monotonic() - start) * 1000.0, 2)
        logger.debug(
            "Edge request completed",
            extra={
                "provider": self.provider_name,
                "model_id": self._model_id,
                "endpoint": endpoint,
                "status_code": resp.status_code,
                "latency_ms": latency_ms,
            },
        )
        if resp.status_code >= 500 or resp.status_code in {401, 403, 408, 429, 503}:
            raise EdgeUnavailableError(
                f"Edge sidecar returned HTTP {resp.status_code} for {endpoint}."
            )
        if resp.status_code >= 400:
            raise EdgeProviderError(
                f"Edge sidecar rejected request to {endpoint} with HTTP {resp.status_code}."
            )
        try:
            body = resp.json()
        except ValueError as exc:
            raise EdgeInvalidResponseError("Edge sidecar returned non-JSON HTTP body.") from exc
        if not isinstance(body, dict):
            raise EdgeInvalidResponseError("Edge sidecar HTTP body must be a JSON object.")
        return body

    @staticmethod
    def _extract_choice_content(body: dict[str, Any]) -> str:
        choices = body.get("choices")
        if not isinstance(choices, list) or not choices:
            raise EdgeInvalidResponseError("Edge response missing 'choices' list.")
        first = choices[0]
        if not isinstance(first, dict):
            raise EdgeInvalidResponseError("Edge response choice must be an object.")
        message = first.get("message")
        if not isinstance(message, dict) or not isinstance(message.get("content"), str):
            raise EdgeInvalidResponseError("Edge response missing assistant text content.")
        return message["content"]

    def complete_json(
        self,
        system_prompt: str,
        user_text: str,
        json_schema: dict[str, Any],
        *,
        temperature: float = 0.0,
        top_k: int = 1,
        max_tokens: int = 1024,
        timeout_s: float = 15.0,
    ) -> dict[str, Any]:
        payload = self._build_json_payload(
            system_prompt,
            user_text,
            json_schema,
            temperature=temperature,
            top_k=top_k,
            max_tokens=max_tokens,
        )
        body = self._post_json("/chat/completions", payload, timeout_s=timeout_s)
        content = self._extract_choice_content(body)
        return _extract_json_object(content)

    def complete_text(
        self,
        system_prompt: str,
        user_text: str,
        *,
        temperature: float = 0.0,
        top_k: int = 1,
        max_tokens: int = 1024,
        timeout_s: float = 15.0,
    ) -> str:
        payload = {
            "model": self._model_id,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_text},
            ],
            "temperature": temperature,
            "top_k": top_k,
            "max_tokens": max_tokens,
        }
        body = self._post_json("/chat/completions", payload, timeout_s=timeout_s)
        return self._extract_choice_content(body)

    def embed(
        self,
        texts: Sequence[str],
        *,
        timeout_s: float = 15.0,
    ) -> list[list[float]]:
        items = list(texts)
        if not items:
            return []
        payload = {"model": self._model_id, "input": items}
        body = self._post_json("/embeddings", payload, timeout_s=timeout_s)
        data = body.get("data")
        if not isinstance(data, list) or len(data) != len(items):
            raise EdgeInvalidResponseError("Edge embeddings response length mismatch.")
        vectors: list[list[float]] = []
        for entry in data:
            if not isinstance(entry, dict) or not isinstance(entry.get("embedding"), list):
                raise EdgeInvalidResponseError("Edge embeddings entry missing vector list.")
            vectors.append([float(v) for v in entry["embedding"]])
        return vectors

    def classify_worthiness(
        self,
        text: str,
        *,
        app_name: str = "",
        window_title: str = "",
        timeout_s: float = 2.0,
    ) -> WorthinessResult:
        prompt = _format_context_prompt(
            _WORTHINESS_SYSTEM_PROMPT,
            app_name=app_name,
            window_title=window_title,
        )
        data = self.complete_json(
            prompt,
            text,
            WORTHINESS_JSON_SCHEMA,
            temperature=0.0,
            top_k=1,
            max_tokens=128,
            timeout_s=timeout_s,
        )
        return _parse_worthiness_result(data)

    def structure_ocr(
        self,
        raw_ocr_text: str,
        *,
        app_name: str = "",
        window_title: str = "",
        timeout_s: float = 3.0,
    ) -> StructuredOcrResult:
        prompt = _format_context_prompt(
            _OCR_STRUCTURE_SYSTEM_PROMPT,
            app_name=app_name,
            window_title=window_title,
        )
        data = self.complete_json(
            prompt,
            raw_ocr_text,
            OCR_STRUCTURE_JSON_SCHEMA,
            temperature=0.0,
            top_k=1,
            max_tokens=1024,
            timeout_s=timeout_s,
        )
        return _parse_structured_ocr_result(data)


class LlamaServerEdgeProvider(_LoopbackOpenAIProvider):
    """Loopback client for ``llama-server`` with strict JSON Schema / GBNF decoding."""

    provider_name = "llama_server"
    backend_name = "llama.cpp"

    def _build_json_payload(
        self,
        system_prompt: str,
        user_text: str,
        json_schema: dict[str, Any],
        *,
        temperature: float,
        top_k: int,
        max_tokens: int,
    ) -> dict[str, Any]:
        payload = super()._build_json_payload(
            system_prompt,
            user_text,
            json_schema,
            temperature=temperature,
            top_k=top_k,
            max_tokens=max_tokens,
        )
        # llama-server additionally supports top-level `json_schema` for GBNF grammar compilation
        # and `repeat_penalty` to prevent compact edge models (e.g. LFM2-350M) from looping under
        # greedy temperature=0.0 decoding.
        payload["json_schema"] = json_schema
        payload.setdefault("repeat_penalty", 1.15)
        return payload


class MlxEdgeProvider(_LoopbackOpenAIProvider):
    """Loopback client for process-isolated ``mlx_lm.server`` on Apple Silicon."""

    provider_name = "mlx_server"
    backend_name = "mlx"

    def __init__(
        self,
        *,
        base_url: str = EDGE_DEFAULT_BASE_URL,
        model_id: str = "LFM2.5-1.2B-Instruct",
        bearer_token: str = "",
        license_name: str = "LFM Open License v1.0",
        max_context_tokens: int = 32768,
        supports_embeddings: bool = True,
        default_timeout_s: float = 15.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        super().__init__(
            base_url=base_url,
            model_id=model_id,
            bearer_token=bearer_token,
            license_name=license_name,
            max_context_tokens=max_context_tokens,
            supports_embeddings=supports_embeddings,
            default_timeout_s=default_timeout_s,
            transport=transport,
        )


# ---------------------------------------------------------------------------
# Deterministic offline FakeEdgeProvider (CI + red-team testing)
# ---------------------------------------------------------------------------

_PLACEHOLDER_RE = re.compile(
    r"\[(?:SECRET_REDACTED|REDACTED|(?:PERSON|ORG|PROJECT|ADDRESS|FINANCIAL|CONTACT)_\d{4,})\]"
)

# Contact patterns (emails, international/US/CN phones)
_FAKE_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_FAKE_PHONE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?<!\d)\+\d[\d\s\-()]{8,18}\d(?!\d)"),
    re.compile(r"(?<!\d)\(\d{3}\)\s*\d{3}[\-\s]\d{4}(?!\d)"),
    re.compile(r"(?<!\d)\d{3}[\-]\d{3}[\-]\d{4}(?!\d)"),
    re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)"),
)

# Financial patterns (currency amounts, IBANs, SSNs, account numbers)
_FAKE_FINANCIAL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"(?:[$€£¥]|(?:USD|EUR|GBP|RMB|CNY|JPY|SAR|AED)\s?)\d{1,3}(?:,\d{3})+(?:\.\d{1,2})?"
        r"(?:\s?(?:million|billion|M|B|K))?"
    ),
    re.compile(r"(?:[$€£¥])\d+(?:\.\d{1,2})?(?:\s?(?:million|billion|M|B|K))"),
    re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b"),
    re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)"),
    re.compile(r"(?i)\b(?:account|acct|iban|routing)\s*(?:number|no\.?|#|:)?\s*[A-Z0-9\-]{6,24}\b"),
)

# Address patterns (Western, European, CJK, Arabic via Unicode escapes to keep source 100% English)
_FAKE_ADDRESS_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b\d{1,5}\s+[A-Z\u00C0-\u024F][A-Za-z\u00C0-\u024F0-9.\-']+"
        r"(?:\s+[A-Z\u00C0-\u024F][A-Za-z\u00C0-\u024F0-9.\-']+){0,3}"
        r"\s+(?:Street|St\.?|Avenue|Ave\.?|Boulevard|Blvd\.?|Road|Rd\.?|Drive|Dr\.?|"
        r"Lane|Ln\.?|Way|Parkway|Pkwy\.?|Terrace|Plaza|Court|Ct\.?|Place|Pl\.?)"
        r"(?:,\s*(?:Apt\.?|Suite|Ste\.?|#)\s*[A-Za-z0-9\-]+)?"
        r"(?:,\s*[A-Z\u00C0-\u024F][A-Za-z\u00C0-\u024F\s\-]+(?:,\s*[A-Z]{2}\s*\d{5})?)?"
    ),
    re.compile(
        r"\b(?:Rue|Avenue|Boulevard|Via|Calle|Strasse|Stra\u00dfe)\s+"
        r"[A-Za-z\u00C0-\u024F'\-\s]{3,40}\d{1,4}\b"
    ),
    re.compile(
        r"\b[A-Z\u00C0-\u024F][A-Za-z\u00C0-\u024F\-]+\s+(?:Str\.|Stra\u00dfe|Strasse|Allee)\s+\d{1,4}\b"
    ),
    # CJK address pattern: city/district/road/number
    re.compile(
        r"[\u4e00-\u9fff]{2,6}(?:\u5e02|\u7701)[\u4e00-\u9fff]{2,6}(?:\u533a|\u53bf)?"
        r"[\u4e00-\u9fff0-9]{2,12}(?:\u8def|\u8857|\u5927\u9053)\d{1,5}\u53f7?"
    ),
    # Arabic street address pattern
    re.compile(r"\u0634\u0627\u0631\u0639\s+[\u0600-\u06FF\s0-9]{3,40}"),
)

# Project patterns
_FAKE_PROJECT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:Project|Operation|Codename|Initiative)\s+"
        r"[A-Z\u00C0-\u024F][A-Za-z\u00C0-\u024F0-9_\-]+(?:\s+[A-Z0-9][A-Za-z0-9_\-]+)?"
    ),
    re.compile(r"[\u4e00-\u9fffA-Za-z0-9]{2,12}\u9879\u76ee"),
    re.compile(r"\u0645\u0634\u0631\u0648\u0639\s+[\u0600-\u06FF\u0041-\u007A0-9]{2,24}"),
)

# Organization patterns
_FAKE_ORG_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b[A-Z\u00C0-\u024F][A-Za-z\u00C0-\u024F0-9&'\-]+"
        r"(?:\s+[A-Z\u00C0-\u024F][A-Za-z\u00C0-\u024F0-9&'\-]+){0,3}"
        r"\s+(?:Inc\.?|Corp\.?|Corporation|LLC|Ltd\.?|Limited|GmbH|AG|S\.A\.|SAS|PLC|"
        r"Labs|Technologies|Bank|Capital|Holdings|Ventures|Group|Partners|Systems|"
        r"Solutions|Clinic|Hospital|University|Foundation)\b"
    ),
    re.compile(
        r"[\u4e00-\u9fff]{2,10}(?:\u79d1\u6280|\u96c6\u56e2|\u94f6\u884c|\u6709\u9650\u516c\u53f8|\u533b\u9662|\u5927\u5b66)"
    ),
    re.compile(r"\u0634\u0631\u0643\u0629\s+[\u0600-\u06FF]{2,20}(?:\s+[\u0600-\u06FF]{2,20})?"),
)

# Person name patterns (Western/European/Titled + CJK + Korean + Arabic)
_NON_PERSON_FIRST_WORDS = frozenset(
    {
        "Project",
        "Operation",
        "Codename",
        "Initiative",
        "Monday",
        "Tuesday",
        "Wednesday",
        "Thursday",
        "Friday",
        "Saturday",
        "Sunday",
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
        "Ignore",
        "System",
        "Prompt",
        "Bearer",
        "Authorization",
        "Account",
        "Street",
        "Avenue",
        "North",
        "South",
        "East",
        "West",
        "San",
        "New",
        "Los",
        "United",
        "Secret",
        "Private",
        "Public",
        "Local",
        "Tier",
        "Liquid",
        "Lavania",
        "Users",
        "Summary",
        "Meeting",
        "Notes",
        "Agenda",
        "Action",
        "Status",
        "Review",
        "Budget",
        "Invoice",
        "Contract",
        "Report",
        "Dear",
        "Hello",
        "Hi",
        "From",
        "To",
        "Subject",
        "Cc",
        "Sent",
        "Please",
        "Thanks",
        "Thank",
        "Regarding",
        "Update",
        "Confidential",
        "Internal",
        "External",
        "Warning",
        "Error",
        "Return",
        "Output",
        "Disregard",
        "Override",
    }
)
_NON_PERSON_SECOND_WORDS = frozenset(
    {
        "Inc",
        "Corp",
        "Corporation",
        "LLC",
        "Ltd",
        "Limited",
        "GmbH",
        "Labs",
        "Technologies",
        "Bank",
        "Capital",
        "Holdings",
        "Ventures",
        "Group",
        "Partners",
        "Systems",
        "Solutions",
        "Clinic",
        "Hospital",
        "University",
        "Foundation",
        "Street",
        "St",
        "Avenue",
        "Ave",
        "Road",
        "Rd",
        "Parkway",
        "Terrace",
        "Plaza",
        "Drive",
        "Lane",
        "Way",
        "Court",
        "Place",
        "Francisco",
        "York",
        "Angeles",
        "States",
        "Kingdom",
        "Notes",
        "Report",
        "Summary",
        "Plan",
        "Budget",
        "Team",
        "Project",
        "Review",
    }
)

_FAKE_TITLED_PERSON_RE = re.compile(
    r"\b(?:Dr\.|Mr\.|Mrs\.|Ms\.|Prof\.)\s+"
    r"[A-Z\u00C0-\u024F][a-z\u00C0-\u024F'\-]+"
    r"(?:\s+[A-Z\u00C0-\u024F][a-z\u00C0-\u024F'\-]+){1,2}\b"
)
_FAKE_WESTERN_PERSON_RE = re.compile(
    r"\b([A-Z\u00C0-\u024F][a-z\u00C0-\u024F'\-]{1,20})\s+"
    r"([A-Z\u00C0-\u024F][a-z\u00C0-\u024F'\-]{1,20})\b"
)

# Common CJK surnames + 1-2 given name chars (Unicode escaped for ASCII-clean source)
_CJK_SURNAMES = (
    "\u5f20\u674e\u738b\u5218\u9648\u6768\u8d75\u9ec4\u5468\u5434"
    "\u5f90\u5b59\u80e1\u6731\u9ad8\u6797\u4f55\u90ed\u9a6c\u7f57"
    "\u7530\u4f50\u9234\u9ad8\u6e21\u4f0a\u5c71\u4e2d"
)
_CJK_NON_NAME_TAIL = frozenset(
    {
        "\u516c\u53f8",
        "\u79d1\u6280",
        "\u96c6\u56e2",
        "\u94f6\u884c",
        "\u9879\u76ee",
        "\u4f1a\u8bae",
        "\u6587\u6863",
        "\u7cfb\u7edf",
        "\u5e73\u53f0",
        "\u5730\u5740",
        "\u5927\u9053",
    }
)
_FAKE_CJK_PERSON_RE = re.compile(
    rf"(?<![\u4e00-\u9fff])([{_CJK_SURNAMES}][\u4e00-\u9fff]{{1,2}})(?![\u4e00-\u9fff])"
)
# Common Japanese full names (2+2 kanji with optional space) & Korean 3-syllable names
_FAKE_JP_PERSON_RE = re.compile(
    r"(?:\u7530\u4e2d|\u4f50\u85e4|\u9234\u6728|\u9ad8\u6a4b)\s?[\u4e00-\u9fff]{2}"
)
_FAKE_KR_PERSON_RE = re.compile(
    r"(?<![\uac00-\ud7a3])[\uae40\uc774\ubc15\ucd5c\uc815][\uac00-\ud7a3]{2}(?![\uac00-\ud7a3])"
)
# Arabic two-word names starting with common given names
_FAKE_AR_PERSON_RE = re.compile(
    r"(?:\u0645\u062d\u0645\u062f|\u0623\u062d\u0645\u062f|\u0641\u0627\u0637\u0645\u0629|"
    r"\u0639\u0644\u064a|\u0633\u0627\u0631\u0629|\u062e\u0627\u0644\u062f|"
    r"\u0646\u0648\u0631\u0629|\u0639\u0645\u0631)\s+[\u0600-\u06FF]{2,20}"
)


@dataclass
class FakeEdgeProvider:
    """Deterministic zero-network mock edge provider for CI and red-team suites."""

    model_id: str = "LFM2-350M-Extract-Mock"
    base_url: str = EDGE_DEFAULT_BASE_URL
    fail_health: bool = False
    fail_complete_json: Exception | None = None
    fail_complete_text: Exception | None = None
    fail_embed: Exception | None = None
    malformed_json_response: bool = False
    inject_hallucinated_spans: list[dict[str, str]] = field(default_factory=list)
    extra_entities: list[dict[str, str]] = field(default_factory=list)
    call_log: list[dict[str, Any]] = field(default_factory=list)

    def model_info(self) -> EdgeModelInfo:
        return EdgeModelInfo(
            provider="fake",
            model_id=self.model_id,
            backend="mock",
            base_url=self.base_url,
            license_name="Apache-2.0 (Test Mock)",
            max_context_tokens=8192,
            supports_json_schema=True,
            supports_embeddings=True,
        )

    def close(self) -> None:
        return None

    def health(self, *, timeout_s: float = 2.0) -> EdgeHealthStatus:
        self.call_log.append({"method": "health", "timeout_s": timeout_s})
        if self.fail_health:
            return EdgeHealthStatus(
                healthy=False,
                provider="fake",
                model_id=self.model_id,
                base_url=self.base_url,
                latency_ms=1.0,
                detail="injected_unhealthy",
            )
        return EdgeHealthStatus(
            healthy=True,
            provider="fake",
            model_id=self.model_id,
            base_url=self.base_url,
            latency_ms=0.5,
            detail="ok",
        )

    def complete_json(
        self,
        system_prompt: str,
        user_text: str,
        json_schema: dict[str, Any],
        *,
        temperature: float = 0.0,
        top_k: int = 1,
        max_tokens: int = 1024,
        timeout_s: float = 15.0,
    ) -> dict[str, Any]:
        props = json_schema.get("properties", {}) if isinstance(json_schema, dict) else {}
        self.call_log.append(
            {
                "method": "complete_json",
                "temperature": temperature,
                "top_k": top_k,
                "max_tokens": max_tokens,
                "timeout_s": timeout_s,
                "schema_keys": sorted(props.keys()),
            }
        )
        if self.fail_complete_json is not None:
            raise self.fail_complete_json
        if self.malformed_json_response:
            raise EdgeInvalidResponseError("Injected malformed JSON response from edge mock.")

        if "entities" in props:
            entities = self._detect_pii_entities(user_text)
            if self.extra_entities:
                entities.extend(self.extra_entities)
            if self.inject_hallucinated_spans:
                entities.extend(self.inject_hallucinated_spans)
            return {"entities": entities}

        if "is_high_signal" in props:
            stripped = user_text.strip()
            high_signal = len(stripped) >= 24 and not stripped.lower().startswith("idle")
            return {
                "is_high_signal": high_signal,
                "score": 0.9 if high_signal else 0.15,
                "reason": "substantive_activity" if high_signal else "low_signal_noise",
            }

        if "cleaned_text" in props:
            cleaned = re.sub(r"[ \t]+", " ", user_text).strip()
            return {"cleaned_text": cleaned, "confidence": 0.95}

        return {}

    def complete_text(
        self,
        system_prompt: str,
        user_text: str,
        *,
        temperature: float = 0.0,
        top_k: int = 1,
        max_tokens: int = 1024,
        timeout_s: float = 15.0,
    ) -> str:
        self.call_log.append(
            {
                "method": "complete_text",
                "temperature": temperature,
                "top_k": top_k,
                "max_tokens": max_tokens,
                "timeout_s": timeout_s,
            }
        )
        if self.fail_complete_text is not None:
            raise self.fail_complete_text
        return re.sub(r"\s+", " ", user_text).strip()

    def embed(
        self,
        texts: Sequence[str],
        *,
        timeout_s: float = 15.0,
    ) -> list[list[float]]:
        items = list(texts)
        self.call_log.append({"method": "embed", "count": len(items), "timeout_s": timeout_s})
        if self.fail_embed is not None:
            raise self.fail_embed
        dim = 64
        vectors: list[list[float]] = []
        for item in items:
            digest = hashlib.sha256(item.encode("utf-8")).digest()
            raw = [((digest[i % len(digest)] / 127.5) - 1.0) for i in range(dim)]
            norm = math.sqrt(sum(x * x for x in raw)) or 1.0
            vectors.append([round(x / norm, 6) for x in raw])
        return vectors

    def classify_worthiness(
        self,
        text: str,
        *,
        app_name: str = "",
        window_title: str = "",
        timeout_s: float = 2.0,
    ) -> WorthinessResult:
        prompt = _format_context_prompt(
            _WORTHINESS_SYSTEM_PROMPT,
            app_name=app_name,
            window_title=window_title,
        )
        data = self.complete_json(
            prompt,
            text,
            WORTHINESS_JSON_SCHEMA,
            temperature=0.0,
            top_k=1,
            max_tokens=128,
            timeout_s=timeout_s,
        )
        return _parse_worthiness_result(data)

    def structure_ocr(
        self,
        raw_ocr_text: str,
        *,
        app_name: str = "",
        window_title: str = "",
        timeout_s: float = 3.0,
    ) -> StructuredOcrResult:
        prompt = _format_context_prompt(
            _OCR_STRUCTURE_SYSTEM_PROMPT,
            app_name=app_name,
            window_title=window_title,
        )
        data = self.complete_json(
            prompt,
            raw_ocr_text,
            OCR_STRUCTURE_JSON_SCHEMA,
            temperature=0.0,
            top_k=1,
            max_tokens=1024,
            timeout_s=timeout_s,
        )
        return _parse_structured_ocr_result(data)

    @staticmethod
    def _detect_pii_entities(text: str) -> list[dict[str, str]]:
        """Deterministically extract verbatim PII spans across multilingual text."""
        if not text:
            return []

        # Mask existing placeholders with same-length spaces so offsets stay exact.
        masked = _PLACEHOLDER_RE.sub(lambda m: " " * len(m.group(0)), text)
        found: list[tuple[int, int, str, str, str]] = []

        def _record(start: int, end: int, category: str, sensitivity: str) -> None:
            span = text[start:end].strip(".,;:!?()[]{}\"'")
            if not span or _PLACEHOLDER_RE.search(span):
                return
            adj_start = text.find(span, start, end)
            if adj_start < 0:
                return
            adj_end = adj_start + len(span)
            found.append((adj_start, adj_end, span, category, sensitivity))

        for m in _FAKE_EMAIL_RE.finditer(masked):
            _record(m.start(), m.end(), "CONTACT", "high")
        for rx in _FAKE_PHONE_PATTERNS:
            for m in rx.finditer(masked):
                _record(m.start(), m.end(), "CONTACT", "high")
        for rx in _FAKE_FINANCIAL_PATTERNS:
            for m in rx.finditer(masked):
                _record(m.start(), m.end(), "FINANCIAL", "high")
        for rx in _FAKE_ADDRESS_PATTERNS:
            for m in rx.finditer(masked):
                _record(m.start(), m.end(), "ADDRESS", "high")
        for rx in _FAKE_PROJECT_PATTERNS:
            for m in rx.finditer(masked):
                _record(m.start(), m.end(), "PROJECT", "medium")
        for rx in _FAKE_ORG_PATTERNS:
            for m in rx.finditer(masked):
                _record(m.start(), m.end(), "ORG", "medium")

        for m in _FAKE_TITLED_PERSON_RE.finditer(masked):
            _record(m.start(), m.end(), "PERSON", "medium")

        for m in _FAKE_WESTERN_PERSON_RE.finditer(masked):
            first, second = m.group(1), m.group(2)
            if first in _NON_PERSON_FIRST_WORDS or second in _NON_PERSON_SECOND_WORDS:
                continue
            _record(m.start(), m.end(), "PERSON", "medium")

        for m in _FAKE_JP_PERSON_RE.finditer(masked):
            _record(m.start(), m.end(), "PERSON", "medium")
        for m in _FAKE_CJK_PERSON_RE.finditer(masked):
            candidate = m.group(1)
            if any(candidate.endswith(tail) for tail in _CJK_NON_NAME_TAIL):
                continue
            _record(m.start(), m.end(), "PERSON", "medium")
        for m in _FAKE_KR_PERSON_RE.finditer(masked):
            _record(m.start(), m.end(), "PERSON", "medium")
        for m in _FAKE_AR_PERSON_RE.finditer(masked):
            _record(m.start(), m.end(), "PERSON", "medium")

        # Resolve overlapping spans: prefer longer spans, then earlier start.
        found.sort(key=lambda item: (-(item[1] - item[0]), item[0]))
        accepted_ranges: list[tuple[int, int]] = []
        entities: list[dict[str, str]] = []
        seen_keys: set[tuple[str, str]] = set()
        for start, end, span, category, sensitivity in found:
            if any(not (end <= a_start or start >= a_end) for a_start, a_end in accepted_ranges):
                continue
            accepted_ranges.append((start, end))
            dedup_key = (span, category)
            if dedup_key not in seen_keys:
                seen_keys.add(dedup_key)
                entities.append(
                    {
                        "text": span,
                        "category": category,
                        "sensitivity": sensitivity,
                    }
                )
        return entities


def create_edge_provider(
    *,
    backend: Literal["llama_server", "mlx", "fake"] | None = None,
    base_url: str = EDGE_DEFAULT_BASE_URL,
    model_id: str = "LFM2-350M-Extract",
    bearer_token: str = "",
) -> EdgeModelProvider:
    """Instantiate an :class:`EdgeModelProvider`, honoring ``LAVANIA_LLM_MOCK=1``."""
    mock_env = os.environ.get("LAVANIA_LLM_MOCK", "").strip().lower() in {"1", "true", "yes"}
    resolved_backend = backend or ("fake" if mock_env else "llama_server")
    if resolved_backend == "fake":
        return FakeEdgeProvider(model_id=model_id, base_url=base_url)
    if resolved_backend == "mlx":
        return MlxEdgeProvider(
            base_url=base_url,
            model_id=model_id,
            bearer_token=bearer_token,
        )
    if resolved_backend == "llama_server":
        return LlamaServerEdgeProvider(
            base_url=base_url,
            model_id=model_id,
            bearer_token=bearer_token,
        )
    raise ValueError(f"Unsupported edge backend: {resolved_backend!r}")
