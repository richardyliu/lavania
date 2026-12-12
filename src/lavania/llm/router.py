"""Tier 0 / Tier 1 / Tier 2 LLM Router with Strict Fail-Closed Outbound Guard.

Routing tiers:
- **Tier 0** (`TIER_0_DETERMINISTIC`): Deterministic / SQLite FTS5 lexical
  operations — zero LLM calls, zero network access.
- **Tier 1** (`TIER_1_EDGE`): Process-isolated local Liquid AI Edge Sidecar
  strictly bound to loopback (``127.0.0.1:8743``).
- **Tier 2 Sovereign Local** (`TIER_2_SOVEREIGN_LOCAL`): Local loopback deep
  reasoning endpoint (for example, batch ``LFM2.5-24B-A2B`` or local Ollama).
- **Tier 2 Cloud** (`TIER_2_CLOUD`): Any non-loopback LLM endpoint. MUST pass
  through :class:`PrivacyFirewall.protect_outbound` before any bytes leave
  localhost. If L1 or L2 fails, the request is enqueued to the local retry
  queue and :class:`PrivacyFailClosedError` is raised — plaintext NEVER leaves
  the machine.
"""

from __future__ import annotations

import json
import re
import threading
import uuid
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Protocol, runtime_checkable

from ..edge.provider import EdgeModelProvider, EdgeSecurityError, is_loopback_url
from ..logger import get
from ..privacy.firewall import (
    FirewallProtectionResult,
    PrivacyFailClosedError,
    PrivacyFirewall,
    scrub_l0_hard_secrets,
)
from ..privacy.vault import SECRET_REDACTED_MASK

logger = get("lavania.llm.router")

_VAULT_TOKEN_RE = re.compile(r"\[(?:PERSON|ORG|PROJECT|ADDRESS|FINANCIAL|CONTACT)_\d{4,}\]")
_SECRET_JSON_KEY_RE = re.compile(
    r"(?i)^(?:password|passwd|pwd|secret|api[_\-]?key|access[_\-]?token|"
    r"refresh[_\-]?token|auth[_\-]?token|private[_\-]?key|authorization)$"
)


def is_loopback_endpoint(url: str) -> bool:
    """Return True iff ``url`` strictly targets a local loopback interface."""
    return is_loopback_url(url)


class ModelTier(StrEnum):
    """Execution tier selected by :class:`ModelRouter`."""

    TIER_0_DETERMINISTIC = "tier0"
    TIER_1_EDGE = "tier1"
    TIER_2_SOVEREIGN_LOCAL = "tier2_local"
    TIER_2_CLOUD = "tier2_cloud"


@dataclass(frozen=True)
class PendingOutboundItem:
    """Metadata record for a cloud Tier 2 request blocked by Fail-Closed policy.

    Stored locally for deferred retry once the local edge sidecar or vault
    recovers. Never logged with plaintext payloads.
    """

    request_id: str
    endpoint_url: str
    model: str
    capture_id: str | None
    failed_stage: str
    reason: str
    queued_at: str
    attempt_count: int = 1


class OutboundRetryQueue:
    """Thread-safe local retry queue for Fail-Closed deferred Tier 2 jobs."""

    def __init__(self, *, max_items: int = 1000) -> None:
        self._lock = threading.RLock()
        self._items: deque[PendingOutboundItem] = deque(maxlen=max_items)

    def enqueue(
        self,
        *,
        endpoint_url: str,
        model: str,
        capture_id: str | None,
        failed_stage: str,
        reason: str,
    ) -> PendingOutboundItem:
        item = PendingOutboundItem(
            request_id=uuid.uuid4().hex,
            endpoint_url=endpoint_url,
            model=model,
            capture_id=capture_id,
            failed_stage=failed_stage,
            reason=reason,
            queued_at=datetime.now(UTC).isoformat(),
        )
        with self._lock:
            self._items.append(item)
        return item

    def pop_next(self) -> PendingOutboundItem | None:
        with self._lock:
            if not self._items:
                return None
            return self._items.popleft()

    def snapshot(self) -> tuple[PendingOutboundItem, ...]:
        with self._lock:
            return tuple(self._items)

    def clear(self) -> int:
        with self._lock:
            count = len(self._items)
            self._items.clear()
            return count

    def __len__(self) -> int:
        with self._lock:
            return len(self._items)


_DEFAULT_RETRY_QUEUE = OutboundRetryQueue()


def get_default_retry_queue() -> OutboundRetryQueue:
    """Return the process-wide Fail-Closed retry queue for blocked outbound calls."""
    return _DEFAULT_RETRY_QUEUE


def _protect_text_or_json(text: str, transform: Callable[[str], str]) -> str:
    """Apply ``transform`` to plain text or recursively to string values inside JSON text."""
    if not text or not text.strip():
        return text
    stripped = text.strip()
    if stripped.startswith(("{", "[")):
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError:
            return transform(text)
        if isinstance(parsed, (dict, list)):
            return json.dumps(protect_structured_value(parsed, transform), ensure_ascii=False)
    return transform(text)


def protect_structured_value(value: Any, transform: Callable[[str], str]) -> Any:
    """Recursively protect strings inside nested dicts, lists, and JSON values.

    Never mutates ``value`` in place. Values under known secret-bearing JSON keys
    (for example ``password`` or ``api_key``) are masked irreversibly as
    ``[SECRET_REDACTED]`` without ever entering ``pseudonym_vault``.
    """
    if isinstance(value, str):
        return _protect_text_or_json(value, transform)
    if isinstance(value, list):
        return [protect_structured_value(item, transform) for item in value]
    if isinstance(value, tuple):
        return tuple(protect_structured_value(item, transform) for item in value)
    if isinstance(value, dict):
        protected_dict: dict[Any, Any] = {}
        for k, v in value.items():
            clean_key = scrub_l0_hard_secrets(k).scrubbed_text if isinstance(k, str) else k
            if (
                isinstance(k, str)
                and _SECRET_JSON_KEY_RE.match(k.strip())
                and isinstance(v, str)
                and v.strip()
            ):
                protected_dict[clean_key] = SECRET_REDACTED_MASK
            else:
                protected_dict[clean_key] = protect_structured_value(v, transform)
        return protected_dict
    return value


def _protect_content_block(block: Any, transform: Callable[[str], str]) -> Any:
    """Protect text inside an Anthropic/OpenAI content block while preserving metadata."""
    if isinstance(block, str):
        return _protect_text_or_json(block, transform)
    if not isinstance(block, dict):
        return block

    copied = dict(block)
    block_type = copied.get("type")
    if block_type == "image":
        return copied
    if isinstance(copied.get("text"), str):
        copied["text"] = _protect_text_or_json(copied["text"], transform)
    if "content" in copied:
        copied["content"] = _protect_message_content(copied["content"], transform)
    if block_type == "tool_use" and "input" in copied:
        copied["input"] = protect_structured_value(copied["input"], transform)
    return copied


def _protect_message_content(content: Any, transform: Callable[[str], str]) -> Any:
    """Protect message content whether string, block list, or structured payload."""
    if content is None:
        return None
    if isinstance(content, str):
        return _protect_text_or_json(content, transform)
    if isinstance(content, list):
        return [_protect_content_block(block, transform) for block in content]
    if isinstance(content, dict):
        return protect_structured_value(content, transform)
    return content


def _protect_tool_call(tool_call: Any, transform: Callable[[str], str]) -> Any:
    """Protect serialized or structured arguments on an outbound assistant tool call."""
    if not isinstance(tool_call, dict):
        return tool_call
    copied = dict(tool_call)
    fn = copied.get("function")
    if isinstance(fn, dict):
        fn_copy = dict(fn)
        args = fn_copy.get("arguments")
        if isinstance(args, str):
            fn_copy["arguments"] = _protect_text_or_json(args, transform)
        elif isinstance(args, (dict, list)):
            fn_copy["arguments"] = protect_structured_value(args, transform)
        copied["function"] = fn_copy
    return copied


def transform_messages(
    messages: list[dict[str, Any]],
    transform: Callable[[str], str],
) -> list[dict[str, Any]]:
    """Return a protected copy of OpenAI/Anthropic-shaped messages without mutating inputs."""
    out: list[dict[str, Any]] = []
    for msg in messages:
        copied = dict(msg)
        if "content" in copied:
            copied["content"] = _protect_message_content(copied["content"], transform)
        if isinstance(copied.get("reasoning_content"), str):
            copied["reasoning_content"] = _protect_text_or_json(
                copied["reasoning_content"], transform
            )
        if isinstance(copied.get("tool_calls"), list):
            copied["tool_calls"] = [
                _protect_tool_call(tc, transform) for tc in copied["tool_calls"]
            ]
        out.append(copied)
    return out


def protect_messages_outbound(
    messages: list[dict[str, Any]],
    firewall: PrivacyFirewall,
    *,
    capture_id: str | None = None,
) -> list[dict[str, Any]]:
    """Run 3-layer ``L0 -> L1 -> L2`` protection across all outbound message text."""
    return transform_messages(
        messages,
        lambda text: firewall.protect_outbound(text, capture_id=capture_id).protected_text,
    )


def scrub_messages_l0(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Run L0 deterministic hard-secret scrubbing across all message text (loopback path)."""
    return transform_messages(
        messages,
        lambda text: scrub_l0_hard_secrets(text).scrubbed_text,
    )


def rehydrate_text_or_json(text: str, rehydrate_fn: Callable[[str], str]) -> str:
    """Selectively rehydrate vault tokens in plain text or recursively inside JSON strings."""
    if not text or not _VAULT_TOKEN_RE.search(text):
        return text
    stripped = text.strip()
    if stripped.startswith(("{", "[")):
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError:
            return rehydrate_fn(text)
        if isinstance(parsed, (dict, list)):
            return json.dumps(
                rehydrate_structured_value(parsed, rehydrate_fn),
                ensure_ascii=False,
            )
    return rehydrate_fn(text)


def rehydrate_structured_value(value: Any, rehydrate_fn: Callable[[str], str]) -> Any:
    """Recursively rehydrate vault tokens inside nested dicts, lists, and strings."""
    if isinstance(value, str):
        return rehydrate_text_or_json(value, rehydrate_fn)
    if isinstance(value, list):
        return [rehydrate_structured_value(item, rehydrate_fn) for item in value]
    if isinstance(value, tuple):
        return tuple(rehydrate_structured_value(item, rehydrate_fn) for item in value)
    if isinstance(value, dict):
        return {k: rehydrate_structured_value(v, rehydrate_fn) for k, v in value.items()}
    return value


@runtime_checkable
class Tier2Client(Protocol):
    """Transport interface for Tier 2 deep reasoning completions."""

    def complete(
        self,
        *,
        endpoint_url: str,
        model: str,
        system_prompt: str,
        user_text: str,
        timeout_s: float = 60.0,
    ) -> str:
        """Execute a Tier 2 completion request and return assistant text."""
        ...


@dataclass
class FakeTier2Client:
    """Deterministic in-memory Tier 2 client for offline CI and red-team verification."""

    response_template: str = "Summary: {user_text}"
    received_calls: list[dict[str, Any]] = field(default_factory=list)
    fail_with: Exception | None = None

    def complete(
        self,
        *,
        endpoint_url: str,
        model: str,
        system_prompt: str,
        user_text: str,
        timeout_s: float = 60.0,
    ) -> str:
        self.received_calls.append(
            {
                "endpoint_url": endpoint_url,
                "model": model,
                "system_prompt": system_prompt,
                "user_text": user_text,
                "timeout_s": timeout_s,
            }
        )
        if self.fail_with is not None:
            raise self.fail_with
        return self.response_template.format(user_text=user_text)


@dataclass(frozen=True)
class Tier2RouteResult:
    """Result of a Tier 2 routed inference call."""

    tier: ModelTier
    endpoint_url: str
    model: str
    sent_text: str
    raw_response: str
    final_response: str
    protection: FirewallProtectionResult | None = None


class ModelRouter:
    """Unified Tier 0 / Tier 1 / Tier 2 router enforcing the zero-leak boundary."""

    def __init__(
        self,
        *,
        edge_provider: EdgeModelProvider,
        firewall: PrivacyFirewall,
        tier2_endpoint_url: str,
        tier2_model: str = "claude-sonnet-4-5",
        tier2_client: Tier2Client | None = None,
        retry_queue: OutboundRetryQueue | None = None,
        tier0_handler: Callable[[str], Any] | None = None,
        scrub_l0_on_local: bool = True,
    ) -> None:
        self._edge_provider = edge_provider
        self._firewall = firewall
        self._tier2_endpoint_url = tier2_endpoint_url
        self._tier2_model = tier2_model
        self._tier2_client: Tier2Client = tier2_client or FakeTier2Client()
        self._retry_queue = retry_queue if retry_queue is not None else OutboundRetryQueue()
        self._tier0_handler = tier0_handler
        self._scrub_l0_on_local = scrub_l0_on_local

    @property
    def retry_queue(self) -> OutboundRetryQueue:
        return self._retry_queue

    @property
    def firewall(self) -> PrivacyFirewall:
        return self._firewall

    @property
    def edge_provider(self) -> EdgeModelProvider:
        return self._edge_provider

    def resolve_tier2_route(self, endpoint_url: str | None = None) -> ModelTier:
        """Classify a Tier 2 endpoint as Sovereign Local (loopback) or Cloud."""
        target = endpoint_url or self._tier2_endpoint_url
        if is_loopback_endpoint(target):
            return ModelTier.TIER_2_SOVEREIGN_LOCAL
        return ModelTier.TIER_2_CLOUD

    def run_tier0(self, query: str) -> Any:
        """Execute a deterministic / FTS5 Tier 0 operation with zero LLM usage."""
        if self._tier0_handler is None:
            return {"tier": ModelTier.TIER_0_DETERMINISTIC.value, "query": query, "hits": []}
        return self._tier0_handler(query)

    def _assert_tier1_loopback(self) -> None:
        info = self._edge_provider.model_info()
        if info.provider == "fake":
            return
        if not is_loopback_endpoint(info.base_url):
            raise EdgeSecurityError(
                "Tier 1 edge inference must strictly target a local loopback sidecar."
            )

    def run_tier1_json(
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
        """Run a Tier 1 local edge structured completion over loopback."""
        self._assert_tier1_loopback()
        return self._edge_provider.complete_json(
            system_prompt,
            user_text,
            json_schema,
            temperature=temperature,
            top_k=top_k,
            max_tokens=max_tokens,
            timeout_s=timeout_s,
        )

    def run_tier1_text(
        self,
        system_prompt: str,
        user_text: str,
        *,
        temperature: float = 0.0,
        top_k: int = 1,
        max_tokens: int = 1024,
        timeout_s: float = 15.0,
    ) -> str:
        """Run a Tier 1 local edge text completion over loopback."""
        self._assert_tier1_loopback()
        return self._edge_provider.complete_text(
            system_prompt,
            user_text,
            temperature=temperature,
            top_k=top_k,
            max_tokens=max_tokens,
            timeout_s=timeout_s,
        )

    def run_tier2(
        self,
        system_prompt: str,
        user_text: str,
        *,
        capture_id: str | None = None,
        rehydrate_response: bool = True,
        restore_high_sensitivity: bool = False,
        endpoint_url: str | None = None,
        model: str | None = None,
        timeout_s: float = 60.0,
    ) -> Tier2RouteResult:
        """Execute a Tier 2 call with mandatory Fail-Closed protection for non-loopback endpoints.

        - Non-loopback endpoints (`TIER_2_CLOUD`) MUST pass ``L0 -> L1 -> L2``
          via :meth:`PrivacyFirewall.protect_outbound`. Any failure enqueues the
          item locally and raises :class:`PrivacyFailClosedError` without calling
          the remote transport.
        - Loopback endpoints (`TIER_2_SOVEREIGN_LOCAL`) keep data strictly on
          localhost and bypass cloud pseudonymization (still scrubbing L0 hard
          secrets when ``scrub_l0_on_local`` is enabled).
        """
        target_url = (endpoint_url or self._tier2_endpoint_url).strip()
        target_model = model or self._tier2_model
        tier = self.resolve_tier2_route(target_url)

        if tier == ModelTier.TIER_2_CLOUD:
            try:
                protection = self._firewall.protect_outbound(
                    user_text,
                    capture_id=capture_id,
                )
            except PrivacyFailClosedError as exc:
                self._retry_queue.enqueue(
                    endpoint_url=target_url,
                    model=target_model,
                    capture_id=capture_id,
                    failed_stage=exc.stage,
                    reason=exc.reason,
                )
                logger.warning(
                    "Tier 2 cloud request blocked (Fail-Closed) and queued locally",
                    extra={
                        "stage": exc.stage,
                        "capture_id": capture_id or "",
                        "queue_depth": len(self._retry_queue),
                    },
                )
                raise

            sent_text = protection.protected_text
            raw_response = self._tier2_client.complete(
                endpoint_url=target_url,
                model=target_model,
                system_prompt=system_prompt,
                user_text=sent_text,
                timeout_s=timeout_s,
            )
            final_response = (
                self._firewall.rehydrate_local(
                    raw_response,
                    restore_high_sensitivity=restore_high_sensitivity,
                )
                if rehydrate_response
                else raw_response
            )
            return Tier2RouteResult(
                tier=tier,
                endpoint_url=target_url,
                model=target_model,
                sent_text=sent_text,
                raw_response=raw_response,
                final_response=final_response,
                protection=protection,
            )

        # Sovereign Local (loopback) path — data never leaves localhost.
        sent_text = (
            scrub_l0_hard_secrets(user_text).scrubbed_text if self._scrub_l0_on_local else user_text
        )
        raw_response = self._tier2_client.complete(
            endpoint_url=target_url,
            model=target_model,
            system_prompt=system_prompt,
            user_text=sent_text,
            timeout_s=timeout_s,
        )
        return Tier2RouteResult(
            tier=tier,
            endpoint_url=target_url,
            model=target_model,
            sent_text=sent_text,
            raw_response=raw_response,
            final_response=raw_response,
            protection=None,
        )
