"""Three-Layer Zero-Leak Privacy Firewall (L0 -> L1 LFM PII -> L2 Vault).

Orchestrates Lavania's outbound privacy boundary:
- **L0 (Deterministic Hard Secret Scrubber)**: Masks provider API keys, JWTs,
  Bearer tokens, password assignments, POSIX & Windows home paths, 13-19 digit
  cards, private keys, and >=32-char high-entropy blobs irreversibly as
  ``[SECRET_REDACTED]`` BEFORE L1 sees the text. L0 secrets NEVER enter
  ``pseudonym_vault``.
- **L1 (Local Liquid LFM Exact-Span PII Extractor)**: Extracts verified
  verbatim ``PERSON``, ``ORG``, ``PROJECT``, ``ADDRESS``, ``FINANCIAL``, and
  ``CONTACT`` spans at ``temperature=0.0`` with strict JSON Schema.
- **L2 (Keychain-Encrypted Pseudonym Vault)**: Replaces verified spans in
  descending length order with stable cross-session tokens (``[PERSON_0001]``),
  enabling accurate Tier 2 reasoning without exposing real identities.

Fail-Closed invariant:
- Any failure, timeout, or unavailability in L1 or L2 raises
  :class:`PrivacyFailClosedError`. Raw plaintext is NEVER allowed to cross a
  non-loopback boundary.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass

from ..logger import get
from . import scrub as l0_scrub
from .lfm_pii import ExtractedEntity, LfmPiiExtractor
from .vault import (
    _L0_HARD_SECRET_PATTERNS,
    SECRET_REDACTED_MASK,
    PseudonymVault,
    VaultStats,
)

logger = get("lavania.privacy.firewall")

# Hard-secret categories reported by `lavania.privacy.scrub.scan`.
_HARD_SECRET_SCRUB_CATEGORIES = frozenset(
    {"api_key", "token", "password", "card_or_id", "home_path", "high_entropy"}
)

# Extra quote-safe home-path matchers so paths inside JSON/quotes mask cleanly without eating quotes.
_L0_ORDERED_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "private_key",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
    ),
    ("private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    (
        "token",
        re.compile(
            r"(?i)\b(?:bearer|authorization)\s*[:=]?\s+(?:bearer\s+)?[A-Za-z0-9._\-+/=]{16,}"
        ),
    ),
    ("token", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")),
    (
        "password",
        re.compile(r"(?i)\b(?:password|passwd|pwd|secret|token|api[_\-]?key)\b\s*[:=]\s*\S+"),
    ),
    (
        "password",
        re.compile(r"(?:\u5bc6\u7801|\u53e3\u4ee4|\u5bc6\u94a5)\s*[:\uff1a=]\s*\S+"),
    ),
    ("api_key", re.compile(r"\b(?:sk|pk|rk)-[A-Za-z0-9_\-]{16,}")),
    ("api_key", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}")),
    ("api_key", re.compile(r"\bAKIA[0-9A-Z]{12,}")),
    ("api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}")),
    ("api_key", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}")),
    ("card_or_id", re.compile(r"(?<!\d)(?:\d[ \-]?){13,19}(?!\d)")),
    ("home_path", re.compile(r"/(?:Users|home)/[^/\s\"'<>|,;)\]]+")),
    ("home_path", re.compile(r"[A-Za-z]:\\Users\\[^\\\s\"'<>|,;)\]]+")),
    ("home_path", re.compile(r"[A-Za-z]:/Users/[^/\s\"'<>|,;)\]]+")),
    (
        "high_entropy",
        re.compile(r"\b(?=[A-Za-z0-9+/]*[A-Za-z])(?=[A-Za-z0-9+/]*\d)[A-Za-z0-9+/]{32,}={0,2}"),
    ),
)

# Deterministic high-sensitivity contact sweep applied ONLY after L1 succeeds.
_POST_L1_CONTACT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
    re.compile(r"(?<!\d)\+\d[\d\s\-()]{8,18}\d(?!\d)"),
    re.compile(r"(?<!\d)\(\d{3}\)\s*\d{3}[\-\s]\d{4}(?!\d)"),
    re.compile(r"(?<!\d)\d{3}-\d{3}-\d{4}(?!\d)"),
    re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)"),
)


class PrivacyFailClosedError(RuntimeError):
    """Raised when L1 or L2 fails on an outbound protection request.

    Callers MUST treat this error as a hard outbound block and enqueue the work
    locally rather than sending plaintext to any non-loopback endpoint.
    """

    def __init__(self, reason: str, *, stage: str = "L1") -> None:
        super().__init__(reason)
        self.stage = stage
        self.reason = reason


@dataclass(frozen=True)
class L0ScrubResult:
    """Outcome of the Layer 0 deterministic hard-secret scrubber."""

    scrubbed_text: str
    hits: tuple[str, ...]
    redaction_count: int


@dataclass(frozen=True)
class FirewallProtectionResult:
    """Outcome of the complete L0 -> L1 -> L2 outbound privacy firewall pass."""

    protected_text: str
    l0_hits: tuple[str, ...]
    l0_redaction_count: int
    l1_entity_count: int
    l1_rejected_hallucinations: int
    l2_token_count: int
    tokens_used: tuple[str, ...]
    original_capture_id: str | None = None


@dataclass(frozen=True)
class FirewallStatus:
    """Zero-PII operational status of the 3-layer privacy firewall."""

    l0_active: bool
    l1_healthy: bool
    l1_model_id: str
    l1_provider: str
    l2_stats: VaultStats
    blocked_apps: tuple[str, ...]
    fail_closed_policy: str = "strict"


def scrub_l0_hard_secrets(text: str) -> L0ScrubResult:
    """Run Layer 0 deterministic scrubbing, masking hard secrets as ``[SECRET_REDACTED]``.

    Delegates detection visibility to :mod:`lavania.privacy.scrub` and ensures
    all hard secrets (including Windows home paths and private keys) become
    ``[SECRET_REDACTED]`` irreversibly before L1 or L2 sees the text.
    """
    if not text:
        return L0ScrubResult(scrubbed_text=text or "", hits=(), redaction_count=0)

    # Probe upstream L0 scrubber so any shared hard-secret categories are accounted for.
    base_scan = l0_scrub.scan(text)
    hits: list[str] = [h for h in base_scan.hits if h in _HARD_SECRET_SCRUB_CATEGORIES]

    scrubbed = text
    redaction_count = 0

    for category, rx in _L0_ORDERED_PATTERNS:
        scrubbed, count = rx.subn(SECRET_REDACTED_MASK, scrubbed)
        if count > 0:
            redaction_count += count
            if category not in hits:
                hits.append(category)

    # Defense-in-depth: if `lavania.privacy.scrub` has additional patterns in future
    # updates for a hard-secret category that survived above, mask them too.
    residual_scan = l0_scrub.scan(scrubbed)
    residual_hard = [h for h in residual_scan.hits if h in _HARD_SECRET_SCRUB_CATEGORIES]
    if residual_hard:
        for category, rx in getattr(l0_scrub, "_PATTERNS", ()):
            if category not in _HARD_SECRET_SCRUB_CATEGORIES:
                continue
            scrubbed, count = rx.subn(SECRET_REDACTED_MASK, scrubbed)
            if count > 0:
                redaction_count += count
                if category not in hits:
                    hits.append(category)

    return L0ScrubResult(
        scrubbed_text=scrubbed,
        hits=tuple(hits),
        redaction_count=redaction_count,
    )


def _merge_deterministic_contacts(
    l0_text: str,
    l1_entities: Sequence[ExtractedEntity],
    *,
    original_capture_id: str | None,
) -> list[ExtractedEntity]:
    """Ensure emails and phone numbers are never missed after a successful L1 pass."""
    merged = list(l1_entities)
    covered_ranges = [(e.start, e.end) for e in merged]
    for rx in _POST_L1_CONTACT_PATTERNS:
        for match in rx.finditer(l0_text):
            start, end = match.start(), match.end()
            if any(not (end <= a_start or start >= a_end) for a_start, a_end in covered_ranges):
                continue
            span = match.group(0)
            if SECRET_REDACTED_MASK in span:
                continue
            merged.append(
                ExtractedEntity(
                    text=span,
                    category="CONTACT",
                    sensitivity="high",
                    start=start,
                    end=end,
                    original_capture_id=original_capture_id,
                )
            )
            covered_ranges.append((start, end))
    return merged


class PrivacyFirewall:
    """Fail-Closed 3-layer privacy firewall (L0 scrub -> L1 LFM PII -> L2 Vault)."""

    def __init__(
        self,
        *,
        extractor: LfmPiiExtractor,
        vault: PseudonymVault,
        blocked_apps: Sequence[str] = (),
    ) -> None:
        self._extractor = extractor
        self._vault = vault
        self._blocked_apps = tuple(blocked_apps)

    @property
    def extractor(self) -> LfmPiiExtractor:
        return self._extractor

    @property
    def vault(self) -> PseudonymVault:
        return self._vault

    @property
    def blocked_apps(self) -> tuple[str, ...]:
        return self._blocked_apps

    def protect_outbound(
        self,
        text: str,
        *,
        capture_id: str | None = None,
        timeout_s: float | None = None,
    ) -> FirewallProtectionResult:
        """Run ``L0 -> L1 -> L2`` protection before any non-loopback transmission.

        Raises :class:`PrivacyFailClosedError` if L1 or L2 fails for any reason.
        """
        if not text:
            return FirewallProtectionResult(
                protected_text=text or "",
                l0_hits=(),
                l0_redaction_count=0,
                l1_entity_count=0,
                l1_rejected_hallucinations=0,
                l2_token_count=0,
                tokens_used=(),
                original_capture_id=capture_id,
            )

        # Layer 0: Irreversible hard-secret scrub before L1/L2.
        l0_result = scrub_l0_hard_secrets(text)
        l0_text = l0_result.scrubbed_text

        # Layer 1: Local Liquid LFM exact-span PII extraction (Fail-Closed).
        try:
            l1_result = self._extractor.extract(
                l0_text,
                original_capture_id=capture_id,
                timeout_s=timeout_s,
            )
        except Exception as exc:
            logger.warning(
                "Privacy firewall blocked outbound call due to L1 failure",
                extra={"stage": "L1", "error_type": exc.__class__.__name__},
            )
            raise PrivacyFailClosedError(
                f"Fail-Closed: Layer-1 local PII extraction failed ({exc.__class__.__name__}).",
                stage="L1",
            ) from exc

        entities = _merge_deterministic_contacts(
            l0_text,
            l1_result.entities,
            original_capture_id=capture_id,
        )

        # Layer 2: Keychain-encrypted reversible pseudonymization vault (Fail-Closed).
        try:
            l2_result = self._vault.pseudonymize(l0_text, entities)
        except Exception as exc:
            logger.warning(
                "Privacy firewall blocked outbound call due to L2 vault failure",
                extra={"stage": "L2", "error_type": exc.__class__.__name__},
            )
            raise PrivacyFailClosedError(
                f"Fail-Closed: Layer-2 pseudonym vault failed ({exc.__class__.__name__}).",
                stage="L2",
            ) from exc

        protected = l2_result.pseudonymized_text

        # Final zero-leak check: guarantee no hard-secret shape survived L0 -> L2.
        for _, rx in _L0_HARD_SECRET_PATTERNS:
            if rx.search(protected):
                protected = rx.sub(SECRET_REDACTED_MASK, protected)

        return FirewallProtectionResult(
            protected_text=protected,
            l0_hits=l0_result.hits,
            l0_redaction_count=l0_result.redaction_count + l2_result.rejected_secret_count,
            l1_entity_count=len(entities),
            l1_rejected_hallucinations=l1_result.rejected_hallucinations,
            l2_token_count=l2_result.token_count,
            tokens_used=l2_result.tokens_used,
            original_capture_id=capture_id,
        )

    def rehydrate_local(
        self,
        text: str,
        *,
        restore_high_sensitivity: bool = False,
    ) -> str:
        """Selectively rehydrate pseudonymized cloud output locally."""
        return self._vault.rehydrate(
            text,
            restore_high_sensitivity=restore_high_sensitivity,
        )

    def redact_for_export(self, text: str) -> str:
        """Irreversibly mask all vault tokens as ``[REDACTED]`` for MCP or exports."""
        return self._vault.redact_irreversible(text)

    def purge_vault(self) -> int:
        """Wipe all vault rows and rotate Keychain encryption/HMAC keys."""
        return self._vault.purge()

    def status(self) -> FirewallStatus:
        """Return zero-PII health and entry counts across L0, L1, and L2."""
        health = self._extractor.provider.health(timeout_s=1.5)
        info = self._extractor.provider.model_info()
        vault_stats = self._vault.stats()
        return FirewallStatus(
            l0_active=True,
            l1_healthy=health.healthy,
            l1_model_id=info.model_id,
            l1_provider=info.provider,
            l2_stats=vault_stats,
            blocked_apps=self._blocked_apps,
        )
