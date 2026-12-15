"""Capture-time privacy guardrails and local storage quota auto-prune.

Implements Pillar 3 of Wave 3:
- Auto-incognito / private browsing window exclusion across major macOS browsers
- Built-in category exclusion presets (password managers, banking & finance)
- User-configurable excluded apps and excluded domains (including wildcard globs)
- Thread-safe, private (0600) skip statistics persisted under the Lavania data root
- Transparent storage accounting and strict-priority age/quota pruning that NEVER
  deletes durable memory, configuration, secrets, the SQLite index, or local models
"""

from __future__ import annotations

import contextlib
import fnmatch
import json
import re
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .. import config as config_mod
from .. import paths
from ..config import Config, PrivacyGuardConfig
from ..logger import get

logger = get("lavania.privacy.capture_guard")

BYTES_PER_GIB = 1024**3
STATS_FILENAME = "privacy_guard_stats.json"

_EMPTY_STATS: dict[str, int] = {
    "skipped_private_browsing": 0,
    "skipped_category": 0,
    "skipped_custom": 0,
    "total_skipped": 0,
}

# --------------------------------------------------------------------------- #
# Built-in privacy presets
# --------------------------------------------------------------------------- #

PRIVATE_BROWSER_BUNDLES: tuple[str, ...] = ("org.torproject.torbrowser",)

PRIVATE_BROWSER_APP_NAMES: tuple[str, ...] = ("tor browser",)

# Patterns matched case-insensitively against window titles for Safari,
# Chrome/Chromium/Brave/Arc/Edge/Vivaldi, Firefox/Zen, and Tor Browser.
PRIVATE_BROWSING_TITLE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private browsing", re.compile(r"\bprivate\s+browsing\b", re.IGNORECASE)),
    ("private window", re.compile(r"\bprivate\s+window\b", re.IGNORECASE)),
    ("safari private", re.compile(r"(?:—|–|-)\s*private\b", re.IGNORECASE)),
    ("incognito", re.compile(r"\bincognito\b", re.IGNORECASE)),
    ("inprivate", re.compile(r"\binprivate\b", re.IGNORECASE)),
    ("little arc incognito", re.compile(r"little\s+arc\s*(?:—|–|-)\s*incognito", re.IGNORECASE)),
)

# Each preset tuple: (display_label, bundle_id_globs, app_name_globs)
PASSWORD_MANAGER_PRESETS: tuple[tuple[str, tuple[str, ...], tuple[str, ...]], ...] = (
    (
        "1Password",
        ("com.1password.*", "com.agilebits.onepassword*"),
        ("1password", "1password *"),
    ),
    (
        "Bitwarden",
        ("com.bitwarden.desktop", "com.bitwarden.*"),
        ("bitwarden",),
    ),
    (
        "Apple Passwords",
        ("com.apple.passwords",),
        ("passwords",),
    ),
    (
        "Keychain Access",
        ("com.apple.keychainaccess",),
        ("keychain access",),
    ),
    (
        "KeePassXC",
        ("org.keepassxc.keepassxc", "org.keepassxc.*"),
        ("keepassxc", "keepass"),
    ),
    (
        "Dashlane",
        ("com.dashlane.*",),
        ("dashlane",),
    ),
    (
        "LastPass",
        ("com.lastpass.*",),
        ("lastpass",),
    ),
    (
        "Enpass",
        ("in.sinew.enpass*", "com.enpass.*"),
        ("enpass",),
    ),
)

BANKING_FINANCE_DOMAINS: tuple[str, ...] = (
    "chase.com",
    "bankofamerica.com",
    "wellsfargo.com",
    "citibank.com",
    "americanexpress.com",
    "schwab.com",
    "fidelity.com",
    "vanguard.com",
    "mercury.com",
    "stripe.com/dashboard",
    "paypal.com",
    "venmo.com",
    "coinbase.com",
    "robinhood.com",
    "wise.com",
)

# Additional Stripe dashboard host alias (keeps stripe.com/docs allowed).
_BANKING_EXTRA_HOSTS: tuple[str, ...] = ("dashboard.stripe.com",)

BANKING_FINANCE_HEURISTIC_RE = re.compile(
    r"\b(online[- ]?banking|netbanking|wire[- ]?transfer|account[- ]?balance)\b",
    re.IGNORECASE,
)

# Standalone screenshot file suffixes (outside capture-buffer JSONs).
_SCREENSHOT_SUFFIXES = frozenset({".jpg", ".jpeg", ".png", ".webp", ".heic", ".bmp", ".enc"})

# Hard-protected top-level files and directories that StorageQuotaManager NEVER deletes.
_PROTECTED_ROOT_FILES = frozenset(
    {
        "HUMAN.md",
        "config.toml",
        "env",
        "index.db",
        "index.db-wal",
        "index.db-shm",
        "index.db-journal",
        STATS_FILENAME,
        "onboarding_state.json",
        ".onboarding-state.json",
    }
)
_PROTECTED_ROOT_DIRS = frozenset({"memory", "models", "backup", "logs", "exports", "native"})

# Process-wide lock registry keyed by resolved stats file path so multiple
# CaptureGuard instances targeting the same root_dir never lose increments.
_STATS_LOCKS_GUARD = threading.Lock()
_STATS_LOCKS: dict[Path, threading.RLock] = {}


def _stats_lock_for(stats_path: Path) -> threading.RLock:
    resolved = stats_path.resolve()
    with _STATS_LOCKS_GUARD:
        lock = _STATS_LOCKS.get(resolved)
        if lock is None:
            lock = threading.RLock()
            _STATS_LOCKS[resolved] = lock
        return lock


def _resolve_guard_config(
    cfg: Config | PrivacyGuardConfig | None,
    root_dir: Path,
) -> PrivacyGuardConfig:
    if isinstance(cfg, PrivacyGuardConfig):
        return cfg
    if isinstance(cfg, Config):
        return cfg.privacy_guard
    config_path = root_dir / "config.toml"
    if config_path.exists() and not config_path.is_symlink():
        try:
            return config_mod.load(config_path).privacy_guard
        except Exception as exc:  # noqa: BLE001
            logger.warning("Failed to load privacy_guard config from %s: %s", config_path, exc)
    return PrivacyGuardConfig()


def _parse_url_target(raw: str) -> tuple[str, str]:
    """Extract normalized ``(host, path)`` from a bare domain, host/path, or full URL."""
    text = (raw or "").strip().lower()
    if not text:
        return "", ""
    candidate = text if "://" in text else f"https://{text}"
    try:
        parsed = urlsplit(candidate)
    except ValueError:
        return "", ""
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    path = (parsed.path or "").strip().lower()
    return host, path


def _normalize_domain_pattern(pattern: str) -> tuple[str, str]:
    """Normalize a domain or domain/path pattern, preserving wildcard characters."""
    text = (pattern or "").strip().lower()
    if not text:
        return "", ""
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("#", 1)[0].split("?", 1)[0]
    if "/" in text:
        host_part, path_part = text.split("/", 1)
        path_norm = "/" + path_part.strip("/")
    else:
        host_part = text
        path_norm = ""
    # Strip optional port if present (ignoring wildcard stars).
    if ":" in host_part:
        host_part = host_part.split(":", 1)[0]
    host_norm = host_part.strip().rstrip(".")
    return host_norm, path_norm


def _host_matches_pattern(host: str, host_pattern: str) -> bool:
    if not host or not host_pattern:
        return False
    if "*" in host_pattern or "?" in host_pattern or "[" in host_pattern:
        return fnmatch.fnmatchcase(host, host_pattern)
    return host == host_pattern or host.endswith("." + host_pattern)


def _url_matches_pattern(host: str, path: str, pattern: str) -> bool:
    host_pat, path_pat = _normalize_domain_pattern(pattern)
    if not host_pat:
        return False
    if not _host_matches_pattern(host, host_pat):
        return False
    if not path_pat:
        return True
    normalized_path = path.rstrip("/") or "/"
    return normalized_path == path_pat or normalized_path.startswith(path_pat + "/")


def _matches_app_pattern(app_name: str, bundle_id: str, pattern: str) -> bool:
    pat = (pattern or "").strip().lower()
    if not pat:
        return False
    app_l = (app_name or "").strip().lower()
    bundle_l = (bundle_id or "").strip().lower()
    has_glob = any(ch in pat for ch in ("*", "?", "["))
    if has_glob:
        return (bool(app_l) and fnmatch.fnmatchcase(app_l, pat)) or (
            bool(bundle_l) and fnmatch.fnmatchcase(bundle_l, pat)
        )
    return (bool(app_l) and app_l == pat) or (bool(bundle_l) and bundle_l == pat)


# --------------------------------------------------------------------------- #
# CaptureGuard
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class GuardDecision:
    """Decision returned by :meth:`CaptureGuard.evaluate`."""

    allowed: bool
    reason: str
    category: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "category": self.category,
        }


class CaptureGuard:
    """Evaluates incoming windows against privacy-by-default exclusion rules."""

    def __init__(
        self,
        cfg: Config | PrivacyGuardConfig | None = None,
        root_dir: Path | None = None,
    ) -> None:
        self.root_dir = (root_dir or paths.root()).expanduser().resolve()
        self.config = _resolve_guard_config(cfg, self.root_dir)
        self._stats_path = self.root_dir / STATS_FILENAME
        self._stats_lock = _stats_lock_for(self._stats_path)

    @staticmethod
    def preset_counts() -> dict[str, int]:
        """Return counts of built-in exclusion presets for UI and API transparency."""
        return {
            "password_managers": len(PASSWORD_MANAGER_PRESETS),
            "banking_finance": len(BANKING_FINANCE_DOMAINS),
            "private_browsing_patterns": (
                len(PRIVATE_BROWSING_TITLE_PATTERNS) + len(PRIVATE_BROWSER_BUNDLES)
            ),
        }

    def _read_stats_unlocked(self) -> dict[str, int]:
        stats = dict(_EMPTY_STATS)
        if not self._stats_path.exists() or self._stats_path.is_symlink():
            return stats
        try:
            raw = json.loads(self._stats_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return stats
        if not isinstance(raw, dict):
            return stats
        for key in _EMPTY_STATS:
            val = raw.get(key, 0)
            if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
                stats[key] = val
        return stats

    def _record_skip_stat(self, bucket: str) -> None:
        with self._stats_lock:
            stats = self._read_stats_unlocked()
            if bucket in stats and bucket != "total_skipped":
                stats[bucket] += 1
            stats["total_skipped"] = (
                stats["skipped_private_browsing"]
                + stats["skipped_category"]
                + stats["skipped_custom"]
            )
            try:
                paths.atomic_write_private_text(
                    self._stats_path,
                    json.dumps(stats, indent=2, sort_keys=True) + "\n",
                )
            except (OSError, RuntimeError) as exc:
                logger.warning("Failed to persist privacy guard stats: %s", exc)

    def get_skip_stats(self) -> dict[str, int]:
        """Return thread-safe persisted skip counters."""
        with self._stats_lock:
            return dict(self._read_stats_unlocked())

    def _match_private_browsing(
        self,
        *,
        app_name: str,
        bundle_id: str,
        window_title: str,
        is_private_window: bool,
    ) -> str | None:
        if is_private_window:
            return "Private browsing window flag detected"
        bundle_l = (bundle_id or "").strip().lower()
        app_l = (app_name or "").strip().lower()
        if bundle_l in PRIVATE_BROWSER_BUNDLES or app_l in PRIVATE_BROWSER_APP_NAMES:
            return f"Private browser excluded ({bundle_id or app_name})"
        title = (window_title or "").strip()
        if title:
            for label, pattern in PRIVATE_BROWSING_TITLE_PATTERNS:
                if pattern.search(title):
                    return f"Private browsing window excluded ({label})"
        return None

    def _match_password_manager(self, *, app_name: str, bundle_id: str) -> str | None:
        app_l = (app_name or "").strip().lower()
        bundle_l = (bundle_id or "").strip().lower()
        if not app_l and not bundle_l:
            return None
        for label, bundle_globs, app_globs in PASSWORD_MANAGER_PRESETS:
            if bundle_l and any(fnmatch.fnmatchcase(bundle_l, glob) for glob in bundle_globs):
                return f"Password manager excluded ({label})"
            if app_l and any(fnmatch.fnmatchcase(app_l, glob) for glob in app_globs):
                return f"Password manager excluded ({label})"
        return None

    def _match_banking_finance(self, *, window_title: str, url_domain: str) -> str | None:
        host, path = _parse_url_target(url_domain)
        if host:
            for pattern in BANKING_FINANCE_DOMAINS:
                if _url_matches_pattern(host, path, pattern):
                    return f"Banking/finance domain excluded ({pattern})"
            for extra_host in _BANKING_EXTRA_HOSTS:
                if _host_matches_pattern(host, extra_host):
                    return f"Banking/finance domain excluded ({extra_host})"
        for text in (window_title, url_domain):
            if text and BANKING_FINANCE_HEURISTIC_RE.search(text):
                return "Banking/finance activity excluded (heuristic match)"
        return None

    def _match_custom_app(self, *, app_name: str, bundle_id: str) -> str | None:
        for pattern in self.config.excluded_apps:
            if _matches_app_pattern(app_name, bundle_id, pattern):
                return f"Custom excluded app matched ({pattern})"
        return None

    def _match_custom_domain(self, *, url_domain: str) -> str | None:
        host, path = _parse_url_target(url_domain)
        if not host:
            return None
        for pattern in self.config.excluded_domains:
            if _url_matches_pattern(host, path, pattern):
                return f"Custom excluded domain matched ({pattern})"
        return None

    def evaluate(
        self,
        app_name: str = "",
        bundle_id: str = "",
        window_title: str = "",
        url_domain: str = "",
        is_private_window: bool = False,
        record_skip: bool = True,
    ) -> GuardDecision:
        """Evaluate whether a window capture is allowed under current guard rules."""
        if self.config.exclude_private_browsing:
            reason = self._match_private_browsing(
                app_name=app_name,
                bundle_id=bundle_id,
                window_title=window_title,
                is_private_window=is_private_window,
            )
            if reason is not None:
                if record_skip:
                    self._record_skip_stat("skipped_private_browsing")
                return GuardDecision(allowed=False, reason=reason, category="private_browsing")

        if self.config.exclude_password_managers:
            reason = self._match_password_manager(app_name=app_name, bundle_id=bundle_id)
            if reason is not None:
                if record_skip:
                    self._record_skip_stat("skipped_category")
                return GuardDecision(allowed=False, reason=reason, category="password_manager")

        if self.config.exclude_banking_finance:
            reason = self._match_banking_finance(
                window_title=window_title,
                url_domain=url_domain,
            )
            if reason is not None:
                if record_skip:
                    self._record_skip_stat("skipped_category")
                return GuardDecision(allowed=False, reason=reason, category="banking_finance")

        reason = self._match_custom_app(app_name=app_name, bundle_id=bundle_id)
        if reason is not None:
            if record_skip:
                self._record_skip_stat("skipped_custom")
            return GuardDecision(allowed=False, reason=reason, category="custom_app")

        reason = self._match_custom_domain(url_domain=url_domain)
        if reason is not None:
            if record_skip:
                self._record_skip_stat("skipped_custom")
            return GuardDecision(allowed=False, reason=reason, category="custom_domain")

        return GuardDecision(allowed=True, reason="allowed", category=None)


# --------------------------------------------------------------------------- #
# StorageQuotaManager
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class StorageUsageReport:
    """Breakdown of local storage usage under a Lavania data root."""

    captures_bytes: int
    screenshots_bytes: int
    audio_bytes: int
    index_db_bytes: int
    memory_bytes: int
    models_bytes: int
    total_managed_bytes: int
    quota_bytes: int
    utilization_pct: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "captures_bytes": self.captures_bytes,
            "screenshots_bytes": self.screenshots_bytes,
            "audio_bytes": self.audio_bytes,
            "index_db_bytes": self.index_db_bytes,
            "memory_bytes": self.memory_bytes,
            "models_bytes": self.models_bytes,
            "total_managed_bytes": self.total_managed_bytes,
            "quota_bytes": self.quota_bytes,
            "utilization_pct": self.utilization_pct,
        }


@dataclass(frozen=True)
class PruneResult:
    """Summary returned by :meth:`StorageQuotaManager.prune_to_policy`."""

    dry_run: bool
    deleted_files: int
    freed_bytes: int
    remaining_bytes: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "dry_run": self.dry_run,
            "deleted_files": self.deleted_files,
            "freed_bytes": self.freed_bytes,
            "remaining_bytes": self.remaining_bytes,
        }


def _iter_regular_files(directory: Path) -> list[Path]:
    """Return regular, non-symlink files beneath ``directory``."""
    if not directory.exists() or directory.is_symlink() or not directory.is_dir():
        return []
    files: list[Path] = []
    stack: list[Path] = [directory]
    while stack:
        current = stack.pop()
        try:
            entries = list(current.iterdir())
        except OSError:
            continue
        for entry in entries:
            try:
                if entry.is_symlink():
                    continue
                if entry.is_dir():
                    stack.append(entry)
                elif entry.is_file():
                    files.append(entry)
            except OSError:
                continue
    return files


def _safe_file_size(path: Path) -> int:
    try:
        if path.is_symlink() or not path.is_file():
            return 0
        return int(path.stat().st_size)
    except OSError:
        return 0


def _is_protected_path(candidate: Path, root_dir: Path) -> bool:
    """Defense-in-depth invariant: protect durable memory, config, secrets, DB, and models."""
    if candidate.is_symlink():
        return True
    try:
        resolved_root = root_dir.resolve()
        resolved_candidate = candidate.resolve()
        rel = resolved_candidate.relative_to(resolved_root)
    except (OSError, ValueError):
        return True
    if not rel.parts:
        return True
    if rel.parts[0] in _PROTECTED_ROOT_DIRS:
        return True
    if len(rel.parts) == 1 and rel.parts[0] in _PROTECTED_ROOT_FILES:
        return True
    return candidate.name in _PROTECTED_ROOT_FILES


def _collect_prunable_pools(
    root_dir: Path,
) -> tuple[
    list[tuple[float, int, Path]],
    list[tuple[float, int, Path]],
    list[tuple[float, int, Path]],
]:
    """Collect ``(mtime, size, path)`` lists for screenshots, audio, and raw capture buffers."""
    screenshots: list[tuple[float, int, Path]] = []
    audio: list[tuple[float, int, Path]] = []
    captures: list[tuple[float, int, Path]] = []

    # 1. Dedicated screenshots directory
    for path in _iter_regular_files(root_dir / "screenshots"):
        if _is_protected_path(path, root_dir):
            continue
        with contextlib.suppress(OSError):
            st = path.stat()
            screenshots.append((st.st_mtime, int(st.st_size), path))

    # 2. Dedicated audio directories
    for audio_dir in (root_dir / "audio", root_dir / "audio-recordings"):
        for path in _iter_regular_files(audio_dir):
            if _is_protected_path(path, root_dir):
                continue
            with contextlib.suppress(OSError):
                st = path.stat()
                audio.append((st.st_mtime, int(st.st_size), path))

    # 3. Capture buffer directory (JSON buffers vs standalone image/encrypted screenshot files)
    for path in _iter_regular_files(root_dir / "capture-buffer"):
        if _is_protected_path(path, root_dir):
            continue
        with contextlib.suppress(OSError):
            st = path.stat()
            suffix = path.suffix.lower()
            if suffix in _SCREENSHOT_SUFFIXES:
                screenshots.append((st.st_mtime, int(st.st_size), path))
            elif suffix == ".json":
                captures.append((st.st_mtime, int(st.st_size), path))

    screenshots.sort(key=lambda item: (item[0], str(item[2])))
    audio.sort(key=lambda item: (item[0], str(item[2])))
    captures.sort(key=lambda item: (item[0], str(item[2])))
    return screenshots, audio, captures


class StorageQuotaManager:
    """Inspects local storage usage and enforces age/quota pruning invariants."""

    @staticmethod
    def inspect_storage(
        root_dir: Path | None = None,
        cfg: Config | PrivacyGuardConfig | None = None,
    ) -> StorageUsageReport:
        """Compute exact byte usage across managed storage pools and downloaded models."""
        resolved_root = (root_dir or paths.root()).expanduser().resolve()
        guard_cfg = _resolve_guard_config(cfg, resolved_root)

        screenshots, audio, captures = _collect_prunable_pools(resolved_root)
        screenshots_bytes = sum(size for _, size, _ in screenshots)
        audio_bytes = sum(size for _, size, _ in audio)
        captures_bytes = sum(size for _, size, _ in captures)

        index_db_bytes = sum(
            _safe_file_size(resolved_root / name)
            for name in ("index.db", "index.db-wal", "index.db-shm")
        )

        memory_bytes = sum(
            _safe_file_size(p) for p in _iter_regular_files(resolved_root / "memory")
        )
        memory_bytes += _safe_file_size(resolved_root / "HUMAN.md")

        # Downloaded edge/ASR models are reported separately and NEVER included in
        # total_managed_bytes or auto-pruned.
        models_bytes = sum(
            _safe_file_size(p) for p in _iter_regular_files(resolved_root / "models")
        )

        total_managed_bytes = (
            captures_bytes + screenshots_bytes + audio_bytes + index_db_bytes + memory_bytes
        )
        quota_bytes = max(0, int(round(max(0.0, float(guard_cfg.max_storage_gb)) * BYTES_PER_GIB)))
        utilization_pct = (
            round((total_managed_bytes / quota_bytes) * 100.0, 2) if quota_bytes > 0 else 0.0
        )

        return StorageUsageReport(
            captures_bytes=captures_bytes,
            screenshots_bytes=screenshots_bytes,
            audio_bytes=audio_bytes,
            index_db_bytes=index_db_bytes,
            memory_bytes=memory_bytes,
            models_bytes=models_bytes,
            total_managed_bytes=total_managed_bytes,
            quota_bytes=quota_bytes,
            utilization_pct=utilization_pct,
        )

    @staticmethod
    def prune_to_policy(
        root_dir: Path | None = None,
        cfg: Config | PrivacyGuardConfig | None = None,
        dry_run: bool = False,
    ) -> PruneResult:
        """Enforce retention age (Phase A) and quota ceiling (Phase B).

        Phase A deletes raw screenshots, raw audio recordings, and raw capture
        buffer JSONs older than ``retention_days``.
        Phase B deletes oldest raw screenshots first, then oldest raw audio
        recordings, then oldest raw capture buffer JSONs until
        ``total_managed_bytes <= quota_bytes``.

        Hard safety invariant: NEVER deletes ``HUMAN.md``, ``memory/**/*.md``,
        ``config.toml``, ``env``, ``index.db`` (or WAL/SHM), or ``models/**``.
        """
        resolved_root = (root_dir or paths.root()).expanduser().resolve()
        guard_cfg = _resolve_guard_config(cfg, resolved_root)
        initial_report = StorageQuotaManager.inspect_storage(resolved_root, guard_cfg)

        screenshots, audio, captures = _collect_prunable_pools(resolved_root)
        now = time.time()
        retention_days = max(1, int(guard_cfg.retention_days))
        age_cutoff = now - (retention_days * 86400)

        to_delete: list[tuple[Path, int]] = []
        selected: set[Path] = set()
        projected_managed = initial_report.total_managed_bytes

        # Phase A: Age-based pruning across raw screenshots, raw audio, and raw captures.
        for pool in (screenshots, audio, captures):
            for mtime, size, path in pool:
                if mtime < age_cutoff and path not in selected:
                    if _is_protected_path(path, resolved_root):
                        continue
                    selected.add(path)
                    to_delete.append((path, size))
                    projected_managed = max(0, projected_managed - size)

        # Phase B: Quota-based pruning in strict priority order:
        # 1) oldest raw screenshots -> 2) oldest raw audio -> 3) oldest raw capture JSONs.
        quota_bytes = initial_report.quota_bytes
        if projected_managed > quota_bytes:
            for pool in (screenshots, audio, captures):
                if projected_managed <= quota_bytes:
                    break
                for _mtime, size, path in pool:
                    if projected_managed <= quota_bytes:
                        break
                    if path in selected or _is_protected_path(path, resolved_root):
                        continue
                    selected.add(path)
                    to_delete.append((path, size))
                    projected_managed = max(0, projected_managed - size)

        if dry_run:
            freed = sum(size for _, size in to_delete)
            return PruneResult(
                dry_run=True,
                deleted_files=len(to_delete),
                freed_bytes=freed,
                remaining_bytes=max(0, initial_report.total_managed_bytes - freed),
            )

        deleted_files = 0
        freed_bytes = 0
        for path, size in to_delete:
            if _is_protected_path(path, resolved_root) or path.is_symlink():
                continue
            try:
                path.unlink()
                deleted_files += 1
                freed_bytes += size
            except FileNotFoundError:
                continue
            except OSError as exc:
                logger.warning("Failed to prune raw file %s: %s", path, exc)

        post_report = StorageQuotaManager.inspect_storage(resolved_root, guard_cfg)
        return PruneResult(
            dry_run=False,
            deleted_files=deleted_files,
            freed_bytes=freed_bytes,
            remaining_bytes=post_report.total_managed_bytes,
        )
