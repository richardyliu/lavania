"""Unit and integration tests for Wave 3 Pillar 3: CaptureGuard & StorageQuotaManager."""

from __future__ import annotations

import os
import stat
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest

from lavania import config as config_mod
from lavania.capture import scheduler as scheduler_mod
from lavania.capture import screen_state
from lavania.config import PrivacyGuardConfig
from lavania.privacy.capture_guard import (
    BANKING_FINANCE_DOMAINS,
    CaptureGuard,
    GuardDecision,
    PruneResult,
    StorageQuotaManager,
    StorageUsageReport,
)


def _touch_sized(path: Path, size: int, *, age_days: float = 0.0, byte: bytes = b"x") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(byte * size)
    if age_days > 0:
        ts = time.time() - (age_days * 86400.0)
        os.utime(path, (ts, ts))
    return path


# --------------------------------------------------------------------------- #
# Config defaults, clamping, and atomic persistence
# --------------------------------------------------------------------------- #


def test_privacy_guard_and_audio_config_defaults(tmp_path: Path) -> None:
    cfg = config_mod.load(tmp_path / "missing.toml")
    pg = cfg.privacy_guard
    assert pg.exclude_private_browsing is True
    assert pg.exclude_password_managers is True
    assert pg.exclude_banking_finance is True
    assert pg.excluded_apps == []
    assert pg.excluded_domains == []
    assert pg.max_storage_gb == 10.0
    assert pg.retention_days == 30
    assert pg.auto_prune_enabled is True

    # Audio capture is strictly opt-in and disabled by default.
    assert cfg.audio_capture_enabled is False
    assert cfg.audio_engine == "auto"
    assert cfg.audio.enabled is False
    assert cfg.audio.engine == "auto"


def test_privacy_guard_config_clamping_and_atomic_save(tmp_path: Path) -> None:
    cfg_path = tmp_path / "config.toml"
    cfg_path.write_text(
        "# User comment preserved\n[models.default]\nmodel = 'gpt-4.1-mini'\n",
        encoding="utf-8",
    )

    saved = config_mod.save_privacy_guard_config(
        PrivacyGuardConfig(
            exclude_private_browsing=True,
            exclude_password_managers=False,
            exclude_banking_finance=True,
            excluded_apps=["  Slack  ", "slack", "com.company.*"],
            excluded_domains=["*.internal.corp", "mail.proton.me"],
            max_storage_gb=0.05,  # clamped up to 0.5
            retention_days=9999,  # clamped down to 3650
            auto_prune_enabled=False,
        ),
        path=cfg_path,
    )
    assert saved.max_storage_gb == 0.5
    assert saved.retention_days == 3650
    assert saved.excluded_apps == ["Slack", "com.company.*"]
    assert stat.S_IMODE(cfg_path.stat().st_mode) == 0o600

    reloaded = config_mod.load(cfg_path)
    assert "# User comment preserved" in cfg_path.read_text(encoding="utf-8")
    assert reloaded.model_for("default").model == "gpt-4.1-mini"
    assert reloaded.privacy_guard.exclude_password_managers is False
    assert reloaded.privacy_guard.max_storage_gb == 0.5
    assert reloaded.privacy_guard.retention_days == 3650
    assert reloaded.privacy_guard.auto_prune_enabled is False

    # Upper clamp on max_storage_gb and lower clamp on retention_days.
    saved_hi = config_mod.save_privacy_guard_config(
        PrivacyGuardConfig(max_storage_gb=500.0, retention_days=0),
        path=cfg_path,
    )
    assert saved_hi.max_storage_gb == 250.0
    assert saved_hi.retention_days == 1

    # Audio config persists atomically and stays compatible with load().
    audio = config_mod.save_audio_config(enabled=True, engine="sherpa_onnx", path=cfg_path)
    assert audio.enabled is True
    assert audio.engine == "sherpa_onnx"
    reloaded_audio = config_mod.load(cfg_path)
    assert reloaded_audio.audio_capture_enabled is True
    assert reloaded_audio.audio_engine == "sherpa_onnx"
    assert reloaded_audio.audio.enabled is True
    assert reloaded_audio.audio.engine == "sherpa_onnx"


# --------------------------------------------------------------------------- #
# Auto-incognito / private browsing detection
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("app_name", "bundle_id", "title", "is_private"),
    [
        ("Safari", "com.apple.Safari", "Apple — Private", False),
        ("Safari", "com.apple.Safari", "Private Browsing", False),
        ("Safari", "com.apple.Safari", "Start Page — Private Window", False),
        ("Google Chrome", "com.google.Chrome", "New Tab - Google Chrome (Incognito)", False),
        ("Chromium", "org.chromium.Chromium", "Docs (Incognito)", False),
        ("Brave Browser", "com.brave.Browser", "Search — Incognito", False),
        ("Arc", "company.thebrowser.Browser", "Little Arc — Incognito", False),
        ("Microsoft Edge", "com.microsoft.edgemac", "Work [InPrivate]", False),
        ("Microsoft Edge", "com.microsoft.edgemac", "InPrivate - Microsoft Edge", False),
        ("Vivaldi", "com.vivaldi.Vivaldi", "Vivaldi (Incognito)", False),
        ("Firefox", "org.mozilla.firefox", "Mozilla Firefox (Private Browsing)", False),
        ("Zen Browser", "app.zen-browser.zen", "GitHub — Private Browsing", False),
        ("Tor Browser", "org.torproject.torbrowser", "New Tab", False),
        ("Safari", "com.apple.Safari", "Regular Title", True),
    ],
)
def test_private_browsing_exclusions(
    tmp_path: Path,
    app_name: str,
    bundle_id: str,
    title: str,
    is_private: bool,
) -> None:
    guard = CaptureGuard(cfg=PrivacyGuardConfig(), root_dir=tmp_path)
    decision = guard.evaluate(
        app_name=app_name,
        bundle_id=bundle_id,
        window_title=title,
        is_private_window=is_private,
    )
    assert isinstance(decision, GuardDecision)
    assert decision.allowed is False
    assert decision.category == "private_browsing"


def test_private_browsing_toggle_and_normal_browsers(tmp_path: Path) -> None:
    guard_on = CaptureGuard(cfg=PrivacyGuardConfig(), root_dir=tmp_path)
    normal = guard_on.evaluate(
        app_name="Google Chrome",
        bundle_id="com.google.Chrome",
        window_title="Lavania PR #42 - GitHub",
        url_domain="github.com",
    )
    assert normal.allowed is True
    assert normal.category is None

    guard_off = CaptureGuard(
        cfg=PrivacyGuardConfig(exclude_private_browsing=False),
        root_dir=tmp_path,
    )
    decision = guard_off.evaluate(
        app_name="Safari",
        bundle_id="com.apple.Safari",
        window_title="Apple — Private",
        is_private_window=True,
    )
    assert decision.allowed is True


# --------------------------------------------------------------------------- #
# Password managers & banking/finance presets
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("app_name", "bundle_id"),
    [
        ("1Password", "com.1password.1password"),
        ("1Password 7", "com.agilebits.onepassword7"),
        ("1Password", ""),
        ("Bitwarden", "com.bitwarden.desktop"),
        ("Passwords", "com.apple.Passwords"),
        ("Keychain Access", "com.apple.keychainaccess"),
        ("KeePassXC", "org.keepassxc.keepassxc"),
        ("Dashlane", "com.dashlane.Dashlane"),
        ("LastPass", "com.lastpass.LastPass"),
        ("Enpass", "in.sinew.Enpass-Desktop"),
    ],
)
def test_password_manager_presets(tmp_path: Path, app_name: str, bundle_id: str) -> None:
    guard = CaptureGuard(cfg=PrivacyGuardConfig(), root_dir=tmp_path)
    decision = guard.evaluate(app_name=app_name, bundle_id=bundle_id, window_title="Vault")
    assert decision.allowed is False
    assert decision.category == "password_manager"

    guard_off = CaptureGuard(
        cfg=PrivacyGuardConfig(exclude_password_managers=False),
        root_dir=tmp_path,
    )
    assert guard_off.evaluate(app_name=app_name, bundle_id=bundle_id).allowed is True


@pytest.mark.parametrize("domain", BANKING_FINANCE_DOMAINS)
def test_banking_finance_domains_and_subdomains(tmp_path: Path, domain: str) -> None:
    guard = CaptureGuard(cfg=PrivacyGuardConfig(), root_dir=tmp_path)

    # Exact domain / domain+path match.
    d1 = guard.evaluate(app_name="Safari", url_domain=domain)
    assert d1.allowed is False
    assert d1.category == "banking_finance"

    # Subdomain + full HTTPS URL match.
    d2 = guard.evaluate(app_name="Google Chrome", url_domain=f"https://secure.{domain}/overview")
    assert d2.allowed is False
    assert d2.category == "banking_finance"


def test_banking_finance_heuristics_and_false_positive_boundaries(tmp_path: Path) -> None:
    guard = CaptureGuard(cfg=PrivacyGuardConfig(), root_dir=tmp_path)

    # Heuristic regex matches title and URL.
    for title in (
        "My Bank Online-Banking Portal",
        "NetBanking Summary",
        "Confirm Wire-Transfer",
        "Account-Balance Details",
    ):
        dec = guard.evaluate(app_name="Safari", window_title=title, url_domain="example.org")
        assert dec.allowed is False
        assert dec.category == "banking_finance"

    dec_url = guard.evaluate(
        app_name="Safari",
        window_title="Dashboard",
        url_domain="https://portal.example.org/netbanking/home",
    )
    assert dec_url.allowed is False
    assert dec_url.category == "banking_finance"

    # Non-banking lookalikes and Stripe docs must NOT be blocked.
    for safe_url in (
        "https://purchase.com/items",
        "https://mychase.com/blog",
        "https://stripe.com/docs/api",
        "https://docs.stripe.com/payments",
        "https://github.com/lavania",
    ):
        assert guard.evaluate(app_name="Safari", url_domain=safe_url).allowed is True


# --------------------------------------------------------------------------- #
# Custom exclusions (apps + wildcard domains)
# --------------------------------------------------------------------------- #


def test_custom_excluded_apps_and_wildcard_domains(tmp_path: Path) -> None:
    cfg = PrivacyGuardConfig(
        excluded_apps=["Signal", "com.company.secret.*", "*PrivateNote*"],
        excluded_domains=["*.internal.corp", "mail.proton.me", "portal.example.org/hr"],
    )
    guard = CaptureGuard(cfg=cfg, root_dir=tmp_path)

    # Custom apps (case-insensitive name, bundle glob, name glob).
    assert guard.evaluate(app_name="signal").category == "custom_app"
    assert guard.evaluate(bundle_id="com.company.secret.admin").category == "custom_app"
    assert guard.evaluate(app_name="MyPrivateNotes").category == "custom_app"
    assert guard.evaluate(app_name="Xcode", bundle_id="com.apple.dt.Xcode").allowed is True

    # Custom domains (wildcards, subdomains, domain+path).
    assert guard.evaluate(url_domain="wiki.internal.corp").category == "custom_domain"
    assert guard.evaluate(url_domain="https://a.b.internal.corp/docs").category == "custom_domain"
    assert guard.evaluate(url_domain="https://mail.proton.me/u/0/inbox").category == "custom_domain"
    assert guard.evaluate(url_domain="sub.mail.proton.me").category == "custom_domain"
    assert guard.evaluate(url_domain="https://portal.example.org/hr/payroll").category == (
        "custom_domain"
    )

    # Boundaries that must remain allowed.
    assert guard.evaluate(url_domain="evil-internal.corp").allowed is True
    assert guard.evaluate(url_domain="internal.corp.evil.com").allowed is True
    assert guard.evaluate(url_domain="https://portal.example.org/engineering").allowed is True


# --------------------------------------------------------------------------- #
# Thread-safe persisted skip counters & preset counts
# --------------------------------------------------------------------------- #


def test_thread_safe_skip_stats_and_preset_counts(tmp_path: Path) -> None:
    cfg = PrivacyGuardConfig(excluded_apps=["SecretApp"])
    guard = CaptureGuard(cfg=cfg, root_dir=tmp_path)

    counts = guard.preset_counts()
    assert counts["password_managers"] >= 8
    assert counts["banking_finance"] == len(BANKING_FINANCE_DOMAINS)
    assert counts["private_browsing_patterns"] >= 6

    # record_skip=False must not increment counters or create stats file.
    preview = guard.evaluate(
        app_name="Safari",
        window_title="Apple — Private",
        record_skip=False,
    )
    assert preview.allowed is False
    assert guard.get_skip_stats()["total_skipped"] == 0

    def _worker(idx: int) -> None:
        local_guard = CaptureGuard(cfg=cfg, root_dir=tmp_path)
        local_guard.evaluate(app_name="Safari", window_title=f"Page {idx} — Private")
        local_guard.evaluate(app_name="1Password", bundle_id="com.1password.1password")
        local_guard.evaluate(app_name="SecretApp")
        local_guard.evaluate(app_name="VS Code", window_title="notes.md")

    workers = 8
    iterations = 24
    with ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(_worker, range(iterations)))

    stats = guard.get_skip_stats()
    assert stats == {
        "skipped_private_browsing": iterations,
        "skipped_category": iterations,
        "skipped_custom": iterations,
        "total_skipped": iterations * 3,
    }

    stats_path = tmp_path / "privacy_guard_stats.json"
    assert stats_path.exists()
    assert stat.S_IMODE(stats_path.stat().st_mode) == 0o600


# --------------------------------------------------------------------------- #
# Scheduler wiring: drop BEFORE screenshot / OCR / capture-buffer disk write
# --------------------------------------------------------------------------- #


class _RecordingProvider:
    available = True

    def __init__(self, ax_tree: dict[str, Any] | None = None) -> None:
        self.calls = 0
        self._ax_tree = ax_tree or {
            "apps": [
                {
                    "name": "Google Chrome",
                    "bundle_id": "com.google.Chrome",
                    "is_frontmost": True,
                    "windows": [
                        {
                            "title": "Dashboard",
                            "focused": True,
                            "elements": [
                                {"role": "AXTextField", "value": "https://secure.chase.com/home"},
                                {"role": "AXStaticText", "value": "Account summary"},
                            ],
                        }
                    ],
                }
            ]
        }

    def capture_frontmost(self, *, focused_window_only: bool = True) -> Any:
        self.calls += 1

        class _Result:
            raw_json = self._ax_tree
            metadata = {"node_count": 2}

        return _Result()


def test_scheduler_drops_excluded_windows_before_screenshot_ocr_and_disk(
    ac_root: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(screen_state, "is_screen_locked", lambda: False)
    monkeypatch.setattr(scheduler_mod.cmux_source, "maybe_inject", lambda *a, **k: False)

    screenshot_calls = 0
    ocr_calls = 0

    def _fake_grab(**_kwargs: Any) -> Any:
        nonlocal screenshot_calls
        screenshot_calls += 1

        class _Shot:
            image_base64 = "AAAA"
            mime_type = "image/jpeg"
            width = 100
            height = 50

        return _Shot()

    def _fake_ocr_grab() -> bytes:
        nonlocal ocr_calls
        ocr_calls += 1
        return b"jpeg"

    monkeypatch.setattr(scheduler_mod.screenshot, "grab", _fake_grab)
    monkeypatch.setattr(scheduler_mod.window_screenshot, "grab_focused_window", _fake_ocr_grab)

    cfg = config_mod.load(ac_root / "config.toml")
    cfg.capture.encrypt_screenshots = False
    cfg.capture.enable_ocr_fallback = True

    # 1) Incognito window dropped before AX, screenshot, OCR, or disk write.
    class _IncognitoMeta:
        app_name = "Google Chrome"
        title = "Docs - Google Chrome (Incognito)"
        bundle_id = "com.google.Chrome"

    monkeypatch.setattr(scheduler_mod.window_meta, "active_window", lambda: _IncognitoMeta())
    provider = _RecordingProvider()
    assert scheduler_mod.capture_once(cfg.capture, provider) is None
    assert provider.calls == 0
    assert screenshot_calls == 0
    assert ocr_calls == 0
    assert list((ac_root / "capture-buffer").glob("*.json")) == []

    # 2) Password manager dropped before AX, screenshot, OCR, or disk write.
    class _PasswordMeta:
        app_name = "1Password"
        title = "All Items"
        bundle_id = "com.1password.1password"

    monkeypatch.setattr(scheduler_mod.window_meta, "active_window", lambda: _PasswordMeta())
    assert scheduler_mod.capture_once(cfg.capture, provider) is None
    assert provider.calls == 0
    assert screenshot_calls == 0
    assert list((ac_root / "capture-buffer").glob("*.json")) == []

    # 3) Banking URL discovered via AX address bar dropped BEFORE screenshot / OCR / disk.
    class _ChromeMeta:
        app_name = "Google Chrome"
        title = "Dashboard"
        bundle_id = "com.google.Chrome"

    monkeypatch.setattr(scheduler_mod.window_meta, "active_window", lambda: _ChromeMeta())
    assert scheduler_mod.capture_once(cfg.capture, provider) is None
    assert provider.calls == 1
    assert screenshot_calls == 0
    assert ocr_calls == 0
    assert list((ac_root / "capture-buffer").glob("*.json")) == []

    # 4) Ingest path drops banking/private payloads with zero disk writes.
    ingest_res = scheduler_mod.ingest_capture(
        cfg,
        {
            "window_meta": {
                "app_name": "Safari",
                "title": "Research — Private",
                "bundle_id": "com.apple.Safari",
            },
            "screenshot": {"image_base64": "AAAA", "mime_type": "image/jpeg"},
        },
    )
    assert ingest_res == {"id": None, "deduped": False, "skipped": True}
    assert list((ac_root / "capture-buffer").glob("*.json")) == []

    stats = CaptureGuard(root_dir=ac_root).get_skip_stats()
    assert stats["skipped_private_browsing"] == 2
    assert stats["skipped_category"] == 2
    assert stats["total_skipped"] == 4


# --------------------------------------------------------------------------- #
# StorageQuotaManager: accounting, age + strict-priority quota prune, safety
# --------------------------------------------------------------------------- #


def test_storage_inspection_excludes_models_from_managed_bytes(tmp_path: Path) -> None:
    _touch_sized(tmp_path / "capture-buffer" / "cap1.json", 1000)
    _touch_sized(tmp_path / "screenshots" / "shot1.jpg", 2000)
    _touch_sized(tmp_path / "audio" / "clip1.wav", 3000)
    _touch_sized(tmp_path / "index.db", 4000)
    _touch_sized(tmp_path / "index.db-wal", 500)
    _touch_sized(tmp_path / "memory" / "facts.md", 600)
    _touch_sized(tmp_path / "HUMAN.md", 400)
    _touch_sized(tmp_path / "models" / "lfm2.gguf", 50_000)

    report = StorageQuotaManager.inspect_storage(
        tmp_path,
        PrivacyGuardConfig(max_storage_gb=1.0),
    )
    assert isinstance(report, StorageUsageReport)
    assert report.captures_bytes == 1000
    assert report.screenshots_bytes == 2000
    assert report.audio_bytes == 3000
    assert report.index_db_bytes == 4500
    assert report.memory_bytes == 1000
    assert report.models_bytes == 50_000
    assert report.total_managed_bytes == 1000 + 2000 + 3000 + 4500 + 1000
    assert report.quota_bytes == 1024**3
    assert report.to_dict()["models_bytes"] == 50_000


def test_age_pruning_and_dry_run_zero_mutation(tmp_path: Path) -> None:
    old_shot = _touch_sized(tmp_path / "screenshots" / "old.jpg", 1000, age_days=45)
    new_shot = _touch_sized(tmp_path / "screenshots" / "new.jpg", 1000, age_days=5)
    old_audio = _touch_sized(tmp_path / "audio" / "old.wav", 1500, age_days=40)
    new_audio = _touch_sized(tmp_path / "audio" / "new.wav", 1500, age_days=2)
    old_cap = _touch_sized(tmp_path / "capture-buffer" / "old.json", 500, age_days=35)
    new_cap = _touch_sized(tmp_path / "capture-buffer" / "new.json", 500, age_days=1)

    guard_cfg = PrivacyGuardConfig(max_storage_gb=10.0, retention_days=30)

    # Dry run must report exact deletions with zero filesystem mutation.
    dry = StorageQuotaManager.prune_to_policy(tmp_path, guard_cfg, dry_run=True)
    assert isinstance(dry, PruneResult)
    assert dry.dry_run is True
    assert dry.deleted_files == 3
    assert dry.freed_bytes == 3000
    assert dry.remaining_bytes == 3000
    for f in (old_shot, new_shot, old_audio, new_audio, old_cap, new_cap):
        assert f.exists()

    # Live run deletes only expired files.
    live = StorageQuotaManager.prune_to_policy(tmp_path, guard_cfg, dry_run=False)
    assert live.dry_run is False
    assert live.deleted_files == 3
    assert live.freed_bytes == 3000
    assert live.remaining_bytes == 3000
    assert not old_shot.exists()
    assert not old_audio.exists()
    assert not old_cap.exists()
    assert new_shot.exists()
    assert new_audio.exists()
    assert new_cap.exists()


def test_quota_pruning_strict_priority_order_screenshots_then_audio_then_captures(
    tmp_path: Path,
) -> None:
    # Make capture JSONs OLDER than audio and screenshots to prove type priority
    # (screenshots -> audio -> captures) strictly overrides cross-pool mtime,
    # while oldest-first ordering applies within each pool.
    shot_old = _touch_sized(tmp_path / "screenshots" / "s1.jpg", 40_000, age_days=2)
    shot_new = _touch_sized(tmp_path / "screenshots" / "s2.jpg", 40_000, age_days=1)
    audio_old = _touch_sized(tmp_path / "audio" / "a1.wav", 40_000, age_days=5)
    audio_new = _touch_sized(tmp_path / "audio" / "a2.wav", 40_000, age_days=4)
    cap_old = _touch_sized(tmp_path / "capture-buffer" / "c1.json", 40_000, age_days=10)
    cap_new = _touch_sized(tmp_path / "capture-buffer" / "c2.json", 40_000, age_days=9)
    # Total managed = 240,000 bytes.

    # Step 1: quota = 200,000 bytes -> only oldest screenshot deleted.
    q1 = 200_000 / (1024**3)
    res1 = StorageQuotaManager.prune_to_policy(
        tmp_path,
        PrivacyGuardConfig(max_storage_gb=q1, retention_days=30),
    )
    assert res1.deleted_files == 1
    assert not shot_old.exists()
    assert shot_new.exists()
    assert audio_old.exists()
    assert cap_old.exists()

    # Step 2: quota = 120,000 bytes -> remaining screenshot + oldest audio deleted;
    # captures remain untouched!
    q2 = 120_000 / (1024**3)
    res2 = StorageQuotaManager.prune_to_policy(
        tmp_path,
        PrivacyGuardConfig(max_storage_gb=q2, retention_days=30),
    )
    assert res2.deleted_files == 2
    assert not shot_new.exists()
    assert not audio_old.exists()
    assert audio_new.exists()
    assert cap_old.exists()
    assert cap_new.exists()

    # Step 3: quota = 40,000 bytes -> remaining audio + oldest capture deleted;
    # newest capture survives.
    q3 = 40_000 / (1024**3)
    res3 = StorageQuotaManager.prune_to_policy(
        tmp_path,
        PrivacyGuardConfig(max_storage_gb=q3, retention_days=30),
    )
    assert res3.deleted_files == 2
    assert not audio_new.exists()
    assert not cap_old.exists()
    assert cap_new.exists()
    assert res3.remaining_bytes == 40_000


def test_hard_safety_invariant_never_deletes_protected_files_under_tiny_quota(
    tmp_path: Path,
) -> None:
    # Create backdated (10 years old) protected files well above the tiny quota.
    protected_files = {
        tmp_path / "HUMAN.md": b"# Owner Profile\n" * 5000,
        tmp_path / "memory" / "user-profile.md": b"- Core memory\n" * 5000,
        tmp_path / "memory" / "projects" / "lavania.md": b"- Distilled insight\n" * 5000,
        tmp_path / "config.toml": b"[privacy_guard]\nmax_storage_gb = 10.0\n",
        tmp_path / "env": b"LAVANIA_LLM_API_KEY=redacted-test\n",
        tmp_path / "index.db": b"SQLite format 3\x00" + b"0" * 150_000,
        tmp_path / "index.db-wal": b"W" * 20_000,
        tmp_path / "index.db-shm": b"S" * 8_000,
        tmp_path / "models" / "lfm2-350m.gguf": b"M" * 300_000,
        tmp_path / "models" / "asr" / "sherpa.onnx": b"A" * 100_000,
    }
    ten_years_ago = time.time() - (3650 * 86400)
    for path, content in protected_files.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        os.utime(path, (ten_years_ago, ten_years_ago))

    # Also add prunable raw files.
    raw_files = [
        _touch_sized(tmp_path / "screenshots" / "raw1.jpg", 25_000, age_days=0.1),
        _touch_sized(tmp_path / "audio" / "raw1.wav", 25_000, age_days=0.1),
        _touch_sized(tmp_path / "capture-buffer" / "raw1.json", 25_000, age_days=0.1),
    ]

    # Tiny quota: 0.0001 GB (~107 KB) — protected index.db + memory alone exceed it!
    tiny_cfg = PrivacyGuardConfig(max_storage_gb=0.0001, retention_days=1)
    result = StorageQuotaManager.prune_to_policy(tmp_path, tiny_cfg, dry_run=False)

    assert result.deleted_files == 3
    assert result.freed_bytes == 75_000
    for raw in raw_files:
        assert not raw.exists()

    # EVERY protected file MUST survive byte-for-byte untouched!
    for path, expected_content in protected_files.items():
        assert path.exists(), f"Protected file was unexpectedly deleted: {path}"
        assert path.read_bytes() == expected_content
