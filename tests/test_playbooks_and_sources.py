"""Unit and security tests for WP-8 Playbook Hub and Apple Calendar / Data Sources."""

from __future__ import annotations

import json
import sqlite3
import stat
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from lavania import paths, source_import
from lavania.connectors.calendar import (
    CALENDAR_EVENTS_DDL,
    ensure_schema,
    get_data_sources_summary,
    import_source_folder,
    search_calendar_events,
    sync_calendar_events,
)
from lavania.platform.macos.calendar import MacCalendarAdapter, MockCalendarAdapter
from lavania.playbooks.store import (
    PLAYBOOK_SCHEMA_VERSION,
    export_shareable_playbook,
    get_playbook,
    import_shareable_playbook,
    list_playbooks,
    toggle_playbook,
    update_playbook,
)
from lavania.store import fts, health_events, mobile_events


@pytest.fixture
def lavania_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Isolate LAVANIA_ROOT into a temporary directory per test."""
    root = tmp_path / "lavania-data"
    monkeypatch.setenv("LAVANIA_ROOT", str(root))
    paths.ensure_dirs()
    return root


def _synthetic_api_key() -> str:
    return "".join(["sk", "-", "prod_", "A1b2C3d4E5f6G7h8I9j0K1L2"])


def _synthetic_jwt() -> str:
    return ".".join(
        [
            "eyJhbGciOiJIUzI1NiIs" + "InR5cCI6IkpXVCJ9",
            "eyJzdWIiOiJ1c2VyLTAx" + "Iiwicm9sZSI6ImFkbWluIn0",
            "SflKxwRJSMeKKF2QT4fw" + "pMeJf36POk6yJV_adQssw5c",
        ]
    )


def _synthetic_private_key() -> str:
    begin = "-----BEGIN " + "RSA PRIVATE KEY-----"
    end = "-----END " + "RSA PRIVATE KEY-----"
    return f"{begin}\nMIIEowIBAAKCAQEAtestkeymaterial\n{end}"


def _synthetic_email() -> str:
    return "alice" + "@" + "acme-internal.org"


def _synthetic_cn_phone() -> str:
    return "139" + "87654321"


def _synthetic_intl_phone() -> str:
    return "+1-415-" + "555-0199"


def _synthetic_posix_home_path() -> str:
    return "/Users/" + "jdoe/Documents/private/release-notes.md"


def _synthetic_win_home_path() -> str:
    return r"C:\Users\\"[:-1] + r"jdoe\Documents\finance\q4-budget.xlsx"


# --------------------------------------------------------------------------- #
# 1. Playbook Hub Discovery, Edit, Toggle Persistence
# --------------------------------------------------------------------------- #


def test_list_get_update_and_toggle_playbooks(lavania_root: Path) -> None:
    skills_dir = lavania_root / "memory" / "skills"
    skills_dir.mkdir(parents=True, exist_ok=True)

    # Observed workflow file (pattern-detector format).
    observed_file = skills_dir / "skill-morning-triage.md"
    observed_file.write_text(
        """---
description: Morning triage routine across Mail and Slack
tags: [pattern, observed]
status: active
created: 2026-12-01
updated: 2026-12-10
entry_count: 3
---
## [2026-12-10 09:00] {id: pat-001} #pattern #observed
stage: observed

**Pattern**: Review priority inbox threads before opening the active repository.
**Context**: weekday start of work
**Evidence**: 5 sessions across 4 days; receipts `cap-20261210-abc1`
**Confidence**: high
""",
        encoding="utf-8",
    )

    # Troubleshooting case file under memory/topic-cases.md.
    cases_file = lavania_root / "memory" / "topic-cases.md"
    cases_file.write_text(
        """---
description: Reusable troubleshooting cases
tags: [case]
status: active
---
## [2026-12-11 14:20] {id: case-wal-lock} #case #problem-solution
Problem: SQLite WAL checkpoint failed with database busy error
Solution: Close idle reader connections and retry PRAGMA wal_checkpoint(TRUNCATE)
""",
        encoding="utf-8",
    )

    all_playbooks = list_playbooks()
    ids = {item["id"] for item in all_playbooks}
    assert "skill-morning-triage" in ids
    assert "case-wal-lock" in ids

    observed_only = list_playbooks(source_kind="observed")
    assert [p["id"] for p in observed_only] == ["skill-morning-triage"]
    assert observed_only[0]["evidence_count"] == 5
    assert observed_only[0]["enabled"] is True

    cases_only = list_playbooks(source_kind="case")
    assert [p["id"] for p in cases_only] == ["case-wal-lock"]
    assert cases_only[0]["source_kind"] == "case"

    # Update observed playbook and verify persistence on disk.
    updated = update_playbook(
        "skill-morning-triage",
        title="Weekday Morning Triage",
        description="Structured weekday startup checklist.",
        triggers=["Weekday 09:00", "Before first standup"],
        tools=["Mail", "Slack", "Linear"],
        steps=["Scan urgent notifications", "Review assigned tickets", "Open primary branch"],
        expected_output="Clear daily top-3 priority list.",
        troubleshooting=["Skip low-priority channels during deep focus blocks"],
    )
    assert updated is not None
    assert updated["title"] == "Weekday Morning Triage"
    assert updated["tools"] == ["Mail", "Slack", "Linear"]
    assert len(updated["steps"]) == 3
    assert stat.S_IMODE(observed_file.stat().st_mode) == 0o600

    reloaded = get_playbook("skill-morning-triage")
    assert reloaded is not None
    assert reloaded["title"] == "Weekday Morning Triage"
    assert reloaded["steps"] == [
        "Scan urgent notifications",
        "Review assigned tickets",
        "Open primary branch",
    ]

    # Toggle disabled -> enabled persistence for both skill and case playbooks.
    disabled = toggle_playbook("skill-morning-triage", False)
    assert disabled is not None and disabled["enabled"] is False
    assert get_playbook("skill-morning-triage")["enabled"] is False  # type: ignore[index]

    reenabled = toggle_playbook("skill-morning-triage", True)
    assert reenabled is not None and reenabled["enabled"] is True
    assert get_playbook("skill-morning-triage")["enabled"] is True  # type: ignore[index]

    case_disabled = toggle_playbook("case-wal-lock", False)
    assert case_disabled is not None and case_disabled["enabled"] is False
    assert get_playbook("case-wal-lock")["enabled"] is False  # type: ignore[index]

    assert get_playbook("nonexistent-id") is None
    assert get_playbook("../escape") is None
    assert toggle_playbook("nonexistent-id", True) is None


# --------------------------------------------------------------------------- #
# 2. Zero-Leak Shareable Export (.lavania-playbook.json)
# --------------------------------------------------------------------------- #


def test_export_shareable_playbook_zero_pii_secret_or_path_leak(lavania_root: Path) -> None:
    skills_dir = lavania_root / "memory" / "skills"
    skills_dir.mkdir(parents=True, exist_ok=True)

    api_key = _synthetic_api_key()
    jwt_token = _synthetic_jwt()
    email = _synthetic_email()
    cn_phone = _synthetic_cn_phone()
    intl_phone = _synthetic_intl_phone()
    posix_path = _synthetic_posix_home_path()
    win_path = _synthetic_win_home_path()
    person_token = "[PERSON_0001]"
    financial_token = "[FINANCIAL_0001]"
    receipt_id = "cap-20261212-secret99"

    dirty_file = skills_dir / "skill-release-ops.md"
    dirty_file.write_text(
        f"""---
title: Release checklist for {person_token}
description: Coordinate with {email} using {posix_path}
source_kind: observed
enabled: true
triggers:
  - Release requested by {person_token}
tools:
  - Terminal
expected_output: Published release invoice {financial_token}
---
# Release checklist for {person_token}

## Steps
1. Export provider key {api_key} before tagging.
2. Authenticate using JWT {jwt_token}.
3. Copy ledger from {win_path} and call {intl_phone} or {cn_phone}.
4. Verify audit trail receipts `{receipt_id}`.

## Troubleshooting
- If signing fails, escalate to {person_token} at {email}.
""",
        encoding="utf-8",
    )

    exported = export_shareable_playbook("skill-release-ops")
    assert exported is not None

    playbook_doc = exported["playbook"]
    report = exported["redaction_report"]

    assert playbook_doc["schema_version"] == PLAYBOOK_SCHEMA_VERSION
    assert playbook_doc["exported_at"]
    assert report["safe_to_share"] is True
    assert report["redacted_count"] >= 9

    expected_categories = {"api_key", "token", "email", "phone", "home_path", "vault_token"}
    assert expected_categories.issubset(set(report["categories"]))

    serialized = json.dumps(playbook_doc)
    for forbidden in (
        api_key,
        jwt_token,
        email,
        cn_phone,
        intl_phone,
        posix_path,
        win_path,
        "jdoe",
        "release-notes.md",
        "q4-budget.xlsx",
        person_token,
        financial_token,
        receipt_id,
    ):
        assert forbidden not in serialized, f"Leaked sensitive value in export: {forbidden}"

    # Exported payload MUST cleanly round-trip through import_shareable_playbook().
    imported = import_shareable_playbook(exported)
    assert imported["playbook"]["source_kind"] == "imported"
    assert imported["playbook"]["enabled"] is True
    assert imported["redaction_report"]["safe_to_share"] is True


# --------------------------------------------------------------------------- #
# 3. Safe Import Validation, Dirty Rejection, and 0600 Persistence
# --------------------------------------------------------------------------- #


def test_import_rejects_invalid_schema_and_raw_secrets(lavania_root: Path) -> None:
    # Wrong schema_version (int != 1, bool, missing).
    with pytest.raises(ValueError, match="schema_version"):
        import_shareable_playbook({"schema_version": 2, "title": "Bad Version"})
    with pytest.raises(ValueError, match="schema_version"):
        import_shareable_playbook({"schema_version": True, "title": "Bool Version"})
    with pytest.raises(ValueError, match="schema_version"):
        import_shareable_playbook({"title": "Missing Version"})

    # Missing required title / oversized title / unexpected key.
    with pytest.raises(ValueError, match="title"):
        import_shareable_playbook({"schema_version": 1, "title": "   "})
    with pytest.raises(ValueError, match="maximum length"):
        import_shareable_playbook({"schema_version": 1, "title": "x" * 201})
    with pytest.raises(ValueError, match="Unexpected fields"):
        import_shareable_playbook(
            {"schema_version": 1, "title": "Valid", "malicious_exec": "rm -rf /"}
        )

    # Dirty imports containing raw secrets MUST be rejected.
    dirty_payloads = [
        {
            "schema_version": 1,
            "title": "Leaked API Key",
            "steps": [f"Run curl with {_synthetic_api_key()}"],
        },
        {
            "schema_version": 1,
            "title": "Leaked JWT",
            "description": f"Bearer {_synthetic_jwt()}",
        },
        {
            "schema_version": 1,
            "title": "Leaked Password",
            "steps": ["Login with password=SuperSecretValue99"],
        },
        {
            "schema_version": 1,
            "title": "Leaked Private Key",
            "troubleshooting": [_synthetic_private_key()],
        },
    ]
    for dirty in dirty_payloads:
        with pytest.raises(ValueError, match="raw secrets or credentials"):
            import_shareable_playbook(dirty)

    # Verify nothing was written to skills directory from rejected imports.
    skills_dir = lavania_root / "memory" / "skills"
    assert not list(skills_dir.glob("imported-*.md"))


def test_import_clean_playbook_writes_0600_and_appears_in_list(lavania_root: Path) -> None:
    clean_payload = {
        "schema_version": 1,
        "id": "pr-review-checklist",
        "title": "PR Review Checklist",
        "description": "Consistent pre-merge code review workflow.",
        "triggers": ["Before approving a pull request"],
        "tools": ["GitHub", "Terminal"],
        "steps": [
            "Check diff scope and test coverage",
            "Run lint and unit tests locally",
            "Verify error messages are clear and English-only",
        ],
        "expected_output": "Reviewed PR with actionable feedback or approval.",
        "troubleshooting": ["Re-run tests if lockfile changed"],
    }

    result = import_shareable_playbook(clean_payload)
    playbook = result["playbook"]
    report = result["redaction_report"]

    assert playbook["id"] == "imported-pr-review-checklist"
    assert playbook["source_kind"] == "imported"
    assert playbook["enabled"] is True
    assert playbook["tools"] == ["GitHub", "Terminal"]
    assert len(playbook["steps"]) == 3
    assert report == {"redacted_count": 0, "categories": [], "safe_to_share": True}

    written_path = lavania_root / "memory" / "skills" / "imported-pr-review-checklist.md"
    assert written_path.is_file()
    assert stat.S_IMODE(written_path.stat().st_mode) == 0o600

    listed = list_playbooks(source_kind="imported")
    assert any(item["id"] == "imported-pr-review-checklist" for item in listed)


# --------------------------------------------------------------------------- #
# 4. Apple Calendar Sync, L0 Scrubbing, FTS5 Search, and Adapter Tests
# --------------------------------------------------------------------------- #


def test_calendar_sync_l0_scrubs_notes_and_location_and_indexes_fts5() -> None:
    conn = sqlite3.connect(":memory:")
    now = datetime.now(UTC)
    start_1 = (now + timedelta(hours=2)).isoformat(timespec="seconds")
    end_1 = (now + timedelta(hours=3)).isoformat(timespec="seconds")
    start_2 = (now - timedelta(days=1)).isoformat(timespec="seconds")
    end_2 = (now - timedelta(days=1) + timedelta(hours=1)).isoformat(timespec="seconds")

    api_key = _synthetic_api_key()
    posix_path = _synthetic_posix_home_path()
    email = _synthetic_email()

    adapter = MockCalendarAdapter(
        status="authorized",
        events=[
            {
                "id": "ev-travel-1",
                "calendar_name": "Work",
                "title": "Tokyo Client Architecture Review",
                "start_at": start_1,
                "end_at": end_1,
                "is_all_day": False,
                "location": f"Conference Room B ({posix_path})",
                "notes": f"Discuss Q4 roadmap with {email}. Backup key: {api_key}",
                "attendees_count": 4,
            },
            {
                "id": "ev-standup-2",
                "calendar_name": "Engineering",
                "title": "Weekly Security Standup",
                "start_at": start_2,
                "end_at": end_2,
                "is_all_day": False,
                "location": "Zoom",
                "notes": "Review privacy firewall coverage metrics.",
                "attendees_count": 6,
            },
        ],
    )

    assert "CREATE TABLE IF NOT EXISTS calendar_events" in CALENDAR_EVENTS_DDL
    assert "calendar_events_fts" in CALENDAR_EVENTS_DDL

    sync_res = sync_calendar_events(days_back=30, days_forward=14, adapter=adapter, conn=conn)
    assert sync_res["permission_status"] == "authorized"
    assert sync_res["synced_count"] == 2
    assert sync_res["total_events"] == 2
    assert sync_res["redacted_notes_count"] == 1
    assert sync_res["synced_at"]

    # Verify raw secrets/paths/emails never reached SQLite or FTS5.
    row = conn.execute(
        "SELECT location, notes FROM calendar_events WHERE id = ?", ("ev-travel-1",)
    ).fetchone()
    assert row is not None
    stored_location, stored_notes = row
    assert api_key not in stored_notes
    assert email not in stored_notes
    assert "jdoe" not in stored_location
    assert "[SECRET_REDACTED]" in stored_notes
    assert "[SECRET_REDACTED]" in stored_location

    # Verify FTS5 full-text search hits on scrubbed indexed content.
    hits = search_calendar_events("Tokyo OR Architecture", conn=conn)
    assert [hit["id"] for hit in hits] == ["ev-travel-1"]
    assert hits[0]["attendees_count"] == 4

    sec_hits = search_calendar_events("firewall", conn=conn)
    assert [hit["id"] for hit in sec_hits] == ["ev-standup-2"]

    # Verify denied permission sync does not fail or insert new rows.
    denied_adapter = MockCalendarAdapter(status="denied")
    denied_res = sync_calendar_events(adapter=denied_adapter, conn=conn)
    assert denied_res["permission_status"] == "denied"
    assert denied_res["synced_count"] == 0
    assert denied_res["total_events"] == 2


def test_mac_calendar_adapter_mocked_subprocess() -> None:
    calls: list[list[str]] = []
    event_line = json.dumps(
        {
            "id": "ek-100",
            "calendar_name": "Personal",
            "title": "Dentist Appointment",
            "start_at": "2026-12-13T15:00:00Z",
            "end_at": "2026-12-13T16:00:00Z",
            "is_all_day": False,
            "location": "Downtown Clinic",
            "notes": "Bring insurance card",
            "attendees_count": 1,
        }
    )

    def fake_runner(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(list(cmd))
        if "--check-permission" in cmd:
            return subprocess.CompletedProcess(cmd, 0, '{"status":"authorized"}\n', "")
        return subprocess.CompletedProcess(cmd, 0, event_line + "\n", "")

    adapter = MacCalendarAdapter(runner=fake_runner)
    assert adapter.permission_status() == "authorized"
    events = adapter.fetch_events("2026-12-01T00:00:00Z", "2026-12-20T00:00:00Z")
    assert len(events) == 1
    assert events[0]["id"] == "ek-100"
    assert events[0]["title"] == "Dentist Appointment"
    assert "--check-permission" in calls[0]
    assert "--days-back" in calls[1]
    assert "--days-forward" in calls[1]


# --------------------------------------------------------------------------- #
# 5. Data Sources Summary & Folder Import
# --------------------------------------------------------------------------- #


def test_get_data_sources_summary_and_import_source_folder(
    lavania_root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Create a fake Obsidian vault with 2 markdown notes.
    vault_dir = tmp_path / "MyVault"
    (vault_dir / ".obsidian").mkdir(parents=True)
    (vault_dir / "architecture.md").write_text("# Architecture\nLocal-first design.\n", "utf-8")
    (vault_dir / "meeting.md").write_text("# Meeting\nReviewed Q4 priorities.\n", "utf-8")
    (vault_dir / "empty.md").write_text("   \n", "utf-8")

    monkeypatch.setattr(source_import, "discover_obsidian_vaults", lambda home=None: [vault_dir])
    monkeypatch.setattr(source_import, "notion_is_installed", lambda home=None: True)

    # Import the vault via import_source_folder().
    import_res = import_source_folder(str(vault_dir), source_kind="obsidian")
    assert import_res["source_kind"] == "obsidian"
    assert import_res["path"] == str(vault_dir.resolve())
    assert import_res["imported_files"] == 2
    assert import_res["skipped_files"] == 1
    assert "Imported 2" in import_res["message"]

    # Invalid folder paths raise ValueError.
    with pytest.raises(ValueError, match="must not be empty"):
        import_source_folder("")
    with pytest.raises(ValueError, match="does not exist"):
        import_source_folder(str(tmp_path / "does-not-exist"))

    # Seed calendar, health, and iOS companion records into the real LAVANIA_ROOT DB.
    now_iso = datetime.now(UTC).isoformat(timespec="seconds")
    mock_cal = MockCalendarAdapter(
        status="authorized",
        events=[
            {
                "id": "cal-1",
                "calendar_name": "Work",
                "title": "Design Review",
                "start_at": now_iso,
                "end_at": now_iso,
                "is_all_day": False,
                "location": "HQ",
                "notes": "Review Wave 1 endpoints.",
                "attendees_count": 3,
            }
        ],
    )
    sync_calendar_events(adapter=mock_cal)

    with fts.cursor() as conn:
        ensure_schema(conn)
        health_events.import_events(
            conn,
            [
                {
                    "event_id": "hk-sleep-1",
                    "metric": "sleep_duration",
                    "value": 7.5,
                    "unit": "hours",
                    "started_at": now_iso,
                    "source": {"provider": "apple_health"},
                }
            ],
        )
        mobile_events.claim(
            conn,
            device_id="iphone-1",
            event_id="mob-1",
            payload_hash="abc123",
            capture_id="cap-mob-1",
            received_at=now_iso,
        )
        mobile_events.accept(
            conn,
            device_id="iphone-1",
            event_id="mob-1",
            payload_hash="abc123",
            accepted_at=now_iso,
        )

    summary = get_data_sources_summary(adapter=mock_cal)
    assert set(summary.keys()) == {
        "obsidian_vaults",
        "notion_detected",
        "notion_import_count",
        "total_imported_docs",
        "calendar_permission",
        "calendar_events_count",
        "calendar_last_synced_at",
        "health_events_count",
        "ios_companion_connected",
        "ios_companion_events_count",
    }
    assert len(summary["obsidian_vaults"]) == 1
    assert summary["obsidian_vaults"][0]["name"] == "MyVault"
    assert summary["obsidian_vaults"][0]["markdown_files"] == 3
    assert summary["obsidian_vaults"][0]["imported"] is True
    assert summary["notion_detected"] is True
    assert summary["notion_import_count"] == 0
    assert summary["total_imported_docs"] == 2
    assert summary["calendar_permission"] == "authorized"
    assert summary["calendar_events_count"] == 1
    assert summary["calendar_last_synced_at"] is not None
    assert summary["health_events_count"] == 1
    assert summary["ios_companion_connected"] is True
    assert summary["ios_companion_events_count"] == 1
