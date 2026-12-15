"""Offline tests for WP-8 Pillars 1 & 2: Ask Lavania, Daily/Weekly Brief, and Auto-List."""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from lavania import prompts as prompts_mod
from lavania.assistant import (
    BRIEF_AND_AUTOLIST_DDL,
    ask_lavania,
    ensure_schema,
    generate_brief,
    get_brief,
    list_autolist,
    refresh_autolist,
    update_autolist_item,
)
from lavania.evomem import store as evo_store
from lavania.privacy.firewall import PrivacyFailClosedError
from lavania.store import fts, health_events, relation_edges
from lavania.writer import llm as llm_mod

_CALENDAR_DDL = """
CREATE TABLE IF NOT EXISTS calendar_events (
    id TEXT PRIMARY KEY,
    calendar_name TEXT NOT NULL,
    title TEXT NOT NULL,
    start_at TEXT NOT NULL,
    end_at TEXT NOT NULL,
    is_all_day INTEGER NOT NULL DEFAULT 0,
    location TEXT,
    notes TEXT,
    attendees_count INTEGER NOT NULL DEFAULT 0,
    synced_at TEXT NOT NULL
);
"""


def _make_full_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> sqlite3.Connection:
    """Create an isolated SQLite database with all core, connector, and assistant tables."""
    monkeypatch.setenv("LAVANIA_ROOT", str(tmp_path / "lavania-root"))
    monkeypatch.setenv("LAVANIA_LLM_MOCK", "1")
    monkeypatch.delenv("LAVANIA_LLM_MOCK_JSON", raising=False)

    conn = fts.connect(tmp_path / "index.db")
    evo_store.ensure_schema(conn)
    health_events.ensure_schema(conn)
    relation_edges.ensure_schema(conn)
    conn.executescript(_CALENDAR_DDL)
    ensure_schema(conn)
    return conn


def _seed_cross_domain_trip_data(conn: sqlite3.Connection) -> None:
    """Seed Notion note, memory entry, calendar travel event, and Apple Health metrics."""
    # 1. Imported Notion note in timeline_blocks (matching source_import.py format)
    conn.execute(
        """
        INSERT INTO timeline_blocks (
            id, start_time, end_time, timezone, entries, apps_used, capture_count,
            created_at, focus_excerpt, normalization_status
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            "tlb-import-notion-1",
            "2026-12-10T18:00:00+00:00",
            "2026-12-10T18:01:00+00:00",
            "UTC",
            json.dumps(["Imported notion note: travel/tokyo-summit-reflection.md"]),
            json.dumps(["Notion"]),
            1,
            "2026-12-10T18:05:00+00:00",
            (
                "Source: notion\n"
                "Path: travel/tokyo-summit-reflection.md\n"
                "Content SHA-256: abcdef123456\n\n"
                "During the Tokyo client summit, late partner dinners and jet lag cut my sleep "
                "down to five hours and pushed my weight up slightly. Next trip I should block "
                "recovery mornings before keynotes."
            ),
            "imported",
        ),
    )

    # 2. Grounded FTS memory entry + evo_node
    fts.insert_entry(
        conn,
        id="mem-tokyo-1",
        path="project-launch.md",
        prefix="project",
        timestamp="2026-12-10T20:00:00+00:00",
        tags="#travel #summit",
        content=(
            "Presented the Lavania local privacy architecture at the Tokyo Client Summit "
            "with Jordan Lee and agreed to follow up on enterprise pilot benchmarks."
        ),
    )
    conn.execute(
        """
        INSERT INTO evo_nodes (
            node_id, content, layer, is_latest, status, memory_at, gmt_created,
            file_name, tags, occurred_at
        ) VALUES (?, ?, ?, 1, 'active', ?, ?, ?, ?, ?)
        """,
        (
            "evo-tokyo-1",
            "Tokyo summit debrief: jet lag reduced sleep recovery; prioritize morning light exposure.",
            "episodic",
            "2026-12-11T09:00:00+00:00",
            "2026-12-11T09:00:00+00:00",
            "notion-wellness-notes.md",
            "#notion #sleep #travel",
            "2026-12-11T09:00:00+00:00",
        ),
    )

    # 3. Calendar event overlapping the health observations
    conn.execute(
        """
        INSERT INTO calendar_events (
            id, calendar_name, title, start_at, end_at, is_all_day,
            location, notes, attendees_count, synced_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            "cal-tokyo-summit",
            "Work",
            "Tokyo Client Summit & Business Travel",
            "2026-12-09T09:00:00+00:00",
            "2026-12-11T18:00:00+00:00",
            0,
            "Tokyo",
            "Enterprise architecture keynote and evening partner dinners.",
            12,
            "2026-12-12T08:00:00+00:00",
        ),
    )

    # 4. Health observations from Apple Health overlapping the summit dates
    health_events.import_events(
        conn,
        [
            {
                "event_id": "hk-sleep-2026-12-10",
                "metric": "sleep_duration",
                "value": 5.1,
                "unit": "hours",
                "started_at": "2026-12-10T01:30:00+00:00",
                "ended_at": "2026-12-10T06:36:00+00:00",
                "source": {"provider": "apple_health", "device": "Apple Watch"},
                "metadata": {"quality": "fragmented", "note": "short sleep"},
            },
            {
                "event_id": "hk-weight-2026-12-11",
                "metric": "body_mass",
                "value": 74.8,
                "unit": "kg",
                "started_at": "2026-12-11T07:15:00+00:00",
                "source": {"provider": "apple_health", "device": "Smart Scale"},
                "metadata": {"delta_7d_kg": "+1.2"},
            },
        ],
    )
    conn.commit()


# --------------------------------------------------------------------------- #
# 1. Prompt Templates & Schema Contract
# --------------------------------------------------------------------------- #


def test_assistant_prompts_load_in_english() -> None:
    for name in ("ask_lavania.md", "daily_brief.md", "autolist.md"):
        content = prompts_mod.load(name)
        assert len(content.strip()) > 100
        assert "English" in content
    assert "[1]" in prompts_mod.load("ask_lavania.md")
    assert "accomplishments" in prompts_mod.load("daily_brief.md")
    assert "suggested_agent_prompt" in prompts_mod.load("autolist.md")
    assert "CREATE TABLE IF NOT EXISTS daily_briefs" in BRIEF_AND_AUTOLIST_DDL
    assert "CREATE TABLE IF NOT EXISTS autolist_items" in BRIEF_AND_AUTOLIST_DDL


# --------------------------------------------------------------------------- #
# 2. Pillar 1 — Ask Lavania (Cross-Domain Retrieval, Chains, LLM & Fallback)
# --------------------------------------------------------------------------- #


def test_ask_lavania_cross_domain_correlation_and_citations(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    conn = _make_full_db(tmp_path, monkeypatch)
    try:
        _seed_cross_domain_trip_data(conn)

        result = ask_lavania(
            "How did my Tokyo business travel affect my sleep and weight, and what did my Notion notes say?",
            conn=conn,
        )

        assert set(result.keys()) == {
            "answer",
            "citations",
            "cross_domain_links",
            "mode",
            "latency_ms",
        }
        assert result["mode"] == "retrieval_only"
        assert isinstance(result["latency_ms"], float)
        assert result["latency_ms"] >= 0.0
        assert "[1]" in result["answer"]
        assert result["citations"], "Expected grounded citations across sources"

        required_cite_keys = {
            "id",
            "source_type",
            "app_name",
            "timestamp",
            "title",
            "quote",
            "is_direct_evidence",
        }
        for cite in result["citations"]:
            assert required_cite_keys <= set(cite.keys())
            assert isinstance(cite["quote"], str) and cite["quote"]
            assert isinstance(cite["is_direct_evidence"], bool)

        source_types = {c["source_type"] for c in result["citations"]}
        assert "notion" in source_types
        assert "calendar" in source_types
        assert "health" in source_types

        links = result["cross_domain_links"]
        assert links, "Expected cross-domain correlation links"
        for link in links:
            assert set(link.keys()) == {"kind", "summary", "sources"}
            assert isinstance(link["sources"], list) and len(link["sources"]) >= 2

        link_kinds = {ln["kind"] for ln in links}
        assert "calendar_health_overlap" in link_kinds
        assert any(k in link_kinds for k in ("note_calendar_link", "note_health_link"))
    finally:
        conn.close()


def test_ask_lavania_routes_through_call_llm_and_falls_back_on_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    conn = _make_full_db(tmp_path, monkeypatch)
    try:
        _seed_cross_domain_trip_data(conn)

        captured_calls: list[dict[str, Any]] = []

        def fake_call_llm(
            cfg: Any, stage: str, *, messages: list[dict[str, Any]], **kwargs: Any
        ) -> Any:
            captured_calls.append({"stage": stage, "messages": messages, "kwargs": kwargs})
            return llm_mod._build_response(
                "During your Tokyo Client Summit [1], sleep dropped to 5.1 hours [2] "
                "and your Notion reflection recommended blocking recovery mornings [3]."
            )

        monkeypatch.setattr(llm_mod, "call_llm", fake_call_llm)

        llm_result = ask_lavania("What happened to my sleep during the Tokyo summit?", conn=conn)
        assert llm_result["mode"] == "llm"
        assert len(captured_calls) == 1
        assert captured_calls[0]["stage"] == "assistant"
        assert "[1]" in captured_calls[0]["messages"][1]["content"]
        assert "Tokyo Client Summit" in llm_result["answer"]

        # Now simulate Fail-Closed Privacy Firewall error -> graceful deterministic fallback
        def fail_closed_llm(*args: Any, **kwargs: Any) -> Any:
            raise PrivacyFailClosedError("Edge sidecar unavailable", stage="L1")

        monkeypatch.setattr(llm_mod, "call_llm", fail_closed_llm)
        fallback_result = ask_lavania(
            "What happened to my sleep during the Tokyo summit?", conn=conn
        )
        assert fallback_result["mode"] == "retrieval_only"
        assert "[1]" in fallback_result["answer"]
        assert fallback_result["citations"]
    finally:
        conn.close()


def test_ask_lavania_supports_source_filter_days_and_missing_optional_tables(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("LAVANIA_ROOT", str(tmp_path / "minimal-root"))
    monkeypatch.setenv("LAVANIA_LLM_MOCK", "1")
    conn = fts.connect(tmp_path / "minimal.db")
    try:
        # Deliberately omit calendar_events and health_events tables
        recent_ts = (datetime.now(UTC) - timedelta(days=1)).isoformat(timespec="seconds")
        old_ts = (datetime.now(UTC) - timedelta(days=40)).isoformat(timespec="seconds")
        fts.insert_entry(
            conn,
            id="recent-note",
            path="notes/architecture.md",
            prefix="project",
            timestamp=recent_ts,
            tags="#architecture",
            content="Switched vector indexing to incremental queue processing.",
        )
        fts.insert_entry(
            conn,
            id="old-note",
            path="notes/archive.md",
            prefix="project",
            timestamp=old_ts,
            tags="#archive",
            content="Legacy vector indexing notes from last quarter.",
        )
        conn.commit()

        res = ask_lavania("vector indexing", days=7, sources=["memory"], conn=conn)
        assert res["mode"] == "retrieval_only"
        assert any(c["id"] == "entry:recent-note" for c in res["citations"])
        assert all(c["id"] != "entry:old-note" for c in res["citations"])

        empty_res = ask_lavania("   ", conn=conn)
        assert empty_res["mode"] == "retrieval_only"
        assert empty_res["citations"] == []
        assert empty_res["answer"]
    finally:
        conn.close()


def test_ask_lavania_pulls_relation_chains_when_enabled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    conn = _make_full_db(tmp_path, monkeypatch)
    try:
        fts.insert_entry(
            conn,
            id="rel-entry-1",
            path="person-jordan.md",
            prefix="person",
            timestamp="2026-12-10T10:00:00+00:00",
            tags="#person",
            content="Met Jordan Lee to finalize the Lavania SDK roadmap.",
        )
        # Seed active relation edge connecting self -> Jordan Lee
        now_iso = "2026-12-10T10:00:00+00:00"
        conn.execute(
            """
            INSERT INTO relation_edges (
                edge_id, edge_key, src_identity, dst_identity, predicate, label,
                valid_from, valid_to, provenance, confidence, quote, status, created_at, observations
            ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, 'user_committed', 0.95, ?, 'active', ?, 3)
            """,
            (
                "edge-self-jordan",
                "self|works_with|Jordan Lee",
                "self",
                "Jordan Lee",
                "works_with",
                "SDK lead",
                now_iso,
                "Jordan Lee leads the SDK roadmap.",
                now_iso,
            ),
        )
        conn.commit()

        # Roster discovery reads memory/person-*.md or config; monkeypatch load_roster directly
        from lavania.evomem import identity as identity_mod

        fake_roster = identity_mod.Roster.build([("Jordan Lee", ["Jordan"])])
        monkeypatch.setattr(identity_mod, "load_roster", lambda _cfg: fake_roster)

        res = ask_lavania("SDK roadmap with Jordan Lee", include_chains=True, conn=conn)
        assert any(link["kind"] == "relation_chain" for link in res["cross_domain_links"])
        assert "Relation context:" in res["answer"]
    finally:
        conn.close()


# --------------------------------------------------------------------------- #
# 3. Pillar 2 — Daily & Weekly Brief Generation, Persistence, and Reload
# --------------------------------------------------------------------------- #


def _seed_brief_activity(conn: sqlite3.Connection) -> None:
    # Daily target: 2026-12-12 (ISO week 2026-W50: 2026-12-07..2026-12-13)
    conn.execute(
        """
        INSERT INTO sessions (id, start_time, end_time, status, last_error, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            "sess-dec12-1",
            "2026-12-12T09:00:00+00:00",
            "2026-12-12T10:30:00+00:00",
            "ended",
            "",
            "2026-12-12T09:00:00+00:00",
            "2026-12-12T10:30:00+00:00",
        ),
    )
    conn.execute(
        """
        INSERT INTO sessions (id, start_time, end_time, status, last_error, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            "sess-dec09-week",
            "2026-12-09T14:00:00+00:00",
            "2026-12-09T15:00:00+00:00",
            "ended",
            "",
            "2026-12-09T14:00:00+00:00",
            "2026-12-09T15:00:00+00:00",
        ),
    )

    blocks = [
        (
            "tlb-dec12-1",
            "2026-12-12T09:00:00+00:00",
            "2026-12-12T09:40:00+00:00",
            json.dumps(["Implemented Ask Lavania cross-domain retrieval and passed unit tests."]),
            json.dumps(["Cursor"]),
            "ask.py — Lavania",
            "llm",
        ),
        (
            "tlb-dec12-2",
            "2026-12-12T09:40:00+00:00",
            "2026-12-12T10:00:00+00:00",
            json.dumps(
                [
                    "Decided to keep Auto-List deduplication keyed on normalized task titles.",
                    "Blocked on Apple Calendar EventKit entitlement check in CI.",
                ]
            ),
            json.dumps(["Slack", "Cursor"]),
            "#wave1-engineering",
            "llm",
        ),
        (
            "tlb-dec09-1",
            "2026-12-09T14:00:00+00:00",
            "2026-12-09T14:30:00+00:00",
            json.dumps(["Shipped privacy firewall regression tests for L2 vault."]),
            json.dumps(["Terminal"]),
            "pytest",
            "llm",
        ),
    ]
    for bid, st, et, entries_json, apps_json, surface, norm_status in blocks:
        conn.execute(
            """
            INSERT INTO timeline_blocks (
                id, start_time, end_time, timezone, entries, apps_used, capture_count,
                created_at, attention_surface, normalization_status
            ) VALUES (?, ?, ?, 'UTC', ?, ?, 5, ?, ?, ?)
            """,
            (bid, st, et, entries_json, apps_json, et, surface, norm_status),
        )

    conn.execute(
        """
        INSERT INTO evo_nodes (
            node_id, content, layer, is_latest, status, memory_at, gmt_created,
            file_name, tags, occurred_at
        ) VALUES (?, ?, 'episodic', 1, 'active', ?, ?, ?, '#decision', ?)
        """,
        (
            "evo-dec12-1",
            "Agreed to ship Daily Brief with deterministic offline fallback before Wave 1 beta.",
            "2026-12-12T10:15:00+00:00",
            "2026-12-12T10:15:00+00:00",
            "project-wave1.md",
            "2026-12-12T10:15:00+00:00",
        ),
    )

    conn.execute(
        """
        INSERT INTO calendar_events (
            id, calendar_name, title, start_at, end_at, is_all_day,
            location, notes, attendees_count, synced_at
        ) VALUES (?, 'Work', ?, ?, ?, 0, 'Zoom', ?, 4, ?)
        """,
        (
            "cal-dec12-review",
            "Wave 1 Architecture Review",
            "2026-12-12T11:00:00+00:00",
            "2026-12-12T11:45:00+00:00",
            "Approved API contract for Ask Lavania and Daily Brief.",
            "2026-12-12T08:00:00+00:00",
        ),
    )
    conn.commit()


def test_generate_and_reload_daily_and_weekly_briefs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    conn = _make_full_db(tmp_path, monkeypatch)
    try:
        _seed_brief_activity(conn)

        assert get_brief("daily", "2026-12-12", conn=conn) is None

        daily = generate_brief("daily", "2026-12-12", conn=conn)
        expected_keys = {
            "id",
            "period_kind",
            "period_key",
            "summary",
            "accomplishments",
            "decisions",
            "blockers",
            "time_breakdown",
            "citations",
            "generated_at",
            "markdown",
        }
        assert set(daily.keys()) == expected_keys
        assert daily["period_kind"] == "daily"
        assert daily["period_key"] == "2026-12-12"
        assert daily["accomplishments"]
        assert daily["decisions"]
        assert daily["blockers"]
        assert daily["citations"]

        # App time breakdown: Cursor = 40 + 10 = 50 min, Slack = 10 min -> 83.3% / 16.7%
        by_app = {row["app_name"]: row for row in daily["time_breakdown"]}
        assert by_app["Cursor"]["minutes"] == 50.0
        assert by_app["Slack"]["minutes"] == 10.0
        assert abs(sum(r["share_pct"] for r in daily["time_breakdown"]) - 100.0) <= 0.2

        # Markdown rendering check
        assert "# Daily Brief — 2026-12-12" in daily["markdown"]
        assert "## Time Breakdown" in daily["markdown"]
        assert "**Cursor**" in daily["markdown"]

        # Persistence & reload via get_brief
        reloaded = get_brief("daily", "2026-12-12", conn=conn)
        assert reloaded is not None
        assert reloaded["id"] == daily["id"]
        assert reloaded["summary"] == daily["summary"]
        assert reloaded["time_breakdown"] == daily["time_breakdown"]
        assert reloaded["markdown"] == daily["markdown"]

        # Regenerating UPSERTs by period_key cleanly without duplicating rows
        regenerated = generate_brief("daily", "2026-12-12", conn=conn)
        assert regenerated["id"] == daily["id"]
        count_rows = conn.execute(
            "SELECT COUNT(*) FROM daily_briefs WHERE period_key = '2026-12-12'"
        ).fetchone()[0]
        assert count_rows == 1

        # Weekly brief (2026-W50 spans 2026-12-07..2026-12-13, includes Terminal from Dec 09)
        weekly = generate_brief("weekly", "2026-W50", conn=conn)
        assert weekly["period_kind"] == "weekly"
        assert weekly["period_key"] == "2026-W50"
        weekly_apps = {row["app_name"]: row for row in weekly["time_breakdown"]}
        assert "Terminal" in weekly_apps
        assert weekly_apps["Terminal"]["minutes"] == 30.0
        assert "# Weekly Brief — 2026-W50" in weekly["markdown"]
        assert get_brief("weekly", "2026-W50", conn=conn) is not None

        with pytest.raises(ValueError):
            generate_brief("monthly", "2026-12", conn=conn)
        with pytest.raises(ValueError):
            generate_brief("daily", "not-a-date", conn=conn)
        with pytest.raises(ValueError):
            generate_brief("weekly", "2026-12-12", conn=conn)
    finally:
        conn.close()


def test_generate_brief_uses_llm_when_active(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    conn = _make_full_db(tmp_path, monkeypatch)
    try:
        _seed_brief_activity(conn)

        def fake_call_llm(
            cfg: Any, stage: str, *, messages: list[dict[str, Any]], **kwargs: Any
        ) -> Any:
            assert kwargs.get("json_mode") is True
            payload = {
                "summary": "Productive Wave 1 day shipping Ask Lavania retrieval [1] and aligning on API contracts [3].",
                "accomplishments": ["Implemented Ask Lavania cross-domain retrieval [1]"],
                "decisions": ["Approved Wave 1 API contracts [3]"],
                "blockers": ["EventKit entitlement check blocked in CI [2]"],
            }
            return llm_mod._build_response(json.dumps(payload))

        monkeypatch.setattr(llm_mod, "call_llm", fake_call_llm)
        brief = generate_brief("daily", "2026-12-12", conn=conn)
        assert "Productive Wave 1 day" in brief["summary"]
        assert brief["accomplishments"] == ["Implemented Ask Lavania cross-domain retrieval [1]"]
        assert brief["decisions"] == ["Approved Wave 1 API contracts [3]"]
        assert brief["blockers"] == ["EventKit entitlement check blocked in CI [2]"]
    finally:
        conn.close()


# --------------------------------------------------------------------------- #
# 4. Pillar 2 — Auto-List Extraction, Deduplication, Prompts & Transitions
# --------------------------------------------------------------------------- #


def test_autolist_refresh_dedup_prompts_and_status_transitions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    conn = _make_full_db(tmp_path, monkeypatch)
    try:
        now = datetime.now(UTC)
        recent_start = (now - timedelta(hours=4)).isoformat(timespec="seconds")
        recent_end = (now - timedelta(hours=3, minutes=30)).isoformat(timespec="seconds")
        stale_ts = (now - timedelta(days=12)).isoformat(timespec="seconds")
        upcoming_start = (now + timedelta(hours=18)).isoformat(timespec="seconds")
        upcoming_end = (now + timedelta(hours=19)).isoformat(timespec="seconds")

        # 1. Failed session within lookback
        conn.execute(
            """
            INSERT INTO sessions (id, start_time, end_time, status, last_error, created_at, updated_at)
            VALUES (?, ?, ?, 'failed', ?, ?, ?)
            """,
            (
                "sess-failed-recent",
                recent_start,
                recent_end,
                "SQLite busy timeout during reducer flush",
                recent_start,
                recent_end,
            ),
        )

        # 2. Actionable timeline block within lookback + stale block outside lookback
        conn.execute(
            """
            INSERT INTO timeline_blocks (
                id, start_time, end_time, timezone, entries, apps_used, capture_count,
                created_at, attention_surface, normalization_status
            ) VALUES (?, ?, ?, 'UTC', ?, ?, 3, ?, 'brief.py', 'llm')
            """,
            (
                "tlb-recent-todo",
                recent_start,
                recent_end,
                json.dumps(
                    [
                        "TODO: Fix SQLite WAL lock retry backoff before release 2026-12-15.",
                        "Blocked waiting on design review for Daily Brief empty state.",
                    ]
                ),
                json.dumps(["Cursor"]),
                recent_end,
            ),
        )
        conn.execute(
            """
            INSERT INTO timeline_blocks (
                id, start_time, end_time, timezone, entries, apps_used, capture_count,
                created_at, attention_surface, normalization_status
            ) VALUES (?, ?, ?, 'UTC', ?, ?, 1, ?, 'old.py', 'llm')
            """,
            (
                "tlb-stale-todo",
                stale_ts,
                stale_ts,
                json.dumps(["TODO: Very old task from two weeks ago should be ignored."]),
                json.dumps(["Cursor"]),
                stale_ts,
            ),
        )

        # 3. Upcoming calendar event within 24h
        conn.execute(
            """
            INSERT INTO calendar_events (
                id, calendar_name, title, start_at, end_at, is_all_day,
                location, notes, attendees_count, synced_at
            ) VALUES (?, 'Work', ?, ?, ?, 0, 'Conference Room A', ?, 5, ?)
            """,
            (
                "cal-upcoming-demo",
                "Wave 1 Stakeholder Demo",
                upcoming_start,
                upcoming_end,
                "Walk through Ask Lavania citations and Daily Brief export.",
                recent_end,
            ),
        )
        conn.commit()

        first = refresh_autolist(days=3, conn=conn)
        assert set(first.keys()) == {"added", "total_open", "items"}
        assert first["added"] >= 4
        assert first["total_open"] == first["added"]
        assert len(first["items"]) == first["total_open"]

        # Stale task outside 3-day window must not be extracted
        titles = [item["title"] for item in first["items"]]
        assert not any("two weeks ago" in t.lower() for t in titles)
        assert any("Wave 1 Stakeholder Demo" in t for t in titles)
        assert any("WAL lock retry backoff" in t for t in titles)

        # Every item must carry a concrete, ready-to-paste suggested_agent_prompt
        for item in first["items"]:
            prompt = item["suggested_agent_prompt"]
            assert isinstance(prompt, str) and len(prompt) >= 60
            assert item["status"] == "open"
            assert item["priority"] in {"high", "medium", "low"}
            assert item["receipt_quote"]

        # Second refresh must deduplicate completely
        second = refresh_autolist(days=3, conn=conn)
        assert second["added"] == 0
        assert second["total_open"] == first["total_open"]

        # Transition open -> done and open -> dismissed
        item_a = first["items"][0]
        item_b = first["items"][1]

        done_item = update_autolist_item(item_a["id"], "done", conn=conn)
        assert done_item is not None
        assert done_item["status"] == "done"

        dismissed_item = update_autolist_item(item_b["id"], "dismissed", conn=conn)
        assert dismissed_item is not None
        assert dismissed_item["status"] == "dismissed"

        assert len(list_autolist(status="done", conn=conn)) == 1
        assert len(list_autolist(status="dismissed", conn=conn)) == 1
        assert len(list_autolist(status="open", conn=conn)) == first["total_open"] - 2

        # Refreshing again must NOT re-insert done or dismissed items
        third = refresh_autolist(days=3, conn=conn)
        assert third["added"] == 0
        assert third["total_open"] == first["total_open"] - 2

        # Unknown item returns None
        assert update_autolist_item("auto-does-not-exist", "done", conn=conn) is None

        # Invalid statuses raise ValueError
        with pytest.raises(ValueError, match="Invalid autolist status"):
            update_autolist_item(item_a["id"], "archived", conn=conn)
        with pytest.raises(ValueError, match="Invalid autolist status"):
            list_autolist(status="invalid", conn=conn)
    finally:
        conn.close()
