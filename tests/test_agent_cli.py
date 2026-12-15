"""Tests for Wave 3 Pillar 1: Agent-First CLI, scoped policy enforcement, and shim installer."""

from __future__ import annotations

import json
import os
import sqlite3
import stat
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import typer
from typer.testing import CliRunner

from lavania.access import (
    ensure_schema,
    issue_scoped_token,
    list_audit_entries,
    revoke_policy,
    upsert_policy,
)
from lavania.agent_cli import (
    AGENT_TOKEN_ENV,
    EXIT_ERROR,
    EXIT_KNOCK_TIMEOUT,
    EXIT_OK,
    EXIT_POLICY_DENIED,
    KNOCK_TIMEOUT_ENV,
    install_shim,
    parse_since,
    register_agent_cli_commands,
    render_claude_md_snippet,
    render_cursor_rules_snippet,
    render_raycast_script,
)
from lavania.assistant import ask as ask_mod
from lavania.store import fts

runner = CliRunner()


def _make_cli_app() -> typer.Typer:
    root = typer.Typer(add_completion=False, no_args_is_help=True)
    register_agent_cli_commands(root)
    return root


def _ensure_audio_table(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS audio_transcripts (
            id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL,
            started_at TEXT NOT NULL,
            ended_at TEXT NOT NULL,
            source_kind TEXT NOT NULL,
            title TEXT NOT NULL DEFAULT '',
            speaker TEXT NOT NULL DEFAULT 'Speaker 1',
            language TEXT NOT NULL DEFAULT 'auto',
            transcript_text TEXT NOT NULL,
            engine TEXT NOT NULL,
            confidence REAL NOT NULL DEFAULT 0.0,
            duration_seconds REAL NOT NULL DEFAULT 0.0,
            created_at TEXT NOT NULL
        )
        """
    )


def _seed_sample_data(
    conn: sqlite3.Connection, *, include_audio: bool = True
) -> dict[str, datetime]:
    now = datetime.now(UTC).replace(microsecond=0)
    t_recent = now - timedelta(minutes=20)
    t_near_before = t_recent - timedelta(minutes=3)
    t_near_after = t_recent + timedelta(minutes=2)
    t_far = now - timedelta(days=10)

    # Captures (recent + surrounding + old + secret-bearing)
    conn.execute(
        """
        INSERT INTO captures (id, timestamp, app_name, bundle_id, window_title, focused_value, visible_text, url)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            "cap-recent",
            t_recent.isoformat(),
            "VS Code",
            "com.microsoft.VSCode",
            "deployment_pipeline.py - lavania",
            "Running deployment checklist for release 0.3.2",
            "Deployment checklist verified. Contact alice@example.com with key sk-test-1234567890abcdef123456 in /Users/alice/repo",
            "https://github.com/example/lavania/pull/99",
        ),
    )
    conn.execute(
        """
        INSERT INTO captures (id, timestamp, app_name, bundle_id, window_title, focused_value, visible_text, url)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            "cap-near-before",
            t_near_before.isoformat(),
            "Safari",
            "com.apple.Safari",
            "Release Notes Draft",
            "Checking release notes before deployment",
            "Draft notes on docs.example.org",
            "https://docs.example.org/releases/0.3.2",
        ),
    )
    conn.execute(
        """
        INSERT INTO captures (id, timestamp, app_name, bundle_id, window_title, focused_value, visible_text, url)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            "cap-old",
            t_far.isoformat(),
            "VS Code",
            "com.microsoft.VSCode",
            "legacy_deployment.py",
            "Old deployment notes from ten days ago",
            "Old deployment checklist item",
            None,
        ),
    )

    # Timeline block
    conn.execute(
        """
        INSERT INTO timeline_blocks (
            id, start_time, end_time, timezone, entries, apps_used,
            capture_count, created_at, focus_excerpt, focus_structured, attention_surface
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            "blk-1",
            t_near_after.isoformat(),
            (t_near_after + timedelta(minutes=10)).isoformat(),
            "UTC",
            json.dumps(["Reviewed deployment pipeline tests"]),
            json.dumps(["VS Code", "Terminal"]),
            4,
            now.isoformat(),
            "Deployment pipeline verification",
            "Verified deployment checklist and unit tests in VS Code",
            "VS Code - deployment_pipeline.py",
        ),
    )

    # Calendar event
    conn.execute(
        """
        INSERT INTO calendar_events (
            id, calendar_name, title, start_at, end_at, is_all_day, location, notes, attendees_count, synced_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            "cal-1",
            "Work",
            "Release Deployment Sync",
            (t_recent + timedelta(minutes=4)).isoformat(),
            (t_recent + timedelta(minutes=34)).isoformat(),
            0,
            "Room 4B",
            "Confirm deployment checklist and rollout timeline",
            4,
            now.isoformat(),
        ),
    )

    # Memory entry in FTS
    conn.execute(
        """
        INSERT INTO entries (id, path, prefix, timestamp, tags, content, superseded)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            "ent-work-1",
            "work/deployment-guide.md",
            "work",
            t_recent.isoformat(),
            "deployment release",
            "Standard deployment checklist requires ruff, pytest, and secret scan. Owner alice@example.com.",
            0,
        ),
    )
    conn.execute(
        """
        INSERT INTO entries (id, path, prefix, timestamp, tags, content, superseded)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            "ent-personal-1",
            "personal/diary.md",
            "personal",
            t_recent.isoformat(),
            "personal diary",
            "Personal deployment reflection about vacation planning.",
            0,
        ),
    )

    if include_audio:
        _ensure_audio_table(conn)
        conn.execute(
            """
            INSERT INTO audio_transcripts (
                id, session_id, started_at, ended_at, source_kind, title,
                speaker, language, transcript_text, engine, confidence, duration_seconds, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "aud-1",
                "sess-1",
                (t_recent + timedelta(minutes=1)).isoformat(),
                (t_recent + timedelta(minutes=2)).isoformat(),
                "meeting_system",
                "Sprint Release Huddle",
                "Speaker 2",
                "en",
                "We finalized the deployment checklist and confirmed rollback scripts for sk-test-99998888777766665555.",
                "mock",
                0.96,
                60.0,
                now.isoformat(),
            ),
        )

    conn.commit()
    return {
        "now": now,
        "recent": t_recent,
        "near_before": t_near_before,
        "near_after": t_near_after,
        "far": t_far,
    }


def test_parse_since_durations_and_iso() -> None:
    anchor = datetime(2026, 12, 15, 12, 0, 0, tzinfo=UTC)

    assert parse_since("30m", now=anchor) == anchor - timedelta(minutes=30)
    assert parse_since("2h", now=anchor) == anchor - timedelta(hours=2)
    assert parse_since("7d", now=anchor) == anchor - timedelta(days=7)
    assert parse_since("2w", now=anchor) == anchor - timedelta(weeks=2)
    assert parse_since("45s", now=anchor) == anchor - timedelta(seconds=45)
    assert parse_since("2026-12-14", now=anchor) == datetime(2026, 12, 14, 0, 0, 0, tzinfo=UTC)
    assert parse_since("2026-12-14T10:30:00Z", now=anchor) == datetime(
        2026, 12, 14, 10, 30, 0, tzinfo=UTC
    )
    assert parse_since(None, now=anchor) is None

    for bad in ("0m", "-5h", "tomorrow", "2026-13-45", "12x"):
        with pytest.raises(ValueError):
            parse_since(bad, now=anchor)


def test_query_json_stdout_cleanliness_scrubbing_and_since_filter(
    ac_root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = _make_cli_app()
    with fts.cursor() as conn:
        _seed_sample_data(conn, include_audio=True)

    # Inject stray stdout noise inside search path to verify _guard_stdout keeps stdout pure JSON.
    orig_search = fts.search

    def noisy_search(*args: Any, **kwargs: Any) -> Any:
        print("STRAY_DEBUG_LINE_SHOULD_NOT_HIT_STDOUT")
        return orig_search(*args, **kwargs)

    monkeypatch.setattr(fts, "search", noisy_search)

    res = runner.invoke(
        app,
        ["query", "deployment checklist", "--since", "2h", "--json"],
    )
    assert res.exit_code == EXIT_OK
    # Strict single JSON document on stdout, zero stray text.
    assert "STRAY_DEBUG_LINE_SHOULD_NOT_HIT_STDOUT" not in res.stdout
    payload = json.loads(res.stdout)
    assert payload["ok"] is True
    assert payload["mode"] == "retrieval_only"
    assert payload["count"] >= 3

    evidence_ids = {item["evidence_id"] for item in payload["results"]}
    assert "capture:cap-recent" in evidence_ids
    assert "audio:aud-1" in evidence_ids
    # 10-day-old capture must be excluded by --since 2h.
    assert "capture:cap-old" not in evidence_ids

    # Verify L0 scrubbing removed API key, email, and home path across entire stdout payload.
    assert "sk-test-1234567890abcdef123456" not in res.stdout
    assert "sk-test-99998888777766665555" not in res.stdout
    assert "alice@example.com" not in res.stdout
    assert "/Users/alice" not in res.stdout
    assert "[REDACTED]" in res.stdout


def test_query_audio_table_missing_graceful(ac_root: Path) -> None:
    app = _make_cli_app()
    with fts.cursor() as conn:
        _seed_sample_data(conn, include_audio=False)

    res = runner.invoke(
        app,
        ["query", "deployment", "--sources", "audio", "--json"],
    )
    assert res.exit_code == EXIT_OK
    payload = json.loads(res.stdout)
    assert payload["ok"] is True
    assert payload["count"] == 0
    assert payload["results"] == []


def test_query_scoped_token_allow_deny_audit_and_lookback(
    ac_root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = _make_cli_app()
    with fts.cursor() as conn:
        ensure_schema(conn)
        _seed_sample_data(conn, include_audio=True)
        upsert_policy(
            conn,
            "coding-bot",
            display_name="Coding Bot",
            allowed_domains=["work", "raw_captures"],
            allow_receipts=True,
            allow_writes=False,
            max_lookback_days=2,
            knock_policy="auto_deny",
        )
        token, _ = issue_scoped_token(conn, "coding-bot")

    # 1. Allowed domain via LAVANIA_AGENT_TOKEN env var; 30d request clamped to 2d.
    monkeypatch.setenv(AGENT_TOKEN_ENV, token)
    allowed_res = runner.invoke(
        app,
        ["query", "deployment checklist", "--since", "30d", "--json"],
    )
    assert allowed_res.exit_code == EXIT_OK
    allowed_payload = json.loads(allowed_res.stdout)
    assert allowed_payload["agent_id"] == "coding-bot"
    ids = {r["evidence_id"] for r in allowed_payload["results"]}
    assert "capture:cap-recent" in ids
    # 10-day-old capture excluded by max_lookback_days=2 clamping!
    assert "capture:cap-old" not in ids
    # Calendar & personal entries must not leak to work+raw_captures-only agent.
    assert "calendar:cal-1" not in ids
    assert "memory:personal/diary.md" not in ids

    # 2. Disallowed domain (calendar) explicitly requested -> exit code 2 + audit row.
    denied_res = runner.invoke(
        app,
        ["query", "deployment sync", "--sources", "calendar", "--json"],
    )
    assert denied_res.exit_code == EXIT_POLICY_DENIED
    assert denied_res.stdout.strip() == ""
    err_payload = json.loads(denied_res.stderr)
    assert err_payload["ok"] is False
    assert err_payload["exit_code"] == EXIT_POLICY_DENIED
    assert err_payload["domain"] == "calendar"

    # 3. Verify agent_access_audit recorded both allow and deny decisions.
    with fts.cursor() as conn:
        audits = list_audit_entries(conn, limit=20)
    bot_audits = [a for a in audits if a["agent_id"] == "coding-bot"]
    decisions = {(a["domain"], a["decision"]) for a in bot_audits}
    assert ("work", "allowed") in decisions
    assert ("calendar", "denied") in decisions


def test_query_knock_timeout_returns_exit_code_3(
    ac_root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = _make_cli_app()
    with fts.cursor() as conn:
        ensure_schema(conn)
        _seed_sample_data(conn, include_audio=False)
        upsert_policy(
            conn,
            "knock-bot",
            display_name="Knock Bot",
            allowed_domains=["work"],
            allow_receipts=True,
            knock_policy="knock",
        )
        token, _ = issue_scoped_token(conn, "knock-bot")

    monkeypatch.setenv(KNOCK_TIMEOUT_ENV, "0.15")
    res = runner.invoke(
        app,
        ["query", "sleep and heart rate", "--token", token, "--json"],
    )
    assert res.exit_code == EXIT_KNOCK_TIMEOUT
    assert res.stdout.strip() == ""
    err_payload = json.loads(res.stderr)
    assert err_payload["exit_code"] == EXIT_KNOCK_TIMEOUT
    assert err_payload["reason"] == "knock_expired"

    with fts.cursor() as conn:
        audits = list_audit_entries(conn, limit=10)
    assert any(a["agent_id"] == "knock-bot" and a["decision"] == "knock_expired" for a in audits)


def test_agent_id_revoked_and_receipts_disabled_fail_closed(ac_root: Path) -> None:
    app = _make_cli_app()
    with fts.cursor() as conn:
        ensure_schema(conn)
        _seed_sample_data(conn, include_audio=True)
        upsert_policy(
            conn,
            "revoked-bot",
            allowed_domains=["work", "raw_captures"],
            allow_receipts=True,
            knock_policy="auto_deny",
        )
        revoke_policy(conn, "revoked-bot")

        upsert_policy(
            conn,
            "no-receipts-bot",
            allowed_domains=["work", "raw_captures"],
            allow_receipts=False,
            knock_policy="auto_deny",
        )
        no_receipts_token, _ = issue_scoped_token(conn, "no-receipts-bot")

    # Revoked agent via --agent-id without token MUST fail closed on query, timeline, and evidence.
    for args in (
        ["query", "deployment", "--agent-id", "revoked-bot", "--json"],
        ["timeline", "--since", "4h", "--agent-id", "revoked-bot", "--json"],
        ["evidence", "capture:cap-recent", "--agent-id", "revoked-bot", "--json"],
    ):
        res = runner.invoke(app, args)
        assert res.exit_code == EXIT_POLICY_DENIED
        assert res.stdout.strip() == ""

    # allow_receipts=False redacts raw excerpts in query and denies evidence lookup.
    q_res = runner.invoke(
        app,
        ["query", "deployment checklist", "--token", no_receipts_token, "--json"],
    )
    assert q_res.exit_code == EXIT_OK
    q_payload = json.loads(q_res.stdout)
    assert q_payload["receipts_restricted"] is True
    assert q_payload["count"] >= 1
    assert all("REDACTED" in item["excerpt"] for item in q_payload["results"])

    ev_res = runner.invoke(
        app,
        ["evidence", "capture:cap-recent", "--token", no_receipts_token, "--json"],
    )
    assert ev_res.exit_code == EXIT_POLICY_DENIED
    assert json.loads(ev_res.stderr)["reason"] == "receipts_disabled"

    # Bad/invalid token fails closed with exit code 2.
    bad_tok = runner.invoke(
        app,
        ["query", "deployment", "--token", "lv_agt_" + "0" * 64, "--json"],
    )
    assert bad_tok.exit_code == EXIT_POLICY_DENIED


def test_query_no_llm_default_and_synthesize_opt_in(ac_root: Path, fake_llm: Any) -> None:
    app = _make_cli_app()
    with fts.cursor() as conn:
        _seed_sample_data(conn, include_audio=False)

    fake_llm.set_default("assistant", "Synthesized answer confirming deployment checklist [1].")

    # Default with --json skips LLM completely.
    res_fast = runner.invoke(app, ["query", "deployment checklist", "--since", "2h", "--json"])
    assert res_fast.exit_code == EXIT_OK
    payload_fast = json.loads(res_fast.stdout)
    assert payload_fast["mode"] == "retrieval_only"
    assert len(fake_llm.calls) == 0

    # Passing --synthesize invokes LLM synthesis.
    res_synth = runner.invoke(
        app, ["query", "deployment checklist", "--since", "2h", "--json", "--synthesize"]
    )
    assert res_synth.exit_code == EXIT_OK
    payload_synth = json.loads(res_synth.stdout)
    assert payload_synth["mode"] == "llm"
    assert "Synthesized answer" in payload_synth["answer"]
    assert len(fake_llm.calls) == 1


def test_timeline_app_source_filtering_and_chronological_order(ac_root: Path) -> None:
    app = _make_cli_app()
    with fts.cursor() as conn:
        _seed_sample_data(conn, include_audio=True)

    # All sources within 4h
    res_all = runner.invoke(app, ["timeline", "--since", "4h", "--json"])
    assert res_all.exit_code == EXIT_OK
    payload_all = json.loads(res_all.stdout)
    assert payload_all["ok"] is True
    items = payload_all["items"]
    assert len(items) == 5  # cap-near-before, cap-recent, aud-1, blk-1, cal-1

    expected_keys = {
        "id",
        "evidence_id",
        "timestamp",
        "source_type",
        "app_name",
        "window_title",
        "url_domain",
        "summary",
        "excerpt",
    }
    for item in items:
        assert set(item.keys()) == expected_keys

    # Chronological ascending order
    timestamps = [item["timestamp"] for item in items]
    assert timestamps == sorted(timestamps)
    assert "sk-test-1234567890abcdef123456" not in res_all.stdout

    # Filter by app
    res_app = runner.invoke(app, ["timeline", "--since", "4h", "--app", "safari", "--json"])
    assert res_app.exit_code == EXIT_OK
    safari_items = json.loads(res_app.stdout)["items"]
    assert len(safari_items) == 1
    assert safari_items[0]["evidence_id"] == "capture:cap-near-before"
    assert safari_items[0]["url_domain"] == "docs.example.org"

    # Filter by source
    for src, expected_ev in (
        ("capture", "capture:cap-recent"),
        ("block", "block:blk-1"),
        ("calendar", "calendar:cal-1"),
        ("audio", "audio:aud-1"),
    ):
        res_src = runner.invoke(app, ["timeline", "--since", "4h", "--source", src, "--json"])
        assert res_src.exit_code == EXIT_OK
        src_items = json.loads(res_src.stdout)["items"]
        assert all(i["source_type"] == src for i in src_items)
        assert expected_ev in {i["evidence_id"] for i in src_items}


def test_evidence_lookup_surrounding_window_and_delegation(
    ac_root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = _make_cli_app()
    with fts.cursor() as conn:
        _seed_sample_data(conn, include_audio=True)

    # Local fallback for capture with +/-5 min surrounding context
    res = runner.invoke(
        app,
        ["evidence", "capture:cap-recent", "--window-minutes", "5", "--json"],
    )
    assert res.exit_code == EXIT_OK
    payload = json.loads(res.stdout)
    assert payload["ok"] is True
    assert payload["evidence"]["evidence_id"] == "capture:cap-recent"
    assert payload["evidence"]["url_domain"] == "github.com"
    assert "sk-test-1234567890abcdef123456" not in res.stdout
    assert "alice@example.com" not in res.stdout

    surrounding_ids = {ev["evidence_id"] for ev in payload["surrounding_events"]}
    assert "capture:cap-recent" not in surrounding_ids
    assert "capture:cap-near-before" in surrounding_ids
    assert "audio:aud-1" in surrounding_ids
    assert "block:blk-1" in surrounding_ids
    assert "calendar:cal-1" in surrounding_ids
    assert "capture:cap-old" not in surrounding_ids

    # Audio, block, calendar, and memory lookups
    for ev_id in (
        "block:blk-1",
        "calendar:cal-1",
        "audio:aud-1",
        "memory:work/deployment-guide.md",
    ):
        r = runner.invoke(app, ["evidence", ev_id, "--json"])
        assert r.exit_code == EXIT_OK
        data = json.loads(r.stdout)
        assert data["evidence"]["evidence_id"] == ev_id

    # Missing evidence -> exit code 1 with clean stdout
    missing = runner.invoke(app, ["evidence", "capture:does-not-exist", "--json"])
    assert missing.exit_code == EXIT_ERROR
    assert missing.stdout.strip() == ""
    assert json.loads(missing.stderr)["reason"] == "not_found"

    # Delegation when assistant.ask.get_evidence_context exists
    def fake_get_evidence_context(
        evidence_id: str, *, window_minutes: int = 5, conn: Any = None
    ) -> dict[str, Any]:
        return {
            "evidence": {
                "id": "cap-recent",
                "evidence_id": evidence_id,
                "source_type": "capture",
                "timestamp": datetime.now(UTC).isoformat(),
                "app_name": "VS Code",
                "window_title": "delegated.py",
                "summary": "Delegated summary",
                "excerpt": "Delegated excerpt with alice@example.com",
            },
            "surrounding_events": [],
        }

    monkeypatch.setattr(ask_mod, "get_evidence_context", fake_get_evidence_context, raising=False)
    delegated_res = runner.invoke(app, ["evidence", "capture:cap-recent", "--json"])
    assert delegated_res.exit_code == EXIT_OK
    delegated_payload = json.loads(delegated_res.stdout)
    assert delegated_payload["evidence"]["window_title"] == "delegated.py"
    assert "alice@example.com" not in delegated_payload["evidence"]["excerpt"]
    assert "[REDACTED]" in delegated_payload["evidence"]["excerpt"]


def test_install_shim_and_templates_isolated_target_dir(tmp_path: Path) -> None:
    app = _make_cli_app()
    bin_dir = tmp_path / "isolated-bin"

    # Create a tiny executable stand-in so we can verify the shim actually execs it with args.
    fake_exe = tmp_path / "fake-lavania"
    fake_exe.write_text("#!/bin/sh\nprintf 'SHIM_OK:%s\\n' \"$*\"\n", encoding="utf-8")
    os.chmod(fake_exe, 0o755)

    res = runner.invoke(
        app,
        [
            "agent-cli",
            "install-shim",
            "--target-dir",
            str(bin_dir),
            "--executable",
            str(fake_exe),
            "--json",
        ],
    )
    assert res.exit_code == EXIT_OK
    payload = json.loads(res.stdout)
    assert payload["installed"] is True
    shim_path = Path(payload["shim_path"])
    assert shim_path == bin_dir / "lavania"
    assert shim_path.exists()
    assert payload["target_executable"] == str(fake_exe)

    # Executable 0o755 permissions
    mode = stat.S_IMODE(shim_path.stat().st_mode)
    assert mode == 0o755

    # Run the installed shim directly
    proc = subprocess.run(
        [str(shim_path), "query", "hello", "--json"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert proc.stdout.strip() == "SHIM_OK:query hello --json"

    # Templates verification
    claude_md = render_claude_md_snippet()
    cursor_rules = render_cursor_rules_snippet()
    raycast = render_raycast_script()
    assert len(claude_md.splitlines()) == 5
    assert "lavania query" in claude_md
    assert "lavania query" in cursor_rules
    assert raycast.startswith("#!/bin/bash")
    assert "@raycast.schemaVersion 1" in raycast
    assert 'lavania query "$1" --json' in raycast
    assert payload["claude_md_snippet"] == claude_md
    assert payload["cursor_rules_snippet"] == cursor_rules
    assert payload["raycast_script"] == raycast

    # Human --print-rules output includes all templates
    res_rules = runner.invoke(
        app,
        ["agent-cli", "install-shim", "--target-dir", str(bin_dir), "--print-rules"],
    )
    assert res_rules.exit_code == EXIT_OK
    assert "CLAUDE.md" in res_rules.stdout
    assert ".cursorrules" in res_rules.stdout
    assert "lavania-query.sh" in res_rules.stdout

    # Direct Python helper also works without executable override
    direct = install_shim(target_dir=tmp_path / "direct-bin")
    assert direct["installed"] is True
    assert Path(direct["shim_path"]).exists()


def test_self_describing_help_examples_and_exit_codes() -> None:
    import re

    ansi_re = re.compile(r"\x1b\[[0-9;]*m")
    no_color_env = {"NO_COLOR": "1", "TERM": "dumb"}
    app = _make_cli_app()

    q_help = runner.invoke(app, ["query", "--help"], env=no_color_env)
    assert q_help.exit_code == EXIT_OK
    q_out = ansi_re.sub("", q_help.stdout)
    assert "--json" in q_out
    assert "--since 2h" in q_out
    assert "0 = ok" in q_out
    assert "2 = policy denied" in q_out
    assert "3 = knock timeout" in q_out

    t_help = runner.invoke(app, ["timeline", "--help"], env=no_color_env)
    assert t_help.exit_code == EXIT_OK
    t_out = ansi_re.sub("", t_help.stdout)
    assert "--json" in t_out
    assert "--since 2h" in t_out
    assert "0 = ok" in t_out
    assert "2 = policy denied" in t_out
    assert "3 = knock timeout" in t_out

    e_help = runner.invoke(app, ["evidence", "--help"], env=no_color_env)
    assert e_help.exit_code == EXIT_OK
    e_out = ansi_re.sub("", e_help.stdout)
    assert "--json" in e_out
    assert "--window-minutes" in e_help.stdout
    assert "2 = policy denied" in e_help.stdout
    assert "3 = knock timeout" in e_help.stdout


def test_timeline_and_evidence_scoped_token_audit_lookback_and_traversal(ac_root: Path) -> None:
    app = _make_cli_app()
    with fts.cursor() as conn:
        ensure_schema(conn)
        _seed_sample_data(conn, include_audio=True)
        upsert_policy(
            conn,
            "scoped-timeline-bot",
            allowed_domains=["work", "raw_captures"],
            allow_receipts=True,
            max_lookback_days=2,
            knock_policy="auto_deny",
        )
        token, _ = issue_scoped_token(conn, "scoped-timeline-bot")

    # Timeline allowed for captures, denied for calendar
    ok_tl = runner.invoke(
        app, ["timeline", "--since", "4h", "--source", "capture", "--token", token, "--json"]
    )
    assert ok_tl.exit_code == EXIT_OK
    assert json.loads(ok_tl.stdout)["agent_id"] == "scoped-timeline-bot"

    denied_tl = runner.invoke(
        app, ["timeline", "--since", "4h", "--source", "calendar", "--token", token, "--json"]
    )
    assert denied_tl.exit_code == EXIT_POLICY_DENIED
    assert denied_tl.stdout.strip() == ""

    # Evidence older than max_lookback_days=2 is denied with exit code 2
    old_ev = runner.invoke(app, ["evidence", "capture:cap-old", "--token", token, "--json"])
    assert old_ev.exit_code == EXIT_POLICY_DENIED
    assert json.loads(old_ev.stderr)["reason"] == "lookback_exceeded"

    # Mismatched --agent-id with valid scoped token fails closed
    mismatch = runner.invoke(
        app,
        [
            "evidence",
            "capture:cap-recent",
            "--agent-id",
            "other-agent",
            "--token",
            token,
            "--json",
        ],
    )
    assert mismatch.exit_code == EXIT_POLICY_DENIED
    assert json.loads(mismatch.stderr)["reason"] == "agent_id_mismatch"

    # Path traversal in memory:<path> never escapes memory_dir
    traversal = runner.invoke(app, ["evidence", "memory:../../etc/passwd", "--json"])
    assert traversal.exit_code == EXIT_ERROR
    assert traversal.stdout.strip() == ""

    # Verify audit entries recorded for timeline and evidence
    with fts.cursor() as conn:
        audits = list_audit_entries(conn, limit=30)
    tools = {a["tool_name"] for a in audits if a["agent_id"] == "scoped-timeline-bot"}
    assert "agent_cli.timeline" in tools
    assert "agent_cli.evidence" in tools


def test_human_readable_outputs_render_cleanly(ac_root: Path) -> None:
    app = _make_cli_app()
    with fts.cursor() as conn:
        _seed_sample_data(conn, include_audio=True)

    q_res = runner.invoke(app, ["query", "deployment checklist", "--since", "2h", "--no-llm"])
    assert q_res.exit_code == EXIT_OK
    assert "capture:cap-recent" in q_res.stdout

    t_res = runner.invoke(app, ["timeline", "--since", "4h"])
    assert t_res.exit_code == EXIT_OK
    assert "Lavania Timeline" in t_res.stdout

    e_res = runner.invoke(app, ["evidence", "capture:cap-recent", "--window-minutes", "5"])
    assert e_res.exit_code == EXIT_OK
    assert "capture:cap-recent" in e_res.stdout
