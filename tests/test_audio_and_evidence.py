"""Unit and integration tests for opt-in local audio memory and verifiable evidence (WP-10)."""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from lavania.assistant.ask import ask_lavania, get_evidence_context
from lavania.connectors import audio as audio_mod
from lavania.hardware.models import HardwareProfile
from lavania.store import fts
from lavania.timeline import store as timeline_store


def _make_test_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> sqlite3.Connection:
    root = tmp_path / "lavania-root"
    root.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("LAVANIA_ROOT", str(root))
    monkeypatch.setenv("LAVANIA_LLM_MOCK", "1")
    monkeypatch.setenv("LAVANIA_AUDIO_MOCK", "1")
    monkeypatch.delenv("LAVANIA_LLM_MOCK_JSON", raising=False)

    conn = fts.connect(root / "index.db")
    timeline_store.ensure_schema(conn)
    audio_mod.ensure_schema(conn)
    conn.execute(
        """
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
        )
        """
    )
    conn.commit()
    return conn


# ── 1. Local Audio Schema, Opt-In Defaults, and L0 Scrubbing ───────────────


def test_audio_opt_in_default_and_l0_secret_scrubbing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    conn = _make_test_db(tmp_path, monkeypatch)
    try:
        # Strictly opt-in by default
        status = audio_mod.get_audio_status(conn)
        assert status["enabled"] is False
        assert status["transcript_count"] == 0
        assert status["vad_enabled"] is True

        # Construct synthetic secrets dynamically so static secret/PII scanners stay clean.
        fake_sk = "sk-" + "prod" + "9876543210abcdefghij"
        fake_aws = "AKIA" + "9988776655443322"
        fake_email = "founder" + "@example.com"
        fake_ssn = "123-" + "45-" + "6789"

        inserted = audio_mod.insert_transcript(
            conn,
            transcript_id="aud-scrub-1",
            session_id="sess-scrub-1",
            started_at="2026-12-14T10:00:00+00:00",
            ended_at="2026-12-14T10:00:30+00:00",
            source_kind="file_import",
            title=f"Sync with {fake_email} key {fake_sk}",
            speaker="Speaker 1",
            language="en",
            transcript_text=(
                f"Rotate {fake_sk} and AWS {fake_aws}, then email {fake_email} "
                f"and never store SSN {fake_ssn}."
            ),
            engine="mock",
            confidence=0.96,
            duration_seconds=30.0,
        )
        conn.commit()

        # Verify both returned dict AND raw SQLite row contain zero raw secrets.
        row = conn.execute(
            "SELECT title, transcript_text FROM audio_transcripts WHERE id = ?",
            ("aud-scrub-1",),
        ).fetchone()
        assert row is not None
        raw_title, raw_text = str(row[0]), str(row[1])
        for secret in (fake_sk, fake_aws, fake_email, fake_ssn):
            assert secret not in inserted["title"]
            assert secret not in inserted["transcript_text"]
            assert secret not in raw_title
            assert secret not in raw_text
        assert "[SECRET_REDACTED]" in raw_title
        assert "[SECRET_REDACTED]" in raw_text

        # CRUD list / search / delete roundtrip
        listed = audio_mod.list_transcripts(conn, limit=10)
        assert len(listed) == 1
        assert listed[0]["id"] == "aud-scrub-1"

        hits = audio_mod.search_audio_transcripts(
            conn,
            "Rotate AWS",
            since="2026-12-14T00:00:00+00:00",
            limit=5,
        )
        assert len(hits) == 1
        assert hits[0]["id"] == "aud-scrub-1"

        assert audio_mod.delete_transcript(conn, "aud-scrub-1") is True
        assert audio_mod.delete_transcript(conn, "aud-scrub-1") is False
        assert audio_mod.list_transcripts(conn, limit=10) == []
    finally:
        conn.close()


# ── 2. Transcriber Protocol & Hardware-Aware Recommendation ────────────────


def test_transcriber_adapters_and_hardware_recommendation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LAVANIA_AUDIO_MOCK", "1")
    monkeypatch.setenv("LAVANIA_ROOT", str(tmp_path / "root"))

    mock = audio_mod.MockAudioTranscriber()
    sherpa = audio_mod.SherpaOnnxTranscriber(models_dir=tmp_path / "empty-asr")
    apple = audio_mod.AppleSpeechTranscriber(helper_path=tmp_path / "missing-helper")

    assert isinstance(mock, audio_mod.LocalAudioTranscriber)
    assert isinstance(sherpa, audio_mod.LocalAudioTranscriber)
    assert isinstance(apple, audio_mod.LocalAudioTranscriber)

    assert mock.is_available() is True
    assert sherpa.is_available() is False
    assert "sherpa-onnx" in sherpa.status_detail().lower()
    assert apple.is_available() is False
    assert apple.status_detail()

    segments = mock.transcribe_file(Path("architecture_review.wav"), language="en")
    assert len(segments) == 2
    assert segments[0].speaker == "Speaker 1"
    assert segments[1].speaker == "Speaker 2"
    assert "architecture review" in segments[0].text.lower()

    # 16GB+ Apple Silicon recommends SenseVoice-Small / Parakeet-TDT-0.6B + Silero VAD
    prof_16g = HardwareProfile.from_signals(
        {"os_name": "darwin", "arch": "arm64", "total_ram_gb": 24.0}
    )
    rec_16g = audio_mod.recommend_audio_engine(profile=prof_16g, root_dir=tmp_path / "root")
    assert rec_16g.vad_enabled is True
    assert "Silero VAD" in rec_16g.vad_model
    assert (
        "SenseVoice-Small" in rec_16g.recommended_model
        or "Apple Speech" in rec_16g.recommended_model
    )
    assert "mock" in rec_16g.available_engines

    # 8GB Apple Silicon recommends Moonshine-Tiny + Silero VAD
    prof_8g = HardwareProfile.from_signals(
        {"os_name": "darwin", "arch": "arm64", "total_ram_gb": 8.0}
    )
    rec_8g = audio_mod.recommend_audio_engine(profile=prof_8g, root_dir=tmp_path / "root")
    assert (
        "Moonshine-Tiny" in rec_8g.recommended_model or "Apple Speech" in rec_8g.recommended_model
    )


# ── 3. Ask Lavania Verifiable Provenance & Audio Search ────────────────────


def test_ask_lavania_verifiable_provenance_and_audio_retrieval(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    conn = _make_test_db(tmp_path, monkeypatch)
    try:
        fake_sk = "sk-" + "live" + "abcdef12345678901234"
        conn.execute(
            """
            INSERT INTO captures (
                id, timestamp, app_name, bundle_id, window_title,
                focused_role, focused_value, visible_text, url
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "cap-900",
                "2026-12-14T14:22:00+00:00",
                "Safari",
                "com.apple.Safari",
                "Lavania Wave 3 Spec - GitHub",
                "AXWebArea",
                f"Reviewing verifiable citation design and rotating {fake_sk}",
                "Wave 3 verifiable citation chips in Ask Lavania",
                "https://github.com/lavania-ai/lavania/pull/42",
            ),
        )
        audio_mod.insert_transcript(
            conn,
            transcript_id="aud-900",
            session_id="sess-900",
            started_at="2026-12-14T14:24:00+00:00",
            ended_at="2026-12-14T14:25:00+00:00",
            source_kind="meeting_system",
            title="Wave 3 Design Review",
            speaker="Speaker 2",
            language="en",
            transcript_text="Confirmed verifiable citation chips and local audio search for Wave 3.",
            engine="mock",
            confidence=0.98,
            duration_seconds=60.0,
        )
        conn.commit()

        result = ask_lavania(
            "What did we decide about verifiable citation chips in Wave 3?", conn=conn
        )
        citations = result["citations"]
        assert citations, "Expected citations from capture and audio_transcripts"

        by_source = {c["source_type"]: c for c in citations}
        assert "capture" in by_source
        assert "audio" in by_source

        cap_cite = by_source["capture"]
        assert cap_cite["id"] == "capture:cap-900"
        assert cap_cite["evidence_id"] == "capture:cap-900"
        assert cap_cite["app_name"] == "Safari"
        assert cap_cite["window_title"] == "Lavania Wave 3 Spec - GitHub"
        assert cap_cite["url_domain"] == "github.com"
        assert cap_cite["speaker"] is None
        assert fake_sk not in cap_cite["excerpt"]
        assert fake_sk not in cap_cite["quote"]

        aud_cite = by_source["audio"]
        assert aud_cite["id"] == "audio:aud-900"
        assert aud_cite["evidence_id"] == "audio:aud-900"
        assert aud_cite["app_name"] == "Local Audio"
        assert aud_cite["speaker"] == "Speaker 2"
        assert "verifiable citation chips" in aud_cite["excerpt"].lower()
    finally:
        conn.close()


def test_ask_lavania_gracefully_skips_missing_audio_table(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "no-audio-root"
    root.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("LAVANIA_ROOT", str(root))
    monkeypatch.setenv("LAVANIA_LLM_MOCK", "1")

    conn = fts.connect(root / "index.db")
    try:
        fts.insert_entry(
            conn,
            id="mem-only-1",
            path="project-notes.md",
            prefix="project",
            timestamp="2026-12-14T11:00:00+00:00",
            tags="#wave3",
            content="Shipped local privacy guardrails with zero cloud dependency.",
        )
        conn.commit()
        res = ask_lavania("What privacy guardrails did we ship?", conn=conn)
        assert res["citations"]
        assert res["citations"][0]["evidence_id"] == "memory:project-notes.md"
    finally:
        conn.close()


# ── 4. Verifiable Evidence Context (±5 min Surrounding Events) ─────────────


def test_get_evidence_context_resolves_all_sources_and_window(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    conn = _make_test_db(tmp_path, monkeypatch)
    root = tmp_path / "lavania-root"
    try:
        anchor = datetime(2026, 12, 14, 15, 0, 0, tzinfo=UTC)
        near_before = (anchor - timedelta(minutes=3)).isoformat(timespec="seconds")
        near_after = (anchor + timedelta(minutes=4)).isoformat(timespec="seconds")
        far_away = (anchor + timedelta(minutes=30)).isoformat(timespec="seconds")

        fake_sk = "sk-" + "secret" + "11223344556677889900"

        # Target capture at 15:00
        conn.execute(
            """
            INSERT INTO captures (
                id, timestamp, app_name, bundle_id, window_title,
                focused_role, focused_value, visible_text, url
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "cap-anchor",
                anchor.isoformat(timespec="seconds"),
                "Cursor",
                "com.todesktop.cursor",
                "ask.py — lavania",
                "AXTextArea",
                f"Implementing get_evidence_context without leaking {fake_sk}",
                "get_evidence_context implementation",
                "https://docs.python.org/3/library/sqlite3.html",
            ),
        )
        # Neighbor capture at 14:57 (-3m) -> INCLUDED
        conn.execute(
            """
            INSERT INTO captures (
                id, timestamp, app_name, bundle_id, window_title,
                focused_role, focused_value, visible_text, url
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "cap-before",
                near_before,
                "Terminal",
                "com.apple.Terminal",
                "pytest — lavania",
                "AXTextArea",
                "Running unit tests before commit",
                "pytest output",
                "",
            ),
        )
        # Neighbor timeline block at 15:04 (+4m) -> INCLUDED
        conn.execute(
            """
            INSERT INTO timeline_blocks (
                id, start_time, end_time, timezone, entries, apps_used, capture_count,
                created_at, focus_excerpt, focus_structured, attention_surface
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "blk-near",
                near_after,
                (anchor + timedelta(minutes=5)).isoformat(timespec="seconds"),
                "UTC",
                json.dumps(["Reviewed Wave 3 API contract"]),
                json.dumps(["Cursor"]),
                2,
                near_after,
                "Wave 3 API contract review",
                "Verified exact SwiftUI DTO keys",
                "Cursor — wave3_polish.py",
            ),
        )
        # Far calendar event at 15:30 (+30m) -> EXCLUDED for ±5m window
        conn.execute(
            """
            INSERT INTO calendar_events (
                id, calendar_name, title, start_at, end_at, is_all_day,
                location, notes, attendees_count, synced_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "cal-far",
                "Work",
                "Later Architecture Sync",
                far_away,
                (anchor + timedelta(minutes=60)).isoformat(timespec="seconds"),
                0,
                "Room B",
                "Discuss next quarter roadmap",
                4,
                anchor.isoformat(timespec="seconds"),
            ),
        )
        # Audio transcript at 15:02 (+2m) -> INCLUDED
        audio_mod.insert_transcript(
            conn,
            transcript_id="aud-near",
            session_id="sess-near",
            started_at=(anchor + timedelta(minutes=2)).isoformat(timespec="seconds"),
            ended_at=(anchor + timedelta(minutes=3)).isoformat(timespec="seconds"),
            source_kind="microphone",
            title="Voice Note",
            speaker="Speaker 1",
            language="en",
            transcript_text="Remember to double-check ±5 min surrounding timeline events.",
            engine="mock",
            confidence=0.95,
            duration_seconds=40.0,
        )
        conn.commit()

        # On-disk memory note
        mem_dir = root / "memory" / "projects"
        mem_dir.mkdir(parents=True, exist_ok=True)
        (mem_dir / "wave3.md").write_text(
            f"# Wave 3 Notes\nLocal-only architecture; redacted token {fake_sk}.\n",
            encoding="utf-8",
        )

        # 1. Capture evidence with ±5 min surrounding events
        ctx = get_evidence_context("capture:cap-anchor", window_minutes=5, root_dir=root, conn=conn)
        assert ctx is not None
        assert ctx["evidence_id"] == "capture:cap-anchor"
        assert ctx["source_type"] == "capture"
        assert ctx["app_name"] == "Cursor"
        assert ctx["url_domain"] == "docs.python.org"
        assert fake_sk not in ctx["excerpt"]
        assert "[SECRET_REDACTED]" in ctx["excerpt"]

        surrounding_ids = [ev["evidence_id"] for ev in ctx["surrounding_events"]]
        assert surrounding_ids == ["capture:cap-before", "audio:aud-near", "block:blk-near"]
        assert "calendar:cal-far" not in surrounding_ids
        assert "capture:cap-anchor" not in surrounding_ids
        for ev in ctx["surrounding_events"]:
            assert set(ev.keys()) == {
                "evidence_id",
                "source_type",
                "timestamp",
                "app_name",
                "window_title",
                "url_domain",
                "summary",
                "excerpt",
            }

        # 2. Block, calendar, audio, and memory resolution
        blk_ctx = get_evidence_context("block:blk-near", window_minutes=5, root_dir=root, conn=conn)
        assert blk_ctx is not None
        assert blk_ctx["source_type"] == "block"
        assert blk_ctx["app_name"] == "Cursor"

        cal_ctx = get_evidence_context(
            "calendar:cal-far", window_minutes=5, root_dir=root, conn=conn
        )
        assert cal_ctx is not None
        assert cal_ctx["source_type"] == "calendar"
        assert cal_ctx["title"] == "Later Architecture Sync"

        aud_ctx = get_evidence_context("audio:aud-near", window_minutes=5, root_dir=root, conn=conn)
        assert aud_ctx is not None
        assert aud_ctx["source_type"] == "audio"
        assert aud_ctx["speaker"] == "Speaker 1"

        mem_ctx = get_evidence_context(
            "memory:projects/wave3.md", window_minutes=5, root_dir=root, conn=conn
        )
        assert mem_ctx is not None
        assert mem_ctx["source_type"] == "memory"
        assert fake_sk not in mem_ctx["excerpt"]
        assert "[SECRET_REDACTED]" in mem_ctx["excerpt"]

        # 3. Path traversal & unknown IDs return None
        assert get_evidence_context("memory:../env", root_dir=root, conn=conn) is None
        assert get_evidence_context("capture:does-not-exist", root_dir=root, conn=conn) is None
    finally:
        conn.close()
