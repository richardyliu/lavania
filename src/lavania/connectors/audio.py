"""Opt-in local audio and meeting transcription connector (Wave 3, WP-10).

Strictly opt-in (``audio_capture_enabled = False`` by default): zero microphone
or system audio access occurs until the owner explicitly enables local audio
capture or imports a local audio file.

Every transcript segment and title MUST pass through deterministic L0 secret
and PII scrubbing before insertion into SQLite (``audio_transcripts``).
"""

from __future__ import annotations

import contextlib
import importlib.util
import json
import os
import platform
import re
import shutil
import sqlite3
import subprocess
import tomllib
import uuid
import wave
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from .. import paths
from ..hardware.models import HardwareProfile
from ..hardware.profiler import HardwareProfiler
from ..logger import get
from ..privacy import scrub
from ..store import fts

logger = get("lavania.connectors.audio")

DEFAULT_AUDIO_CAPTURE_ENABLED = False
DEFAULT_AUDIO_ENGINE = "auto"

VALID_AUDIO_ENGINES: frozenset[str] = frozenset({"auto", "apple_speech", "sherpa_onnx", "mock"})
VALID_SOURCE_KINDS: frozenset[str] = frozenset({"meeting_system", "microphone", "file_import"})
SUPPORTED_AUDIO_EXTENSIONS: frozenset[str] = frozenset(
    {".wav", ".m4a", ".mp3", ".flac", ".ogg", ".aac", ".caf"}
)

_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_PRIVATE_KEY_HEADER_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_US_SSN_RE = re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
_TOKEN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")

_AUDIO_DDL_STATEMENTS: tuple[str, ...] = (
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
""".strip(),
    """
CREATE INDEX IF NOT EXISTS idx_audio_transcripts_started_at
    ON audio_transcripts(started_at DESC)
""".strip(),
)

#: Canonical SQLite DDL for local audio transcripts (Spec Section 5.2).
AUDIO_TRANSCRIPTS_DDL: str = ";\n\n".join(_AUDIO_DDL_STATEMENTS) + ";"


class AudioTranscriberUnavailableError(RuntimeError):
    """Raised when a requested local audio transcription backend is unavailable."""


@dataclass(frozen=True)
class TranscriptSegment:
    """One timestamped, speaker-attributed speech segment from a local transcriber."""

    started_at: str
    ended_at: str
    speaker: str
    text: str
    language: str = "en"
    confidence: float = 0.95
    duration_seconds: float = 0.0


@dataclass(frozen=True)
class AudioHardwareRecommendation:
    """Hardware-aware local ASR recommendation paired with Silero VAD."""

    preferred_engine: str
    recommended_model: str
    vad_model: str
    vad_enabled: bool
    available_engines: tuple[str, ...]
    notes: str


@runtime_checkable
class LocalAudioTranscriber(Protocol):
    """Pluggable local-only audio transcription backend."""

    engine_name: str

    def is_available(self) -> bool:
        """Return True when this local backend is ready to transcribe offline."""
        ...

    def status_detail(self) -> str:
        """Return a concise human-readable readiness or setup message."""
        ...

    def transcribe_file(
        self,
        audio_path: Path,
        *,
        language: str = "auto",
    ) -> list[TranscriptSegment]:
        """Transcribe a local audio file completely offline."""
        ...


# ── Helpers ─────────────────────────────────────────────────────────────────


def is_audio_mock_enabled() -> bool:
    """Return True when deterministic offline mock audio transcription is enabled."""
    return os.environ.get("LAVANIA_AUDIO_MOCK", "").strip().lower() in {"1", "true", "yes"}


def _macos_major_version() -> int:
    if platform.system() != "Darwin":
        return 0
    ver = platform.mac_ver()[0]
    if not ver:
        return 0
    try:
        return int(ver.split(".", 1)[0])
    except ValueError:
        return 0


def _table_exists(conn: sqlite3.Connection, table_name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name = ?",
        (table_name,),
    ).fetchone()
    return row is not None


@contextlib.contextmanager
def _connection_scope(conn: sqlite3.Connection | None) -> Iterator[sqlite3.Connection]:
    if conn is not None:
        yield conn
        return
    with fts.cursor() as managed_conn:
        yield managed_conn


def ensure_schema(conn: sqlite3.Connection) -> None:
    """Create the ``audio_transcripts`` table and its timestamp index."""
    if fts.is_client_process():
        return
    for statement in _AUDIO_DDL_STATEMENTS:
        conn.execute(statement)


def scrub_audio_text(text: str) -> str:
    """Apply mandatory L0 secret and PII scrubbing prior to SQLite storage."""
    if not text:
        return ""
    cleaned = str(text)
    if _PRIVATE_KEY_BLOCK_RE.search(cleaned):
        cleaned = _PRIVATE_KEY_BLOCK_RE.sub(scrub.SECRET_MASK, cleaned)
    if _PRIVATE_KEY_HEADER_RE.search(cleaned):
        cleaned = _PRIVATE_KEY_HEADER_RE.sub(scrub.SECRET_MASK, cleaned)
    if _US_SSN_RE.search(cleaned):
        cleaned = _US_SSN_RE.sub(scrub.SECRET_MASK, cleaned)
    res = scrub.scan(cleaned, mask=scrub.SECRET_MASK)
    return res.redacted if not res.clean else cleaned


def load_audio_settings(
    cfg: Any = None,
    *,
    config_path: Path | None = None,
) -> tuple[bool, str]:
    """Read opt-in local audio settings from ``cfg`` or ``config.toml``."""
    enabled = DEFAULT_AUDIO_CAPTURE_ENABLED
    engine = DEFAULT_AUDIO_ENGINE

    if cfg is not None:
        audio_section = getattr(cfg, "audio", None)
        if audio_section is not None:
            raw_enabled = getattr(
                audio_section,
                "enabled",
                getattr(audio_section, "audio_capture_enabled", None),
            )
            if raw_enabled is not None:
                enabled = bool(raw_enabled)
            raw_engine = getattr(
                audio_section,
                "engine",
                getattr(audio_section, "audio_engine", None),
            )
            if isinstance(raw_engine, str) and raw_engine.strip().lower() in VALID_AUDIO_ENGINES:
                engine = raw_engine.strip().lower()
            return enabled, engine

        if hasattr(cfg, "audio_capture_enabled"):
            enabled = bool(cfg.audio_capture_enabled)
        if hasattr(cfg, "audio_engine"):
            raw_engine = str(cfg.audio_engine or "").strip().lower()
            if raw_engine in VALID_AUDIO_ENGINES:
                engine = raw_engine
        if hasattr(cfg, "audio_capture_enabled") or hasattr(cfg, "audio_engine"):
            return enabled, engine

    target = config_path or paths.config_file()
    if target.is_symlink() or not target.exists():
        return enabled, engine
    try:
        with open(target, "rb") as handle:
            raw = tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError):
        return enabled, engine

    section = raw.get("audio")
    if isinstance(section, dict):
        if "enabled" in section:
            enabled = bool(section["enabled"])
        elif "audio_capture_enabled" in section:
            enabled = bool(section["audio_capture_enabled"])
        raw_eng = str(section.get("engine") or section.get("audio_engine") or "").strip().lower()
        if raw_eng in VALID_AUDIO_ENGINES:
            engine = raw_eng
    else:
        if "audio_capture_enabled" in raw:
            enabled = bool(raw["audio_capture_enabled"])
        raw_eng = str(raw.get("audio_engine") or "").strip().lower()
        if raw_eng in VALID_AUDIO_ENGINES:
            engine = raw_eng
    return enabled, engine


def save_audio_settings(
    *,
    enabled: bool,
    engine: str | None = None,
    config_path: Path | None = None,
) -> tuple[bool, str]:
    """Atomically persist opt-in audio capture settings in ``config.toml``."""
    import tomlkit
    from tomlkit.items import Table

    current_enabled, current_engine = load_audio_settings(config_path=config_path)
    _ = current_enabled
    normalized_engine = current_engine
    if engine is not None:
        candidate = engine.strip().lower()
        if candidate not in VALID_AUDIO_ENGINES:
            allowed = ", ".join(sorted(VALID_AUDIO_ENGINES))
            raise ValueError(f"Unsupported audio engine {engine!r}; expected one of: {allowed}.")
        normalized_engine = candidate

    target = config_path or paths.config_file()
    if target.is_symlink():
        raise RuntimeError(f"config file must not be a symlink: {target}")

    if target.exists():
        document = tomlkit.parse(target.read_text(encoding="utf-8"))
    else:
        document = tomlkit.document()

    audio_tbl = document.get("audio")
    if not isinstance(audio_tbl, Table):
        audio_tbl = tomlkit.table()
        document["audio"] = audio_tbl

    audio_tbl["enabled"] = bool(enabled)
    audio_tbl["audio_capture_enabled"] = bool(enabled)
    audio_tbl["engine"] = normalized_engine
    audio_tbl["audio_engine"] = normalized_engine

    if "audio_capture_enabled" in document:
        document["audio_capture_enabled"] = bool(enabled)
    if "audio_engine" in document:
        document["audio_engine"] = normalized_engine

    paths.ensure_private_dir(target.parent)
    paths.atomic_write_private_text(target, tomlkit.dumps(document))
    return bool(enabled), normalized_engine


# ── Transcriber Adapters ────────────────────────────────────────────────────


class SherpaOnnxTranscriber:
    """Offline sherpa-onnx transcriber using local weights in ``~/.lavania/models/asr/``."""

    engine_name = "sherpa_onnx"

    def __init__(self, models_dir: Path | None = None) -> None:
        self._models_dir = models_dir or (paths.root() / "models" / "asr")

    @property
    def models_dir(self) -> Path:
        return self._models_dir

    def _package_installed(self) -> bool:
        return importlib.util.find_spec("sherpa_onnx") is not None

    def _model_files(self) -> list[Path]:
        if not self._models_dir.is_dir():
            return []
        return sorted(
            p
            for p in self._models_dir.rglob("*")
            if p.is_file() and p.suffix.lower() in {".onnx", ".ort"}
        )

    def _tokens_file(self) -> Path | None:
        if not self._models_dir.is_dir():
            return None
        for candidate in self._models_dir.rglob("tokens.txt"):
            if candidate.is_file():
                return candidate
        return None

    def is_available(self) -> bool:
        return self._package_installed() and bool(self._model_files())

    def status_detail(self) -> str:
        if not self._package_installed():
            return (
                "sherpa-onnx Python package is not installed; install sherpa-onnx and place "
                f"ASR ONNX weights in {self._models_dir} for offline transcription."
            )
        models = self._model_files()
        if not models:
            return (
                f"sherpa-onnx is installed, but no local ASR model files were found in "
                f"{self._models_dir}."
            )
        return f"Ready ({len(models)} local ONNX model file(s) in {self._models_dir})."

    def transcribe_file(
        self,
        audio_path: Path,
        *,
        language: str = "auto",
    ) -> list[TranscriptSegment]:
        target = Path(audio_path).expanduser()
        if not target.is_file():
            raise FileNotFoundError(f"Audio file not found: {target}")
        if target.suffix.lower() not in SUPPORTED_AUDIO_EXTENSIONS:
            raise ValueError(f"Unsupported audio file extension: {target.suffix or '(none)'}")
        if not self.is_available():
            raise AudioTranscriberUnavailableError(self.status_detail())
        if target.suffix.lower() != ".wav":
            raise AudioTranscriberUnavailableError(
                "Offline sherpa-onnx transcription currently requires a 16kHz mono PCM WAV file."
            )

        with wave.open(str(target), "rb") as wf:
            sample_rate = wf.getframerate()
            channels = wf.getnchannels()
            sample_width = wf.getsampwidth()
            frame_count = wf.getnframes()
            if channels != 1 or sample_width != 2:
                raise ValueError(
                    "WAV input for sherpa-onnx must be 16-bit mono PCM "
                    f"(got {channels} channel(s), {sample_width * 8}-bit)."
                )
            raw_pcm = wf.readframes(frame_count)

        duration = round(frame_count / float(max(sample_rate, 1)), 2)

        import array

        import sherpa_onnx  # type: ignore[import-not-found]

        samples_int16 = array.array("h")
        samples_int16.frombytes(raw_pcm)
        samples = [sample / 32768.0 for sample in samples_int16]

        models = self._model_files()
        tokens = self._tokens_file()
        if tokens is None:
            raise AudioTranscriberUnavailableError(
                f"Missing tokens.txt beside ONNX weights in {self._models_dir}."
            )

        recognizer = sherpa_onnx.OfflineRecognizer.from_sense_voice(
            model=str(models[0]),
            tokens=str(tokens),
            use_itn=True,
        )
        stream = recognizer.create_stream()
        stream.accept_waveform(sample_rate, samples)
        recognizer.decode_stream(stream)
        text = str(getattr(stream.result, "text", "") or "").strip()

        now = datetime.now(UTC)
        started_at = now.isoformat(timespec="seconds")
        ended_at = (now + timedelta(seconds=duration)).isoformat(timespec="seconds")
        if not text:
            return []
        return [
            TranscriptSegment(
                started_at=started_at,
                ended_at=ended_at,
                speaker="Speaker 1",
                text=text,
                language=language,
                confidence=0.9,
                duration_seconds=duration,
            )
        ]


class AppleSpeechTranscriber:
    """macOS 26+ Apple SpeechAnalyzer helper adapter (zero cloud upload)."""

    engine_name = "apple_speech"

    def __init__(self, helper_path: Path | None = None) -> None:
        self._explicit_helper = helper_path

    def resolve_helper_path(self) -> Path | None:
        if self._explicit_helper is not None:
            return self._explicit_helper if self._explicit_helper.is_file() else None
        candidate = paths.native_helpers_dir() / "lavania-speech-helper"
        if candidate.is_file():
            return candidate
        which_path = shutil.which("lavania-speech-helper")
        return Path(which_path) if which_path else None

    def is_supported_platform(self) -> bool:
        return (
            platform.system() == "Darwin"
            and platform.machine().lower() in {"arm64", "aarch64"}
            and _macos_major_version() >= 26
        )

    def is_available(self) -> bool:
        return self.is_supported_platform() and self.resolve_helper_path() is not None

    def status_detail(self) -> str:
        if not self.is_supported_platform():
            return "Apple SpeechAnalyzer requires macOS 26+ on Apple Silicon."
        helper = self.resolve_helper_path()
        if helper is None:
            return (
                "macOS 26+ Apple Silicon detected; optional lavania-speech-helper binary is not "
                "installed yet."
            )
        return f"Ready via local Apple Speech helper ({helper})."

    def transcribe_file(
        self,
        audio_path: Path,
        *,
        language: str = "auto",
    ) -> list[TranscriptSegment]:
        target = Path(audio_path).expanduser()
        if not target.is_file():
            raise FileNotFoundError(f"Audio file not found: {target}")
        if target.suffix.lower() not in SUPPORTED_AUDIO_EXTENSIONS:
            raise ValueError(f"Unsupported audio file extension: {target.suffix or '(none)'}")
        helper = self.resolve_helper_path()
        if not self.is_supported_platform() or helper is None:
            raise AudioTranscriberUnavailableError(self.status_detail())

        cmd = [str(helper), "--transcribe", str(target), "--language", language, "--json"]
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=False,
            timeout=120.0,
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "helper exited with error").strip()
            raise AudioTranscriberUnavailableError(f"Apple Speech helper failed: {detail}")

        try:
            payload = json.loads(proc.stdout)
        except ValueError as exc:
            raise AudioTranscriberUnavailableError(
                "Apple Speech helper returned invalid JSON output."
            ) from exc

        raw_segments = payload.get("segments") if isinstance(payload, dict) else payload
        if not isinstance(raw_segments, list):
            return []

        now = datetime.now(UTC)
        segments: list[TranscriptSegment] = []
        for idx, item in enumerate(raw_segments):
            if not isinstance(item, dict):
                continue
            text = str(item.get("text") or "").strip()
            if not text:
                continue
            dur = max(0.0, float(item.get("duration_seconds") or 0.0))
            start_iso = str(
                item.get("started_at")
                or (now + timedelta(seconds=idx * 5)).isoformat(timespec="seconds")
            )
            end_iso = str(
                item.get("ended_at")
                or (now + timedelta(seconds=idx * 5 + max(dur, 1.0))).isoformat(timespec="seconds")
            )
            segments.append(
                TranscriptSegment(
                    started_at=start_iso,
                    ended_at=end_iso,
                    speaker=str(item.get("speaker") or "Speaker 1"),
                    text=text,
                    language=str(item.get("language") or language),
                    confidence=float(item.get("confidence") or 0.92),
                    duration_seconds=dur,
                )
            )
        return segments


class MockAudioTranscriber:
    """Deterministic local speaker-diarized transcriber for tests (`LAVANIA_AUDIO_MOCK=1`)."""

    engine_name = "mock"

    def is_available(self) -> bool:
        return is_audio_mock_enabled()

    def status_detail(self) -> str:
        if self.is_available():
            return "Deterministic mock audio transcriber active (LAVANIA_AUDIO_MOCK=1)."
        return "Mock audio transcriber disabled (set LAVANIA_AUDIO_MOCK=1 to enable)."

    def transcribe_file(
        self,
        audio_path: Path,
        *,
        language: str = "auto",
    ) -> list[TranscriptSegment]:
        label = Path(audio_path).stem.replace("_", " ").replace("-", " ").strip() or "meeting"
        base_time = datetime.now(UTC).replace(microsecond=0)
        resolved_lang = "en" if language == "auto" else language
        return [
            TranscriptSegment(
                started_at=base_time.isoformat(timespec="seconds"),
                ended_at=(base_time + timedelta(seconds=18)).isoformat(timespec="seconds"),
                speaker="Speaker 1",
                text=(
                    f"Kickoff discussion for {label}: confirmed the local-first architecture "
                    "and zero-cloud privacy guardrails for the release milestone."
                ),
                language=resolved_lang,
                confidence=0.97,
                duration_seconds=18.0,
            ),
            TranscriptSegment(
                started_at=(base_time + timedelta(seconds=19)).isoformat(timespec="seconds"),
                ended_at=(base_time + timedelta(seconds=42)).isoformat(timespec="seconds"),
                speaker="Speaker 2",
                text=(
                    f"Follow-up action from {label}: verify verifiable citations and "
                    "complete the offline benchmark checks before Friday."
                ),
                language=resolved_lang,
                confidence=0.95,
                duration_seconds=23.0,
            ),
        ]


def recommend_audio_engine(
    profile: HardwareProfile | None = None,
    *,
    root_dir: Path | None = None,
) -> AudioHardwareRecommendation:
    """Recommend an offline ASR engine and model sized to host hardware."""
    hw = profile
    if hw is None:
        try:
            hw = HardwareProfiler(data_root=root_dir).probe(data_root=root_dir)
        except Exception:  # noqa: BLE001 - degrade safely in constrained environments
            hw = HardwareProfile.from_signals(
                {
                    "os_name": platform.system().lower(),
                    "arch": platform.machine().lower(),
                    "total_ram_gb": 16.0,
                }
            )

    models_dir = (root_dir / "models" / "asr") if root_dir is not None else None
    sherpa = SherpaOnnxTranscriber(models_dir=models_dir)
    apple = AppleSpeechTranscriber()
    mock = MockAudioTranscriber()

    available: list[str] = []
    if mock.is_available():
        available.append("mock")
    if apple.is_available():
        available.append("apple_speech")
    if sherpa.is_available():
        available.append("sherpa_onnx")

    if hw.total_ram_gb >= 16.0:
        sherpa_model = "SenseVoice-Small / Parakeet-TDT-0.6B"
    else:
        sherpa_model = "Moonshine-Tiny"

    mac_major = _macos_major_version()
    if hw.is_apple_silicon and mac_major >= 26:
        preferred = "apple_speech" if apple.is_available() else "sherpa_onnx"
        recommended_model = (
            "Apple SpeechAnalyzer (macOS 26+)"
            if preferred == "apple_speech"
            else f"{sherpa_model} + Silero VAD"
        )
        notes = (
            "Apple Silicon on macOS 26+ supports zero-download Apple SpeechAnalyzer "
            f"or local sherpa-onnx ({sherpa_model} + Silero VAD)."
        )
    else:
        preferred = "sherpa_onnx"
        recommended_model = f"{sherpa_model} + Silero VAD"
        notes = (
            f"Recommended offline ASR: sherpa-onnx ({sherpa_model}) paired with Silero VAD "
            f"for {hw.total_ram_gb:.0f} GB RAM."
        )

    return AudioHardwareRecommendation(
        preferred_engine=preferred,
        recommended_model=recommended_model,
        vad_model="Silero VAD",
        vad_enabled=True,
        available_engines=tuple(available),
        notes=notes,
    )


def resolve_transcriber(
    preferred_engine: str = "auto",
    *,
    root_dir: Path | None = None,
) -> LocalAudioTranscriber:
    """Resolve the active local transcriber adapter."""
    normalized = (preferred_engine or "auto").strip().lower()
    models_dir = (root_dir / "models" / "asr") if root_dir is not None else None

    if normalized == "mock":
        return MockAudioTranscriber()
    if normalized == "apple_speech":
        return AppleSpeechTranscriber()
    if normalized == "sherpa_onnx":
        return SherpaOnnxTranscriber(models_dir=models_dir)

    if is_audio_mock_enabled():
        return MockAudioTranscriber()

    apple = AppleSpeechTranscriber()
    sherpa = SherpaOnnxTranscriber(models_dir=models_dir)
    if apple.is_available():
        return apple
    if sherpa.is_available():
        return sherpa
    rec = recommend_audio_engine(root_dir=root_dir)
    return apple if rec.preferred_engine == "apple_speech" else sherpa


# ── CRUD & Search ───────────────────────────────────────────────────────────


def _row_to_transcript_dict(row: tuple[Any, ...]) -> dict[str, Any]:
    return {
        "id": str(row[0]),
        "session_id": str(row[1]),
        "started_at": str(row[2]),
        "ended_at": str(row[3]),
        "source_kind": str(row[4]),
        "title": str(row[5] or ""),
        "speaker": str(row[6] or "Speaker 1"),
        "language": str(row[7] or "auto"),
        "transcript_text": str(row[8] or ""),
        "engine": str(row[9] or "mock"),
        "confidence": float(row[10] or 0.0),
        "duration_seconds": float(row[11] or 0.0),
        "created_at": str(row[12]),
    }


def insert_transcript(
    conn: sqlite3.Connection,
    *,
    transcript_text: str,
    session_id: str | None = None,
    started_at: str | None = None,
    ended_at: str | None = None,
    source_kind: str = "file_import",
    title: str = "",
    speaker: str = "Speaker 1",
    language: str = "auto",
    engine: str = "mock",
    confidence: float = 0.0,
    duration_seconds: float = 0.0,
    transcript_id: str | None = None,
    created_at: str | None = None,
) -> dict[str, Any]:
    """Scrub a transcript segment via L0 and persist it into ``audio_transcripts``."""
    raw_text = (transcript_text or "").strip()
    if not raw_text:
        raise ValueError("transcript_text must not be empty.")

    normalized_kind = (source_kind or "file_import").strip().lower()
    if normalized_kind not in VALID_SOURCE_KINDS:
        allowed = ", ".join(sorted(VALID_SOURCE_KINDS))
        raise ValueError(f"Unsupported source_kind {source_kind!r}; expected one of: {allowed}.")

    now_dt = datetime.now(UTC).replace(microsecond=0)
    now_iso = now_dt.isoformat(timespec="seconds")
    resolved_id = (transcript_id or f"aud-{uuid.uuid4().hex[:16]}").strip()
    resolved_session = (session_id or f"audsess-{uuid.uuid4().hex[:12]}").strip()
    resolved_started = (started_at or now_iso).strip()
    resolved_duration = max(0.0, float(duration_seconds))
    resolved_ended = (
        ended_at.strip()
        if isinstance(ended_at, str) and ended_at.strip()
        else (now_dt + timedelta(seconds=resolved_duration)).isoformat(timespec="seconds")
    )
    resolved_created = (created_at or now_iso).strip()
    resolved_engine = (engine or "mock").strip().lower() or "mock"
    resolved_confidence = max(0.0, min(1.0, float(confidence)))

    # Mandatory L0 scrubbing before SQLite insertion.
    scrubbed_text = scrub_audio_text(raw_text)
    scrubbed_title = scrub_audio_text((title or "").strip())
    scrubbed_speaker = scrub_audio_text((speaker or "Speaker 1").strip()) or "Speaker 1"

    ensure_schema(conn)
    conn.execute(
        """
        INSERT INTO audio_transcripts (
            id, session_id, started_at, ended_at, source_kind, title,
            speaker, language, transcript_text, engine, confidence,
            duration_seconds, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
            session_id = excluded.session_id,
            started_at = excluded.started_at,
            ended_at = excluded.ended_at,
            source_kind = excluded.source_kind,
            title = excluded.title,
            speaker = excluded.speaker,
            language = excluded.language,
            transcript_text = excluded.transcript_text,
            engine = excluded.engine,
            confidence = excluded.confidence,
            duration_seconds = excluded.duration_seconds
        """,
        (
            resolved_id,
            resolved_session,
            resolved_started,
            resolved_ended,
            normalized_kind,
            scrubbed_title,
            scrubbed_speaker,
            (language or "auto").strip() or "auto",
            scrubbed_text,
            resolved_engine,
            resolved_confidence,
            resolved_duration,
            resolved_created,
        ),
    )

    return {
        "id": resolved_id,
        "session_id": resolved_session,
        "started_at": resolved_started,
        "ended_at": resolved_ended,
        "source_kind": normalized_kind,
        "title": scrubbed_title,
        "speaker": scrubbed_speaker,
        "language": (language or "auto").strip() or "auto",
        "transcript_text": scrubbed_text,
        "engine": resolved_engine,
        "confidence": resolved_confidence,
        "duration_seconds": resolved_duration,
        "created_at": resolved_created,
    }


def list_transcripts(conn: sqlite3.Connection, limit: int = 30) -> list[dict[str, Any]]:
    """Return the most recent local audio transcripts."""
    if not _table_exists(conn, "audio_transcripts"):
        return []
    capped = max(1, min(int(limit), 500))
    rows = conn.execute(
        """
        SELECT id, session_id, started_at, ended_at, source_kind, title,
               speaker, language, transcript_text, engine, confidence,
               duration_seconds, created_at
        FROM audio_transcripts
        ORDER BY started_at DESC, created_at DESC
        LIMIT ?
        """,
        (capped,),
    ).fetchall()
    return [_row_to_transcript_dict(row) for row in rows]


def delete_transcript(conn: sqlite3.Connection, transcript_id: str) -> bool:
    """Delete a single audio transcript by ID; return True if a row was removed."""
    cleaned_id = (transcript_id or "").strip()
    if not cleaned_id or not _table_exists(conn, "audio_transcripts"):
        return False
    cursor = conn.execute("DELETE FROM audio_transcripts WHERE id = ?", (cleaned_id,))
    return cursor.rowcount > 0


def _extract_query_terms(query: str) -> list[str]:
    seen: set[str] = set()
    terms: list[str] = []
    for raw in _TOKEN_RE.findall((query or "").lower()):
        tok = raw.strip("._-")
        if len(tok) < 2 or tok in seen:
            continue
        seen.add(tok)
        terms.append(tok)
    return terms


def search_audio_transcripts(
    conn: sqlite3.Connection,
    query: str,
    since: str | None = None,
    limit: int = 10,
) -> list[dict[str, Any]]:
    """Search local audio transcripts by keyword match with optional ``since`` cutoff."""
    if not _table_exists(conn, "audio_transcripts"):
        return []

    terms = _extract_query_terms(query)
    if not terms:
        return []

    capped = max(1, min(int(limit), 200))
    params: list[Any] = []
    where_clause = ""
    if since and since.strip():
        where_clause = "WHERE started_at >= ?"
        params.append(since.strip())

    rows = conn.execute(
        f"""
        SELECT id, session_id, started_at, ended_at, source_kind, title,
               speaker, language, transcript_text, engine, confidence,
               duration_seconds, created_at
        FROM audio_transcripts
        {where_clause}
        ORDER BY started_at DESC
        LIMIT 500
        """,  # noqa: S608 - static table/column names with bound parameter
        params,
    ).fetchall()

    scored: list[tuple[float, str, dict[str, Any]]] = []
    for row in rows:
        item = _row_to_transcript_dict(row)
        haystack = f"{item['title']} {item['speaker']} {item['transcript_text']}".lower()
        hits = sum(1 for term in terms if term in haystack)
        if hits == 0:
            continue
        score = hits / float(len(terms)) + (0.15 * min(hits, 5))
        scored.append((score, item["started_at"], item))

    scored.sort(key=lambda entry: (entry[0], entry[1]), reverse=True)
    return [entry[2] for entry in scored[:capped]]


def get_audio_status(
    conn: sqlite3.Connection | None = None,
    cfg: Any = None,
    *,
    config_path: Path | None = None,
    root_dir: Path | None = None,
) -> dict[str, Any]:
    """Return local audio readiness, recommended engine/model, and transcript metrics."""
    enabled, configured_engine = load_audio_settings(cfg=cfg, config_path=config_path)
    recommendation = recommend_audio_engine(root_dir=root_dir)

    if configured_engine == "auto":
        active_engine = "mock" if is_audio_mock_enabled() else recommendation.preferred_engine
    else:
        active_engine = configured_engine

    transcript_count = 0
    total_duration_seconds = 0.0
    with _connection_scope(conn) as db:
        if _table_exists(db, "audio_transcripts"):
            row = db.execute(
                "SELECT COUNT(*), COALESCE(SUM(duration_seconds), 0.0) FROM audio_transcripts"
            ).fetchone()
            if row is not None:
                transcript_count = int(row[0] or 0)
                total_duration_seconds = round(float(row[1] or 0.0), 2)

    return {
        "enabled": bool(enabled),
        "active_engine": active_engine,
        "available_engines": list(recommendation.available_engines),
        "recommended_model": recommendation.recommended_model,
        "vad_enabled": bool(recommendation.vad_enabled),
        "transcript_count": transcript_count,
        "total_duration_seconds": total_duration_seconds,
    }


def import_audio_file(
    conn: sqlite3.Connection,
    *,
    file_path: str | None = None,
    title: str = "",
    source_kind: str = "file_import",
    mock_segments: list[dict[str, Any]] | None = None,
    engine: str | None = None,
    language: str = "auto",
    root_dir: Path | None = None,
) -> dict[str, Any]:
    """Transcribe a local audio file (or mock segments), scrub via L0, and store in SQLite."""
    normalized_kind = (source_kind or "file_import").strip().lower()
    if normalized_kind not in VALID_SOURCE_KINDS:
        allowed = ", ".join(sorted(VALID_SOURCE_KINDS))
        raise ValueError(f"Unsupported source_kind {source_kind!r}; expected one of: {allowed}.")

    session_id = f"audsess-{uuid.uuid4().hex[:12]}"
    resolved_title = (title or "").strip()
    if not resolved_title and file_path:
        resolved_title = Path(file_path).stem.replace("_", " ").replace("-", " ").strip()
    if not resolved_title:
        resolved_title = "Imported Audio Recording"

    segments: list[TranscriptSegment] = []
    used_engine = (engine or "auto").strip().lower()

    if mock_segments is not None:
        if not is_audio_mock_enabled():
            raise ValueError("mock_segments is only permitted when LAVANIA_AUDIO_MOCK=1.")
        now_dt = datetime.now(UTC).replace(microsecond=0)
        used_engine = "mock"
        for idx, raw_seg in enumerate(mock_segments):
            if not isinstance(raw_seg, dict):
                continue
            seg_text = str(raw_seg.get("transcript_text") or raw_seg.get("text") or "").strip()
            if not seg_text:
                continue
            dur = max(0.0, float(raw_seg.get("duration_seconds") or 10.0))
            start_iso = str(
                raw_seg.get("started_at")
                or (now_dt + timedelta(seconds=idx * 15)).isoformat(timespec="seconds")
            )
            end_iso = str(
                raw_seg.get("ended_at")
                or (now_dt + timedelta(seconds=idx * 15 + dur)).isoformat(timespec="seconds")
            )
            segments.append(
                TranscriptSegment(
                    started_at=start_iso,
                    ended_at=end_iso,
                    speaker=str(raw_seg.get("speaker") or f"Speaker {idx + 1}"),
                    text=seg_text,
                    language=str(raw_seg.get("language") or language),
                    confidence=float(raw_seg.get("confidence") or 0.95),
                    duration_seconds=dur,
                )
            )
    else:
        transcriber = resolve_transcriber(used_engine, root_dir=root_dir)
        used_engine = transcriber.engine_name
        if file_path and file_path.strip():
            target_path = Path(file_path.strip()).expanduser()
            if transcriber.engine_name != "mock" and not target_path.is_file():
                raise FileNotFoundError(f"Audio file not found: {target_path}")
            segments = transcriber.transcribe_file(target_path, language=language)
        elif transcriber.engine_name == "mock":
            segments = transcriber.transcribe_file(
                Path(f"{resolved_title}.wav"),
                language=language,
            )
        else:
            raise ValueError("file_path is required to import a local audio file.")

    inserted: list[dict[str, Any]] = []
    total_duration = 0.0
    for seg in segments:
        row = insert_transcript(
            conn,
            transcript_text=seg.text,
            session_id=session_id,
            started_at=seg.started_at,
            ended_at=seg.ended_at,
            source_kind=normalized_kind,
            title=resolved_title,
            speaker=seg.speaker,
            language=seg.language,
            engine=used_engine,
            confidence=seg.confidence,
            duration_seconds=seg.duration_seconds,
        )
        inserted.append(row)
        total_duration += float(row["duration_seconds"])

    return {
        "session_id": session_id,
        "engine": used_engine,
        "inserted_count": len(inserted),
        "duration_seconds": round(total_duration, 2),
        "transcripts": inserted,
    }
