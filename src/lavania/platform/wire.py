"""Cross-platform Native Capture Wire Protocol v1 (NDJSON over stdout).

Native platform capture helpers emit one JSON object per line conforming to
schema version 1 so Python capture pipelines stay decoupled from OS-specific
accessibility frameworks.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from typing import Any

WIRE_SCHEMA_VERSION = 1

_REQUIRED_FIELDS = (
    "schema_version",
    "event_type",
    "captured_at",
    "platform",
    "app_id",
    "app_name",
    "window_title",
    "is_secure_input",
    "url",
    "focused_text",
    "visible_text",
    "needs_ocr_fallback",
)


@dataclass(frozen=True, slots=True)
class CaptureEvent:
    """Single NDJSON event emitted by a native platform capture helper (wire v1)."""

    event_type: str
    captured_at: str
    platform: str
    app_name: str
    window_title: str = ""
    app_id: str | None = None
    is_secure_input: bool = False
    url: str | None = None
    focused_text: str | None = None
    visible_text: str = ""
    needs_ocr_fallback: bool = False
    schema_version: int = WIRE_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.schema_version != WIRE_SCHEMA_VERSION:
            raise ValueError(
                f"Unsupported capture wire schema_version={self.schema_version!r}; "
                f"expected {WIRE_SCHEMA_VERSION}"
            )
        if not isinstance(self.event_type, str) or not self.event_type.strip():
            raise ValueError("CaptureEvent.event_type must be a non-empty string")
        if not isinstance(self.captured_at, str) or not self.captured_at.strip():
            raise ValueError("CaptureEvent.captured_at must be a non-empty ISO-8601 timestamp")
        if not isinstance(self.platform, str) or not self.platform.strip():
            raise ValueError("CaptureEvent.platform must be a non-empty platform identifier")
        if not isinstance(self.is_secure_input, bool):
            raise TypeError("CaptureEvent.is_secure_input must be a bool")
        if not isinstance(self.needs_ocr_fallback, bool):
            raise TypeError("CaptureEvent.needs_ocr_fallback must be a bool")

    def to_dict(self) -> dict[str, Any]:
        """Serialize this capture event to a wire-v1 JSON-compatible dictionary."""
        return {
            "schema_version": self.schema_version,
            "event_type": self.event_type,
            "captured_at": self.captured_at,
            "platform": self.platform,
            "app_id": self.app_id,
            "app_name": self.app_name,
            "window_title": self.window_title,
            "is_secure_input": self.is_secure_input,
            "url": self.url,
            "focused_text": self.focused_text,
            "visible_text": self.visible_text,
            "needs_ocr_fallback": self.needs_ocr_fallback,
        }

    def to_ndjson(self) -> str:
        """Encode this event as a single-line NDJSON record (without trailing newline)."""
        return json.dumps(self.to_dict(), ensure_ascii=False, separators=(",", ":"))

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CaptureEvent:
        """Parse and validate a wire-v1 capture event dictionary."""
        if not isinstance(data, Mapping):
            raise ValueError("Capture event payload must be a JSON object")

        missing = [field for field in _REQUIRED_FIELDS if field not in data]
        if missing:
            raise ValueError(f"Capture event missing required fields: {', '.join(missing)}")

        schema_version = data["schema_version"]
        if isinstance(schema_version, bool) or not isinstance(schema_version, int):
            raise ValueError(
                f"CaptureEvent.schema_version must be integer {WIRE_SCHEMA_VERSION}, "
                f"got {schema_version!r}"
            )

        app_id = data["app_id"]
        if app_id is not None and not isinstance(app_id, str):
            raise ValueError("CaptureEvent.app_id must be a string or null")

        url = data["url"]
        if url is not None and not isinstance(url, str):
            raise ValueError("CaptureEvent.url must be a string or null")

        focused_text = data["focused_text"]
        if focused_text is not None and not isinstance(focused_text, str):
            raise ValueError("CaptureEvent.focused_text must be a string or null")

        app_name = data["app_name"]
        if not isinstance(app_name, str):
            raise ValueError("CaptureEvent.app_name must be a string")

        window_title = data["window_title"]
        if not isinstance(window_title, str):
            raise ValueError("CaptureEvent.window_title must be a string")

        visible_text = data["visible_text"]
        if not isinstance(visible_text, str):
            raise ValueError("CaptureEvent.visible_text must be a string")

        return cls(
            schema_version=schema_version,
            event_type=data["event_type"],
            captured_at=data["captured_at"],
            platform=data["platform"],
            app_id=app_id,
            app_name=app_name,
            window_title=window_title,
            is_secure_input=data["is_secure_input"],
            url=url,
            focused_text=focused_text,
            visible_text=visible_text,
            needs_ocr_fallback=data["needs_ocr_fallback"],
        )

    @classmethod
    def from_ndjson(cls, line: str) -> CaptureEvent:
        """Decode one NDJSON line into a validated :class:`CaptureEvent`."""
        stripped = line.strip()
        if not stripped:
            raise ValueError("Cannot decode empty NDJSON line")
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid NDJSON capture event: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ValueError("NDJSON capture event must decode to a JSON object")
        return cls.from_dict(parsed)


def iter_ndjson_events(lines: Iterable[str]) -> Iterator[CaptureEvent]:
    """Yield validated :class:`CaptureEvent` records from an NDJSON line stream."""
    for raw_line in lines:
        if not raw_line.strip():
            continue
        yield CaptureEvent.from_ndjson(raw_line)
