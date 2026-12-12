"""Playbook Hub store: unified workflows, zero-leak export, and safe import.

Unifies three local knowledge sources into a single editable playbook model:
- Observed workflows under ``memory/skills/skill-*.md`` (and legacy ``memory/skill-*.md``)
- Imported playbooks under ``memory/skills/imported-*.md``
- Custom playbooks under ``memory/skills/custom-*.md``
- Reusable troubleshooting cases under ``memory/topic-cases.md`` (or ``topic-cases.md``)

Security invariants:
- Shareable exports pass every string field through BOTH L0 ``scrub.scan()``
  and L2 ``PseudonymVault.redact_irreversible()``, plus full path, phone,
  private-key, and raw receipt stripping before serialization.
- Imports validate ``schema_version == 1``, enforce strict field/length limits,
  reject raw credentials via L0 ``scrub.scan()``, and persist with ``0600``
  permissions under ``memory/skills/imported-<slug>.md``.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import frontmatter

from .. import paths
from ..privacy import scrub
from ..privacy.vault import PseudonymVault

PLAYBOOK_SCHEMA_VERSION = 1
VALID_SOURCE_KINDS: frozenset[str] = frozenset({"observed", "imported", "case", "custom"})

_REDACT_MASK = "[REDACTED]"
_SECRET_MASK = scrub.SECRET_MASK

_HARD_SECRET_CATEGORIES: frozenset[str] = frozenset(
    {"api_key", "token", "password", "private_key", "high_entropy"}
)

_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_PRIVATE_KEY_HEADER_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_POSIX_HOME_PATH_RE = re.compile(r"/(?:Users|home)/[^\s\"'`<>()\[\]{},;]+")
_WINDOWS_HOME_PATH_RE = re.compile(r"(?i)[A-Za-z]:[\\/]Users[\\/][^\s\"'`<>()\[\]{},;]+")
_LOCAL_VOLUME_PATH_RE = re.compile(
    r"/(?:Volumes|private/var/folders|var/folders)/[^\s\"'`<>()\[\]{},;]+"
)
_LOCAL_PHONE_RE = re.compile(r"(?<!\d)(?:\(\d{3}\)\s*|\d{3}[-.])\d{3}[-.]\d{4}(?!\d)")
_RECEIPT_CLAUSE_RE = re.compile(r"(?i)\breceipts?\s*[:=]?\s*`[^`]+`")
_RECEIPT_BRACKET_RE = re.compile(r"(?i)\[receipts?:[^\]]+\]")
_CAPTURE_ID_RE = re.compile(r"\b(?:cap|tlb|sess|evt)-[A-Za-z0-9_\-]{4,}\b")
_VAULT_TOKEN_RE = re.compile(r"\[(?:PERSON|ORG|PROJECT|ADDRESS|FINANCIAL|CONTACT)_\d{4,}\]")

_ENTRY_HEADING_RE = re.compile(
    r"^##\s*\[(?P<ts>[^\]]+)\]\s*\{id:\s*(?P<id>[a-zA-Z0-9\-_]+)\}(?P<tags>[^\n]*)$",
    re.MULTILINE,
)
_EVIDENCE_COUNT_RE = re.compile(r"\b(\d+)\s+(?:sessions?|observations?|occurrences?|runs?)\b", re.I)

_MAX_TITLE_LEN = 200
_MAX_ID_LEN = 120
_MAX_DESCRIPTION_LEN = 2_000
_MAX_EXPECTED_OUTPUT_LEN = 2_000
_MAX_LIST_ITEMS = 50
_MAX_STEPS_ITEMS = 100
_MAX_TRIGGER_LEN = 300
_MAX_TOOL_LEN = 120
_MAX_STEP_LEN = 1_000
_MAX_TROUBLESHOOTING_LEN = 1_000
_MAX_EXPORTED_AT_LEN = 64

_ALLOWED_IMPORT_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "id",
        "title",
        "description",
        "triggers",
        "tools",
        "steps",
        "expected_output",
        "troubleshooting",
        "exported_at",
    }
)


@dataclass
class _RedactionStats:
    redacted_count: int = 0
    categories: set[str] = field(default_factory=set)

    def add(self, category: str, count: int) -> None:
        if count > 0:
            self.redacted_count += count
            self.categories.add(category)

    def to_report(self) -> dict[str, Any]:
        return {
            "redacted_count": self.redacted_count,
            "categories": sorted(self.categories),
            "safe_to_share": True,
        }


def _now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _skills_dir() -> Path:
    return paths.memory_dir() / "skills"


def _case_overrides_file() -> Path:
    return _skills_dir() / ".case-overrides.json"


def _slugify(value: str, *, fallback: str = "playbook") -> str:
    cleaned = re.sub(r"[^a-z0-9]+", "-", value.strip().lower()).strip("-")
    cleaned = re.sub(r"-{2,}", "-", cleaned)
    return cleaned[:64] or fallback


def _humanize_stem(stem: str) -> str:
    for prefix in ("imported-", "skill-", "custom-", "case-"):
        if stem.startswith(prefix) and len(stem) > len(prefix):
            stem = stem[len(prefix) :]
            break
    return " ".join(part.capitalize() for part in re.split(r"[-_]+", stem) if part) or "Playbook"


def _coerce_iso(value: Any, fallback_path: Path | None = None) -> str:
    if isinstance(value, datetime):
        return value.astimezone(UTC).isoformat(timespec="seconds")
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, str) and value.strip():
        return value.strip()
    if fallback_path is not None:
        try:
            mtime = fallback_path.stat().st_mtime
            return datetime.fromtimestamp(mtime, tz=UTC).isoformat(timespec="seconds")
        except OSError:
            pass
    return _now_iso()


def _coerce_str_list(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    if isinstance(value, str) and value.strip():
        return [value.strip()]
    return []


def _parse_markdown_sections(body: str) -> tuple[str | None, dict[str, str], str]:
    """Extract optional H1 heading, H2 sections, and leading prose from markdown."""
    h1_title: str | None = None
    sections: dict[str, list[str]] = {}
    preamble: list[str] = []
    current_section: str | None = None

    for raw_line in body.splitlines():
        line = raw_line.rstrip()
        if line.startswith("# ") and h1_title is None and current_section is None:
            h1_title = line[2:].strip()
            continue
        if line.startswith("## "):
            heading = line[3:].strip()
            if heading.startswith("[") and "{id:" in heading:
                # Timestamped entry heading from pattern detector; treat as body.
                current_section = None
                preamble.append(line)
                continue
            current_section = heading.lower()
            sections.setdefault(current_section, [])
            continue
        if current_section is not None:
            sections[current_section].append(line)
        else:
            preamble.append(line)

    joined_sections = {k: "\n".join(v).strip() for k, v in sections.items()}
    return h1_title, joined_sections, "\n".join(preamble).strip()


def _extract_list_items(section_text: str) -> list[str]:
    items: list[str] = []
    for raw_line in section_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        bullet = re.match(r"^(?:[-*+]|\d+[.)])\s+(.*)$", line)
        if bullet:
            item = bullet.group(1).strip()
            if item:
                items.append(item)
        else:
            items.append(line)
    return items


def _extract_labeled_field(text: str, label: str) -> list[str]:
    pattern = re.compile(rf"^(?:\*\*)?{re.escape(label)}(?:\*\*)?\s*:\s*(.+)$", re.I | re.M)
    return [match.group(1).strip() for match in pattern.finditer(text) if match.group(1).strip()]


def _infer_source_kind(stem: str, fm: dict[str, Any]) -> str:
    raw = str(fm.get("source_kind") or "").strip().lower()
    if raw in VALID_SOURCE_KINDS:
        return raw
    if stem.startswith("imported-"):
        return "imported"
    if stem.startswith("custom-"):
        return "custom"
    return "observed"


def _parse_skill_file(path: Path) -> dict[str, Any]:
    post = frontmatter.load(path)
    fm = dict(post.metadata)
    body = post.content or ""
    stem = path.stem

    h1_title, sections, preamble = _parse_markdown_sections(body)
    source_kind = _infer_source_kind(stem, fm)

    if "enabled" in fm:
        enabled = bool(fm["enabled"])
    else:
        status = str(fm.get("status") or "active").strip().lower()
        enabled = status not in {"disabled", "inactive", "archived"}

    title = str(fm.get("title") or "").strip() or h1_title or _humanize_stem(stem)

    patterns = _extract_labeled_field(body, "Pattern")
    contexts = _extract_labeled_field(body, "Context")
    tools_inline = _extract_labeled_field(body, "Tools")
    evidences = _extract_labeled_field(body, "Evidence")

    description = str(fm.get("description") or "").strip()
    if not description:
        if patterns:
            description = patterns[-1]
        elif sections.get("description"):
            description = sections["description"]
        else:
            prose_lines = [
                ln.strip()
                for ln in preamble.splitlines()
                if ln.strip()
                and not ln.strip().startswith("##")
                and not ln.strip().lower().startswith("stage:")
            ]
            description = prose_lines[0] if prose_lines else ""

    triggers = _coerce_str_list(fm.get("triggers"))
    if not triggers and "triggers" in sections:
        triggers = _extract_list_items(sections["triggers"])
    if not triggers and contexts:
        triggers = list(dict.fromkeys(contexts))

    tools = _coerce_str_list(fm.get("tools"))
    if not tools and "tools" in sections:
        tools = _extract_list_items(sections["tools"])
    if not tools and tools_inline:
        parsed_tools: list[str] = []
        for entry in tools_inline:
            parsed_tools.extend(part.strip() for part in entry.split(",") if part.strip())
        tools = list(dict.fromkeys(parsed_tools))

    steps = _coerce_str_list(fm.get("steps"))
    if not steps:
        for heading in ("steps", "workflow", "procedure"):
            if heading in sections and sections[heading]:
                steps = _extract_list_items(sections[heading])
                break
    if not steps and patterns:
        steps = list(dict.fromkeys(patterns))

    expected_output = str(fm.get("expected_output") or "").strip()
    if not expected_output:
        for heading in ("expected output", "expected_output", "outcome"):
            if heading in sections and sections[heading]:
                expected_output = sections[heading]
                break

    troubleshooting = _coerce_str_list(fm.get("troubleshooting"))
    if not troubleshooting:
        for heading in ("troubleshooting", "recovery", "notes"):
            if heading in sections and sections[heading]:
                troubleshooting = _extract_list_items(sections[heading])
                break

    evidence_count_raw = fm.get("evidence_count")
    if isinstance(evidence_count_raw, int) and not isinstance(evidence_count_raw, bool):
        evidence_count = max(0, evidence_count_raw)
    else:
        entry_matches = list(_ENTRY_HEADING_RE.finditer(body))
        parsed_counts: list[int] = []
        for ev_line in evidences:
            m = _EVIDENCE_COUNT_RE.search(ev_line)
            if m:
                parsed_counts.append(int(m.group(1)))
        if parsed_counts:
            evidence_count = max(parsed_counts)
        elif entry_matches:
            evidence_count = len(entry_matches)
        elif isinstance(fm.get("entry_count"), int):
            evidence_count = max(0, int(fm["entry_count"]))
        else:
            evidence_count = 1 if source_kind == "observed" else 0

    updated_at = _coerce_iso(fm.get("updated_at") or fm.get("updated"), fallback_path=path)

    return {
        "id": stem,
        "title": title,
        "description": description,
        "source_kind": source_kind,
        "enabled": enabled,
        "triggers": triggers,
        "tools": tools,
        "steps": steps,
        "expected_output": expected_output,
        "troubleshooting": troubleshooting,
        "evidence_count": evidence_count,
        "updated_at": updated_at,
    }


def _render_playbook_markdown(
    playbook: dict[str, Any],
    *,
    existing_fm: dict[str, Any] | None = None,
) -> str:
    now_iso = playbook.get("updated_at") or _now_iso()
    fm: dict[str, Any] = dict(existing_fm or {})
    source_kind = str(playbook.get("source_kind") or "imported")
    enabled = bool(playbook.get("enabled", True))
    default_tags = (
        ["playbook", "imported", "pattern", "observed"]
        if source_kind == "imported"
        else ["playbook", source_kind]
    )
    fm.update(
        {
            "title": str(playbook["title"]),
            "description": str(playbook.get("description") or ""),
            "source_kind": source_kind,
            "enabled": enabled,
            "status": "active" if enabled else "disabled",
            "tags": fm.get("tags") or default_tags,
            "triggers": list(playbook.get("triggers") or []),
            "tools": list(playbook.get("tools") or []),
            "expected_output": str(playbook.get("expected_output") or ""),
            "evidence_count": int(playbook.get("evidence_count") or 0),
            "created": str(fm.get("created") or date.today().isoformat()),
            "updated": date.today().isoformat(),
            "updated_at": str(now_iso),
        }
    )
    fm.pop("steps", None)
    fm.pop("troubleshooting", None)

    lines: list[str] = [f"# {playbook['title']}", ""]
    if playbook.get("description"):
        lines.extend([str(playbook["description"]).strip(), ""])

    if playbook.get("triggers"):
        lines.append("## Triggers")
        lines.extend(f"- {item}" for item in playbook["triggers"])
        lines.append("")

    if playbook.get("tools"):
        lines.append("## Tools")
        lines.extend(f"- {item}" for item in playbook["tools"])
        lines.append("")

    if playbook.get("steps"):
        lines.append("## Steps")
        lines.extend(f"{idx}. {step}" for idx, step in enumerate(playbook["steps"], start=1))
        lines.append("")

    if playbook.get("expected_output"):
        lines.extend(["## Expected Output", str(playbook["expected_output"]).strip(), ""])

    if playbook.get("troubleshooting"):
        lines.append("## Troubleshooting")
        lines.extend(f"- {item}" for item in playbook["troubleshooting"])
        lines.append("")

    body = "\n".join(lines).rstrip() + "\n"
    post = frontmatter.Post(content=body, **fm)
    return frontmatter.dumps(post) + "\n"


def _load_case_overrides() -> dict[str, dict[str, Any]]:
    override_path = _case_overrides_file()
    if not override_path.is_file():
        return {}
    try:
        raw = json.loads(override_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(raw, dict):
        return {}
    return {str(k): v for k, v in raw.items() if isinstance(v, dict)}


def _save_case_overrides(overrides: dict[str, dict[str, Any]]) -> None:
    content = json.dumps(overrides, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    paths.atomic_write_private_text(_case_overrides_file(), content)


def _case_file_candidates() -> list[Path]:
    candidates = [
        paths.memory_dir() / "topic-cases.md",
        paths.root() / "topic-cases.md",
    ]
    seen: set[Path] = set()
    existing: list[Path] = []
    for candidate in candidates:
        resolved = candidate.resolve()
        if resolved not in seen and candidate.is_file():
            seen.add(resolved)
            existing.append(candidate)
    return existing


def _parse_topic_cases_file(
    path: Path,
    overrides: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    try:
        post = frontmatter.load(path)
        body = post.content or ""
    except Exception:  # noqa: BLE001 — handle raw markdown without frontmatter
        body = path.read_text(encoding="utf-8")

    fallback_updated = _coerce_iso(None, fallback_path=path)
    cases: list[dict[str, Any]] = []

    entry_matches = list(_ENTRY_HEADING_RE.finditer(body))
    blocks: list[tuple[str, str, str]] = []
    if entry_matches:
        for idx, match in enumerate(entry_matches):
            start = match.end()
            end = entry_matches[idx + 1].start() if idx + 1 < len(entry_matches) else len(body)
            block_text = body[start:end].strip()
            entry_id = match.group("id").strip()
            ts = match.group("ts").strip()
            case_id = entry_id if entry_id.startswith("case-") else f"case-{_slugify(entry_id)}"
            blocks.append((case_id, ts, block_text))
    else:
        # Fallback: split by plain H2/H3 markdown headings.
        section_matches = list(re.finditer(r"^##{1,2}\s+(.+)$", body, re.MULTILINE))
        for idx, match in enumerate(section_matches):
            heading = match.group(1).strip()
            start = match.end()
            end = section_matches[idx + 1].start() if idx + 1 < len(section_matches) else len(body)
            block_text = body[start:end].strip()
            case_id = f"case-{_slugify(heading, fallback=f'item-{idx + 1}')}"
            blocks.append((case_id, fallback_updated, f"{heading}\n{block_text}".strip()))

    seen_ids: set[str] = set()
    for case_id, ts, block_text in blocks:
        if not block_text or case_id in seen_ids:
            continue
        seen_ids.add(case_id)
        problems = _extract_labeled_field(block_text, "Problem")
        solutions = _extract_labeled_field(block_text, "Solution")
        lines = [ln.strip() for ln in block_text.splitlines() if ln.strip()]

        problem = problems[0] if problems else (lines[0] if lines else "Troubleshooting case")
        solution = solutions[0] if solutions else (" ".join(lines[1:]) if len(lines) > 1 else "")
        title = problem[:120]
        description = f"Troubleshooting case: {problem}"
        steps = _extract_list_items(solution) if solution else []
        if not steps and solution:
            steps = [solution]

        playbook: dict[str, Any] = {
            "id": case_id,
            "title": title,
            "description": description,
            "source_kind": "case",
            "enabled": True,
            "triggers": [problem],
            "tools": [],
            "steps": steps,
            "expected_output": "Issue resolved cleanly.",
            "troubleshooting": [f"Problem: {problem}"]
            + ([f"Solution: {solution}"] if solution else []),
            "evidence_count": 1,
            "updated_at": ts or fallback_updated,
        }
        override = overrides.get(case_id)
        if override:
            for key in (
                "title",
                "description",
                "triggers",
                "tools",
                "steps",
                "expected_output",
                "troubleshooting",
                "enabled",
                "updated_at",
            ):
                if key in override:
                    playbook[key] = override[key]
        cases.append(playbook)

    return cases


def _iter_skill_files() -> dict[str, Path]:
    """Return mapping of playbook_id -> markdown path (skills/ takes precedence)."""
    found: dict[str, Path] = {}
    skills_dir = _skills_dir()
    if skills_dir.is_dir():
        for pattern in ("skill-*.md", "imported-*.md", "custom-*.md"):
            for path in sorted(skills_dir.glob(pattern)):
                if path.is_file() and not path.is_symlink():
                    found[path.stem] = path

    # Legacy top-level memory/skill-*.md fallback.
    mem_dir = paths.memory_dir()
    if mem_dir.is_dir():
        for path in sorted(mem_dir.glob("skill-*.md")):
            if path.is_file() and not path.is_symlink() and path.stem not in found:
                found[path.stem] = path

    return found


def _validate_playbook_id(playbook_id: str) -> str:
    cleaned = playbook_id.strip()
    if (
        not cleaned
        or "/" in cleaned
        or "\\" in cleaned
        or ".." in cleaned
        or cleaned.startswith(".")
    ):
        raise ValueError(f"Invalid playbook identifier: {playbook_id!r}")
    return cleaned


def list_playbooks(source_kind: str | None = None) -> list[dict[str, Any]]:
    """List all observed, imported, custom, and troubleshooting-case playbooks."""
    normalized_filter: str | None = None
    if source_kind is not None and source_kind.strip():
        normalized_filter = source_kind.strip().lower()
        if normalized_filter not in VALID_SOURCE_KINDS:
            raise ValueError(
                f"Invalid source_kind {source_kind!r}; expected one of "
                f"{', '.join(sorted(VALID_SOURCE_KINDS))}."
            )

    playbooks: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    for playbook_id, path in _iter_skill_files().items():
        try:
            item = _parse_skill_file(path)
        except Exception:  # noqa: BLE001 — skip unreadable/corrupt markdown file safely
            continue
        seen_ids.add(playbook_id)
        playbooks.append(item)

    overrides = _load_case_overrides()
    for case_file in _case_file_candidates():
        for item in _parse_topic_cases_file(case_file, overrides):
            if item["id"] not in seen_ids:
                seen_ids.add(item["id"])
                playbooks.append(item)

    if normalized_filter is not None:
        playbooks = [item for item in playbooks if item["source_kind"] == normalized_filter]

    playbooks.sort(key=lambda item: (str(item.get("updated_at") or ""), item["id"]), reverse=True)
    return playbooks


def get_playbook(playbook_id: str) -> dict[str, Any] | None:
    """Return a single playbook by ID, or None if not found."""
    try:
        cleaned_id = _validate_playbook_id(playbook_id)
    except ValueError:
        return None

    skill_files = _iter_skill_files()
    if cleaned_id in skill_files:
        return _parse_skill_file(skill_files[cleaned_id])

    overrides = _load_case_overrides()
    for case_file in _case_file_candidates():
        for item in _parse_topic_cases_file(case_file, overrides):
            if item["id"] == cleaned_id:
                return item

    return None


def update_playbook(
    playbook_id: str,
    *,
    title: str | None = None,
    description: str | None = None,
    triggers: list[str] | None = None,
    tools: list[str] | None = None,
    steps: list[str] | None = None,
    expected_output: str | None = None,
    troubleshooting: list[str] | None = None,
    enabled: bool | None = None,
) -> dict[str, Any] | None:
    """Update editable fields on an existing playbook and persist atomically."""
    try:
        cleaned_id = _validate_playbook_id(playbook_id)
    except ValueError:
        return None

    existing = get_playbook(cleaned_id)
    if existing is None:
        return None

    updated = dict(existing)
    if title is not None:
        new_title = title.strip()
        if not new_title:
            raise ValueError("Playbook title must not be empty.")
        updated["title"] = new_title
    if description is not None:
        updated["description"] = description.strip()
    if triggers is not None:
        updated["triggers"] = [str(item).strip() for item in triggers if str(item).strip()]
    if tools is not None:
        updated["tools"] = [str(item).strip() for item in tools if str(item).strip()]
    if steps is not None:
        updated["steps"] = [str(item).strip() for item in steps if str(item).strip()]
    if expected_output is not None:
        updated["expected_output"] = expected_output.strip()
    if troubleshooting is not None:
        updated["troubleshooting"] = [
            str(item).strip() for item in troubleshooting if str(item).strip()
        ]
    if enabled is not None:
        updated["enabled"] = bool(enabled)

    updated["updated_at"] = _now_iso()

    skill_files = _iter_skill_files()
    if cleaned_id in skill_files:
        target_path = skill_files[cleaned_id]
        existing_fm: dict[str, Any] = {}
        try:
            existing_fm = dict(frontmatter.load(target_path).metadata)
        except Exception:  # noqa: BLE001
            existing_fm = {}
        rendered = _render_playbook_markdown(updated, existing_fm=existing_fm)
        paths.atomic_write_private_text(target_path, rendered)
        return _parse_skill_file(target_path)

    # Case playbooks live in shared topic-cases.md; persist edits via private overrides.
    overrides = _load_case_overrides()
    overrides[cleaned_id] = {
        "title": updated["title"],
        "description": updated["description"],
        "triggers": updated["triggers"],
        "tools": updated["tools"],
        "steps": updated["steps"],
        "expected_output": updated["expected_output"],
        "troubleshooting": updated["troubleshooting"],
        "enabled": updated["enabled"],
        "updated_at": updated["updated_at"],
    }
    _save_case_overrides(overrides)
    return updated


def toggle_playbook(playbook_id: str, enabled: bool) -> dict[str, Any] | None:
    """Enable or disable a playbook for MCP agent consumption."""
    return update_playbook(playbook_id, enabled=bool(enabled))


def _apply_regex_redaction(
    text: str,
    pattern: re.Pattern[str],
    category: str,
    mask: str,
    stats: _RedactionStats,
) -> str:
    matches = list(pattern.finditer(text))
    if not matches:
        return text
    stats.add(category, len(matches))
    return pattern.sub(mask, text)


def _redact_shareable_text(text: str, stats: _RedactionStats) -> str:
    """Apply L0 scrub, L2 vault irreversible redaction, and path/receipt stripping."""
    if not text:
        return ""

    result = text

    # 1. Irreversible private key blocks / headers.
    result = _apply_regex_redaction(
        result, _PRIVATE_KEY_BLOCK_RE, "private_key", _SECRET_MASK, stats
    )
    result = _apply_regex_redaction(
        result, _PRIVATE_KEY_HEADER_RE, "private_key", _SECRET_MASK, stats
    )

    # 2. Strip full POSIX/Windows home and local volume paths completely.
    result = _apply_regex_redaction(result, _POSIX_HOME_PATH_RE, "home_path", _REDACT_MASK, stats)
    result = _apply_regex_redaction(result, _WINDOWS_HOME_PATH_RE, "home_path", _REDACT_MASK, stats)
    result = _apply_regex_redaction(
        result, _LOCAL_VOLUME_PATH_RE, "local_path", _REDACT_MASK, stats
    )

    # 3. L0 scrub.scan() pass — runs deterministic secret/PII detection and masks each category.
    l0_res = scrub.scan(result)
    if not l0_res.clean:
        for category, rx in scrub._PATTERNS:  # noqa: SLF001 - canonical L0 pattern registry
            mask = _SECRET_MASK if category in _HARD_SECRET_CATEGORIES else _REDACT_MASK
            result = _apply_regex_redaction(result, rx, category, mask, stats)
        # Defense-in-depth fallback if scrub.scan() catches any additional pattern.
        verify_l0 = scrub.scan(result, mask=_SECRET_MASK)
        if not verify_l0.clean:
            for category in verify_l0.hits:
                stats.add(category, 1)
            result = verify_l0.redacted

    # 4. Local formatted phone numbers (e.g., (415) 555-0199 or 415-555-0199).
    result = _apply_regex_redaction(result, _LOCAL_PHONE_RE, "phone", _REDACT_MASK, stats)

    # 5. Raw user receipts and internal capture/timeline/session identifiers.
    result = _apply_regex_redaction(result, _RECEIPT_CLAUSE_RE, "receipt", _REDACT_MASK, stats)
    result = _apply_regex_redaction(result, _RECEIPT_BRACKET_RE, "receipt", _REDACT_MASK, stats)
    result = _apply_regex_redaction(result, _CAPTURE_ID_RE, "receipt", _REDACT_MASK, stats)

    # 6. L2 PseudonymVault irreversible token redaction ([PERSON_0001], [FINANCIAL_0001], ...).
    vault_tokens = _VAULT_TOKEN_RE.findall(result)
    if vault_tokens:
        stats.add("vault_token", len(vault_tokens))
        result = PseudonymVault.redact_irreversible(result)

    return result


def export_shareable_playbook(playbook_id: str) -> dict[str, Any] | None:
    """Export a zero-leak ``.lavania-playbook.json`` payload with a redaction report."""
    playbook = get_playbook(playbook_id)
    if playbook is None:
        return None

    stats = _RedactionStats()
    safe_id = _slugify(_redact_shareable_text(playbook["id"], _RedactionStats()))

    exported_playbook: dict[str, Any] = {
        "schema_version": PLAYBOOK_SCHEMA_VERSION,
        "id": safe_id,
        "title": _redact_shareable_text(str(playbook.get("title") or ""), stats),
        "description": _redact_shareable_text(str(playbook.get("description") or ""), stats),
        "triggers": [
            _redact_shareable_text(str(item), stats) for item in playbook.get("triggers") or []
        ],
        "tools": [_redact_shareable_text(str(item), stats) for item in playbook.get("tools") or []],
        "steps": [_redact_shareable_text(str(item), stats) for item in playbook.get("steps") or []],
        "expected_output": _redact_shareable_text(
            str(playbook.get("expected_output") or ""), stats
        ),
        "troubleshooting": [
            _redact_shareable_text(str(item), stats)
            for item in playbook.get("troubleshooting") or []
        ],
        "exported_at": _now_iso(),
    }

    return {
        "playbook": exported_playbook,
        "redaction_report": stats.to_report(),
    }


def _validate_str_field(
    doc: dict[str, Any],
    key: str,
    *,
    required: bool,
    max_len: int,
) -> str:
    if key not in doc or doc[key] is None:
        if required:
            raise ValueError(f"Playbook field '{key}' is required.")
        return ""
    value = doc[key]
    if not isinstance(value, str):
        raise ValueError(f"Playbook field '{key}' must be a string.")
    cleaned = value.strip()
    if required and not cleaned:
        raise ValueError(f"Playbook field '{key}' must not be empty.")
    if len(cleaned) > max_len:
        raise ValueError(f"Playbook field '{key}' exceeds maximum length of {max_len} characters.")
    return cleaned


def _validate_str_list_field(
    doc: dict[str, Any],
    key: str,
    *,
    max_items: int,
    max_item_len: int,
) -> list[str]:
    if key not in doc or doc[key] is None:
        return []
    value = doc[key]
    if not isinstance(value, list):
        raise ValueError(f"Playbook field '{key}' must be a list of strings.")
    if len(value) > max_items:
        raise ValueError(f"Playbook field '{key}' exceeds maximum limit of {max_items} items.")
    out: list[str] = []
    for idx, item in enumerate(value):
        if not isinstance(item, str):
            raise ValueError(f"Playbook field '{key}[{idx}]' must be a string.")
        cleaned = item.strip()
        if len(cleaned) > max_item_len:
            raise ValueError(
                f"Playbook field '{key}[{idx}]' exceeds maximum length of "
                f"{max_item_len} characters."
            )
        if cleaned:
            out.append(cleaned)
    return out


def _detect_raw_secrets(values: list[str]) -> list[str]:
    found: set[str] = set()
    for text in values:
        if not text:
            continue
        if _PRIVATE_KEY_BLOCK_RE.search(text) or _PRIVATE_KEY_HEADER_RE.search(text):
            found.add("private_key")
        res = scrub.scan(text)
        for category in res.hits:
            if category in _HARD_SECRET_CATEGORIES:
                found.add(category)
    return sorted(found)


def import_shareable_playbook(payload: dict[str, Any]) -> dict[str, Any]:
    """Validate, scan, sanitize, and persist an imported ``.lavania-playbook.json``."""
    if not isinstance(payload, dict):
        raise ValueError("Playbook import payload must be a JSON object.")

    if (
        "playbook" in payload
        and isinstance(payload["playbook"], dict)
        and "schema_version" not in payload
    ):
        doc = payload["playbook"]
    else:
        doc = payload

    schema_version = doc.get("schema_version")
    if type(schema_version) is not int or schema_version != PLAYBOOK_SCHEMA_VERSION:
        raise ValueError(
            f"Unsupported playbook schema_version {schema_version!r}; "
            f"expected {PLAYBOOK_SCHEMA_VERSION}."
        )

    unknown_keys = sorted(set(doc.keys()) - _ALLOWED_IMPORT_KEYS)
    if unknown_keys:
        raise ValueError(f"Unexpected fields in playbook payload: {', '.join(unknown_keys)}.")

    raw_id = _validate_str_field(doc, "id", required=False, max_len=_MAX_ID_LEN)
    title = _validate_str_field(doc, "title", required=True, max_len=_MAX_TITLE_LEN)
    description = _validate_str_field(
        doc, "description", required=False, max_len=_MAX_DESCRIPTION_LEN
    )
    triggers = _validate_str_list_field(
        doc, "triggers", max_items=_MAX_LIST_ITEMS, max_item_len=_MAX_TRIGGER_LEN
    )
    tools = _validate_str_list_field(
        doc, "tools", max_items=_MAX_LIST_ITEMS, max_item_len=_MAX_TOOL_LEN
    )
    steps = _validate_str_list_field(
        doc, "steps", max_items=_MAX_STEPS_ITEMS, max_item_len=_MAX_STEP_LEN
    )
    expected_output = _validate_str_field(
        doc, "expected_output", required=False, max_len=_MAX_EXPECTED_OUTPUT_LEN
    )
    troubleshooting = _validate_str_list_field(
        doc,
        "troubleshooting",
        max_items=_MAX_LIST_ITEMS,
        max_item_len=_MAX_TROUBLESHOOTING_LEN,
    )
    _validate_str_field(doc, "exported_at", required=False, max_len=_MAX_EXPORTED_AT_LEN)

    all_strings = [
        raw_id,
        title,
        description,
        expected_output,
        *triggers,
        *tools,
        *steps,
        *troubleshooting,
    ]
    raw_secrets = _detect_raw_secrets(all_strings)
    if raw_secrets:
        raise ValueError(
            "Imported playbook rejected because raw secrets or credentials were detected: "
            f"{', '.join(raw_secrets)}."
        )

    # Sanitize any residual personal paths, contact details, receipts, or vault tokens.
    stats = _RedactionStats()
    clean_title = _redact_shareable_text(title, stats)
    clean_description = _redact_shareable_text(description, stats)
    clean_triggers = [_redact_shareable_text(item, stats) for item in triggers]
    clean_tools = [_redact_shareable_text(item, stats) for item in tools]
    clean_steps = [_redact_shareable_text(item, stats) for item in steps]
    clean_expected_output = _redact_shareable_text(expected_output, stats)
    clean_troubleshooting = [_redact_shareable_text(item, stats) for item in troubleshooting]

    slug_source = raw_id or clean_title
    for prefix in ("imported-", "skill-", "custom-", "case-"):
        if slug_source.lower().startswith(prefix) and len(slug_source) > len(prefix):
            slug_source = slug_source[len(prefix) :]
            break
    slug = _slugify(slug_source)
    playbook_id = f"imported-{slug}"
    target_path = _skills_dir() / f"{playbook_id}.md"

    now_iso = _now_iso()
    record: dict[str, Any] = {
        "id": playbook_id,
        "title": clean_title,
        "description": clean_description,
        "source_kind": "imported",
        "enabled": True,
        "triggers": clean_triggers,
        "tools": clean_tools,
        "steps": clean_steps,
        "expected_output": clean_expected_output,
        "troubleshooting": clean_troubleshooting,
        "evidence_count": 0,
        "updated_at": now_iso,
    }
    rendered = _render_playbook_markdown(record)
    paths.atomic_write_private_text(target_path, rendered)

    stored = _parse_skill_file(target_path)
    return {
        "playbook": stored,
        "redaction_report": stats.to_report(),
    }
