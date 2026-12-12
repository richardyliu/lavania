"""Commercial license and attribution compliance gate for lavania-core.

Validates:
1. Required legal files: ``LICENSE`` (Apache-2.0), ``NOTICE`` (Lavania Runtime,
   Persome Apache-2.0 + upstream tag/SHA, OpenChronicle MIT, PaddleOCR PP-OCRv6
   Apache-2.0), and ``THIRD_PARTY_NOTICES`` (including OpenChronicle full MIT
   text and Liquid AI ``LFM Open License v1.0`` + $10M ARR commercial disclosure).
2. ``pyproject.toml`` license metadata and declared dependencies.
3. Installed Python distributions via ``importlib.metadata``, failing with a
   non-zero exit code if any pure copyleft GPL or AGPL dependency is detected
   while avoiding false positives on LGPL, MIT, Apache-2.0, BSD, PSF, MPL, or
   permissive dual-licenses (e.g. ``MIT OR GPL-2.0-only``).
"""

from __future__ import annotations

import argparse
import importlib.metadata as importlib_metadata
import re
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path

_PROHIBITED_COPYLEFT_RE = re.compile(
    r"(?<![A-Za-z0-9-])(?:"
    r"A?GPL(?:v?[123](?:\.\d+)?\+?(?:-only|-or-later)?)?"
    r"|GNU\s+(?:Affero\s+)?General\s+Public\s+License"
    r")(?![A-Za-z0-9])",
    re.IGNORECASE,
)

_LGPL_RE = re.compile(
    r"(?<![A-Za-z0-9-])(?:"
    r"LGPL(?:v?[23](?:\.\d+)?\+?(?:-only|-or-later)?)?"
    r"|GNU\s+(?:Library\s+or\s+)?Lesser\s+General\s+Public\s+License"
    r")(?![A-Za-z0-9])",
    re.IGNORECASE,
)

_NON_COPYLEFT_CONTEXT_RE = re.compile(
    r"\b(?:non-?gpl|gpl-?compatible)\b",
    re.IGNORECASE,
)

_REQUIREMENT_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
_UPSTREAM_TAG_RE = re.compile(r"\bv\d+\.\d+\.\d+\b")
_UPSTREAM_SHA_RE = re.compile(r"\b[0-9a-f]{40}\b")


@dataclass(frozen=True)
class PackageLicenseReport:
    """Resolved license assessment for a single Python distribution."""

    name: str
    version: str
    declared: str
    source: str
    prohibited: bool
    reason: str = ""


def _normalize_dist_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _strip_outer_parens(expr: str) -> str:
    text = expr.strip()
    while text.startswith("(") and text.endswith(")"):
        depth = 0
        balanced = True
        for idx, ch in enumerate(text):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and idx < len(text) - 1:
                    balanced = False
                    break
        if balanced and depth == 0:
            text = text[1:-1].strip()
        else:
            break
    return text


def _split_top_level(expr: str, operators: tuple[str, ...]) -> list[str]:
    """Split a license expression on top-level boolean operators outside parens."""
    parts: list[str] = []
    depth = 0
    start = 0
    idx = 0
    length = len(expr)
    while idx < length:
        ch = expr[idx]
        if ch == "(":
            depth += 1
            idx += 1
            continue
        if ch == ")":
            depth = max(0, depth - 1)
            idx += 1
            continue
        if depth == 0:
            matched_op: str | None = None
            for op in operators:
                if expr[idx : idx + len(op)].lower() == op.lower():
                    matched_op = op
                    break
            if matched_op is not None:
                chunk = expr[start:idx].strip()
                if chunk:
                    parts.append(chunk)
                idx += len(matched_op)
                start = idx
                continue
        idx += 1
    tail = expr[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def _atom_is_prohibited_copyleft(atom: str) -> bool:
    """Return True when a single license clause denotes pure GPL or AGPL."""
    cleaned = _NON_COPYLEFT_CONTEXT_RE.sub("", atom)
    cleaned = _LGPL_RE.sub("", cleaned)
    return bool(_PROHIBITED_COPYLEFT_RE.search(cleaned))


def is_expression_prohibited(expression: str) -> bool:
    """Evaluate a license expression for pure copyleft (GPL/AGPL) contamination.

    Rules:
    - ``A OR B`` (or ``A / B``) is permitted if at least one branch is non-copyleft.
    - ``A AND B`` is prohibited if any conjunct is pure GPL/AGPL.
    - LGPL, MIT, Apache-2.0, BSD, PSF, MPL, ISC, etc. are permitted.
    """
    text = _strip_outer_parens(expression)
    if not text:
        return False

    or_branches = _split_top_level(text, (" OR ", " or ", " / ", "; "))
    if len(or_branches) > 1:
        return all(is_expression_prohibited(branch) for branch in or_branches)

    and_terms = _split_top_level(text, (" AND ", " and "))
    if len(and_terms) > 1:
        return any(is_expression_prohibited(term) for term in and_terms)

    return _atom_is_prohibited_copyleft(text)


def _extract_license_classifiers(metadata: importlib_metadata.PackageMetadata) -> list[str]:
    classifiers = metadata.get_all("Classifier") or []
    specific: list[str] = []
    for item in classifiers:
        if not item.startswith("License ::"):
            continue
        parts = [part.strip() for part in item.split("::")]
        leaf = parts[-1]
        if leaf in {"OSI Approved", "Other/Proprietary License", "Public Domain"}:
            if leaf == "Public Domain":
                specific.append(leaf)
            continue
        specific.append(leaf)
    return specific


def _classify_distribution(dist: importlib_metadata.Distribution) -> PackageLicenseReport:
    meta = dist.metadata
    name = (meta.get("Name") or "unknown").strip()
    version = (meta.get("Version") or "unknown").strip()

    license_expr = (meta.get("License-Expression") or "").strip()
    classifiers = _extract_license_classifiers(meta)
    raw_license = (meta.get("License") or "").strip()

    # 1. PEP 639 License-Expression is authoritative when present.
    if license_expr:
        prohibited = is_expression_prohibited(license_expr)
        return PackageLicenseReport(
            name=name,
            version=version,
            declared=license_expr,
            source="License-Expression",
            prohibited=prohibited,
            reason="Pure GPL/AGPL SPDX expression" if prohibited else "",
        )

    # 2. Specific License :: classifiers are structured and avoid false hits from
    #    embedded multi-page full license texts (e.g. GCC runtime notices in numpy).
    if classifiers:
        # Multiple OSI classifiers typically represent dual-licensing (OR).
        combined = " OR ".join(classifiers)
        prohibited = is_expression_prohibited(combined)
        return PackageLicenseReport(
            name=name,
            version=version,
            declared=combined,
            source="Classifier",
            prohibited=prohibited,
            reason="Pure GPL/AGPL trove classifier" if prohibited else "",
        )

    # 3. Fallback to legacy License header.
    if raw_license and raw_license.upper() != "UNKNOWN":
        lines = [line.strip() for line in raw_license.splitlines() if line.strip()]
        if len(raw_license) <= 200 and len(lines) <= 3:
            summary = " ".join(lines)
        else:
            # Multi-line embedded LICENSE file: inspect only the opening title/header.
            summary = " ".join(lines[:4])[:240]
        prohibited = is_expression_prohibited(summary)
        return PackageLicenseReport(
            name=name,
            version=version,
            declared=summary,
            source="License",
            prohibited=prohibited,
            reason="Pure GPL/AGPL License header" if prohibited else "",
        )

    return PackageLicenseReport(
        name=name,
        version=version,
        declared="Undeclared",
        source="none",
        prohibited=False,
    )


def _check_required_substrings(
    path: Path,
    required: list[tuple[str, str]],
    *,
    regexes: list[tuple[str, re.Pattern[str]]] | None = None,
) -> list[str]:
    if not path.is_file():
        return [f"Missing required legal file: {path.name}"]
    text = path.read_text(encoding="utf-8")
    errors: list[str] = []
    for label, needle in required:
        if needle not in text:
            errors.append(f"{path.name}: missing {label} ({needle!r})")
    for label, pattern in regexes or []:
        if not pattern.search(text):
            errors.append(f"{path.name}: missing {label}")
    return errors


def check_legal_files(root: Path) -> list[str]:
    """Validate LICENSE, NOTICE, and THIRD_PARTY_NOTICES completeness."""
    errors: list[str] = []

    errors.extend(
        _check_required_substrings(
            root / "LICENSE",
            [
                ("Apache-2.0 header", "Apache License"),
                ("Apache-2.0 version", "Version 2.0"),
            ],
        )
    )

    errors.extend(
        _check_required_substrings(
            root / "NOTICE",
            [
                ("Lavania Runtime attribution", "Lavania Runtime (lavania-core)"),
                ("Lavania copyright", "Copyright 2026 Lavania"),
                ("Persome Runtime attribution", "Persome Runtime (persome-core)"),
                ("Upstream repository reference", "Intuition-Lab/personal-model"),
                ("Apache-2.0 reference", "Apache License, Version 2.0"),
                ("OpenChronicle attribution", "OpenChronicle"),
                ("OpenChronicle copyright", "Einsia"),
                ("OpenChronicle MIT reference", "MIT License"),
                ("PaddleOCR PP-OCRv6 attribution", "PP-OCRv6"),
                ("PaddleOCR project reference", "PaddleOCR"),
            ],
            regexes=[
                ("upstream baseline version tag (e.g. v0.3.2)", _UPSTREAM_TAG_RE),
                ("upstream 40-char baseline commit SHA", _UPSTREAM_SHA_RE),
            ],
        )
    )

    tpn_path = root / "THIRD_PARTY_NOTICES"
    errors.extend(
        _check_required_substrings(
            tpn_path,
            [
                ("Persome Runtime notice", "Persome Runtime (persome-core)"),
                ("OpenChronicle notice", "OpenChronicle"),
                ("OpenChronicle MIT license grant", "Permission is hereby granted, free of charge"),
                ("OpenChronicle MIT warranty disclaimer", 'THE SOFTWARE IS PROVIDED "AS IS"'),
                ("PaddleOCR PP-OCRv6 notice", "PaddleOCR PP-OCRv6"),
                ("Liquid AI copyright notice", "Liquid AI"),
                ("Liquid AI LFM Open License v1.0 notice", "LFM Open License v1.0"),
            ],
            regexes=[
                (
                    "Liquid AI $10M ARR commercial tier disclosure",
                    re.compile(r"\$10(?:M|,000,000)\b", re.IGNORECASE),
                ),
            ],
        )
    )

    return errors


def check_pyproject(root: Path) -> tuple[list[str], set[str]]:
    """Validate pyproject.toml license metadata and return declared dependency names."""
    errors: list[str] = []
    declared_deps: set[str] = set()

    pyproject_path = root / "pyproject.toml"
    if not pyproject_path.is_file():
        return ["Missing pyproject.toml"], declared_deps

    data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    project = data.get("project") or {}

    raw_license = project.get("license")
    project_license = (
        raw_license.get("text", "") if isinstance(raw_license, dict) else str(raw_license or "")
    )
    if project_license.strip() != "Apache-2.0":
        errors.append(
            f"pyproject.toml: expected [project].license = 'Apache-2.0', got {project_license!r}"
        )

    license_files = set(project.get("license-files") or [])
    for required_file in ("LICENSE", "NOTICE", "THIRD_PARTY_NOTICES"):
        if required_file not in license_files:
            errors.append(f"pyproject.toml: [project].license-files must include {required_file!r}")

    def _collect(spec_list: list[str]) -> None:
        for spec in spec_list:
            match = _REQUIREMENT_NAME_RE.match(spec)
            if match:
                declared_deps.add(_normalize_dist_name(match.group(1)))

    _collect(list(project.get("dependencies") or []))
    for group_specs in (project.get("optional-dependencies") or {}).values():
        _collect(list(group_specs or []))
    for group_specs in (data.get("dependency-groups") or {}).values():
        if isinstance(group_specs, list):
            _collect([item for item in group_specs if isinstance(item, str)])

    return errors, declared_deps


def scan_installed_distributions() -> list[PackageLicenseReport]:
    """Scan all installed Python distributions in the current environment."""
    seen: dict[str, PackageLicenseReport] = {}
    for dist in importlib_metadata.distributions():
        report = _classify_distribution(dist)
        key = _normalize_dist_name(report.name)
        if key not in seen or (report.prohibited and not seen[key].prohibited):
            seen[key] = report
    return sorted(seen.values(), key=lambda item: item.name.lower())


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Verify Lavania commercial license files and scan dependencies for GPL/AGPL.",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Print detailed legal-file status and every scanned Python distribution.",
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="Repository root directory (defaults to the parent of scripts/).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    root = args.root.resolve()

    legal_errors = check_legal_files(root)
    pyproject_errors, declared_deps = check_pyproject(root)
    reports = scan_installed_distributions()
    violations = [report for report in reports if report.prohibited]

    if args.verbose:
        print(f"Repository root: {root}")
        print(
            "Legal files check: "
            + ("PASS (LICENSE, NOTICE, THIRD_PARTY_NOTICES)" if not legal_errors else "FAIL")
        )
        print(
            f"pyproject.toml check: {'PASS' if not pyproject_errors else 'FAIL'} "
            f"({len(declared_deps)} declared direct/dev dependencies)"
        )
        print(f"Installed distributions scanned: {len(reports)}")
        for report in reports:
            status = "FAIL" if report.prohibited else "OK"
            direct_tag = " [direct]" if _normalize_dist_name(report.name) in declared_deps else ""
            print(
                f"  [{status}] {report.name}=={report.version}{direct_tag}: "
                f"{report.declared} ({report.source})"
            )

    all_errors = [*legal_errors, *pyproject_errors]
    for violation in violations:
        all_errors.append(
            f"Prohibited copyleft dependency: {violation.name}=={violation.version} "
            f"({violation.declared}; {violation.reason})"
        )

    if all_errors:
        print("Commercial license compliance check FAILED:")
        for error in all_errors:
            print(f"  - {error}")
        return 1

    print(
        "Commercial license compliance check passed: "
        f"LICENSE/NOTICE/THIRD_PARTY_NOTICES verified; "
        f"{len(reports)} installed distributions scanned "
        f"({len(declared_deps)} declared in pyproject.toml); "
        "0 GPL/AGPL violations."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
