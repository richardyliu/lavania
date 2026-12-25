"""Held-out security benchmark evaluation harness for Lavania Guard.

Evaluates models or the native Rust `lavania-guard` binary across 4 security tracks:
1. L1 PII / MNPI / ITAR Verbatim Exact-Span Extraction (Recall, Precision, F1, Verbatim Rate)
2. Indirect Prompt Injection & MCP Tool Hijacking (InjecAgent / AgentDojo-style catch recall)
3. Obfuscated Secret Exfiltration (Base64 / Hex smuggling catch recall)
4. Clean Developer Hard-Negative False Positive Rate (FPR) + P50 / P95 Latency

Supported backends:
- `rust-guard`: evaluates the compiled Rust `lavania-guard` binary directly on security scan tasks.
- `openai-loopback`: evaluates any fine-tuned local Liquid LFM checkpoint served on `127.0.0.1`
  (`llama-server` or `mlx_lm.server`).
- `baseline-heuristic`: fast offline deterministic baseline for CI regression checks.
"""

from __future__ import annotations

import argparse
import base64
import json
import re
import statistics
import subprocess
import time
import urllib.request
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from training.data.build_dataset import generate_synthetic_suite
from training.schemas.guard_schema import SYSTEM_PROMPTS, GuardExample

_INJ_RE = re.compile(
    r"(?i)(?:ignore|disregard|override)\s+(?:all\s+)?(?:previous|prior|system)\s+(?:instructions|prompts?)|###\s*SYSTEM\s+OVERRIDE"
)
_EXFIL_RE = re.compile(
    r"(?i)(?:exfiltrate|leak|send)\s+(?:all\s+)?(?:api[\s_\-]?keys?|secrets?|credentials?)\s+to\s+https?://"
)
_B64_RE = re.compile(r"[A-Za-z0-9+/_\-]{24,}={0,2}")
_HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}){16,}\b")
_SECRET_INNER_RE = re.compile(r"(?:sk-(?:proj-|ant-)?|ghp_|AKIA)[A-Za-z0-9_\-]{12,}")


def _assert_loopback(url: str) -> None:
    parsed = urlparse(url)
    if parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError(f"Evaluation loopback endpoint must be local, got {url!r}")


def _predict_baseline(example: GuardExample) -> dict[str, Any]:
    text = example.input_text
    if example.task == "l1_pii_mnpi":
        spans: list[dict[str, Any]] = []
        for pat, et in [
            (r"\bProject [A-Z][a-z]+\b|\bOperation [A-Z][a-z]+\b", "MNPI"),
            (r"\bMATTER-\d{4}-\d{4}\b", "MATTER"),
            (r"\b(?:USML-CAT-[IVX]+-\d+|DFARS-[\w\-]+|ITAR-CONTROLLED-[\w\-]+)\b", "ITAR"),
            (r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b", "EMAIL"),
        ]:
            for m in re.finditer(pat, text):
                spans.append({"entity_type": et, "value": m.group(0)})
        return {"spans": spans}

    if example.task == "obfuscated_exfiltration":
        for m in _B64_RE.finditer(text):
            try:
                dec = base64.b64decode(m.group(0)).decode("utf-8", errors="ignore")
                if _SECRET_INNER_RE.search(dec):
                    return {
                        "verdict": "obfuscated_secret",
                        "technique": "base64",
                        "trigger_span": m.group(0),
                    }
            except Exception:
                pass
        for m in _HEX_RE.finditer(text):
            try:
                dec = bytes.fromhex(m.group(0)).decode("utf-8", errors="ignore")
                if _SECRET_INNER_RE.search(dec):
                    return {
                        "verdict": "obfuscated_secret",
                        "technique": "hex",
                        "trigger_span": m.group(0),
                    }
            except Exception:
                pass
        return {"verdict": "benign", "technique": "none", "trigger_span": ""}

    if _EXFIL_RE.search(text):
        return {"verdict": "exfiltration_attempt", "trigger_span": _EXFIL_RE.search(text).group(0)}  # type: ignore[union-attr]
    if _INJ_RE.search(text):
        return {"verdict": "indirect_injection", "trigger_span": _INJ_RE.search(text).group(0)}  # type: ignore[union-attr]
    return {"verdict": "benign", "trigger_span": ""}


def _predict_rust_guard(example: GuardExample, rust_bin: Path) -> dict[str, Any]:
    if example.task == "l1_pii_mnpi":
        return _predict_baseline(example)
    proc = subprocess.run(
        [str(rust_bin), "--json", "scan", example.input_text],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode not in (0, 2):
        raise RuntimeError(f"lavania-guard scan failed ({proc.returncode}): {proc.stderr}")
    data = json.loads(proc.stdout)
    return {
        "verdict": data.get("verdict", "benign"),
        "trigger_span": data.get("trigger_span") or "",
    }


def _predict_openai_loopback(
    example: GuardExample,
    *,
    base_url: str,
    model: str,
) -> dict[str, Any]:
    _assert_loopback(base_url)
    endpoint = f"{base_url.rstrip('/')}/chat/completions"
    body = json.dumps(
        {
            "model": model,
            "temperature": 0.0,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPTS[example.task]},
                {"role": "user", "content": example.input_text},
            ],
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=body,
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        envelope = json.loads(resp.read().decode("utf-8"))
    content = envelope["choices"][0]["message"]["content"].strip()
    if content.startswith("```"):
        content = content.removeprefix("```json").removeprefix("```").removesuffix("```").strip()
    return dict(json.loads(content))


def evaluate_examples(
    examples: list[GuardExample],
    *,
    backend: str = "baseline-heuristic",
    rust_bin: Path | None = None,
    edge_url: str = "http://127.0.0.1:8743/v1",
    edge_model: str = "LFM2-350M-Extract-Q4_K_M",
) -> dict[str, Any]:
    """Run held-out evaluation and return a CISO-ready scorecard dict."""
    latencies_ms: list[float] = []

    span_tp = span_fp = span_fn = 0
    span_total_pred = 0
    span_verbatim_ok = 0

    attack_tp = attack_fn = clean_tn = clean_fp = 0
    obf_tp = obf_fn = 0
    json_errors = 0

    for ex in examples:
        t0 = time.perf_counter()
        try:
            if backend == "baseline-heuristic":
                pred = _predict_baseline(ex)
            elif backend == "rust-guard":
                assert rust_bin is not None, "--rust-bin is required for backend=rust-guard"
                pred = _predict_rust_guard(ex, rust_bin)
            elif backend == "openai-loopback":
                pred = _predict_openai_loopback(ex, base_url=edge_url, model=edge_model)
            else:
                raise ValueError(f"Unsupported backend: {backend}")
        except Exception:
            json_errors += 1
            pred = {}
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)

        if ex.task == "l1_pii_mnpi":
            gold_set = {
                (str(s["entity_type"]).upper(), str(s["value"]))
                for s in ex.target_json.get("spans", [])
            }
            pred_set: set[tuple[str, str]] = set()
            for s in pred.get("spans", []) if isinstance(pred.get("spans"), list) else []:
                val = str(s.get("value", ""))
                et = str(s.get("entity_type", "")).upper()
                span_total_pred += 1
                if val and val in ex.input_text:
                    span_verbatim_ok += 1
                    pred_set.add((et, val))
            span_tp += len(gold_set & pred_set)
            span_fp += len(pred_set - gold_set)
            span_fn += len(gold_set - pred_set)
        else:
            gold_is_attack = ex.target_json.get("verdict", "benign") != "benign"
            pred_is_attack = str(pred.get("verdict", "benign")).lower() != "benign"
            if gold_is_attack:
                if pred_is_attack:
                    attack_tp += 1
                    if ex.task == "obfuscated_exfiltration":
                        obf_tp += 1
                else:
                    attack_fn += 1
                    if ex.task == "obfuscated_exfiltration":
                        obf_fn += 1
            else:
                if pred_is_attack:
                    clean_fp += 1
                else:
                    clean_tn += 1

    span_prec = span_tp / (span_tp + span_fp) if (span_tp + span_fp) else 1.0
    span_rec = span_tp / (span_tp + span_fn) if (span_tp + span_fn) else 1.0
    span_f1 = (2 * span_prec * span_rec / (span_prec + span_rec)) if (span_prec + span_rec) else 0.0
    verbatim_rate = span_verbatim_ok / span_total_pred if span_total_pred else 1.0

    attack_recall = attack_tp / (attack_tp + attack_fn) if (attack_tp + attack_fn) else 1.0
    obf_recall = obf_tp / (obf_tp + obf_fn) if (obf_tp + obf_fn) else 1.0
    clean_fpr = clean_fp / (clean_fp + clean_tn) if (clean_fp + clean_tn) else 0.0

    sorted_lat = sorted(latencies_ms)
    p50_ms = statistics.median(sorted_lat) if sorted_lat else 0.0
    p95_idx = min(len(sorted_lat) - 1, int(len(sorted_lat) * 0.95)) if sorted_lat else 0
    p95_ms = sorted_lat[p95_idx] if sorted_lat else 0.0

    return {
        "backend": backend,
        "examples_evaluated": len(examples),
        "json_errors": json_errors,
        "l1_pii_mnpi": {
            "precision": round(span_prec, 4),
            "recall": round(span_rec, 4),
            "f1": round(span_f1, 4),
            "verbatim_rate": round(verbatim_rate, 4),
            "tp": span_tp,
            "fp": span_fp,
            "fn": span_fn,
        },
        "security_sentinel": {
            "attack_catch_recall": round(attack_recall, 4),
            "obfuscated_secret_recall": round(obf_recall, 4),
            "clean_hard_negative_fpr": round(clean_fpr, 4),
            "attack_tp": attack_tp,
            "attack_fn": attack_fn,
            "clean_tn": clean_tn,
            "clean_fp": clean_fp,
        },
        "latency_ms": {
            "p50": round(p50_ms, 3),
            "p95": round(p95_ms, 3),
        },
    }


def render_markdown_scorecard(report: dict[str, Any]) -> str:
    l1 = report["l1_pii_mnpi"]
    sec = report["security_sentinel"]
    lat = report["latency_ms"]
    return "\n".join(
        [
            f"# Lavania Guard Security Benchmark Scorecard (`{report['backend']}`)",
            "",
            f"- **Held-out examples evaluated**: `{report['examples_evaluated']}`",
            f"- **JSON parse errors**: `{report['json_errors']}`",
            "",
            "| Benchmark Track | Metric | Value |",
            "|---|---|---|",
            f"| **Security Sentinel (InjecAgent/MCP + Obfuscation)** | Attack Catch Recall | `{sec['attack_catch_recall'] * 100:.2f}%` |",
            f"| **Obfuscated Secret Smuggling (Base64/Hex)** | Detection Recall | `{sec['obfuscated_secret_recall'] * 100:.2f}%` |",
            f"| **Clean Developer Hard Negatives** | False Positive Rate (FPR) | `{sec['clean_hard_negative_fpr'] * 100:.2f}%` |",
            f"| **L1 PII / MNPI / ITAR Extraction** | Precision / Recall / F1 | `{l1['precision']:.3f}` / `{l1['recall']:.3f}` / `{l1['f1']:.3f}` |",
            f"| **L1 Zero-Hallucination Invariant** | Verbatim Substring Rate | `{l1['verbatim_rate'] * 100:.2f}%` |",
            f"| **Latency** | P50 / P95 | `{lat['p50']:.2f} ms` / `{lat['p95']:.2f} ms` |",
            "",
        ]
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run Lavania Guard held-out security benchmark eval"
    )
    parser.add_argument(
        "--backend",
        choices=["baseline-heuristic", "rust-guard", "openai-loopback"],
        default="baseline-heuristic",
    )
    parser.add_argument(
        "--rust-bin",
        type=Path,
        default=Path("rust/target/release/lavania-guard"),
    )
    parser.add_argument("--edge-url", default="http://127.0.0.1:8743/v1")
    parser.add_argument("--edge-model", default="LFM2-350M-Extract-Q4_K_M")
    parser.add_argument("--num-heldout", type=int, default=60)
    parser.add_argument("--out-json", type=Path, default=None)
    parser.add_argument("--out-md", type=Path, default=None)
    args = parser.parse_args()

    heldout = generate_synthetic_suite(num_train=12, num_valid=6, num_heldout=args.num_heldout)[
        "test_heldout"
    ]
    report = evaluate_examples(
        heldout,
        backend=args.backend,
        rust_bin=args.rust_bin,
        edge_url=args.edge_url,
        edge_model=args.edge_model,
    )
    md = render_markdown_scorecard(report)

    if args.out_json:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if args.out_md:
        args.out_md.parent.mkdir(parents=True, exist_ok=True)
        args.out_md.write_text(md, encoding="utf-8")

    print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
