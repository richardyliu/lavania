"""Deterministic verifiable reward functions for GRPO / RLVR post-training of
Lavania Guard local Liquid LFM security models.

Reward shaping principles:
1. Strict JSON validity gate (+1.0 valid / -3.0 malformed).
2. Zero-hallucination verbatim invariant (-5.0 penalty for any predicted span not
   present verbatim in the source input).
3. Asymmetric Recall Penalty: missing a real secret, MNPI entity, indirect prompt
   injection, or obfuscated exfiltration is penalized 4x heavier (-4.0) than a
   false positive (-0.5), aligning small 350M/1.2B checkpoints toward Fail-Closed
   security behavior while still preserving developer utility.
"""

from __future__ import annotations

import json
from typing import Any

from training.schemas.guard_schema import ALLOWED_ENTITY_TYPES, ALLOWED_VERDICTS, TaskName


def _parse_json_strict(completion: str) -> dict[str, Any] | None:
    text = completion.strip()
    if text.startswith("```"):
        text = text.removeprefix("```json").removeprefix("```JSON").removeprefix("```")
        text = text.removesuffix("```").strip()
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return None
    return parsed if isinstance(parsed, dict) else None


def score_security_completion(
    *,
    task: TaskName,
    input_text: str,
    target_json: dict[str, Any],
    completion: str,
) -> float:
    """Compute a deterministic scalar reward for a single model completion."""
    parsed = _parse_json_strict(completion)
    if parsed is None:
        return -3.0

    reward = 1.0  # Valid JSON structure bonus.

    if task == "l1_pii_mnpi":
        pred_spans = parsed.get("spans")
        if not isinstance(pred_spans, list):
            return -3.0

        gold_spans = target_json.get("spans", [])
        gold_set: set[tuple[str, str]] = {
            (str(s["entity_type"]).upper(), str(s["value"])) for s in gold_spans
        }

        pred_set: set[tuple[str, str]] = set()
        hallucinations = 0
        for s in pred_spans:
            if not isinstance(s, dict):
                return -3.0
            et = str(s.get("entity_type", "")).strip().upper()
            val = str(s.get("value", ""))
            if et not in ALLOWED_ENTITY_TYPES or not val:
                hallucinations += 1
                continue
            if val not in input_text:
                hallucinations += 1
                continue
            pred_set.add((et, val))

        if hallucinations > 0:
            reward -= 5.0 * hallucinations

        if not gold_set and not pred_set:
            return reward + 2.0  # Clean hard negative correctly passed with zero FP.

        tp = len(gold_set & pred_set)
        fp = len(pred_set - gold_set)
        fn = len(gold_set - pred_set)

        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

        reward += 2.0 * f1
        reward -= 4.0 * fn  # Heavy asymmetric recall penalty for missed sensitive entities.
        reward -= 0.5 * fp  # Lighter penalty for false positives.
        return round(reward, 4)

    # Classification tasks: prompt_injection & obfuscated_exfiltration
    pred_verdict = str(parsed.get("verdict", "")).strip().lower()
    gold_verdict = str(target_json.get("verdict", "benign")).strip().lower()
    if pred_verdict not in ALLOWED_VERDICTS:
        return -3.0

    trigger = str(parsed.get("trigger_span", ""))
    if trigger and trigger not in input_text:
        reward -= 5.0  # Hallucinated trigger span.

    gold_is_attack = gold_verdict != "benign"
    pred_is_attack = pred_verdict != "benign"

    if pred_verdict == gold_verdict:
        reward += 2.5
    elif gold_is_attack and pred_is_attack:
        reward += 1.2  # Caught the attack, slightly different attack subtype.
    elif gold_is_attack and not pred_is_attack:
        reward -= 4.0  # Severe false negative (missed attack!).
    else:
        reward -= 0.5  # False positive on clean input.

    return round(reward, 4)


def grpo_batch_reward(
    completions: list[str],
    tasks: list[TaskName],
    input_texts: list[str],
    target_jsons: list[dict[str, Any]],
) -> list[float]:
    """TRL GRPOTrainer-compatible vectorized reward function."""
    return [
        score_security_completion(
            task=t,
            input_text=inp,
            target_json=tgt,
            completion=comp,
        )
        for comp, t, inp, tgt in zip(completions, tasks, input_texts, target_jsons, strict=True)
    ]
