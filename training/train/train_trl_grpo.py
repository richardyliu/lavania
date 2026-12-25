"""Stage-2 Verifiable-Reward GRPO (RLVR) post-training runner for Lavania Guard LFM models.

Connects TRL `GRPOTrainer` directly to `training.train.rewards.grpo_batch_reward` so the
model is optimized against deterministic JSON validity, verbatim span accuracy, and a 4x
asymmetric recall penalty against missed secrets, MNPI, or prompt-injection attacks.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from training.schemas.guard_schema import SYSTEM_PROMPTS
from training.train.rewards import grpo_batch_reward


def load_grpo_rows(canonical_jsonl: Path) -> list[dict[str, Any]]:
    """Convert canonical Guard JSONL into GRPO prompt + verifiable ground-truth rows."""
    rows: list[dict[str, Any]] = []
    with canonical_jsonl.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            task = rec["task"]
            rows.append(
                {
                    "prompt": [
                        {"role": "system", "content": SYSTEM_PROMPTS[task]},
                        {"role": "user", "content": rec["input_text"]},
                    ],
                    "task": task,
                    "input_text": rec["input_text"],
                    "target_json": rec["target_json"],
                }
            )
    return rows


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Lavania Guard Stage-2 GRPO verifiable-reward runner"
    )
    parser.add_argument("--sft-model-dir", default="training/artifacts/sft_lfm2_350m")
    parser.add_argument(
        "--train-jsonl", type=Path, default=Path("training/artifacts/dataset_v1/train.jsonl")
    )
    parser.add_argument(
        "--output-dir", type=Path, default=Path("training/artifacts/grpo_lfm2_350m")
    )
    parser.add_argument("--num-generations", type=int, default=8)
    parser.add_argument("--lr", type=float, default=5e-6)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    rows = load_grpo_rows(args.train_jsonl) if args.train_jsonl.is_file() else []
    summary = {
        "sft_model_dir": args.sft_model_dir,
        "train_rows": len(rows),
        "output_dir": str(args.output_dir),
        "num_generations": args.num_generations,
        "learning_rate": args.lr,
        "reward_fn": "training.train.rewards:grpo_batch_reward",
        "dry_run": args.dry_run,
    }
    print(json.dumps(summary, indent=2))
    if args.dry_run:
        return 0

    try:
        from datasets import Dataset  # type: ignore[import-not-found]
        from trl import GRPOConfig, GRPOTrainer  # type: ignore[import-not-found]
    except ImportError as exc:
        raise SystemExit(
            f"GPU GRPO dependencies missing ({exc}). Install with: "
            "uv pip install torch transformers trl datasets accelerate"
        ) from exc

    dataset = Dataset.from_list(rows)

    def reward_wrapper(
        completions: list[Any],
        task: list[Any],
        input_text: list[str],
        target_json: list[dict[str, Any]],
        **_: Any,
    ) -> list[float]:
        texts = [c[-1]["content"] if isinstance(c, list) and c else str(c) for c in completions]
        return grpo_batch_reward(
            completions=texts,
            tasks=task,
            input_texts=input_text,
            target_jsons=target_json,
        )

    cfg = GRPOConfig(
        output_dir=str(args.output_dir),
        learning_rate=args.lr,
        num_generations=args.num_generations,
        bf16=True,
        logging_steps=5,
        save_strategy="epoch",
    )
    trainer = GRPOTrainer(
        model=args.sft_model_dir,
        reward_funcs=reward_wrapper,
        args=cfg,
        train_dataset=dataset,
    )
    trainer.train()
    trainer.save_model(str(args.output_dir))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
