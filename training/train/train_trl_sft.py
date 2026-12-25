"""Single-GPU (A100/H100) TRL SFTTrainer script for Liquid AI LFM2-350M / LFM2.5-1.2B.

Designed for Stage-1 supervised fine-tuning on verified exact-span PII/MNPI, indirect
prompt injection, obfuscated exfiltration, and clean hard-negative chat corpora.

Run `--dry-run` locally without GPU/torch to validate dataset & hyperparameters.
"""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict, dataclass
from pathlib import Path


@dataclass(frozen=True)
class SftPlan:
    model_id: str
    train_jsonl: str
    valid_jsonl: str
    output_dir: str
    epochs: int
    learning_rate: float
    batch_size: int
    grad_accum: int
    max_seq_length: int
    use_lora: bool


def main() -> int:
    parser = argparse.ArgumentParser(description="Lavania Guard Stage-1 TRL SFT runner")
    parser.add_argument("--model-id", default="LiquidAI/LFM2-350M-Extract")
    parser.add_argument(
        "--train-jsonl", type=Path, default=Path("training/artifacts/dataset_v1/chat/train.jsonl")
    )
    parser.add_argument(
        "--valid-jsonl", type=Path, default=Path("training/artifacts/dataset_v1/chat/valid.jsonl")
    )
    parser.add_argument("--output-dir", type=Path, default=Path("training/artifacts/sft_lfm2_350m"))
    parser.add_argument("--epochs", type=int, default=3)
    parser.add_argument("--lr", type=float, default=2e-5)
    parser.add_argument("--batch-size", type=int, default=8)
    parser.add_argument("--grad-accum", type=int, default=4)
    parser.add_argument("--max-seq-length", type=int, default=2048)
    parser.add_argument(
        "--lora", action="store_true", help="Use LoRA instead of full-parameter SFT"
    )
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    plan = SftPlan(
        model_id=args.model_id,
        train_jsonl=str(args.train_jsonl),
        valid_jsonl=str(args.valid_jsonl),
        output_dir=str(args.output_dir),
        epochs=args.epochs,
        learning_rate=args.lr,
        batch_size=args.batch_size,
        grad_accum=args.grad_accum,
        max_seq_length=args.max_seq_length,
        use_lora=args.lora,
    )
    print(json.dumps(asdict(plan), indent=2))
    if args.dry_run:
        return 0

    try:
        from datasets import load_dataset  # type: ignore[import-not-found]
        from peft import LoraConfig  # type: ignore[import-not-found]
        from transformers import (  # type: ignore[import-not-found]
            AutoModelForCausalLM,
            AutoTokenizer,
        )
        from trl import SFTConfig, SFTTrainer  # type: ignore[import-not-found]
    except ImportError as exc:
        raise SystemExit(
            f"GPU training dependencies missing ({exc}). Install with: "
            "uv pip install torch transformers trl datasets peft accelerate"
        ) from exc

    ds = load_dataset(
        "json",
        data_files={"train": str(args.train_jsonl), "validation": str(args.valid_jsonl)},
    )
    tokenizer = AutoTokenizer.from_pretrained(args.model_id)
    model = AutoModelForCausalLM.from_pretrained(args.model_id, torch_dtype="auto")

    peft_cfg = (
        LoraConfig(r=16, lora_alpha=32, lora_dropout=0.05, target_modules="all-linear")
        if args.lora
        else None
    )
    cfg = SFTConfig(
        output_dir=str(args.output_dir),
        num_train_epochs=args.epochs,
        learning_rate=args.lr,
        per_device_train_batch_size=args.batch_size,
        gradient_accumulation_steps=args.grad_accum,
        max_length=args.max_seq_length,
        bf16=True,
        logging_steps=10,
        eval_strategy="epoch",
        save_strategy="epoch",
    )
    trainer = SFTTrainer(
        model=model,
        args=cfg,
        train_dataset=ds["train"],
        eval_dataset=ds["validation"],
        processing_class=tokenizer,
        peft_config=peft_cfg,
    )
    trainer.train()
    trainer.save_model(str(args.output_dir))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
