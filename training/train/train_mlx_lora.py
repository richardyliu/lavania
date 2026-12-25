"""Apple Silicon MLX-LM LoRA training & 4-bit export launcher for Lavania Guard LFM models.

Usage:
    # Validate config & dataset without downloading weights:
    uv run python -m training.train.train_mlx_lora \
        --config training/train/configs/lfm2_350m_mlx_lora.yaml --dry-run

    # Run live LoRA fine-tuning + fuse on Apple Silicon (requires `mlx-lm`):
    uv run python -m training.train.train_mlx_lora \
        --config training/train/configs/lfm2_350m_mlx_lora.yaml --fuse
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

from training.data.build_dataset import export_dataset_bundle


def build_mlx_commands(
    config_path: Path,
    *,
    fuse: bool = False,
    fused_out: Path | None = None,
) -> list[list[str]]:
    """Return exact `mlx_lm` CLI commands for LoRA fine-tuning and optional weight fusion."""
    cmds: list[list[str]] = [
        [sys.executable, "-m", "mlx_lm", "lora", "--config", str(config_path)],
    ]
    if fuse:
        out_dir = fused_out or Path("training/artifacts/fused/lavania-guard-lfm-4bit")
        cmds.append(
            [
                sys.executable,
                "-m",
                "mlx_lm",
                "fuse",
                "--config",
                str(config_path),
                "--save-path",
                str(out_dir),
                "--de-quantize",
            ]
        )
    return cmds


def main() -> int:
    parser = argparse.ArgumentParser(description="Lavania Guard Apple Silicon MLX-LM LoRA runner")
    parser.add_argument(
        "--config",
        type=Path,
        default=Path("training/train/configs/lfm2_350m_mlx_lora.yaml"),
    )
    parser.add_argument("--dataset-dir", type=Path, default=Path("training/artifacts/dataset_v1"))
    parser.add_argument("--fuse", action="store_true")
    parser.add_argument("--fused-out", type=Path, default=None)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    if not args.config.is_file():
        raise SystemExit(f"Missing MLX config: {args.config}")

    chat_train = args.dataset_dir / "chat" / "train.jsonl"
    if not chat_train.is_file():
        export_dataset_bundle(args.dataset_dir)

    cmds = build_mlx_commands(args.config, fuse=args.fuse, fused_out=args.fused_out)
    plan = {
        "config": str(args.config),
        "dataset_chat_dir": str(args.dataset_dir / "chat"),
        "mlx_lm_installed": shutil.which("mlx_lm.lora") is not None,
        "commands": cmds,
        "dry_run": args.dry_run,
    }
    print(json.dumps(plan, indent=2))

    if args.dry_run:
        return 0

    for cmd in cmds:
        subprocess.run(cmd, check=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
