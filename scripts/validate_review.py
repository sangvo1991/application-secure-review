#!/usr/bin/env python3
"""Validate secure-review canonical artifacts and completion gates."""

from __future__ import annotations

import argparse
from pathlib import Path

from review_common import validate_bundle


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--knowledge-dir", type=Path, default=Path("Knowledge"))
    parser.add_argument(
        "--project-dir",
        type=Path,
        help="External review-session harness directory; validates its checkpoint binding.",
    )
    parser.add_argument(
        "--allow-pending",
        action="store_true",
        help="Allow PENDING coverage rows while a review is in progress.",
    )
    return parser


def main() -> int:
    args = build_parser().parse_args()
    result = validate_bundle(
        args.knowledge_dir,
        require_complete=not args.allow_pending,
    )
    if args.project_dir:
        from session_state import validate_checkpoint_file

        checkpoint_path = args.project_dir / "checkpoint.json"
        if not checkpoint_path.exists():
            result.error(f"missing checkpoint: {checkpoint_path}")
        else:
            try:
                checkpoint_errors = validate_checkpoint_file(args.project_dir)
            except (OSError, ValueError) as exc:
                result.error(f"cannot validate checkpoint {checkpoint_path}: {exc}")
            else:
                for error in checkpoint_errors:
                    result.error(f"checkpoint: {error}")
    for warning in result.warnings:
        print(f"WARNING: {warning}")
    for error in result.errors:
        print(f"ERROR: {error}")
    if result.ok:
        print(
            f"Validated {args.knowledge_dir}: "
            f"{len(result.warnings)} warning(s), 0 error(s)"
        )
        return 0
    print(
        f"Validation failed: {len(result.errors)} error(s), "
        f"{len(result.warnings)} warning(s)"
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
