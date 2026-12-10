#!/usr/bin/env python3
"""Validate and deterministically merge isolated challenge parts."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from review_common import (
    CHALLENGE_VERDICTS,
    FINDING_ID_RE,
    SCHEMA_VERSION,
    dump_json,
    load_json,
)


def _nonempty_string(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def validate_part(payload: Any, label: str) -> list[str]:
    errors: list[str] = []
    if not isinstance(payload, dict):
        return [f"{label} must be a JSON object"]
    if payload.get("schema_version") != SCHEMA_VERSION:
        errors.append(f"{label}.schema_version must be {SCHEMA_VERSION}")
    finding_id = payload.get("finding_id")
    if not _nonempty_string(finding_id) or not FINDING_ID_RE.match(finding_id):
        errors.append(f"{label}.finding_id must match F-NNN")
    if payload.get("verdict") not in CHALLENGE_VERDICTS:
        errors.append(
            f"{label}.verdict must be one of {sorted(CHALLENGE_VERDICTS)}"
        )
    if not _nonempty_string(payload.get("rationale")):
        errors.append(f"{label}.rationale must be a non-empty string")
    for key in ("counterevidence", "residual_unknowns"):
        if not isinstance(payload.get(key), list):
            errors.append(f"{label}.{key} must be an array")
    return errors


def merge_parts(parts_dir: Path, output: Path, *, status: str, coverage_part: Path | None = None) -> list[dict[str, Any]]:
    if status not in {"COMPLETED", "PARTIAL"}:
        raise ValueError("challenge merge status must be COMPLETED or PARTIAL")
    part_paths = sorted(parts_dir.glob("*.json"))
    if coverage_part:
        part_paths = [p for p in part_paths if p.resolve() != coverage_part.resolve()]
    if not part_paths and not coverage_part:
        raise ValueError(f"no JSON challenge parts found in {parts_dir}")
    records: list[dict[str, Any]] = []
    seen: set[str] = set()
    errors: list[str] = []
    for path in part_paths:
        payload = load_json(path)
        errors.extend(validate_part(payload, str(path)))
        if not isinstance(payload, dict):
            continue
        finding_id = payload.get("finding_id")
        if isinstance(finding_id, str):
            if finding_id in seen:
                errors.append(f"duplicate challenge part for finding: {finding_id}")
            seen.add(finding_id)
        records.append(payload)
    if errors:
        raise ValueError("\n".join(errors))
    coverage = None
    if coverage_part:
        coverage = load_json(coverage_part)
        if not isinstance(coverage, dict) or coverage.get("kind") != "COVERAGE_CHALLENGE" or coverage.get("status") not in {"PASSED", "NEEDS_REVIEW", "BLOCKED"} or not _nonempty_string(coverage.get("reason")) or not isinstance(coverage.get("evidence"), list) or not coverage["evidence"]:
            raise ValueError("invalid isolated coverage challenge part")
    elif output.exists():
        existing = load_json(output)
        coverage = existing.get("coverage") if isinstance(existing, dict) else None
    records.sort(key=lambda item: str(item["finding_id"]))
    output.parent.mkdir(parents=True, exist_ok=True)
    dump_json(
        output,
        {
            "schema_version": SCHEMA_VERSION,
            "status": status,
            **({"coverage": coverage} if coverage is not None else {}),
            "challenges": [
                {
                    "finding_id": item["finding_id"],
                    "verdict": item["verdict"],
                    "rationale": item["rationale"],
                    "counterevidence": item["counterevidence"],
                    "residual_unknowns": item["residual_unknowns"],
                }
                for item in records
            ],
        },
    )
    return records


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parts-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--status", choices=("COMPLETED", "PARTIAL"), required=True)
    parser.add_argument("--coverage-part", type=Path, help="Isolated inventory/negative-coverage challenge output")
    return parser


def main() -> int:
    args = build_parser().parse_args()
    try:
        records = merge_parts(args.parts_dir, args.output, status=args.status, coverage_part=args.coverage_part)
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}")
        return 1
    print(f"Merged {len(records)} challenge part(s) into {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
