#!/usr/bin/env python3
"""Initialize a secure-review Knowledge artifact bundle."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from pathlib import Path
from review_inventory import INVENTORY_FILE, new_inventory

from review_common import (
    DEFAULT_REFERENCE_MODES,
    SCHEMA_VERSION,
    SOURCE_COVERAGE_PROFILE,
    SOURCE_REVIEW_MODES,
    dump_json,
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def initialize_bundle(
    knowledge_dir: Path,
    *,
    project: str,
    mode: str,
    scope: str,
    revision: str,
    project_id: str | None = None,
    intake_id: str | None = None,
    checkpoint: str | None = None,
    force: bool = False,
    scope_kind: str = "",
) -> list[Path]:
    knowledge_dir.mkdir(parents=True, exist_ok=True)
    timestamp = _now()
    default_references = mode in DEFAULT_REFERENCE_MODES
    capabilities = {}
    for name in (
        "git_history",
        "ticket_source",
        "github",
        "wiki",
        "jira",
        "independent_agents",
        "burp",
        "network",
        "non_production_target",
    ):
        if default_references and name in {"wiki", "jira", "independent_agents"}:
            capabilities[name] = {
                "status": "PENDING",
                "reason": "Default reference; availability not assessed yet",
            }
        elif mode in SOURCE_REVIEW_MODES and name in {"git_history", "github"}:
            capabilities[name] = {
                "status": "PENDING",
                "reason": "Source-review capability; availability not assessed yet",
            }
        else:
            capabilities[name] = {
                "status": "NOT_REQUESTED",
                "reason": "Not requested for the selected mode",
            }
    if (project_id is None) != (intake_id is None):
        raise ValueError("project_id and intake_id must be provided together")
    if project_id is not None and not checkpoint:
        raise ValueError("checkpoint is required for a sessioned review")
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "project": project,
        "mode": mode,
        "scope": scope,
        "revision": revision,
        "created_at": timestamp,
        "updated_at": timestamp,
        "capabilities": capabilities,
        "source_coverage": {
            "profile": SOURCE_COVERAGE_PROFILE,
            "aggregate": "PENDING",
            "repositories": [],
        },
        "sources": [],
    }
    if project_id is not None:
        manifest.update(
            {
                "orchestration_profile": "review-session-v1",
                "project_id": project_id,
                "intake_id": intake_id,
                "checkpoint": str(Path(checkpoint).resolve()),
            }
        )
    artifacts = {
        "review-manifest.json": manifest,
        "context.json": {
            "schema_version": SCHEMA_VERSION,
            "project": project,
            "purpose": "",
            "architecture": "",
            "tech_stack": [],
            "actors": [],
            "sensitive_data": [],
            "environments": [],
            "domains": [],
            "authentication": [],
            "authorization": [],
            "integrations": [],
            "trust_boundaries": [],
            "gaps": [],
        },
        "coverage.json": {"schema_version": SCHEMA_VERSION, "surfaces": []},
        INVENTORY_FILE: new_inventory(scope_kind, scope),
        "findings.json": {"schema_version": SCHEMA_VERSION, "findings": []},
        "test-plan.json": {
            "schema_version": SCHEMA_VERSION,
            "status": "NOT_REQUESTED",
            "profile": "generic",
            "environment": "",
            "safety": {
                "authorization_scope": "",
                "allowed_actions": [],
                "prohibited_actions": [],
                "request_limits": "",
                "credential_handling": (
                    "Reference an approved local credential source; "
                    "never store credential values."
                ),
            },
            "access_paths": [],
            "tests": [],
            "accounts_and_devices": [],
            "gaps": [],
        },
        "challenge.json": {
            "schema_version": SCHEMA_VERSION,
            "status": "NOT_REQUESTED",
            "challenges": [],
        },
        "jira-cross-reference.json": {
            "schema_version": SCHEMA_VERSION,
            "status": "PENDING" if default_references else "NOT_REQUESTED",
            "base_url": "",
            "queries": [],
            "matches": [],
        },
        "verification.json": {
            "schema_version": SCHEMA_VERSION,
            "status": "NOT_REQUESTED",
            "target": "",
            "results": [],
        },
    }
    written: list[Path] = []
    for filename, payload in artifacts.items():
        path = knowledge_dir / filename
        if path.exists() and not force:
            continue
        dump_json(path, payload)
        written.append(path)
    return written


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--knowledge-dir", type=Path, default=Path("Knowledge"))
    parser.add_argument("--project", required=True)
    parser.add_argument(
        "--mode",
        required=True,
        choices=("full", "static", "diff", "challenge", "verify", "report"),
    )
    parser.add_argument("--scope", default=".")
    parser.add_argument("--revision", required=True)
    parser.add_argument("--project-id")
    parser.add_argument("--intake-id")
    parser.add_argument("--checkpoint")
    parser.add_argument("--scope-kind", choices=("SYSTEM", "TICKET", "PATHS", "DIFF"), default="")
    parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing canonical artifacts.",
    )
    return parser


def main() -> int:
    args = build_parser().parse_args()
    written = initialize_bundle(
        args.knowledge_dir,
        project=args.project,
        mode=args.mode,
        scope=args.scope,
        revision=args.revision,
        project_id=args.project_id,
        intake_id=args.intake_id,
        checkpoint=args.checkpoint,
        force=args.force,
        scope_kind=args.scope_kind,
    )
    if written:
        for path in written:
            print(path)
    else:
        print("No artifacts written; existing files were preserved.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
