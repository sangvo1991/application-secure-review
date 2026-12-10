#!/usr/bin/env python3
"""Create pending review obligations from one pinned repository, without reviewing it."""

import argparse
import json
from pathlib import Path

from review_common import dump_json, load_json
from review_inventory import INVENTORY_FILE, SCOPE_KINDS, discover_repository, new_inventory, repository_key


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--knowledge-dir", type=Path, required=True)
    parser.add_argument("--component", required=True)
    parser.add_argument("--root", type=Path)
    parser.add_argument("--scope-kind", choices=sorted(SCOPE_KINDS))
    parser.add_argument("--scope-reason")
    args = parser.parse_args()
    manifest = load_json(args.knowledge_dir / "review-manifest.json")
    records = [r for r in manifest["source_coverage"]["repositories"] if r["component"] == args.component]
    if len(records) != 1:
        parser.error("component must identify exactly one source_coverage record")
    record = records[0]
    path = args.knowledge_dir / INVENTORY_FILE
    inventory = load_json(path) if path.exists() else new_inventory()
    if args.scope_kind:
        inventory["scope_kind"] = args.scope_kind
    if args.scope_reason:
        inventory["scope_reason"] = args.scope_reason
    if record["status"] in {"COMPLETE_SOURCE", "PARTIAL_SOURCE"}:
        if not args.root:
            parser.error("--root is required for available local source; remote inventories use the documented schema")
        repo, entries = discover_repository(record, args.root)
        if record["status"] == "PARTIAL_SOURCE":
            repo["discovery"]["reason"] = "Partial source: add a linked DEFERRED obligation for the missing paths before completing discovery."
    elif record["status"] == "SOURCE_UNAVAILABLE":
        repo = {key: record[key] for key in ("component", "repository", "revision")}
        repo.update(status="DEFERRED", tree_paths=[], discovery={
            "status": "DEFERRED", "methods": ["source acquisition"],
            "evidence": record["provenance"], "reason": record["reason"],
        })
        entries = [{**{key: repo[key] for key in ("component", "repository", "revision")},
                    "id": "I-missing-" + args.component, "kind": "MISSING_SOURCE",
                    "name": "Unavailable source", "paths": ["<source-unavailable>"],
                    "risk_families": [], "status": "PENDING", "surface_ids": [],
                    "evidence": record["provenance"], "reason": record["reason"]}]
    else:
        parser.error("resolve source acquisition before generating its inventory")
    old = {e["id"]: e for e in inventory["entries"] if e.get("component") == args.component}
    # Unchanged obligations retain dispositions. A new revision has different IDs.
    for index, entry in enumerate(entries):
        previous = old.get(entry["id"])
        if previous and previous.get("paths") == entry["paths"] and repository_key(previous) == repository_key(entry):
            entries[index] = previous
    prior = next((r for r in inventory["repositories"] if repository_key(r) == repository_key(repo) and r.get("tree_paths") == repo["tree_paths"]), None)
    if prior and set(old) == {e["id"] for e in entries}:
        repo["discovery"] = prior["discovery"]
    inventory["repositories"] = [r for r in inventory["repositories"] if r.get("component") != args.component] + [repo]
    inventory["entries"] = [e for e in inventory["entries"] if e.get("component") != args.component] + entries
    dump_json(path, inventory)
    print(json.dumps({"inventory": str(path), "component": args.component, "entries": len(entries), "pending": sum(e["status"] == "PENDING" for e in entries)}))


if __name__ == "__main__":
    main()
