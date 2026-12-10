#!/usr/bin/env python3
"""Select a synchronized remote revision without switching the user's worktree."""

import argparse
import json
from pathlib import Path
import subprocess


def run(root, *args):
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True)


def select_revision(root: Path, *, target: str = "", target_kind: str = "user", refresh: bool = True) -> dict:
    if target_kind not in {"user", "deployed"}:
        raise ValueError("target_kind must be user or deployed")
    if target_kind == "deployed" and not target:
        raise ValueError("a deployed target requires --target")
    if target.startswith("-"):
        # Git would parse a leading dash as an option, not a revision.
        raise ValueError("explicit target must be a branch, tag or commit, not an option")
    evidence = {"fetch_attempted": refresh, "fetch_succeeded": False, "default_branch": "", "selection_reason": "", "comparisons": []}
    if refresh:
        fetched = run(root, "fetch", "--prune", "origin")
        evidence["fetch_succeeded"] = fetched.returncode == 0
        # Ask the remote; a cached origin/HEAD may refer to an old default.
        head = run(root, "ls-remote", "--symref", "origin", "HEAD")
        default = next((line.split("\t")[0][len("ref: refs/heads/"):] for line in head.stdout.splitlines() if line.startswith("ref: refs/heads/") and line.endswith("\tHEAD")), "") if head.returncode == 0 else ""
    else:
        head = run(root, "symbolic-ref", "--short", "refs/remotes/origin/HEAD")
        default = head.stdout.strip().removeprefix("origin/") if head.returncode == 0 else ""
    evidence["default_branch"] = default

    def oid(branch):
        ref = f"refs/remotes/origin/{branch}"
        result = run(root, "rev-parse", "--verify", f"{ref}^{{commit}}")
        return result.stdout.strip() if result.returncode == 0 else ""

    def populated(branch):
        result = run(root, "ls-tree", "-r", "--name-only", f"refs/remotes/origin/{branch}")
        return result.returncode == 0 and bool(result.stdout.strip())

    if refresh and default and not oid(default):
        run(root, "fetch", "origin", f"refs/heads/{default}:refs/remotes/origin/{default}")
    evidence["default_revision"] = oid(default) if default else ""
    evidence["main_revision"] = oid("main")

    if target:
        # A selected branch or commit is authoritative for its stated target role.
        revision = oid(target)
        if not revision:
            resolved = run(root, "rev-parse", "--verify", f"{target}^{{commit}}")
            revision = resolved.stdout.strip() if resolved.returncode == 0 else ""
        if not revision:
            raise ValueError("explicit target could not be resolved; do not substitute another branch")
        if refresh and not evidence["fetch_succeeded"]:
            raise ValueError("synchronization failed for explicit target; use an evidenced source fallback")
        reason = "DEPLOYED_TARGET" if target_kind == "deployed" else "EXPLICIT_USER_TARGET"
        return {**evidence, "selected_branch": target, "revision": revision, "selection_reason": reason}

    selected = default if default and oid(default) else ""
    reason = "REMOTE_DEFAULT" if selected else "DEFAULT_UNRESOLVED"
    if selected and selected != "main" and oid("main"):
        if not populated(selected) and populated("main"):
            evidence["comparisons"].append("Resolved default has an empty tree; main has tracked content.")
            selected, reason = "main", "DEFAULT_EMPTY_MAIN_POPULATED"
        elif populated("main") and oid(selected) != oid("main") and run(root, "merge-base", "--is-ancestor", f"refs/remotes/origin/{selected}", "refs/remotes/origin/main").returncode == 0:
            evidence["comparisons"].append("Resolved default is a strict ancestor of main at fetched revisions.")
            selected, reason = "main", "DEFAULT_BEHIND_MAIN"
    if not selected:
        selected = "main" if oid("main") else "master" if oid("master") else ""
        reason += "_FALLBACK_" + selected.upper()
    if refresh and not evidence["fetch_succeeded"]:
        # A global fetch failure does not prove any cached branch is current.
        # Try the user's main fallback independently before giving up.
        for fallback in ("main", "master"):
            fetched = run(root, "fetch", "origin", f"refs/heads/{fallback}:refs/remotes/origin/{fallback}")
            if fetched.returncode == 0 and oid(fallback):
                selected, reason = fallback, "DEFAULT_SYNC_FAILED_FALLBACK_" + fallback.upper()
                evidence["fetch_succeeded"] = True
                evidence["comparisons"].append("Fallback branch fetch succeeded independently after global fetch failed.")
                break
        else:
            raise ValueError("no branch could be synchronized; do not claim cached source is current")
    if not selected:
        raise ValueError("remote default, main and master are unavailable; resolve the source gap")
    return {**evidence, "selected_branch": selected, "revision": oid(selected), "selection_reason": reason}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--target", default="")
    parser.add_argument("--target-kind", choices=("user", "deployed"), default="user",
                        help="Label why an explicit target was selected; deployment evidence is supplied separately.")
    parser.add_argument("--offline", action="store_true", help="Use cached refs for diagnostics; makes no freshness claim.")
    args = parser.parse_args()
    try:
        print(json.dumps(select_revision(args.root, target=args.target,
                                         target_kind=args.target_kind, refresh=not args.offline), indent=2))
    except (OSError, ValueError) as exc:
        parser.exit(1, f"ERROR: {exc}\n")


if __name__ == "__main__":
    main()
