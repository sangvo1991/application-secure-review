#!/usr/bin/env python3
"""Create, validate, and advance bounded secure-review session state."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import urlparse

try:  # POSIX
    import fcntl
except ImportError:  # Windows
    fcntl = None
    import msvcrt

from review_common import (
    OPTIONAL_FILES,
    REQUIRED_FILES,
    dump_json,
    load_json,
    validate_bundle,
)

SCOPE_SCHEMA_VERSION = 1
LEGACY_CHECKPOINT_SCHEMA_VERSION = 1
CHECKPOINT_SCHEMA_VERSION = 2
ORCHESTRATION_PROFILE = "review-session-v1"
LIFECYCLE_PROFILE = "rolling-checkpoint-v2"
LEGACY_LIFECYCLE_PROFILE = "budget-handoff-v1"
CLASSIFICATIONS = {
    "SAME_SYSTEM_COMPONENTS",
    "RELATED_SEPARATE_PROJECTS",
    "INDEPENDENT_PROJECTS",
    "AMBIGUOUS",
}
CHALLENGE_STATES = {"PENDING", "PASSED", "RECLASSIFY", "BLOCKED"}
UNIT_STATES = {"PENDING", "ACTIVE", "DONE", "BLOCKED", "INVALIDATED"}
UNIT_TERMINAL_STATES = {"DONE", "BLOCKED", "INVALIDATED"}
DISPATCH_STATES = {"ACTIVE", "COMPLETED", "FAILED", "INTERRUPTED"}
DISPATCH_TERMINAL_STATES = DISPATCH_STATES - {"ACTIVE"}
SESSION_STATES = {"NEW", "ACTIVE", "SEALED", "COMPLETE"}
FOCUS_KINDS = {"SURFACE", "TRUST_BOUNDARY", "CONTROL"}
PHASES = (
    "INTAKE",
    "CONTEXT",
    "COVERAGE",
    "DISCOVERY",
    "ELIGIBILITY",
    "CHALLENGE",
    "JIRA",
    "TEST_PLAN",
    "VERIFICATION",
    "REPORTING",
    "COMPLETE",
)
MAX_CONCURRENT = 2
MAX_UNITS_PER_CHECKPOINT = 2
MAX_UNITS_PER_SESSION = 8
MAX_DISPATCHES_PER_CHECKPOINT = 2
MAX_DISPATCHES_PER_SESSION = 6
MAX_PATHS_PER_UNIT = 20
HOSTS = {"claude", "codex"}
SKILL_NAME = "application-secure-review"
PROJECT_ID_RE = re.compile(r"^srp-[a-z0-9][a-z0-9-]{5,}$")
INTAKE_ID_RE = re.compile(r"^sri-[a-z0-9][a-z0-9-]{5,}$")
FULL_REVISION_RE = re.compile(r"^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
RUN_ID_RE = re.compile(r"^SR-[a-z0-9][a-z0-9-]{5,}$")
SEAL_ID_RE = re.compile(r"^CP-[0-9]{4,}$")
CANONICAL_ARTIFACTS = set(REQUIRED_FILES + OPTIONAL_FILES)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _same_existing_path(left: str | Path, right: str | Path) -> bool:
    """Compare durable artifact paths without rejecting bind-mounted workspaces.

    ``Path.resolve()`` is normally the right comparison for persisted absolute
    paths, but it can select different mount aliases for the same inode.  A
    review harness may legitimately be resumed through either alias, so prefer
    inode identity whenever both paths are available and retain resolved-path
    comparison for paths that have not been created yet.
    """
    try:
        return os.path.samefile(left, right)
    except OSError:
        return Path(left).resolve() == Path(right).resolve()


def _new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:12]}"


def _new_run_id() -> str:
    return f"SR-{uuid.uuid4().hex[:12]}"


def _normalize_host(value: str) -> str:
    host = value.strip().lower()
    if host not in HOSTS:
        raise ValueError(f"{SKILL_NAME} host must be 'claude' or 'codex'")
    return host


def _detect_host(explicit: str = "") -> str:
    configured = explicit.strip() or os.environ.get("SECURE_REVIEW_HOST", "").strip()
    if configured:
        return _normalize_host(configured)
    detected: list[str] = []
    if os.environ.get("CLAUDE_CODE_SESSION_ID", "").strip():
        detected.append("claude")
    if any(
        os.environ.get(name, "").strip()
        for name in ("SECURE_REVIEW_CODEX_SESSION_ID", "CODEX_SESSION_ID", "CODEX_THREAD_ID")
    ):
        detected.append("codex")
    if len(detected) == 1:
        return detected[0]
    if len(detected) > 1:
        raise ValueError(
            "both Claude Code and Codex runtime signals are present; set "
            "SECURE_REVIEW_HOST=claude or SECURE_REVIEW_HOST=codex"
        )
    raise ValueError(
        "cannot detect Claude Code or Codex; set SECURE_REVIEW_HOST=claude or "
        "SECURE_REVIEW_HOST=codex"
    )


def _runtime_session_id_optional(host: str) -> str:
    names = (
        ("SECURE_REVIEW_CLAUDE_SESSION_ID", "CLAUDE_CODE_SESSION_ID")
        if host == "claude"
        else ("SECURE_REVIEW_CODEX_SESSION_ID", "CODEX_SESSION_ID", "CODEX_THREAD_ID")
    )
    for name in names:
        value = os.environ.get(name, "").strip()
        if value:
            return value
    return ""


def _runtime_session_id(host: str = "") -> str:
    resolved_host = _detect_host(host)
    value = _runtime_session_id_optional(resolved_host)
    if value:
        return value
    expected = (
        "CLAUDE_CODE_SESSION_ID"
        if resolved_host == "claude"
        else "CODEX_SESSION_ID or CODEX_THREAD_ID"
    )
    raise ValueError(f"{expected} is required for sessioned lifecycle operations")


def _bootstrap_name(host: str) -> str:
    return "CLAUDE.md" if host == "claude" else "AGENTS.md"


def _host_label(host: str) -> str:
    return "Claude Code" if host == "claude" else "Codex"


def _checkpoint_host(checkpoint: dict[str, Any], project_dir: Path | None = None) -> str:
    recorded = checkpoint.get("runtime_host")
    if isinstance(recorded, str) and recorded.strip():
        return _normalize_host(recorded)
    if project_dir is not None:
        claude_harness = (project_dir / "CLAUDE.md").exists()
        codex_harness = (project_dir / "AGENTS.md").exists()
        if claude_harness != codex_harness:
            return "claude" if claude_harness else "codex"
    return _detect_host()


def _session_command(
    host: str,
    *,
    project_dir: Path,
    repository_roots: list[Path],
    prompt: str,
    label: str,
) -> str:
    if host == "claude":
        command = [
            "claude",
            "--session-id",
            str(uuid.uuid4()),
            "--name",
            label,
        ]
        for root in repository_roots:
            command.extend(["--add-dir", str(root.resolve())])
        command.extend(["--", prompt])
        return f"cd {shlex.quote(str(project_dir))} && " + shlex.join(command)
    command = ["codex", "-C", str(project_dir)]
    for root in repository_roots:
        command.extend(["--add-dir", str(root.resolve())])
    command.append(prompt)
    return shlex.join(command)


def _path_is_within(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def _q(value: Any) -> str:
    """Shell-quote a path embedded in a generated command."""
    return shlex.quote(str(value))


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


@contextmanager
def _project_lock(project_dir: Path) -> Iterator[None]:
    """Serialize lifecycle read/modify/write transactions across processes."""
    lock_path = project_dir.resolve() / ".checkpoint.lock"
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+", encoding="utf-8") as handle:
        if fcntl is not None:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            return
        # msvcrt locks a byte range; LK_LOCK retries for ~10s, so loop until held.
        handle.seek(0)
        while True:
            try:
                msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
                break
            except OSError:
                continue
        try:
            yield
        finally:
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)


def _atomic_dump_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, sort_keys=False, ensure_ascii=False)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except Exception:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


def canonical_remote(value: str, parent_remote: str = "") -> str:
    """Normalize SSH/scp/HTTPS Git remotes without network access."""
    value = value.strip()
    if not value:
        return ""
    if value.startswith(("../", "./")):
        if not parent_remote:
            raise ValueError("relative remote requires parent_remote")
        parent = canonical_remote(parent_remote)
        host, path = parent.split("/", 1)
        base = Path("/" + path)
        resolved = (base / value).resolve().as_posix().lstrip("/")
        value = f"{host}/{resolved}"
    elif re.match(r"^[^/@:]+@[^/:]+:.+", value):
        _, remainder = value.split("@", 1)
        host, path = remainder.split(":", 1)
        value = f"{host}/{path}"
    elif "://" in value:
        parsed = urlparse(value)
        host = (parsed.hostname or "").lower()
        port = parsed.port
        if port and not (
            (parsed.scheme == "ssh" and port == 22)
            or (parsed.scheme == "https" and port == 443)
            or (parsed.scheme == "http" and port == 80)
        ):
            host = f"{host}:{port}"
        value = f"{host}/{parsed.path.lstrip('/')}"
    value = re.sub(r"/+", "/", value)
    if value.endswith(".git"):
        value = value[:-4]
    host, separator, path = value.partition("/")
    return f"{host.lower()}/{path.rstrip('/')}" if separator else value.lower()


def _load(path: Path) -> dict[str, Any]:
    payload = load_json(path)
    if not isinstance(payload, dict):
        raise ValueError(f"{path} must contain a JSON object")
    return payload


def _checkpoint_path(project_dir: Path) -> Path:
    return project_dir.resolve() / "checkpoint.json"


def _load_checkpoint_file(project_dir: Path) -> tuple[Path, dict[str, Any]]:
    path = _checkpoint_path(project_dir)
    return path, _load(path)


def _next_numbered_id(records: list[dict[str, Any]], prefix: str) -> str:
    highest = 0
    pattern = re.compile(rf"^{re.escape(prefix)}-([0-9]+)$")
    for record in records:
        match = pattern.match(str(record.get("id", "")))
        if match:
            highest = max(highest, int(match.group(1)))
    return f"{prefix}-{highest + 1:03d}"


def _limits() -> dict[str, int]:
    return {
        "units_per_checkpoint": MAX_UNITS_PER_CHECKPOINT,
        "units_per_session": MAX_UNITS_PER_SESSION,
        "dispatches_per_checkpoint": MAX_DISPATCHES_PER_CHECKPOINT,
        "dispatches_per_session": MAX_DISPATCHES_PER_SESSION,
        "concurrent_dispatches": MAX_CONCURRENT,
    }


def validate_scope_payload(payload: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if payload.get("schema_version") != SCOPE_SCHEMA_VERSION:
        errors.append(f"schema_version must be {SCOPE_SCHEMA_VERSION}")
    intake_id = payload.get("intake_id")
    if not isinstance(intake_id, str) or not INTAKE_ID_RE.match(intake_id):
        errors.append("intake_id must match sri-<stable-id>")
    classification = payload.get("classification")
    if classification not in CLASSIFICATIONS:
        errors.append(f"classification must be one of {sorted(CLASSIFICATIONS)}")
    inputs = payload.get("inputs")
    evidence = payload.get("evidence")
    groups = payload.get("project_groups")
    challenge = payload.get("challenge")
    if not isinstance(inputs, list) or not inputs:
        errors.append("inputs must be a non-empty array")
        inputs = []
    if not isinstance(evidence, list):
        errors.append("evidence must be an array")
        evidence = []
    if not isinstance(groups, list):
        errors.append("project_groups must be an array")
        groups = []
    if not isinstance(challenge, dict):
        errors.append("challenge must be an object")
        challenge = {}
    challenge_status = challenge.get("status")
    if challenge_status not in CHALLENGE_STATES:
        errors.append(f"challenge.status must be one of {sorted(CHALLENGE_STATES)}")
    if challenge_status != "PASSED":
        errors.append("scope is not executable until challenge.status is PASSED")
    else:
        method = challenge.get("method")
        if method not in {"INDEPENDENT_AGENT", "COUNTER_HYPOTHESIS"}:
            errors.append(
                "a passed challenge requires method INDEPENDENT_AGENT or COUNTER_HYPOTHESIS"
            )
        if not isinstance(challenge.get("resolution"), str) or not challenge["resolution"].strip():
            errors.append("a passed challenge requires a non-empty resolution")
        for key in ("counter_hypotheses", "counterevidence"):
            if not isinstance(challenge.get(key), list):
                errors.append(f"challenge.{key} must be an array")
        if method == "COUNTER_HYPOTHESIS" and not challenge.get("counter_hypotheses"):
            errors.append(
                "COUNTER_HYPOTHESIS challenge requires at least one counter-hypothesis"
            )
    if classification == "AMBIGUOUS":
        errors.append("AMBIGUOUS scope cannot be executed")
    if classification == "SAME_SYSTEM_COMPONENTS" and len(groups) != 1:
        errors.append("SAME_SYSTEM_COMPONENTS requires exactly one project group")
    if classification in {"RELATED_SEPARATE_PROJECTS", "INDEPENDENT_PROJECTS"} and len(groups) < 2:
        errors.append(f"{classification} requires at least two project groups")
    input_ids = [item.get("id") for item in inputs if isinstance(item, dict)]
    if len(input_ids) != len(set(input_ids)) or any(not value for value in input_ids):
        errors.append("input IDs must be non-empty and unique")
    evidence_ids = {
        item.get("id") for item in evidence if isinstance(item, dict) and item.get("id")
    }
    assigned: list[str] = []
    project_ids: list[str] = []
    canonical_repositories: dict[str, str] = {}
    for index, group in enumerate(groups):
        label = f"project_groups[{index}]"
        if not isinstance(group, dict):
            errors.append(f"{label} must be an object")
            continue
        project_id = group.get("project_id")
        if not isinstance(project_id, str) or not PROJECT_ID_RE.match(project_id):
            errors.append(f"{label}.project_id must match srp-<stable-id>")
        else:
            project_ids.append(project_id)
        members = group.get("member_input_ids")
        if not isinstance(members, list) or not members:
            errors.append(f"{label}.member_input_ids must be non-empty")
        else:
            assigned.extend(str(item) for item in members)
        refs = group.get("evidence_ids")
        if not isinstance(refs, list) or not refs:
            errors.append(f"{label}.evidence_ids must be non-empty")
        elif any(ref not in evidence_ids for ref in refs):
            errors.append(f"{label}.evidence_ids contains an unknown evidence ID")
        repositories = group.get("repositories")
        if not isinstance(repositories, list) or not repositories:
            errors.append(f"{label}.repositories must be non-empty")
            continue
        local_roots: set[str] = set()
        for repo_index, repository in enumerate(repositories):
            row = f"{label}.repositories[{repo_index}]"
            if not isinstance(repository, dict):
                errors.append(f"{row} must be an object")
                continue
            root = repository.get("root")
            remote = repository.get("remote")
            revision = repository.get("revision")
            if not isinstance(root, str) or not Path(root).is_absolute():
                errors.append(f"{row}.root must be an absolute path")
            elif root in local_roots:
                errors.append(f"{row}.root duplicates another checkout occurrence")
            else:
                local_roots.add(root)
            if not isinstance(remote, str) or not remote.strip():
                errors.append(f"{row}.remote must be non-empty")
            else:
                try:
                    canonical = canonical_remote(remote)
                except ValueError as exc:
                    errors.append(f"{row}.remote: {exc}")
                else:
                    owner = canonical_repositories.get(canonical)
                    if owner and owner != project_id:
                        errors.append(
                            f"canonical repository {canonical!r} appears in multiple project groups"
                        )
                    canonical_repositories[canonical] = str(project_id)
            if not isinstance(revision, str) or not FULL_REVISION_RE.match(revision):
                errors.append(f"{row}.revision must be a full immutable Git object ID")
    if len(project_ids) != len(set(project_ids)):
        errors.append("project IDs must be unique")
    if sorted(assigned) != sorted(input_ids):
        errors.append("every normalized input must be assigned exactly once")
    omitted = payload.get("omitted_in_scope_components")
    if omitted not in ([], None):
        errors.append("omitted_in_scope_components must be empty before execution")
    return errors


def _validate_binding(checkpoint: dict[str, Any], project_dir: Path, errors: list[str]) -> Path:
    project_id = checkpoint.get("project_id")
    intake_id = checkpoint.get("intake_id")
    if not isinstance(project_id, str) or not PROJECT_ID_RE.match(project_id):
        errors.append("checkpoint.project_id must match srp-<stable-id>")
    if not isinstance(intake_id, str) or not INTAKE_ID_RE.match(intake_id):
        errors.append("checkpoint.intake_id must match sri-<stable-id>")
    try:
        host = _checkpoint_host(checkpoint, project_dir)
    except ValueError as exc:
        errors.append(f"checkpoint runtime host is invalid: {exc}")
        host = "claude"
    bootstrap_name = _bootstrap_name(host)
    harness = project_dir / bootstrap_name
    if not harness.exists():
        errors.append(f"external {bootstrap_name} harness is missing")
    else:
        text = harness.read_text(encoding="utf-8")
        if f"project_id: {project_id}" not in text:
            errors.append(f"{bootstrap_name} project_id does not match checkpoint")
        forbidden = "/clear" if host == "claude" else "/new"
        if forbidden not in text or "Do not use" not in text:
            errors.append(
                f"{bootstrap_name} must prohibit {forbidden} as a continuation shortcut"
            )
    knowledge_dir = Path(str(checkpoint.get("knowledge_dir", "")))
    if not knowledge_dir.is_absolute():
        errors.append("checkpoint.knowledge_dir must be absolute")
    elif knowledge_dir.exists():
        manifest_path = knowledge_dir / "review-manifest.json"
        if manifest_path.exists():
            manifest = _load(manifest_path)
            if manifest.get("orchestration_profile") != ORCHESTRATION_PROFILE:
                errors.append("review manifest lacks review-session-v1 binding")
            if manifest.get("project_id") != project_id:
                errors.append("review manifest project_id does not match checkpoint")
            if manifest.get("intake_id") != intake_id:
                errors.append("review manifest intake_id does not match checkpoint")
            expected_checkpoint = str((project_dir / "checkpoint.json").resolve())
            manifest_checkpoint = manifest.get("checkpoint")
            if isinstance(manifest_checkpoint, str) and not _same_existing_path(
                manifest_checkpoint, expected_checkpoint
            ):
                errors.append("review manifest checkpoint path does not match project checkpoint")
    revisions = checkpoint.get("revision_snapshot")
    if not isinstance(revisions, list) or not revisions:
        errors.append("checkpoint.revision_snapshot must be non-empty")
    else:
        for index, item in enumerate(revisions):
            if not isinstance(item, dict):
                errors.append(f"revision_snapshot[{index}] must be an object")
                continue
            root = item.get("root")
            revision = item.get("revision")
            if not isinstance(root, str) or not Path(root).is_absolute():
                errors.append(f"revision_snapshot[{index}].root must be absolute")
            if not isinstance(revision, str) or not FULL_REVISION_RE.match(revision):
                errors.append(f"revision_snapshot[{index}].revision must be immutable")
    return knowledge_dir


def _validate_legacy_checkpoint_payload(
    checkpoint: dict[str, Any], *, project_dir: Path, require_compact: bool
) -> list[str]:
    errors: list[str] = []
    _validate_binding(checkpoint, project_dir, errors)
    dispatch = checkpoint.get("dispatch")
    if not isinstance(dispatch, dict):
        errors.append("checkpoint.dispatch must be an object")
        dispatch = {}
    active = dispatch.get("active")
    if not isinstance(active, list):
        errors.append("dispatch.active must be an array")
        active = []
    if len(active) > MAX_CONCURRENT:
        errors.append(f"no more than {MAX_CONCURRENT} subagents may be active")
    used_since = dispatch.get("used_since_checkpoint")
    used_session = dispatch.get("used_this_session")
    if not isinstance(used_since, int) or used_since < 0:
        errors.append("used_since_checkpoint must be a non-negative integer")
    elif used_since > MAX_DISPATCHES_PER_CHECKPOINT:
        errors.append(
            f"no more than {MAX_DISPATCHES_PER_CHECKPOINT} dispatches per checkpoint"
        )
    if not isinstance(used_session, int) or used_session < 0:
        errors.append("used_this_session must be a non-negative integer")
    elif used_session > MAX_DISPATCHES_PER_SESSION:
        errors.append(f"no more than {MAX_DISPATCHES_PER_SESSION} dispatches per session")
    if dispatch.get("nested_delegation") is True:
        errors.append("nested delegation is forbidden")
    units = checkpoint.get("units")
    if not isinstance(units, list):
        errors.append("checkpoint.units must be an array")
        units = []
    unit_ids: set[str] = set()
    active_units = 0
    for index, unit in enumerate(units):
        if not isinstance(unit, dict):
            errors.append(f"units[{index}] must be an object")
            continue
        unit_id = unit.get("id")
        if not isinstance(unit_id, str) or not unit_id:
            errors.append(f"units[{index}].id must be non-empty")
        elif unit_id in unit_ids:
            errors.append(f"duplicate review unit ID: {unit_id}")
        else:
            unit_ids.add(unit_id)
        state = unit.get("status")
        if state not in UNIT_STATES:
            errors.append(f"units[{index}].status must be one of {sorted(UNIT_STATES)}")
        if state == "ACTIVE":
            active_units += 1
    if active_units > 1:
        errors.append("at most one review unit may be ACTIVE")
    _validate_dedup(checkpoint, errors)
    pending_merges = checkpoint.get("pending_merges")
    if not isinstance(pending_merges, list):
        errors.append("checkpoint.pending_merges must be an array")
        pending_merges = []
    next_action = checkpoint.get("next_action")
    if not isinstance(next_action, dict) or not next_action.get("unit_id"):
        errors.append("checkpoint.next_action must name exactly one unit_id")
    elif next_action.get("unit_id") not in unit_ids and units:
        errors.append("checkpoint.next_action references an unknown unit")
    knowledge_dir = Path(str(checkpoint.get("knowledge_dir", "")))
    if require_compact:
        if active or active_units:
            errors.append("checkpoint is not compact-ready with active work")
        if pending_merges:
            errors.append("checkpoint is not compact-ready with pending merges")
        if checkpoint.get("safe_to_compact") is not True:
            errors.append("safe_to_compact must be true")
        if isinstance(used_since, int) and used_since != 0:
            errors.append("used_since_checkpoint must be reset before compaction")
        if isinstance(next_action, dict) and not next_action.get("evidence_refs"):
            errors.append("compact-ready next_action requires bounded evidence_refs")
        artifact_hashes = checkpoint.get("artifact_hashes")
        if not isinstance(artifact_hashes, dict) or not artifact_hashes:
            errors.append("compact-ready checkpoint requires artifact_hashes")
        if not isinstance(checkpoint.get("last_safe_checkpoint"), str) or not checkpoint.get("last_safe_checkpoint", "").strip():
            errors.append("compact-ready checkpoint requires last_safe_checkpoint")
        if not knowledge_dir.exists():
            errors.append("compact-ready checkpoint requires an existing Knowledge directory")
        else:
            result = validate_bundle(knowledge_dir, require_complete=False)
            errors.extend(f"Knowledge: {message}" for message in result.errors)
    return errors


def _validate_dedup(checkpoint: dict[str, Any], errors: list[str]) -> None:
    ledger = checkpoint.get("dedup_ledger")
    if not isinstance(ledger, list):
        errors.append("checkpoint.dedup_ledger must be an array")
        return
    fingerprints: dict[str, str] = {}
    for index, item in enumerate(ledger):
        if not isinstance(item, dict):
            errors.append(f"dedup_ledger[{index}] must be an object")
            continue
        fingerprint = item.get("fingerprint")
        canonical_id = item.get("canonical_id")
        if not isinstance(fingerprint, str) or not fingerprint:
            errors.append(f"dedup_ledger[{index}].fingerprint must be non-empty")
            continue
        owner = fingerprints.get(fingerprint)
        if owner and owner != canonical_id:
            errors.append(
                f"duplicate fingerprint {fingerprint!r} has conflicting canonical IDs"
            )
        fingerprints[fingerprint] = str(canonical_id)


def _canonical_ref(path_value: str, knowledge_dir: Path) -> bool:
    try:
        path = Path(path_value).resolve()
    except (OSError, RuntimeError):
        return False
    return path.parent == knowledge_dir.resolve() and path.name in CANONICAL_ARTIFACTS


def _validate_v2_checkpoint_payload(
    checkpoint: dict[str, Any], *, project_dir: Path, require_compact: bool
) -> list[str]:
    errors: list[str] = []
    if checkpoint.get("orchestration_profile") != ORCHESTRATION_PROFILE:
        errors.append(f"orchestration_profile must be {ORCHESTRATION_PROFILE}")
    lifecycle_profile = checkpoint.get("lifecycle_profile")
    if lifecycle_profile not in {LIFECYCLE_PROFILE, LEGACY_LIFECYCLE_PROFILE}:
        errors.append(
            "lifecycle_profile must be "
            f"{LIFECYCLE_PROFILE} or {LEGACY_LIFECYCLE_PROFILE}"
        )
    if not isinstance(checkpoint.get("state_revision"), int) or checkpoint.get("state_revision", -1) < 0:
        errors.append("checkpoint.state_revision must be a non-negative integer")
    if not isinstance(checkpoint.get("runtime_session_id"), str):
        errors.append("checkpoint.runtime_session_id must be a string")
    runtime_host = checkpoint.get("runtime_host")
    if runtime_host is not None and runtime_host not in HOSTS:
        errors.append("checkpoint.runtime_host must be 'claude' or 'codex'")
    knowledge_dir = _validate_binding(checkpoint, project_dir, errors)
    phase = checkpoint.get("phase")
    if phase not in PHASES:
        errors.append(f"checkpoint.phase must be one of {list(PHASES)}")
    session = checkpoint.get("session")
    if not isinstance(session, dict):
        errors.append("checkpoint.session must be an object")
        session = {}
    session_state = session.get("state")
    if session_state not in SESSION_STATES:
        errors.append(f"session.state must be one of {sorted(SESSION_STATES)}")
    run_id = session.get("run_id")
    if session_state != "NEW" and (not isinstance(run_id, str) or not RUN_ID_RE.match(run_id)):
        errors.append("an initialized session.run_id must match SR-<stable-id>")
    if session_state == "NEW" and run_id not in ("", None):
        errors.append("a NEW session must not already have a run_id")
    generation = session.get("checkpoint_generation")
    if not isinstance(generation, int) or generation < 1:
        errors.append("session.checkpoint_generation must be a positive integer")
        generation = 1
    budgets = checkpoint.get("budgets")
    if not isinstance(budgets, dict):
        errors.append("checkpoint.budgets must be an object")
        budgets = {}
    declared_limits = budgets.get("limits")
    supported_limits = [_limits()]
    if lifecycle_profile == LEGACY_LIFECYCLE_PROFILE:
        four_unit_limits = dict(_limits())
        four_unit_limits["units_per_session"] = 4
        supported_limits.append(four_unit_limits)
    if declared_limits not in supported_limits:
        errors.append("checkpoint budget limits do not match the lifecycle profile")
    offsets = budgets.get("legacy_offsets")
    if offsets is not None:
        if not isinstance(offsets, dict):
            errors.append("budgets.legacy_offsets must be null or an object")
        else:
            for key in (
                "units_this_session",
                "units_this_checkpoint",
                "dispatches_this_session",
                "dispatches_this_checkpoint",
            ):
                if not isinstance(offsets.get(key), int) or offsets.get(key, -1) < 0:
                    errors.append(f"budgets.legacy_offsets.{key} must be non-negative")
    units = checkpoint.get("units")
    if not isinstance(units, list):
        errors.append("checkpoint.units must be an array")
        units = []
    unit_ids: set[str] = set()
    active_units = 0
    pending_units = 0
    for index, unit in enumerate(units):
        label = f"units[{index}]"
        if not isinstance(unit, dict):
            errors.append(f"{label} must be an object")
            continue
        unit_id = unit.get("id")
        if not isinstance(unit_id, str) or not unit_id:
            errors.append(f"{label}.id must be non-empty")
        elif unit_id in unit_ids:
            errors.append(f"duplicate review unit ID: {unit_id}")
        else:
            unit_ids.add(unit_id)
        state = unit.get("status")
        if state not in UNIT_STATES:
            errors.append(f"{label}.status must be one of {sorted(UNIT_STATES)}")
        active_units += int(state == "ACTIVE")
        pending_units += int(state == "PENDING")
        if unit.get("phase") not in PHASES[:-1]:
            errors.append(f"{label}.phase must be a non-COMPLETE lifecycle phase")
        unit_generation = unit.get("checkpoint_generation")
        if not isinstance(unit_generation, int) or unit_generation < 1:
            errors.append(f"{label}.checkpoint_generation must be positive")
        if unit.get("legacy_scope") is not True:
            if unit.get("focus_kind") not in FOCUS_KINDS:
                errors.append(f"{label}.focus_kind must be one of {sorted(FOCUS_KINDS)}")
            if not isinstance(unit.get("focus_id"), str) or not unit.get("focus_id", "").strip():
                errors.append(f"{label}.focus_id must be non-empty")
            paths = unit.get("path_scope")
            if not isinstance(paths, list) or not paths:
                errors.append(f"{label}.path_scope must be non-empty")
            elif len(paths) > MAX_PATHS_PER_UNIT:
                errors.append(f"{label}.path_scope exceeds {MAX_PATHS_PER_UNIT} paths")
            elif unit.get("phase") not in {"INTAKE", "CONTEXT"} and paths == ["."]:
                errors.append(f"{label} may not use broad '.' scope outside intake/context")
            if not isinstance(unit.get("risk_family"), str) or not unit.get("risk_family", "").strip():
                errors.append(f"{label}.risk_family must be non-empty")
            if not isinstance(unit.get("acceptance"), str) or not unit.get("acceptance", "").strip():
                errors.append(f"{label}.acceptance must be non-empty")
        if state in UNIT_TERMINAL_STATES and unit.get("legacy_scope") is not True:
            refs = unit.get("result_refs")
            if not isinstance(refs, list) or not refs:
                errors.append(f"{label} terminal state requires canonical result_refs")
            elif any(
                not _canonical_ref(str(ref), knowledge_dir)
                or not Path(str(ref)).is_file()
                for ref in refs
            ):
                errors.append(f"{label}.result_refs must reference existing canonical Knowledge artifacts")
    if active_units > 1:
        errors.append("at most one review unit may be ACTIVE")
    if pending_units > 1:
        errors.append("at most one future review unit may be PENDING")
    dispatches = checkpoint.get("dispatches")
    if not isinstance(dispatches, list):
        errors.append("checkpoint.dispatches must be an array")
        dispatches = []
    dispatch_ids: set[str] = set()
    active_dispatches = 0
    for index, dispatch in enumerate(dispatches):
        label = f"dispatches[{index}]"
        if not isinstance(dispatch, dict):
            errors.append(f"{label} must be an object")
            continue
        dispatch_id = dispatch.get("id")
        if not isinstance(dispatch_id, str) or not dispatch_id:
            errors.append(f"{label}.id must be non-empty")
        elif dispatch_id in dispatch_ids:
            errors.append(f"duplicate dispatch ID: {dispatch_id}")
        else:
            dispatch_ids.add(dispatch_id)
        state = dispatch.get("status")
        if state not in DISPATCH_STATES:
            errors.append(f"{label}.status must be one of {sorted(DISPATCH_STATES)}")
        active_dispatches += int(state == "ACTIVE")
        if dispatch.get("unit_id") not in unit_ids:
            errors.append(f"{label}.unit_id references an unknown unit")
        if state == "COMPLETED":
            output_ref = dispatch.get("output_ref")
            if (
                not isinstance(output_ref, str)
                or not Path(output_ref).is_absolute()
                or not Path(output_ref).is_file()
            ):
                errors.append(f"{label}.output_ref must be an existing absolute persisted file")
            if not isinstance(dispatch.get("output_sha256"), str) or not FULL_REVISION_RE.match(dispatch.get("output_sha256", "")):
                errors.append(f"{label}.output_sha256 must be a SHA-256 digest")
            merged_refs = dispatch.get("merged_refs")
            if _canonical_ref(str(output_ref), knowledge_dir):
                errors.append(f"{label}.output_ref must be an immutable non-canonical file")
            if (
                not isinstance(merged_refs, list)
                or not merged_refs
                or any(
                    not _canonical_ref(str(ref), knowledge_dir)
                    or not Path(str(ref)).is_file()
                    for ref in merged_refs
                )
            ):
                errors.append(f"{label} completed output must be merged into existing canonical artifacts")
        if state in {"FAILED", "INTERRUPTED"} and (
            not isinstance(dispatch.get("reason"), str) or not dispatch.get("reason", "").strip()
        ):
            errors.append(f"{label}.{state.lower()} requires a reason")
    if active_dispatches > MAX_CONCURRENT:
        errors.append(f"no more than {MAX_CONCURRENT} subagents may be active")
    pending_merges = checkpoint.get("pending_merges")
    if not isinstance(pending_merges, list):
        errors.append("checkpoint.pending_merges must be an array")
        pending_merges = []
    _validate_dedup(checkpoint, errors)
    next_action = checkpoint.get("next_action")
    if next_action is not None:
        if not isinstance(next_action, dict) or not next_action.get("unit_id"):
            errors.append("checkpoint.next_action must be null or name one unit_id")
        elif next_action.get("unit_id") not in unit_ids:
            errors.append("checkpoint.next_action references an unknown unit")
        else:
            selected = next(
                unit for unit in units if isinstance(unit, dict) and unit.get("id") == next_action.get("unit_id")
            )
            if selected.get("status") not in {"PENDING", "ACTIVE"}:
                errors.append("checkpoint.next_action may not reference a terminal unit")
            refs = next_action.get("evidence_refs")
            if not isinstance(refs, list) or not refs:
                errors.append("checkpoint.next_action requires bounded evidence_refs")
    seal = checkpoint.get("checkpoint_seal")
    if session_state in {"SEALED", "COMPLETE"} and not isinstance(seal, dict):
        errors.append(f"a {session_state} session requires checkpoint_seal")
    elif isinstance(seal, dict):
        seal_id = seal.get("id")
        if not isinstance(seal_id, str) or not SEAL_ID_RE.match(seal_id):
            errors.append("checkpoint_seal.id must match CP-<number>")
        if seal.get("generation") != generation:
            errors.append("checkpoint_seal.generation must match the current checkpoint generation")
        next_generation = seal.get("next_generation")
        if session_state == "SEALED" and next_generation != generation + 1:
            errors.append("SEALED checkpoint requires checkpoint_seal.next_generation = generation + 1")
        if session_state == "COMPLETE" and next_generation is not None:
            errors.append("COMPLETE checkpoint requires checkpoint_seal.next_generation null")
        if seal.get("budget_action") not in {"CONTINUE", "RESUME_REQUIRED", "CHECKPOINT_REQUIRED", "NEW_SESSION_REQUIRED", "COMPLETE"}:
            errors.append("checkpoint_seal.budget_action is invalid")
        if not isinstance(seal.get("usage"), dict):
            errors.append("checkpoint_seal.usage must be an object")
        if not isinstance(seal.get("sealed_at"), str) or not seal.get("sealed_at", "").strip():
            errors.append("checkpoint_seal.sealed_at must be non-empty")
        if not isinstance(seal.get("measurement_label"), str) or not seal.get("measurement_label", "").strip():
            errors.append("checkpoint_seal.measurement_label must be non-empty")
    if session_state == "COMPLETE":
        if phase != "COMPLETE":
            errors.append("a COMPLETE session requires phase COMPLETE")
        if next_action is not None:
            errors.append("a COMPLETE session requires next_action null")
    if require_compact:
        if session_state not in {"SEALED", "COMPLETE"}:
            errors.append("compact-ready checkpoint must be SEALED or COMPLETE")
        if active_units or active_dispatches:
            errors.append("checkpoint is not compact-ready with active work")
        if pending_merges:
            errors.append("checkpoint is not compact-ready with pending merges")
        if session_state == "SEALED":
            selected = [
                unit
                for unit in units
                if isinstance(unit, dict)
                and isinstance(next_action, dict)
                and unit.get("id") == next_action.get("unit_id")
            ]
            if len(selected) != 1 or selected[0].get("status") != "PENDING":
                errors.append("sealed checkpoint requires exactly one pending next unit")
        if not knowledge_dir.exists():
            errors.append("compact-ready checkpoint requires an existing Knowledge directory")
        else:
            result = validate_bundle(
                knowledge_dir,
                require_complete=session_state == "COMPLETE",
            )
            errors.extend(f"Knowledge: {message}" for message in result.errors)
    return errors


def validate_checkpoint_payload(
    checkpoint: dict[str, Any], *, project_dir: Path, require_compact: bool
) -> list[str]:
    version = checkpoint.get("schema_version")
    if version == LEGACY_CHECKPOINT_SCHEMA_VERSION:
        return _validate_legacy_checkpoint_payload(
            checkpoint, project_dir=project_dir, require_compact=require_compact
        )
    if version == CHECKPOINT_SCHEMA_VERSION:
        return _validate_v2_checkpoint_payload(
            checkpoint, project_dir=project_dir, require_compact=require_compact
        )
    return [
        f"checkpoint.schema_version must be {LEGACY_CHECKPOINT_SCHEMA_VERSION} or {CHECKPOINT_SCHEMA_VERSION}"
    ]


def _compute_artifact_hashes(knowledge_dir: Path) -> dict[str, str]:
    hashes: dict[str, str] = {}
    for filename in REQUIRED_FILES + OPTIONAL_FILES:
        path = knowledge_dir / filename
        if path.exists():
            hashes[filename] = _sha256(path)
    return hashes


def _verify_artifact_hashes(checkpoint: dict[str, Any]) -> list[str]:
    seal = checkpoint.get("checkpoint_seal")
    if not isinstance(seal, dict):
        return ["checkpoint seal is missing"]
    recorded = seal.get("artifact_hashes")
    if not isinstance(recorded, dict) or not recorded:
        return ["checkpoint seal lacks artifact hashes"]
    knowledge_dir = Path(str(checkpoint.get("knowledge_dir", "")))
    current = _compute_artifact_hashes(knowledge_dir) if knowledge_dir.exists() else {}
    errors: list[str] = []
    if set(recorded) != set(current):
        errors.append("canonical artifact set changed after checkpoint sealing")
    for filename in sorted(set(recorded) & set(current)):
        if recorded[filename] != current[filename]:
            errors.append(f"canonical artifact changed after sealing: {filename}")
    return errors


def _verify_dispatch_outputs(checkpoint: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    for dispatch in checkpoint.get("dispatches", []):
        if not isinstance(dispatch, dict) or dispatch.get("status") != "COMPLETED":
            continue
        path = Path(str(dispatch.get("output_ref", "")))
        if not path.is_file():
            errors.append(f"completed dispatch output is missing: {path}")
        elif _sha256(path) != dispatch.get("output_sha256"):
            errors.append(f"completed dispatch output changed: {path}")
    return errors


def _validate_classification_binding(checkpoint: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    path = Path(str(checkpoint.get("classification_path", "")))
    if not path.is_file():
        return [f"scope classification is missing: {path}"]
    try:
        classification = _load(path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return [f"cannot read scope classification {path}: {exc}"]
    errors.extend(f"scope classification: {error}" for error in validate_scope_payload(classification))
    if classification.get("intake_id") != checkpoint.get("intake_id"):
        errors.append("scope classification intake_id does not match checkpoint")
    groups = [
        group
        for group in classification.get("project_groups", [])
        if isinstance(group, dict) and group.get("project_id") == checkpoint.get("project_id")
    ]
    if len(groups) != 1:
        errors.append("scope classification does not contain exactly one matching project group")
        return errors
    expected = {
        (
            str(Path(str(item.get("root", ""))).resolve()),
            canonical_remote(str(item.get("remote", ""))),
            str(item.get("revision", "")),
        )
        for item in checkpoint.get("revision_snapshot", [])
        if isinstance(item, dict)
    }
    actual = {
        (
            str(Path(str(item.get("root", ""))).resolve()),
            canonical_remote(str(item.get("remote", ""))),
            str(item.get("revision", "")),
        )
        for item in groups[0].get("repositories", [])
        if isinstance(item, dict)
    }
    if actual != expected:
        errors.append("scope classification repository binding differs from checkpoint")
    return errors


def _verify_revision_snapshot(checkpoint: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    for item in checkpoint.get("revision_snapshot", []):
        if not isinstance(item, dict):
            continue
        root = Path(str(item.get("root", "")))
        expected = str(item.get("revision", ""))
        try:
            completed = subprocess.run(
                ["git", "-C", str(root), "rev-parse", "HEAD"],
                check=True,
                capture_output=True,
                text=True,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            errors.append(f"cannot verify repository revision for {root}: {exc}")
            continue
        actual = completed.stdout.strip()
        if actual != expected:
            errors.append(
                f"repository revision drift for {root}: expected {expected}, found {actual}"
            )
        try:
            status = subprocess.run(
                ["git", "-C", str(root), "status", "--porcelain", "--untracked-files=no"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            submodules = subprocess.run(
                ["git", "-C", str(root), "submodule", "status", "--recursive"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.splitlines()
        except (OSError, subprocess.SubprocessError) as exc:
            errors.append(f"cannot verify repository cleanliness for {root}: {exc}")
            continue
        if status:
            errors.append(f"repository has modified or staged tracked files: {root}")
        if any(line[:1] in {"+", "-", "U"} for line in submodules):
            errors.append(f"repository has submodule revision drift: {root}")
        expected_remote = str(item.get("canonical_remote", ""))
        if expected_remote:
            try:
                origin = subprocess.run(
                    ["git", "-C", str(root), "remote", "get-url", "origin"],
                    check=True,
                    capture_output=True,
                    text=True,
                ).stdout.strip()
                if canonical_remote(origin) != expected_remote:
                    errors.append(f"repository origin drift for {root}")
            except (OSError, subprocess.SubprocessError) as exc:
                errors.append(f"cannot verify repository origin for {root}: {exc}")
    return errors


def validate_checkpoint_file(
    project_dir: Path, *, require_compact: bool = False, verify_revisions: bool = False
) -> list[str]:
    project_dir = project_dir.resolve()
    _, checkpoint = _load_checkpoint_file(project_dir)
    errors = validate_checkpoint_payload(
        checkpoint, project_dir=project_dir, require_compact=require_compact
    )
    if checkpoint.get("schema_version") == CHECKPOINT_SCHEMA_VERSION:
        session = checkpoint.get("session")
        session_state = session.get("state") if isinstance(session, dict) else None
        if session_state in {"SEALED", "COMPLETE"}:
            errors.extend(_verify_artifact_hashes(checkpoint))
            errors.extend(_verify_dispatch_outputs(checkpoint))
        if verify_revisions:
            errors.extend(_validate_classification_binding(checkpoint))
            errors.extend(_verify_revision_snapshot(checkpoint))
    return errors


def _legacy_offsets(checkpoint: dict[str, Any]) -> dict[str, int]:
    offsets = checkpoint.get("budgets", {}).get("legacy_offsets")
    run_id = checkpoint.get("session", {}).get("run_id")
    if not isinstance(offsets, dict) or offsets.get("session_run_id") != run_id:
        return {
            "units_this_session": 0,
            "units_this_checkpoint": 0,
            "dispatches_this_session": 0,
            "dispatches_this_checkpoint": 0,
        }
    return {
        key: int(offsets.get(key, 0))
        for key in (
            "units_this_session",
            "units_this_checkpoint",
            "dispatches_this_session",
            "dispatches_this_checkpoint",
        )
    }


def _derive_budget_usage(checkpoint: dict[str, Any]) -> dict[str, int]:
    session = checkpoint.get("session", {})
    run_id = session.get("run_id")
    generation = session.get("checkpoint_generation")
    offsets = _legacy_offsets(checkpoint)
    units = [
        unit
        for unit in checkpoint.get("units", [])
        if isinstance(unit, dict)
        and unit.get("session_run_id") == run_id
        and unit.get("status") in UNIT_TERMINAL_STATES
        and not unit.get("legacy_counted_in_offset")
    ]
    dispatches = [
        dispatch
        for dispatch in checkpoint.get("dispatches", [])
        if isinstance(dispatch, dict)
        and dispatch.get("session_run_id") == run_id
        and not dispatch.get("legacy_counted_in_offset")
    ]
    return {
        "units_this_session": offsets["units_this_session"] + len(units),
        "units_this_checkpoint": offsets["units_this_checkpoint"]
        + sum(unit.get("checkpoint_generation") == generation for unit in units),
        "dispatches_this_session": offsets["dispatches_this_session"]
        + len(dispatches),
        "dispatches_this_checkpoint": offsets["dispatches_this_checkpoint"]
        + sum(
            dispatch.get("checkpoint_generation") == generation
            for dispatch in dispatches
        ),
        "active_units": sum(
            isinstance(unit, dict) and unit.get("status") == "ACTIVE"
            for unit in checkpoint.get("units", [])
        ),
        "active_dispatches": sum(
            isinstance(dispatch, dict) and dispatch.get("status") == "ACTIVE"
            for dispatch in checkpoint.get("dispatches", [])
        ),
    }


def _budget_action_for_usage(
    usage: dict[str, int], limits: dict[str, int]
) -> str:
    if (
        usage["units_this_session"] >= limits["units_per_session"]
        or usage["dispatches_this_session"] >= limits["dispatches_per_session"]
    ):
        return "NEW_SESSION_REQUIRED"
    if (
        usage["units_this_checkpoint"] >= limits["units_per_checkpoint"]
        or usage["dispatches_this_checkpoint"] >= limits["dispatches_per_checkpoint"]
    ):
        return "CHECKPOINT_REQUIRED"
    return "CONTINUE"


def checkpoint_status(checkpoint: dict[str, Any]) -> tuple[str, dict[str, int]]:
    usage = _derive_budget_usage(checkpoint)
    state = checkpoint.get("session", {}).get("state")
    if state == "COMPLETE" or checkpoint.get("phase") == "COMPLETE":
        return "COMPLETE", usage
    if checkpoint.get("lifecycle_profile") == LIFECYCLE_PROFILE:
        if state == "SEALED":
            return "RESUME_REQUIRED", usage
        return "CONTINUE", usage
    if state == "SEALED":
        seal_action = checkpoint.get("checkpoint_seal", {}).get("budget_action")
        if seal_action in {"CHECKPOINT_REQUIRED", "NEW_SESSION_REQUIRED"}:
            return seal_action, usage
        return "CHECKPOINT_REQUIRED", usage
    limits = checkpoint.get("budgets", {}).get("limits")
    if not isinstance(limits, dict):
        limits = _limits()
    return _budget_action_for_usage(usage, limits), usage


def _require_v2(checkpoint: dict[str, Any]) -> None:
    if checkpoint.get("schema_version") != CHECKPOINT_SCHEMA_VERSION:
        raise ValueError("checkpoint lifecycle mutation requires schema v2; run migrate-checkpoint")


def _commit_checkpoint(
    project_dir: Path,
    checkpoint: dict[str, Any],
    *,
    expected_revision: int | None = None,
) -> None:
    path = _checkpoint_path(project_dir)
    if expected_revision is not None:
        current = _load(path)
        if current.get("state_revision") != expected_revision:
            raise ValueError("checkpoint changed concurrently; retry the lifecycle command")
        checkpoint["state_revision"] = expected_revision + 1
    checkpoint["updated_at"] = _now()
    errors = validate_checkpoint_payload(
        checkpoint, project_dir=project_dir.resolve(), require_compact=False
    )
    if errors:
        raise ValueError("checkpoint mutation is invalid: " + "; ".join(errors))
    _atomic_dump_json(path, checkpoint)


def _plan_unit_locked(
    project_dir: Path,
    *,
    phase: str,
    focus_kind: str,
    focus_id: str,
    risk_family: str,
    repository_roots: list[str],
    paths: list[str],
    acceptance: str,
    evidence_refs: list[str],
    summary: str,
) -> str:
    project_dir = project_dir.resolve()
    _, checkpoint = _load_checkpoint_file(project_dir)
    _require_v2(checkpoint)
    session = checkpoint["session"]
    if session.get("state") != "ACTIVE":
        raise ValueError("plan-unit requires an ACTIVE session")
    if phase != checkpoint.get("phase"):
        raise ValueError("planned unit phase must match the checkpoint phase")
    if phase == "COMPLETE":
        raise ValueError("cannot plan work in the COMPLETE phase")
    if any(unit.get("status") in {"PENDING", "ACTIVE"} for unit in checkpoint["units"]):
        raise ValueError("finish the active unit or use the existing pending unit first")
    if not paths or len(paths) > MAX_PATHS_PER_UNIT:
        raise ValueError(f"a unit requires 1-{MAX_PATHS_PER_UNIT} explicit paths")
    if phase not in {"INTAKE", "CONTEXT"} and paths == ["."]:
        raise ValueError("broad '.' scope is allowed only for intake/context units")
    action, _ = checkpoint_status(checkpoint)
    if action == "COMPLETE":
        raise ValueError("cannot plan work for a completed review")
    generation = session["checkpoint_generation"] + (
        checkpoint.get("lifecycle_profile") == LEGACY_LIFECYCLE_PROFILE
        and action != "CONTINUE"
    )
    unit_id = _next_numbered_id(checkpoint["units"], "U")
    checkpoint["units"].append(
        {
            "id": unit_id,
            "status": "PENDING",
            "phase": phase,
            "focus_kind": focus_kind,
            "focus_id": focus_id,
            "risk_family": risk_family,
            "repository_roots": repository_roots,
            "path_scope": paths,
            "acceptance": acceptance,
            "evidence_refs": evidence_refs,
            "result_refs": [],
            "checkpoint_generation": generation,
            "session_run_id": None,
            "started_at": None,
            "finished_at": None,
            "invalidation_reason": "",
        }
    )
    checkpoint["next_action"] = {
        "unit_id": unit_id,
        "summary": summary,
        "evidence_refs": evidence_refs,
    }
    _commit_checkpoint(project_dir, checkpoint, expected_revision=checkpoint["state_revision"])
    return unit_id


def plan_unit(project_dir: Path, **kwargs: Any) -> str:
    with _project_lock(project_dir):
        return _plan_unit_locked(project_dir, **kwargs)


def _start_unit_locked(project_dir: Path, unit_id: str) -> None:
    project_dir = project_dir.resolve()
    _, checkpoint = _load_checkpoint_file(project_dir)
    _require_v2(checkpoint)
    if checkpoint["session"].get("state") != "ACTIVE":
        raise ValueError("start-unit requires an ACTIVE resumed session")
    action, _ = checkpoint_status(checkpoint)
    if action != "CONTINUE":
        raise ValueError(f"cannot start unit: {action}")
    active = [unit for unit in checkpoint["units"] if unit.get("status") == "ACTIVE"]
    if active:
        raise ValueError(f"unit {active[0].get('id')} is already ACTIVE")
    matches = [unit for unit in checkpoint["units"] if unit.get("id") == unit_id]
    if len(matches) != 1 or matches[0].get("status") != "PENDING":
        raise ValueError(f"unit {unit_id} must exist in PENDING state")
    unit = matches[0]
    if unit.get("checkpoint_generation") != checkpoint["session"]["checkpoint_generation"]:
        raise ValueError("pending unit belongs to a future checkpoint generation")
    unit.update(
        {
            "status": "ACTIVE",
            "session_run_id": checkpoint["session"]["run_id"],
            "started_at": _now(),
        }
    )
    _commit_checkpoint(project_dir, checkpoint, expected_revision=checkpoint["state_revision"])


def start_unit(project_dir: Path, unit_id: str) -> None:
    with _project_lock(project_dir):
        _start_unit_locked(project_dir, unit_id)


def _finish_unit_locked(
    project_dir: Path,
    unit_id: str,
    *,
    status: str,
    result_refs: list[str],
    reason: str = "",
) -> None:
    project_dir = project_dir.resolve()
    _, checkpoint = _load_checkpoint_file(project_dir)
    _require_v2(checkpoint)
    if status not in UNIT_TERMINAL_STATES:
        raise ValueError(f"finish status must be one of {sorted(UNIT_TERMINAL_STATES)}")
    matches = [unit for unit in checkpoint["units"] if unit.get("id") == unit_id]
    if len(matches) != 1 or matches[0].get("status") != "ACTIVE":
        raise ValueError(f"unit {unit_id} must exist in ACTIVE state")
    if any(
        dispatch.get("unit_id") == unit_id and dispatch.get("status") == "ACTIVE"
        for dispatch in checkpoint["dispatches"]
    ):
        raise ValueError("finish all unit dispatches before finishing the unit")
    if not result_refs:
        raise ValueError("a terminal unit requires at least one canonical result reference")
    knowledge_dir = Path(checkpoint["knowledge_dir"])
    if any(not _canonical_ref(ref, knowledge_dir) or not Path(ref).is_file() for ref in result_refs):
        raise ValueError("result refs must be existing canonical Knowledge artifacts")
    if status in {"BLOCKED", "INVALIDATED"} and not reason.strip():
        raise ValueError(f"{status} unit requires a reason")
    unit = matches[0]
    unit.update(
        {
            "status": status,
            "result_refs": result_refs,
            "finished_at": _now(),
            "invalidation_reason": reason if status == "INVALIDATED" else "",
            "blocked_reason": reason if status == "BLOCKED" else "",
        }
    )
    checkpoint["next_action"] = None
    _commit_checkpoint(project_dir, checkpoint, expected_revision=checkpoint["state_revision"])


def finish_unit(
    project_dir: Path,
    unit_id: str,
    *,
    status: str,
    result_refs: list[str],
    reason: str = "",
) -> None:
    with _project_lock(project_dir):
        _finish_unit_locked(
            project_dir,
            unit_id,
            status=status,
            result_refs=result_refs,
            reason=reason,
        )


def _start_dispatch_locked(
    project_dir: Path, *, unit_id: str, purpose: str, output_ref: str
) -> str:
    project_dir = project_dir.resolve()
    _, checkpoint = _load_checkpoint_file(project_dir)
    _require_v2(checkpoint)
    if checkpoint["session"].get("state") != "ACTIVE":
        raise ValueError("dispatch-start requires an ACTIVE resumed session")
    action, usage = checkpoint_status(checkpoint)
    if action != "CONTINUE":
        raise ValueError(f"cannot start dispatch: {action}")
    if usage["active_dispatches"] >= MAX_CONCURRENT:
        raise ValueError(f"no more than {MAX_CONCURRENT} dispatches may be active")
    unit = next(
        (unit for unit in checkpoint["units"] if unit.get("id") == unit_id), None
    )
    if not unit or unit.get("status") != "ACTIVE":
        raise ValueError("dispatch unit must be ACTIVE")
    output_path = Path(output_ref)
    if not output_path.is_absolute():
        raise ValueError("dispatch output_ref must be absolute")
    dispatch_id = _next_numbered_id(checkpoint["dispatches"], "D")
    checkpoint["dispatches"].append(
        {
            "id": dispatch_id,
            "unit_id": unit_id,
            "purpose": purpose,
            "status": "ACTIVE",
            "session_run_id": checkpoint["session"]["run_id"],
            "checkpoint_generation": checkpoint["session"]["checkpoint_generation"],
            "started_at": _now(),
            "finished_at": None,
            "output_ref": str(output_path),
            "output_sha256": "",
            "merged_refs": [],
            "reason": "",
        }
    )
    _commit_checkpoint(project_dir, checkpoint, expected_revision=checkpoint["state_revision"])
    return dispatch_id


def start_dispatch(
    project_dir: Path, *, unit_id: str, purpose: str, output_ref: str
) -> str:
    with _project_lock(project_dir):
        return _start_dispatch_locked(
            project_dir,
            unit_id=unit_id,
            purpose=purpose,
            output_ref=output_ref,
        )


def _finish_dispatch_locked(
    project_dir: Path,
    dispatch_id: str,
    *,
    status: str,
    merged_refs: list[str],
    reason: str = "",
) -> None:
    project_dir = project_dir.resolve()
    _, checkpoint = _load_checkpoint_file(project_dir)
    _require_v2(checkpoint)
    if status not in DISPATCH_TERMINAL_STATES:
        raise ValueError(f"dispatch finish status must be one of {sorted(DISPATCH_TERMINAL_STATES)}")
    matches = [
        dispatch for dispatch in checkpoint["dispatches"] if dispatch.get("id") == dispatch_id
    ]
    if len(matches) != 1 or matches[0].get("status") != "ACTIVE":
        raise ValueError(f"dispatch {dispatch_id} must exist in ACTIVE state")
    dispatch = matches[0]
    if status == "COMPLETED":
        output = Path(dispatch["output_ref"])
        if not output.is_file():
            raise ValueError(f"dispatch output does not exist: {output}")
        knowledge_dir = Path(checkpoint["knowledge_dir"])
        if _canonical_ref(str(output), knowledge_dir):
            raise ValueError(
                "dispatch output must be an immutable isolated file, not a mutable canonical artifact"
            )
        if not merged_refs or any(
            not _canonical_ref(ref, knowledge_dir) or not Path(ref).is_file()
            for ref in merged_refs
        ):
            raise ValueError("completed dispatch output must be merged into canonical artifacts")
        dispatch["output_sha256"] = _sha256(output)
        dispatch["merged_refs"] = merged_refs
    elif not reason.strip():
        raise ValueError(f"{status} dispatch requires a reason")
    dispatch.update(
        {
            "status": status,
            "finished_at": _now(),
            "reason": reason,
        }
    )
    _commit_checkpoint(project_dir, checkpoint, expected_revision=checkpoint["state_revision"])


def finish_dispatch(
    project_dir: Path,
    dispatch_id: str,
    *,
    status: str,
    merged_refs: list[str],
    reason: str = "",
) -> None:
    with _project_lock(project_dir):
        _finish_dispatch_locked(
            project_dir,
            dispatch_id,
            status=status,
            merged_refs=merged_refs,
            reason=reason,
        )


def _advance_phase_locked(project_dir: Path, target: str, *, reason: str = "") -> None:
    project_dir = project_dir.resolve()
    _, checkpoint = _load_checkpoint_file(project_dir)
    _require_v2(checkpoint)
    if target not in PHASES[:-1]:
        raise ValueError("ordinary phase-boundary cannot enter COMPLETE")
    current = checkpoint.get("phase")
    if current not in PHASES:
        raise ValueError("current checkpoint phase is invalid")
    current_index = PHASES.index(current)
    target_index = PHASES.index(target)
    if target_index <= current_index:
        raise ValueError("phase transitions must move forward")
    if target_index > current_index + 1 and not reason.strip():
        raise ValueError("skipping lifecycle phases requires a reason")
    if any(unit.get("status") == "ACTIVE" for unit in checkpoint["units"]):
        raise ValueError("finish the active unit before changing phase")
    if any(dispatch.get("status") == "ACTIVE" for dispatch in checkpoint["dispatches"]):
        raise ValueError("finish active dispatches before changing phase")
    if any(unit.get("status") == "PENDING" for unit in checkpoint["units"]):
        raise ValueError("phase-boundary requires no previously planned pending unit")
    checkpoint["phase"] = target
    checkpoint.setdefault("phase_history", []).append(
        {"from": current, "to": target, "reason": reason, "changed_at": _now()}
    )
    _commit_checkpoint(project_dir, checkpoint, expected_revision=checkpoint["state_revision"])


def _seal_errors(checkpoint: dict[str, Any], project_dir: Path, *, complete: bool) -> list[str]:
    errors: list[str] = []
    usage = _derive_budget_usage(checkpoint)
    if usage["active_units"] or usage["active_dispatches"]:
        errors.append("cannot seal with active work")
    if checkpoint.get("pending_merges"):
        errors.append("cannot seal with pending merges")
    errors.extend(_verify_dispatch_outputs(checkpoint))
    knowledge_dir = Path(checkpoint["knowledge_dir"])
    result = validate_bundle(knowledge_dir, require_complete=complete)
    errors.extend(f"Knowledge: {message}" for message in result.errors)
    pending = [unit for unit in checkpoint["units"] if unit.get("status") == "PENDING"]
    if complete:
        if pending:
            errors.append("completion seal may not retain a pending unit")
        if any(
            isinstance(unit, dict)
            and unit.get("status") not in UNIT_TERMINAL_STATES
            for unit in checkpoint.get("units", [])
        ):
            errors.append("completion seal requires every review unit to be terminal")
    else:
        if len(pending) != 1:
            errors.append("non-complete seal requires exactly one pending next unit")
        elif not isinstance(checkpoint.get("next_action"), dict) or checkpoint["next_action"].get("unit_id") != pending[0].get("id"):
            errors.append("next_action must reference the sole pending unit")
    return errors


def advance_phase(project_dir: Path, target: str, *, reason: str = "") -> None:
    with _project_lock(project_dir):
        _advance_phase_locked(project_dir, target, reason=reason)


def _seal_checkpoint_locked(project_dir: Path, *, complete: bool = False) -> str:
    project_dir = project_dir.resolve()
    _, checkpoint = _load_checkpoint_file(project_dir)
    _require_v2(checkpoint)
    if checkpoint["session"].get("state") != "ACTIVE":
        raise ValueError("seal-checkpoint requires an ACTIVE session")
    errors = _seal_errors(checkpoint, project_dir, complete=complete)
    errors.extend(_validate_classification_binding(checkpoint))
    errors.extend(_verify_revision_snapshot(checkpoint))
    if errors:
        raise ValueError("checkpoint cannot be sealed: " + "; ".join(errors))
    generation = checkpoint["session"]["checkpoint_generation"]
    if not complete:
        pending = next(unit for unit in checkpoint["units"] if unit.get("status") == "PENDING")
        pending["checkpoint_generation"] = generation + 1
    seal_count = len(checkpoint.get("seal_history", [])) + 1
    seal_id = f"CP-{seal_count:04d}"
    action, usage = checkpoint_status(checkpoint)
    seal = {
        "id": seal_id,
        "sealed_at": _now(),
        "generation": generation,
        "next_generation": None if complete else generation + 1,
        "artifact_hashes": _compute_artifact_hashes(Path(checkpoint["knowledge_dir"])),
        "budget_action": (
            "COMPLETE"
            if complete
            else "CONTINUE"
            if checkpoint.get("lifecycle_profile") == LIFECYCLE_PROFILE
            else action
        ),
        "usage": usage,
        "measurement_label": f"secure-review:{checkpoint['project_id']}:{seal_id}",
    }
    proposed = json.loads(json.dumps(checkpoint))
    proposed["checkpoint_seal"] = seal
    if complete:
        proposed["phase"] = "COMPLETE"
        proposed["session"]["state"] = "COMPLETE"
        proposed["next_action"] = None
    else:
        proposed["session"]["state"] = "SEALED"
    proposed["updated_at"] = _now()
    validation = validate_checkpoint_payload(
        proposed, project_dir=project_dir, require_compact=True
    )
    validation.extend(_verify_dispatch_outputs(proposed))
    if validation:
        raise ValueError("sealed checkpoint failed compact validation: " + "; ".join(validation))
    _atomic_dump_json(_checkpoint_path(project_dir), proposed)
    return seal_id


def _reset_offsets_for_new_run(checkpoint: dict[str, Any]) -> None:
    checkpoint["budgets"]["legacy_offsets"] = None


def seal_checkpoint(project_dir: Path, *, complete: bool = False) -> str:
    with _project_lock(project_dir):
        return _seal_checkpoint_locked(project_dir, complete=complete)


def _resume_session_locked(
    project_dir: Path, *, mode: str, expected_seal: str = ""
) -> str:
    project_dir = project_dir.resolve()
    _, checkpoint = _load_checkpoint_file(project_dir)
    _require_v2(checkpoint)
    host = _checkpoint_host(checkpoint, project_dir)
    if mode == "current-intake":
        if checkpoint["session"].get("state") != "NEW":
            raise ValueError("current-intake resume requires a NEW project session")
        run_id = _new_run_id()
        checkpoint["runtime_host"] = host
        checkpoint["runtime_session_id"] = _runtime_session_id(host)
        checkpoint["session"].update(
            {
                "run_id": run_id,
                "started_at": _now(),
                "state": "ACTIVE",
                "origin": "CURRENT_INTAKE",
            }
        )
        if checkpoint.get("phase") == "INTAKE":
            checkpoint["phase"] = "CONTEXT"
            checkpoint["units"][0]["phase"] = "CONTEXT"
        binding_errors = _validate_classification_binding(checkpoint)
        binding_errors.extend(_verify_revision_snapshot(checkpoint))
        if binding_errors:
            raise ValueError("cannot bind current intake: " + "; ".join(binding_errors))
        classification = _load(Path(checkpoint["classification_path"]))
        challenge_dispatches = int(
            classification.get("challenge", {}).get("method") == "INDEPENDENT_AGENT"
        )
        checkpoint["budgets"]["legacy_offsets"] = {
            "session_run_id": run_id,
            "units_this_session": 0,
            "units_this_checkpoint": 0,
            "dispatches_this_session": challenge_dispatches,
            "dispatches_this_checkpoint": challenge_dispatches,
            "reason": "Mandatory independent intake challenge completed before project initialization.",
        }
        _commit_checkpoint(project_dir, checkpoint, expected_revision=checkpoint["state_revision"])
        return run_id
    if mode not in {"same-session", "new-session"}:
        raise ValueError("resume mode must be current-intake, same-session, or new-session")
    if checkpoint["session"].get("state") != "SEALED":
        raise ValueError("continuation requires a SEALED checkpoint")
    seal = checkpoint.get("checkpoint_seal")
    if not isinstance(seal, dict) or seal.get("id") != expected_seal:
        raise ValueError("expected seal does not match the current checkpoint seal")
    errors = validate_checkpoint_file(
        project_dir, require_compact=True, verify_revisions=True
    )
    if errors:
        raise ValueError("cannot resume invalid checkpoint: " + "; ".join(errors))
    action, _ = checkpoint_status(checkpoint)
    current_runtime = _runtime_session_id(host)
    recorded_runtime = checkpoint.get("runtime_session_id", "")
    if mode == "same-session":
        if current_runtime and recorded_runtime and current_runtime != recorded_runtime:
            raise ValueError(
                f"same-session resume must run in the recorded {_host_label(host)} session"
            )
        if (
            checkpoint.get("lifecycle_profile") == LEGACY_LIFECYCLE_PROFILE
            and action == "NEW_SESSION_REQUIRED"
        ):
            raise ValueError("hard session budget is exhausted; use new-session resume")
    elif current_runtime and recorded_runtime and current_runtime == recorded_runtime:
        raise ValueError(
            f"new-session resume requires a different {_host_label(host)} session"
        )
    checkpoint.setdefault("seal_history", []).append(seal)
    checkpoint["checkpoint_seal"] = None
    checkpoint["session"]["checkpoint_generation"] = seal["next_generation"]
    checkpoint["session"]["state"] = "ACTIVE"
    if mode == "new-session":
        checkpoint["runtime_session_id"] = current_runtime
        checkpoint["session"].update(
            {
                "run_id": _new_run_id(),
                "started_at": _now(),
                "origin": "NEW_SESSION",
            }
        )
        _reset_offsets_for_new_run(checkpoint)
    else:
        checkpoint["session"]["origin"] = "SAME_SESSION_COMPACT"
        offsets = checkpoint["budgets"].get("legacy_offsets")
        if isinstance(offsets, dict):
            offsets["units_this_checkpoint"] = 0
            offsets["dispatches_this_checkpoint"] = 0
    _commit_checkpoint(project_dir, checkpoint, expected_revision=checkpoint["state_revision"])
    return checkpoint["session"]["run_id"]


def resume_session(
    project_dir: Path, *, mode: str, expected_seal: str = ""
) -> str:
    with _project_lock(project_dir):
        return _resume_session_locked(
            project_dir, mode=mode, expected_seal=expected_seal
        )


def resume_command(project_dir: Path) -> str:
    project_dir = project_dir.resolve()
    errors = validate_checkpoint_file(
        project_dir, require_compact=True, verify_revisions=True
    )
    if errors:
        raise ValueError("cannot generate resume command: " + "; ".join(errors))
    checkpoint = _load(_checkpoint_path(project_dir))
    if checkpoint.get("schema_version") != CHECKPOINT_SCHEMA_VERSION:
        raise ValueError("mid-review resume command requires checkpoint schema v2")
    if checkpoint["session"].get("state") != "SEALED":
        raise ValueError("completed checkpoints do not require a resume command")
    host = _checkpoint_host(checkpoint, project_dir)
    seal_id = checkpoint["checkpoint_seal"]["id"]
    bootstrap_name = _bootstrap_name(host)
    invocation = f"/{SKILL_NAME}" if host == "claude" else f"${SKILL_NAME}"
    prompt = (
        f"{invocation} Resume only project_id {checkpoint['project_id']} from "
        f"{_checkpoint_path(project_dir)} at seal {seal_id}. Read {bootstrap_name} first; "
        f"run {_q(Path(__file__).resolve())} resume-session --project-dir {_q(project_dir)} "
        f"--mode new-session --expected-seal {seal_id}; do not bind another project_id."
    )
    return _session_command(
        host,
        project_dir=project_dir,
        repository_roots=[Path(item["root"]) for item in checkpoint["revision_snapshot"]],
        prompt=prompt,
        label=f"secure-review:{checkpoint['project_id']}:{seal_id}",
    )


def initialize_intake(output: Path, input_paths: list[Path]) -> dict[str, Any]:
    inputs = []
    for index, path in enumerate(sorted({item.resolve() for item in input_paths})):
        kind = "FOLDER" if path.is_dir() else "MHTML" if path.suffix.lower() in {".mht", ".mhtml"} else "FILE"
        inputs.append(
            {
                "id": f"I-{index + 1:03d}",
                "kind": kind,
                "path": str(path),
                "sha256": _sha256(path) if path.is_file() else "",
                "parse_status": "PENDING" if kind == "MHTML" else "DISCOVERED",
            }
        )
    payload = {
        "schema_version": SCOPE_SCHEMA_VERSION,
        "profile": ORCHESTRATION_PROFILE,
        "intake_id": _new_id("sri"),
        "created_at": _now(),
        "inputs": inputs,
        "evidence": [],
        "relationships": [],
        "classification": "AMBIGUOUS",
        "project_groups": [],
        "omitted_in_scope_components": [],
        "ambiguities": ["Scope classification and challenge are pending."],
        "challenge": {
            "status": "PENDING",
            "method": "NOT_RUN",
            "counter_hypotheses": [],
            "counterevidence": [],
            "resolution": "",
        },
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    dump_json(output, payload)
    return payload


def _harness_text(
    *,
    host: str,
    project_id: str,
    intake_id: str,
    checkpoint: Path,
    classification: Path,
    roots: list[str],
) -> str:
    roots_block = "\n".join(f"- `{root}`" for root in roots)
    return f"""# Application Secure Review Session Harness

project_id: {project_id}
intake_id: {intake_id}

This directory is the durable bootstrap for exactly one project reviewed with `{SKILL_NAME}`. It is external to reviewed source repositories.

## Paths

- Classification: `{classification}`
- Checkpoint: `{checkpoint}`
- Canonical artifacts: `{checkpoint.parent / 'Knowledge'}`
- Allowed read-only repository roots:
{roots_block}

## Resume sequence

1. Validate the scope challenge and this project binding.
2. Run `{_q(Path(__file__).resolve())} status --project-dir {_q(checkpoint.parent)}`; read only `next_action` and its evidence references.
3. Verify repository revisions before relying on prior evidence.
4. Create/start/finish each unit and dispatch through `{_q(Path(__file__).resolve())}` with `--project-dir {_q(checkpoint.parent)}`; never hand-edit lifecycle state.
5. Continue autonomously while status is `CONTINUE`; seal only for explicit compaction, handoff, or completion.

## Rolling checkpoints

- At most two active subagents; no nested delegation.
- Unit and dispatch totals are measurements, not stop conditions.
- Checkpoints preserve canonical state and reduce reload cost; they do not require a new interactive session.

## Context continuity

Seal before explicit compaction or handoff. Use `/compact` only after `validate-checkpoint --compact-ready` succeeds, then resume with `--mode same-session`. If the host compacts automatically, recover from the external checkpoint, `next_action`, and bounded evidence instead of reconstructing completed work from transcript history. Use `--mode new-session` only when the user requests a fresh session or the host genuinely requires one. Do not use `/clear` in Claude Code or `/new` in Codex as a continuation shortcut. The transcript summary is not canonical.
"""


def initialize_project(
    scope_path: Path, project_id: str, output_root: Path, *, host: str = ""
) -> Path:
    host = _detect_host(host)
    scope = _load(scope_path)
    errors = validate_scope_payload(scope)
    if errors:
        raise ValueError("scope validation failed: " + "; ".join(errors))
    groups = [group for group in scope["project_groups"] if group.get("project_id") == project_id]
    if len(groups) != 1:
        raise ValueError(f"scope must contain exactly one group for {project_id}")
    group = groups[0]
    roots = [Path(str(repo["root"])).resolve() for repo in group["repositories"]]
    project_dir = (output_root / scope["intake_id"] / "projects" / project_id).resolve()
    if any(_path_is_within(project_dir, root) for root in roots):
        raise ValueError("external harness must not be created inside a target repository")
    checkpoint_path = project_dir / "checkpoint.json"
    harness_path = project_dir / _bootstrap_name(host)
    if project_dir.exists():
        raise ValueError(f"project harness already exists: {project_dir}")
    project_dir.mkdir(parents=True, exist_ok=False)
    knowledge_dir = project_dir / "Knowledge"
    knowledge_dir.mkdir(exist_ok=False)
    revisions = [
        {
            "component": str(repo.get("component", "")),
            "root": str(Path(str(repo["root"])).resolve()),
            "remote": str(repo["remote"]),
            "canonical_remote": canonical_remote(str(repo["remote"])),
            "revision": str(repo["revision"]),
        }
        for repo in group["repositories"]
    ]
    initial_unit = {
        "id": "U-001",
        "status": "PENDING",
        "phase": "CONTEXT",
        "focus_kind": "CONTROL",
        "focus_id": "PROJECT_CONTEXT",
        "risk_family": "CONTEXT_AND_COVERAGE",
        "repository_roots": [item["root"] for item in revisions],
        "path_scope": ["."],
        "acceptance": "Context and coverage inventory are persisted with evidence.",
        "evidence_refs": [str(scope_path.resolve())],
        "result_refs": [],
        "checkpoint_generation": 1,
        "session_run_id": None,
        "started_at": None,
        "finished_at": None,
        "invalidation_reason": "",
    }
    checkpoint = {
        "schema_version": CHECKPOINT_SCHEMA_VERSION,
        "orchestration_profile": ORCHESTRATION_PROFILE,
        "lifecycle_profile": LIFECYCLE_PROFILE,
        "state_revision": 0,
        "runtime_host": host,
        "runtime_session_id": "",
        "project_id": project_id,
        "intake_id": scope["intake_id"],
        "classification_path": str(scope_path.resolve()),
        "knowledge_dir": str(knowledge_dir),
        "phase": "INTAKE",
        "phase_history": [],
        "revision_snapshot": revisions,
        "session": {
            "run_id": "",
            "started_at": None,
            "state": "NEW",
            "checkpoint_generation": 1,
            "origin": "UNBOUND",
        },
        "budgets": {"limits": _limits(), "legacy_offsets": None},
        "units": [initial_unit],
        "dispatches": [],
        "legacy_history": [],
        "dedup_ledger": [],
        "pending_merges": [],
        "checkpoint_seal": None,
        "seal_history": [],
        "next_action": {
            "unit_id": "U-001",
            "summary": "Build project context and coverage for the classified scope.",
            "evidence_refs": [str(scope_path.resolve())],
        },
        "updated_at": _now(),
    }
    dump_json(checkpoint_path, checkpoint)
    harness_path.write_text(
        _harness_text(
            host=host,
            project_id=project_id,
            intake_id=scope["intake_id"],
            checkpoint=checkpoint_path,
            classification=scope_path.resolve(),
            roots=[str(root) for root in roots],
        ),
        encoding="utf-8",
    )
    return project_dir


def amend_scope(project_dir: Path, *, reason: str) -> None:
    """Adopt additive, independently challenged scope before source review starts."""
    project_dir = project_dir.resolve()
    with _project_lock(project_dir):
        _, checkpoint = _load_checkpoint_file(project_dir)
        _require_v2(checkpoint)
        if checkpoint["session"].get("state") != "ACTIVE":
            raise ValueError("amend-scope requires an ACTIVE session")
        if not reason.strip():
            raise ValueError("amend-scope requires a reason")
        if checkpoint.get("phase") not in {"INTAKE", "CONTEXT", "COVERAGE"}:
            raise ValueError("amend-scope is limited to pre-discovery additions")
        if any(d.get("status") == "ACTIVE" for d in checkpoint["dispatches"]):
            raise ValueError("finish all dispatches before amending scope")
        scope_path = Path(checkpoint["classification_path"])
        scope = _load(scope_path)
        errors = validate_scope_payload(scope)
        if errors:
            raise ValueError("scope validation failed: " + "; ".join(errors))
        if scope.get("intake_id") != checkpoint["intake_id"]:
            raise ValueError("scope intake_id does not match checkpoint")
        groups = [g for g in scope["project_groups"] if g["project_id"] == checkpoint["project_id"]]
        if len(groups) != 1:
            raise ValueError("scope must retain exactly one matching project group")
        revisions = [{
            "component": str(r.get("component", "")),
            "root": str(Path(r["root"]).absolute()), "remote": str(r["remote"]),
            "canonical_remote": canonical_remote(r["remote"]), "revision": r["revision"],
        } for r in groups[0]["repositories"]]
        # Existing source identity and revision bindings cannot be rewritten here.
        for prior in checkpoint["revision_snapshot"]:
            if prior not in revisions:
                raise ValueError("amend-scope cannot remove or revise an existing repository")
        additions = [r for r in revisions if r not in checkpoint["revision_snapshot"]]
        if not additions:
            raise ValueError("scope has no additional repositories")
        proposed = {**checkpoint, "revision_snapshot": revisions}
        errors = _verify_revision_snapshot(proposed)
        if errors:
            raise ValueError("repository validation failed: " + "; ".join(errors))
        challenge_path = Path(str(scope["challenge"].get("output_ref", "")))
        if not challenge_path.is_file() or _load(challenge_path).get("status") != "PASSED":
            raise ValueError("amended scope needs a saved PASSED challenge output")
        if not any(d.get("status") == "COMPLETED" and
                   Path(d.get("output_ref", "")).is_file() and
                   Path(d["output_ref"]).samefile(challenge_path)
                   for d in checkpoint["dispatches"]):
            raise ValueError("amended scope challenge must have a completed dispatch")
        errors = _verify_dispatch_outputs(checkpoint)
        if errors:
            raise ValueError("dispatch validation failed: " + "; ".join(errors))
        checkpoint["revision_snapshot"] = revisions
        checkpoint.setdefault("scope_amendments", []).append({
            "at": _now(), "reason": reason, "additions": additions,
            "classification_sha256": _sha256(scope_path),
            "challenge_ref": str(challenge_path.resolve()),
            "challenge_sha256": _sha256(challenge_path),
        })
        _commit_checkpoint(project_dir, checkpoint, expected_revision=checkpoint["state_revision"])
        (project_dir / _bootstrap_name(checkpoint["runtime_host"])).write_text(
            _harness_text(host=checkpoint["runtime_host"], project_id=checkpoint["project_id"],
                          intake_id=checkpoint["intake_id"], checkpoint=_checkpoint_path(project_dir),
                          classification=scope_path, roots=[r["root"] for r in revisions]),
            encoding="utf-8",
        )


def _legacy_complete_seal(checkpoint: dict[str, Any]) -> dict[str, Any] | None:
    if checkpoint.get("safe_to_compact") is not True:
        return None
    if not isinstance(checkpoint.get("last_safe_checkpoint"), str) or not checkpoint.get("last_safe_checkpoint", "").strip():
        return None
    if checkpoint.get("pending_merges") or checkpoint.get("dispatch", {}).get("active"):
        return None
    if _verify_revision_snapshot(checkpoint):
        return None
    knowledge_dir = Path(checkpoint["knowledge_dir"])
    result = validate_bundle(knowledge_dir, require_complete=True)
    old_hashes = checkpoint.get("artifact_hashes")
    current = _compute_artifact_hashes(knowledge_dir)
    if result.errors or not isinstance(old_hashes, dict):
        return None
    if not old_hashes or old_hashes != current:
        return None
    return {
        "id": "CP-0001",
        "sealed_at": str(checkpoint.get("last_safe_checkpoint") or _now()),
        "generation": 1,
        "next_generation": None,
        "artifact_hashes": current,
        "budget_action": "COMPLETE",
        "usage": {},
        "measurement_label": f"secure-review:{checkpoint['project_id']}:CP-0001",
    }


def _migrate_checkpoint_locked(project_dir: Path, *, phase: str = "") -> bool:
    project_dir = project_dir.resolve()
    path, legacy = _load_checkpoint_file(project_dir)
    if legacy.get("schema_version") == CHECKPOINT_SCHEMA_VERSION:
        return False
    errors = validate_checkpoint_payload(
        legacy, project_dir=project_dir, require_compact=False
    )
    if errors:
        raise ValueError("cannot migrate invalid v1 checkpoint: " + "; ".join(errors))
    old_phase = str(legacy.get("phase", ""))
    mapped_phase = old_phase if old_phase in PHASES else phase
    if mapped_phase not in PHASES:
        raise ValueError("legacy checkpoint has an unknown phase; supply --phase")
    host = _checkpoint_host(legacy, project_dir)
    run_id = _new_run_id()
    old_dispatch = legacy.get("dispatch", {})
    old_units = legacy.get("units", [])
    units: list[dict[str, Any]] = []
    for unit in old_units:
        converted = dict(unit)
        unit_phase = "CONTEXT" if unit.get("risk_family") == "CONTEXT_AND_COVERAGE" else mapped_phase
        if unit_phase == "COMPLETE":
            unit_phase = "REPORTING"
        converted.update(
            {
                "phase": unit_phase,
                "legacy_scope": True,
                "result_refs": list(unit.get("evidence_refs", [])),
                "checkpoint_generation": 1,
                "session_run_id": run_id if unit.get("status") != "PENDING" else None,
                "started_at": None,
                "finished_at": None,
                "legacy_counted_in_offset": unit.get("status") != "PENDING",
            }
        )
        units.append(converted)
    dispatches: list[dict[str, Any]] = []
    for item in old_dispatch.get("active", []):
        dispatch_unit_id = next(
            (unit["id"] for unit in units if unit.get("status") == "ACTIVE"),
            units[-1]["id"] if units else "",
        )
        if not dispatch_unit_id:
            raise ValueError("legacy active dispatch cannot be assigned without a review unit")
        dispatches.append(
            {
                "id": _next_numbered_id(dispatches, "D"),
                "unit_id": dispatch_unit_id,
                "purpose": f"Migrated active dispatch {item}",
                "status": "ACTIVE",
                "session_run_id": run_id,
                "checkpoint_generation": 1,
                "started_at": None,
                "finished_at": None,
                "output_ref": "",
                "output_sha256": "",
                "merged_refs": [],
                "reason": "",
                "legacy_counted_in_offset": True,
            }
        )
    complete_seal = _legacy_complete_seal(legacy) if mapped_phase == "COMPLETE" else None
    if mapped_phase == "COMPLETE" and complete_seal is None:
        mapped_phase = "REPORTING"
        next_id = _next_numbered_id(units, "U")
        units.append(
            {
                "id": next_id,
                "status": "PENDING",
                "phase": "REPORTING",
                "focus_kind": "CONTROL",
                "focus_id": "MIGRATION_COMPLETION",
                "risk_family": "REPORT_INTEGRITY",
                "repository_roots": [item["root"] for item in legacy["revision_snapshot"]],
                "path_scope": list(CANONICAL_ARTIFACTS)[:MAX_PATHS_PER_UNIT],
                "acceptance": "Revalidate and reseal migrated completion state.",
                "evidence_refs": [str(path)],
                "result_refs": [],
                "checkpoint_generation": 1,
                "session_run_id": None,
                "started_at": None,
                "finished_at": None,
                "invalidation_reason": "",
            }
        )
    pending = [unit for unit in units if unit.get("status") == "PENDING"]
    next_action = None
    if mapped_phase != "COMPLETE" and pending:
        selected = pending[0]
        next_action = {
            "unit_id": selected["id"],
            "summary": "Resume the migrated review unit.",
            "evidence_refs": selected.get("evidence_refs") or [str(path)],
        }
    active_dispatch_count = len(dispatches)
    used_session = max(int(old_dispatch.get("used_this_session", 0)), active_dispatch_count)
    used_checkpoint = max(int(old_dispatch.get("used_since_checkpoint", 0)), active_dispatch_count)
    migrated = {
        "schema_version": CHECKPOINT_SCHEMA_VERSION,
        "orchestration_profile": ORCHESTRATION_PROFILE,
        "lifecycle_profile": LIFECYCLE_PROFILE,
        "state_revision": 0,
        "runtime_host": host,
        "runtime_session_id": _runtime_session_id_optional(host),
        "project_id": legacy["project_id"],
        "intake_id": legacy["intake_id"],
        "classification_path": legacy["classification_path"],
        "knowledge_dir": legacy["knowledge_dir"],
        "phase": mapped_phase,
        "phase_history": [],
        "revision_snapshot": legacy["revision_snapshot"],
        "session": {
            "run_id": run_id,
            "started_at": legacy.get("updated_at") or _now(),
            "state": "COMPLETE" if complete_seal else "ACTIVE",
            "checkpoint_generation": 1,
            "origin": "MIGRATED_V1",
        },
        "budgets": {
            "limits": _limits(),
            "legacy_offsets": {
                "session_run_id": run_id,
                "units_this_session": sum(unit.get("status") != "PENDING" for unit in units),
                "units_this_checkpoint": 0,
                "dispatches_this_session": used_session,
                "dispatches_this_checkpoint": used_checkpoint,
                "reason": "Conservative counters preserved from checkpoint schema v1.",
            },
        },
        "units": units,
        "dispatches": dispatches,
        "legacy_history": old_dispatch.get("history", []),
        "dedup_ledger": legacy.get("dedup_ledger", []),
        "pending_merges": legacy.get("pending_merges", []),
        "checkpoint_seal": complete_seal,
        "seal_history": [],
        "next_action": next_action,
        "updated_at": _now(),
    }
    validation = validate_checkpoint_payload(
        migrated, project_dir=project_dir, require_compact=bool(complete_seal)
    )
    if validation:
        raise ValueError("migrated checkpoint is invalid: " + "; ".join(validation))
    backup = path.with_name(path.name + ".v1.bak")
    if not backup.exists():
        backup.write_bytes(path.read_bytes())
    _atomic_dump_json(path, migrated)
    return True


def migrate_checkpoint(project_dir: Path, *, phase: str = "") -> bool:
    with _project_lock(project_dir):
        return _migrate_checkpoint_locked(project_dir, phase=phase)


def upgrade_continuation_policy(project_dir: Path) -> str:
    """Upgrade a sealed budget-gated checkpoint to rolling continuation."""
    with _project_lock(project_dir):
        project_dir = project_dir.resolve()
        path, checkpoint = _load_checkpoint_file(project_dir)
        _require_v2(checkpoint)
        if checkpoint.get("lifecycle_profile") == LIFECYCLE_PROFILE:
            seal = checkpoint.get("checkpoint_seal")
            return seal.get("id", "") if isinstance(seal, dict) else ""
        if checkpoint.get("lifecycle_profile") != LEGACY_LIFECYCLE_PROFILE:
            raise ValueError("checkpoint does not use a supported legacy lifecycle profile")
        if checkpoint.get("session", {}).get("state") != "SEALED":
            raise ValueError("continuation-policy upgrade requires a SEALED checkpoint")
        old_seal = checkpoint.get("checkpoint_seal")
        if not isinstance(old_seal, dict):
            raise ValueError("sealed checkpoint is missing checkpoint_seal")

        errors = validate_checkpoint_payload(
            checkpoint, project_dir=project_dir, require_compact=True
        )
        errors.extend(_verify_artifact_hashes(checkpoint))
        errors.extend(_verify_dispatch_outputs(checkpoint))
        errors.extend(_validate_classification_binding(checkpoint))
        errors.extend(_verify_revision_snapshot(checkpoint))
        if errors:
            raise ValueError("cannot upgrade invalid checkpoint: " + "; ".join(errors))

        proposed = json.loads(json.dumps(checkpoint))
        proposed["lifecycle_profile"] = LIFECYCLE_PROFILE
        proposed["budgets"]["limits"] = _limits()
        proposed.setdefault("seal_history", []).append(old_seal)
        usage = _derive_budget_usage(proposed)
        seal_id = f"CP-{len(proposed['seal_history']) + 1:04d}"
        proposed["checkpoint_seal"] = {
            "id": seal_id,
            "sealed_at": _now(),
            "generation": proposed["session"]["checkpoint_generation"],
            "next_generation": old_seal.get("next_generation"),
            "artifact_hashes": _compute_artifact_hashes(
                Path(proposed["knowledge_dir"])
            ),
            "budget_action": "CONTINUE",
            "usage": usage,
            "measurement_label": f"secure-review:{proposed['project_id']}:{seal_id}",
        }
        proposed["state_revision"] = checkpoint["state_revision"] + 1
        proposed["updated_at"] = _now()

        validation = validate_checkpoint_payload(
            proposed, project_dir=project_dir, require_compact=True
        )
        validation.extend(_verify_dispatch_outputs(proposed))
        if validation:
            raise ValueError(
                "upgraded checkpoint failed compact validation: "
                + "; ".join(validation)
            )
        _atomic_dump_json(path, proposed)
        return seal_id


def upgrade_budget_limits(project_dir: Path) -> str:
    """Deprecated alias for upgrade_continuation_policy()."""
    return upgrade_continuation_policy(project_dir)


def handoff_commands(
    scope_path: Path, output_root: Path, *, host: str = ""
) -> list[str]:
    host = _detect_host(host)
    scope = _load(scope_path)
    errors = validate_scope_payload(scope)
    if errors:
        raise ValueError("scope validation failed: " + "; ".join(errors))
    commands = []
    for group in scope["project_groups"]:
        project_id = str(group["project_id"])
        project_dir = (output_root / scope["intake_id"] / "projects" / project_id).resolve()
        if not (project_dir / "checkpoint.json").exists():
            initialize_project(scope_path, project_id, output_root, host=host)
        checkpoint = _load(project_dir / "checkpoint.json")
        checkpoint_host = _checkpoint_host(checkpoint, project_dir)
        if checkpoint_host != host:
            raise ValueError(
                f"project {project_id} was initialized for {_host_label(checkpoint_host)}; "
                f"requested handoff host is {_host_label(host)}"
            )
        checkpoint_errors = validate_checkpoint_payload(
            checkpoint, project_dir=project_dir, require_compact=False
        )
        if checkpoint_errors:
            raise ValueError(
                f"cannot hand off invalid project {project_id}: "
                + "; ".join(checkpoint_errors)
            )
        if checkpoint.get("schema_version") == CHECKPOINT_SCHEMA_VERSION:
            if checkpoint.get("session", {}).get("state") != "NEW":
                raise ValueError(
                    f"project {project_id} is already in progress; use resume-command"
                )
        else:
            dispatch = checkpoint.get("dispatch", {})
            if dispatch.get("used_this_session") or dispatch.get("active"):
                raise ValueError(
                    f"legacy project {project_id} is already in progress; migrate it first"
                )
        bootstrap_name = _bootstrap_name(host)
        invocation = f"/{SKILL_NAME}" if host == "claude" else f"${SKILL_NAME}"
        prompt = (
            f"{invocation} Resume only project_id {project_id} from "
            f"{project_dir / 'checkpoint.json'}. Read {bootstrap_name} first; run "
            f"{_q(Path(__file__).resolve())} resume-session --project-dir {_q(project_dir)} "
            "--mode current-intake; do not bind another project_id."
        )
        commands.append(
            _session_command(
                host,
                project_dir=project_dir,
                repository_roots=[Path(str(repo["root"])) for repo in group["repositories"]],
                prompt=prompt,
                label=f"secure-review:{project_id}",
            )
        )
    return commands


def _print_errors(errors: list[str]) -> int:
    for error in errors:
        print(f"ERROR: {error}")
    return 1 if errors else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    init_intake = subparsers.add_parser("init-intake")
    init_intake.add_argument("--output", type=Path, required=True)
    init_intake.add_argument("paths", type=Path, nargs="+")

    validate_scope = subparsers.add_parser("validate-scope")
    validate_scope.add_argument("--scope", type=Path, required=True)

    init_project = subparsers.add_parser("init-project")
    init_project.add_argument("--scope", type=Path, required=True)
    init_project.add_argument("--project-id", required=True)
    init_project.add_argument("--output-root", type=Path, required=True)
    init_project.add_argument("--host", choices=sorted(HOSTS), default="")

    validate_checkpoint = subparsers.add_parser("validate-checkpoint")
    validate_checkpoint.add_argument("--project-dir", type=Path, required=True)
    validate_checkpoint.add_argument("--compact-ready", action="store_true")
    validate_checkpoint.add_argument("--verify-revisions", action="store_true")

    handoff = subparsers.add_parser("handoff")
    handoff.add_argument("--scope", type=Path, required=True)
    handoff.add_argument("--output-root", type=Path, required=True)
    handoff.add_argument("--host", choices=sorted(HOSTS), default="")

    migrate = subparsers.add_parser("migrate-checkpoint")
    migrate.add_argument("--project-dir", type=Path, required=True)
    migrate.add_argument("--phase", choices=PHASES)

    upgrade_limits = subparsers.add_parser("upgrade-budget-limits")
    upgrade_limits.add_argument("--project-dir", type=Path, required=True)

    upgrade_policy = subparsers.add_parser("upgrade-continuation-policy")
    upgrade_policy.add_argument("--project-dir", type=Path, required=True)

    amendment = subparsers.add_parser("amend-scope")
    amendment.add_argument("--project-dir", type=Path, required=True)
    amendment.add_argument("--reason", required=True)

    status = subparsers.add_parser("status")
    status.add_argument("--project-dir", type=Path, required=True)

    plan = subparsers.add_parser("plan-unit")
    plan.add_argument("--project-dir", type=Path, required=True)
    plan.add_argument("--phase", choices=PHASES[:-1], required=True)
    plan.add_argument("--focus-kind", choices=sorted(FOCUS_KINDS), required=True)
    plan.add_argument("--focus-id", required=True)
    plan.add_argument("--risk-family", required=True)
    plan.add_argument("--repository-root", action="append", required=True)
    plan.add_argument("--path", action="append", required=True)
    plan.add_argument("--acceptance", required=True)
    plan.add_argument("--evidence-ref", action="append", required=True)
    plan.add_argument("--summary", required=True)

    start_unit_parser = subparsers.add_parser("start-unit")
    start_unit_parser.add_argument("--project-dir", type=Path, required=True)
    start_unit_parser.add_argument("--unit-id", required=True)

    finish_unit_parser = subparsers.add_parser("finish-unit")
    finish_unit_parser.add_argument("--project-dir", type=Path, required=True)
    finish_unit_parser.add_argument("--unit-id", required=True)
    finish_unit_parser.add_argument("--status", choices=sorted(UNIT_TERMINAL_STATES), required=True)
    finish_unit_parser.add_argument("--result-ref", action="append", required=True)
    finish_unit_parser.add_argument("--reason", default="")

    dispatch_start_parser = subparsers.add_parser("dispatch-start")
    dispatch_start_parser.add_argument("--project-dir", type=Path, required=True)
    dispatch_start_parser.add_argument("--unit-id", required=True)
    dispatch_start_parser.add_argument("--purpose", required=True)
    dispatch_start_parser.add_argument("--output-ref", required=True)

    dispatch_finish_parser = subparsers.add_parser("dispatch-finish")
    dispatch_finish_parser.add_argument("--project-dir", type=Path, required=True)
    dispatch_finish_parser.add_argument("--dispatch-id", required=True)
    dispatch_finish_parser.add_argument("--status", choices=sorted(DISPATCH_TERMINAL_STATES), required=True)
    dispatch_finish_parser.add_argument("--merged-ref", action="append", default=[])
    dispatch_finish_parser.add_argument("--reason", default="")

    boundary = subparsers.add_parser("phase-boundary")
    boundary.add_argument("--project-dir", type=Path, required=True)
    boundary.add_argument("--to", choices=PHASES[:-1], required=True)
    boundary.add_argument("--reason", default="")

    seal = subparsers.add_parser("seal-checkpoint")
    seal.add_argument("--project-dir", type=Path, required=True)
    seal.add_argument("--complete", action="store_true")

    resume = subparsers.add_parser("resume-session")
    resume.add_argument("--project-dir", type=Path, required=True)
    resume.add_argument(
        "--mode", choices=("current-intake", "same-session", "new-session"), required=True
    )
    resume.add_argument("--expected-seal", default="")

    resume_cmd = subparsers.add_parser("resume-command")
    resume_cmd.add_argument("--project-dir", type=Path, required=True)
    return parser


def main() -> int:
    args = build_parser().parse_args()
    try:
        if args.command == "init-intake":
            payload = initialize_intake(args.output, args.paths)
            print(args.output.resolve())
            print(payload["intake_id"])
            return 0
        if args.command == "validate-scope":
            errors = validate_scope_payload(_load(args.scope))
            if errors:
                return _print_errors(errors)
            print(f"Validated executable scope: {args.scope.resolve()}")
            return 0
        if args.command == "init-project":
            project_dir = initialize_project(
                args.scope, args.project_id, args.output_root, host=args.host
            )
            print(project_dir)
            return 0
        if args.command == "validate-checkpoint":
            errors = validate_checkpoint_file(
                args.project_dir,
                require_compact=args.compact_ready,
                verify_revisions=args.verify_revisions,
            )
            if errors:
                return _print_errors(errors)
            print(f"Validated checkpoint: {_checkpoint_path(args.project_dir)}")
            return 0
        if args.command == "handoff":
            for command in handoff_commands(
                args.scope, args.output_root, host=args.host
            ):
                print(command)
            return 0
        if args.command == "migrate-checkpoint":
            changed = migrate_checkpoint(args.project_dir, phase=args.phase or "")
            print("Migrated checkpoint to schema v2." if changed else "Checkpoint is already schema v2.")
            return 0
        if args.command == "upgrade-budget-limits":
            print(upgrade_budget_limits(args.project_dir))
            return 0
        if args.command == "upgrade-continuation-policy":
            print(upgrade_continuation_policy(args.project_dir))
            return 0
        if args.command == "amend-scope":
            amend_scope(args.project_dir, reason=args.reason)
            print("Adopted challenged additive scope.")
            return 0
        if args.command == "status":
            _, checkpoint = _load_checkpoint_file(args.project_dir)
            _require_v2(checkpoint)
            action, usage = checkpoint_status(checkpoint)
            print(action)
            print(json.dumps(usage, sort_keys=True))
            return 0
        if args.command == "plan-unit":
            print(
                plan_unit(
                    args.project_dir,
                    phase=args.phase,
                    focus_kind=args.focus_kind,
                    focus_id=args.focus_id,
                    risk_family=args.risk_family,
                    repository_roots=args.repository_root,
                    paths=args.path,
                    acceptance=args.acceptance,
                    evidence_refs=args.evidence_ref,
                    summary=args.summary,
                )
            )
            return 0
        if args.command == "start-unit":
            start_unit(args.project_dir, args.unit_id)
            print(f"Started {args.unit_id}")
            return 0
        if args.command == "finish-unit":
            finish_unit(
                args.project_dir,
                args.unit_id,
                status=args.status,
                result_refs=args.result_ref,
                reason=args.reason,
            )
            print(f"Finished {args.unit_id} as {args.status}")
            return 0
        if args.command == "dispatch-start":
            print(
                start_dispatch(
                    args.project_dir,
                    unit_id=args.unit_id,
                    purpose=args.purpose,
                    output_ref=args.output_ref,
                )
            )
            return 0
        if args.command == "dispatch-finish":
            finish_dispatch(
                args.project_dir,
                args.dispatch_id,
                status=args.status,
                merged_refs=args.merged_ref,
                reason=args.reason,
            )
            print(f"Finished {args.dispatch_id} as {args.status}")
            return 0
        if args.command == "phase-boundary":
            advance_phase(args.project_dir, args.to, reason=args.reason)
            print(f"Advanced phase to {args.to}")
            return 0
        if args.command == "seal-checkpoint":
            print(seal_checkpoint(args.project_dir, complete=args.complete))
            return 0
        if args.command == "resume-session":
            print(
                resume_session(
                    args.project_dir,
                    mode=args.mode,
                    expected_seal=args.expected_seal,
                )
            )
            return 0
        if args.command == "resume-command":
            print(resume_command(args.project_dir))
            return 0
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"ERROR: {exc}")
        return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
