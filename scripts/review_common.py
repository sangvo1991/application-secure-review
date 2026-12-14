#!/usr/bin/env python3
"""Shared validation helpers for secure-review artifacts."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable
from review_inventory import (
    INVENTORY_FILE, DISCOVERY_MODES, canonical_repository, repository_key,
    validate_inventory, _evidence, _strings,
)


SCHEMA_VERSION = 1
MODES = {"full", "static", "diff", "challenge", "verify", "report"}
DEFAULT_REFERENCE_MODES = {"full", "static", "diff", "challenge"}
SOURCE_REVIEW_MODES = {"full", "static", "diff", "challenge"}
SOURCE_COVERAGE_PROFILE = "source-review-v1"
ORCHESTRATION_PROFILE = "review-session-v1"
PROJECT_ID_RE = re.compile(r"^srp-[a-z0-9][a-z0-9-]{5,}$")
INTAKE_ID_RE = re.compile(r"^sri-[a-z0-9][a-z0-9-]{5,}$")
SOURCE_COVERAGE_STATES = {
    "PENDING",
    "COMPLETE_SOURCE",
    "PARTIAL_SOURCE",
    "SOURCE_UNAVAILABLE",
}
SOURCE_ACQUISITION_STATES = {"LOCAL", "GITHUB_MCP", "MIXED", "NONE"}
FULL_GIT_REVISION_RE = re.compile(r"^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
CAPABILITY_STATES = {
    "PENDING",
    "AVAILABLE",
    "UNAVAILABLE",
    "NOT_REQUESTED",
    "BLOCKED",
}
COVERAGE_STATES = {
    "PENDING",
    "REVIEWED",
    "FINDING",
    "REJECTED",
    "NOT_APPLICABLE",
    "DEFERRED",
}
FINDING_STATES = {"CANDIDATE", "CONFIRMED", "REJECTED", "DEFERRED", "INFO"}
SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
CONFIDENCES = {"HIGH", "MEDIUM", "LOW"}
LIKELIHOOD_RATINGS = {"HIGH", "MEDIUM", "LOW", "UNKNOWN"}
ESCALATION_POTENTIALS = {"NONE", "LIMITED", "MATERIAL", "SYSTEMIC", "UNKNOWN"}
SEVERITY_ADJUSTMENTS = {"DOWNGRADED", "UNCHANGED"}
OPTIONAL_PHASE_STATES = {
    "PENDING",
    "COMPLETED",
    "PARTIAL",
    "UNAVAILABLE",
    "BLOCKED",
    "NOT_REQUESTED",
    "NOT_RUN_CAPABILITY_UNAVAILABLE",
}
PRODUCTION_STATES = {"YES", "NO", "UNKNOWN", "NOT_APPLICABLE"}
VERIFICATION_STATES = {
    "CONFIRMED",
    "NOT_EXPLOITABLE",
    "PARTIAL",
    "INCONCLUSIVE",
    "NOT_TESTED",
}
JIRA_STATES = {
    "TRACKED",
    "RISK_ACCEPTED",
    "GOVERNANCE_ADJACENT",
    "NOT_IN_JIRA",
    "UNAVAILABLE",
    "BLOCKED",
    "NOT_REQUESTED",
}
CHALLENGE_VERDICTS = {
    "CONFIRMED",
    "DOWNGRADED",
    "UPGRADED",
    "REJECTED",
    "NEEDS_REVIEW",
}
TEST_PLAN_STATES = {
    "DRAFT",
    "READY",
    "PARTIAL",
    "UNAVAILABLE",
    "BLOCKED",
    "NOT_REQUESTED",
}
TEST_ENTRY_STATES = {"DRAFT", "READY", "BLOCKED", "NOT_APPLICABLE"}
ACCESS_FRESHNESS_STATES = {"VERIFIED", "SOURCE_ONLY", "UNVERIFIED", "STALE"}
EVIDENCE_LINKS = (
    "eligible_attacker",
    "attacker_controlled_input",
    "entry_point",
    "processing",
    "controls_reviewed",
    "sink",
    "unauthorized_impact",
)
REACH_REQUIRED = ("identity", "actions", "mitigations")
REACH_OPTIONAL = ("data", "network", "blast_radius", "escalation", "chains")
REACH_LEGACY_ALIASES = {"read": "data"}
REQUIRED_FILES = (
    "review-manifest.json",
    "context.json",
    "coverage.json",
    "findings.json",
    "test-plan.json",
)
OPTIONAL_FILES = (
    INVENTORY_FILE,
    "challenge.json",
    "jira-cross-reference.json",
    "verification.json",
)
FINDING_ID_RE = re.compile(r"^F-[0-9]{3,}$")
SURFACE_ID_RE = re.compile(r"^S-[0-9]{3,}$")
LOCATION_RE = re.compile(r"^(?:[^:\n]+:[0-9]+(?:-[0-9]+)?|runtime:[^\n]+)$")
SENSITIVE_PATTERNS = (
    re.compile(r"(?i)authorization\s*:\s*(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"(?i)cookie\s*:\s*[^\s=;]+=[^\s;]{8,}"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
)


@dataclass
class ValidationResult:
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    checkpoint: dict[str, Any] | None = field(default=None, repr=False)

    @property
    def ok(self) -> bool:
        return not self.errors

    def error(self, message: str) -> None:
        self.errors.append(message)

    def warn(self, message: str) -> None:
        self.warnings.append(message)


def load_json(path: Path, result: ValidationResult | None = None) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        if result is not None:
            result.error(f"missing required artifact: {path}")
            return {}
        raise
    except json.JSONDecodeError as exc:
        if result is not None:
            result.error(f"invalid JSON in {path}: {exc}")
            return {}
        raise


def dump_json(path: Path, payload: Any) -> None:
    path.write_text(
        json.dumps(payload, indent=2, sort_keys=False, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def _nonempty_string(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _same_existing_path(left: str | Path, right: str | Path) -> bool:
    """Compare persisted paths safely across bind-mount aliases.

    ``Path.resolve()`` normalizes symlinks but cannot collapse two mount points for
    the same inode.  Review harnesses and their checked-out repositories can be
    reached through either mount, so use filesystem identity whenever both paths
    exist and retain resolved-path comparison for an as-yet-uncreated path.
    """
    try:
        return os.path.samefile(left, right)
    except OSError:
        return Path(left).resolve() == Path(right).resolve()


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _validate_schema(payload: Any, label: str, result: ValidationResult) -> bool:
    if not isinstance(payload, dict):
        result.error(f"{label} must be a JSON object")
        return False
    if payload.get("schema_version") != SCHEMA_VERSION:
        result.error(f"{label}.schema_version must be {SCHEMA_VERSION}")
    return True


def _require_keys(
    payload: dict[str, Any], keys: Iterable[str], label: str, result: ValidationResult
) -> None:
    for key in keys:
        if key not in payload:
            result.error(f"{label} missing required key: {key}")


def _validate_evidence_items(
    items: Any, label: str, result: ValidationResult, *, require_nonempty: bool
) -> None:
    if not isinstance(items, list):
        result.error(f"{label} must be an array")
        return
    if require_nonempty and not items:
        result.error(f"{label} must contain at least one evidence item")
    for index, item in enumerate(items):
        item_label = f"{label}[{index}]"
        if not isinstance(item, dict):
            result.error(f"{item_label} must be an object")
            continue
        location = item.get("location")
        claim = item.get("claim")
        if not _nonempty_string(location):
            result.error(f"{item_label}.location must be a non-empty string")
        elif not LOCATION_RE.match(location.strip()):
            result.warn(f"{item_label}.location is not a conventional path:line reference")
        if not _nonempty_string(claim):
            result.error(f"{item_label}.claim must be a non-empty string")


def _has_reach_value(value: Any) -> bool:
    if _nonempty_string(value):
        return True
    return isinstance(value, list) and bool(value)


def _validate_likelihood(
    likelihood: Any, label: str, result: ValidationResult
) -> None:
    if not isinstance(likelihood, dict):
        result.error(f"{label} must be an object")
        return
    _require_keys(likelihood, ("rating", "rationale", "factors"), label, result)
    rating = likelihood.get("rating")
    if rating not in LIKELIHOOD_RATINGS:
        result.error(f"{label}.rating must be one of {sorted(LIKELIHOOD_RATINGS)}")
    if not _nonempty_string(likelihood.get("rationale")):
        result.error(f"{label}.rationale must be a non-empty string")
    factors = likelihood.get("factors")
    if not isinstance(factors, list) or not factors:
        result.error(f"{label}.factors must be a non-empty string array")
    elif not all(_nonempty_string(item) for item in factors):
        result.error(f"{label}.factors must contain only non-empty strings")


def _validate_escalation(
    escalation: Any,
    label: str,
    result: ValidationResult,
) -> None:
    if not isinstance(escalation, dict):
        result.error(f"{label} must be an object")
        return
    _require_keys(
        escalation,
        (
            "potential",
            "path",
            "ceiling",
            "constraints",
            "severity_adjustment",
            "rationale",
        ),
        label,
        result,
    )
    potential = escalation.get("potential")
    if potential not in ESCALATION_POTENTIALS:
        result.error(
            f"{label}.potential must be one of {sorted(ESCALATION_POTENTIALS)}"
        )
    path = escalation.get("path")
    if not isinstance(path, list):
        result.error(f"{label}.path must be an array")
        path = []
    elif not all(_nonempty_string(item) for item in path):
        result.error(f"{label}.path must contain only non-empty strings")
    if potential == "NONE" and path:
        result.error(f"{label}.path must be empty when potential is NONE")
    if potential in {"LIMITED", "MATERIAL", "SYSTEMIC"} and not path:
        result.error(f"{label}.path is required for {potential} escalation")
    if not _nonempty_string(escalation.get("ceiling")):
        result.error(f"{label}.ceiling must be a non-empty string")
    constraints = escalation.get("constraints")
    if not isinstance(constraints, list) or not constraints:
        result.error(f"{label}.constraints must be a non-empty string array")
    elif not all(_nonempty_string(item) for item in constraints):
        result.error(f"{label}.constraints must contain only non-empty strings")
    if not _nonempty_string(escalation.get("rationale")):
        result.error(f"{label}.rationale must be a non-empty string")

    adjustment = escalation.get("severity_adjustment")
    if adjustment not in SEVERITY_ADJUSTMENTS:
        result.error(
            f"{label}.severity_adjustment must be one of "
            f"{sorted(SEVERITY_ADJUSTMENTS)}"
        )
    if potential in {"NONE", "UNKNOWN"} and adjustment != "DOWNGRADED":
        result.error(
            f"{label}.severity_adjustment must be DOWNGRADED when potential is "
            f"{potential}"
        )
def _validate_reach(
    reach: Any,
    label: str,
    finding_id: str | None,
    status: Any,
    result: ValidationResult,
) -> None:
    if not isinstance(reach, dict):
        result.error(f"{label} must be an object")
        return
    allowed = set((*REACH_REQUIRED, *REACH_OPTIONAL, *REACH_LEGACY_ALIASES))
    for key in reach:
        if key == "verification":
            result.error(
                f"{label}.verification duplicates the canonical verification record"
            )
        elif key not in allowed:
            result.warn(f"{label}.{key} is a non-standard reach extension")
        elif key in REACH_LEGACY_ALIASES:
            result.warn(
                f"{label}.{key} is legacy; use {REACH_LEGACY_ALIASES[key]}"
            )

    if status == "CONFIRMED":
        for key in REACH_REQUIRED:
            if not _has_reach_value(reach.get(key)):
                result.error(f"{label}.{key} is required for CONFIRMED findings")
        if "escalation" not in reach:
            result.error(f"{label}.escalation is required for CONFIRMED findings")

    for key in (*REACH_REQUIRED, "data", "network", "blast_radius"):
        if key in reach and not (
            _nonempty_string(reach[key])
            or (
                isinstance(reach[key], list)
                and reach[key]
                and all(_nonempty_string(item) for item in reach[key])
            )
        ):
            result.error(f"{label}.{key} must be a non-empty string or string array")

    if "escalation" in reach:
        _validate_escalation(reach.get("escalation"), f"{label}.escalation", result)

    chains = reach.get("chains")
    if chains is None:
        return
    if not isinstance(chains, list):
        result.error(f"{label}.chains must be an array")
        return
    for index, chain in enumerate(chains):
        chain_label = f"{label}.chains[{index}]"
        if not isinstance(chain, dict):
            result.error(f"{chain_label} must be an object")
            continue
        chain_id = chain.get("finding_id")
        if not _nonempty_string(chain_id) or not FINDING_ID_RE.match(chain_id):
            result.error(f"{chain_label}.finding_id must match F-NNN")
        elif finding_id and chain_id == finding_id:
            result.error(f"{chain_label}.finding_id cannot reference itself")
        if not _nonempty_string(chain.get("rationale")):
            result.error(f"{chain_label}.rationale must be a non-empty string")


def _validate_manifest(payload: Any, result: ValidationResult) -> None:
    label = "review-manifest.json"
    if not _validate_schema(payload, label, result):
        return
    _require_keys(
        payload,
        (
            "project",
            "mode",
            "scope",
            "revision",
            "created_at",
            "updated_at",
            "capabilities",
            "sources",
        ),
        label,
        result,
    )
    for key in ("project", "scope", "revision", "created_at", "updated_at"):
        if key in payload and not _nonempty_string(payload[key]):
            result.error(f"{label}.{key} must be a non-empty string")
    if payload.get("mode") not in MODES:
        result.error(f"{label}.mode must be one of {sorted(MODES)}")
    capabilities = payload.get("capabilities")
    if not isinstance(capabilities, dict):
        result.error(f"{label}.capabilities must be an object")
    else:
        for name, entry in capabilities.items():
            if not isinstance(entry, dict):
                result.error(f"{label}.capabilities.{name} must be an object")
                continue
            if entry.get("status") not in CAPABILITY_STATES:
                result.error(
                    f"{label}.capabilities.{name}.status must be one of "
                    f"{sorted(CAPABILITY_STATES)}"
                )
            if not _nonempty_string(entry.get("reason")):
                result.error(f"{label}.capabilities.{name}.reason is required")
    orchestration_profile = payload.get("orchestration_profile")
    orchestration_fields = ("project_id", "intake_id", "checkpoint")
    has_orchestration_fields = any(key in payload for key in orchestration_fields)
    if orchestration_profile is not None or has_orchestration_fields:
        if orchestration_profile != ORCHESTRATION_PROFILE:
            result.error(
                f"{label}.orchestration_profile must be {ORCHESTRATION_PROFILE}"
            )
        _require_keys(payload, orchestration_fields, label, result)
        project_id = payload.get("project_id")
        intake_id = payload.get("intake_id")
        checkpoint = payload.get("checkpoint")
        if not isinstance(project_id, str) or not PROJECT_ID_RE.match(project_id):
            result.error(f"{label}.project_id must match srp-<stable-id>")
        if not isinstance(intake_id, str) or not INTAKE_ID_RE.match(intake_id):
            result.error(f"{label}.intake_id must match sri-<stable-id>")
        if not _nonempty_string(checkpoint) or not Path(str(checkpoint)).is_absolute():
            result.error(f"{label}.checkpoint must be an absolute path")
    sources = payload.get("sources")
    if not isinstance(sources, list):
        result.error(f"{label}.sources must be an array")
    else:
        for index, source in enumerate(sources):
            source_label = f"{label}.sources[{index}]"
            if not isinstance(source, dict):
                result.warn(
                    f"{source_label} uses a legacy unstructured source entry"
                )
                continue
            _require_keys(source, ("kind", "location", "claim"), source_label, result)
            for key in ("kind", "location", "claim"):
                if key in source and not _nonempty_string(source[key]):
                    result.error(f"{source_label}.{key} must be a non-empty string")


def derive_source_aggregate(repositories: Any) -> str:
    """Derive the aggregate source state from repository records."""
    if not isinstance(repositories, list) or not repositories:
        return "PENDING"
    if any(not isinstance(record, dict) for record in repositories):
        return "PENDING"
    statuses = {record.get("status") for record in repositories}
    if not all(isinstance(status, str) for status in statuses):
        return "PENDING"
    if not statuses.issubset(SOURCE_COVERAGE_STATES) or "PENDING" in statuses:
        return "PENDING"
    if statuses == {"COMPLETE_SOURCE"}:
        return "COMPLETE_SOURCE"
    if statuses == {"SOURCE_UNAVAILABLE"}:
        return "SOURCE_UNAVAILABLE"
    return "PARTIAL_SOURCE"


def _validate_source_provenance(
    items: Any, label: str, result: ValidationResult, *, require_nonempty: bool
) -> None:
    _validate_evidence_items(items, label, result, require_nonempty=require_nonempty)


def _validate_source_coverage(
    manifest: Any,
    context: Any,
    coverage: Any,
    result: ValidationResult,
    *,
    require_complete: bool,
) -> None:
    if not isinstance(manifest, dict):
        return
    if "source_coverage" not in manifest:
        message = (
            "review-manifest.json has no source_coverage profile; source completeness "
            "is UNKNOWN for this legacy schema-v1 bundle"
        )
        result.error(message) if require_complete and manifest.get("mode") in SOURCE_REVIEW_MODES else result.warn(message)
        return
    source_coverage = manifest.get("source_coverage")
    label = "review-manifest.json.source_coverage"
    if not isinstance(source_coverage, dict):
        result.error(f"{label} must be an object")
        return
    _require_keys(source_coverage, ("profile", "aggregate", "repositories"), label, result)
    if source_coverage.get("profile") != SOURCE_COVERAGE_PROFILE:
        result.error(f"{label}.profile must be {SOURCE_COVERAGE_PROFILE}")
    aggregate = source_coverage.get("aggregate")
    if not isinstance(aggregate, str) or aggregate not in SOURCE_COVERAGE_STATES:
        result.error(f"{label}.aggregate must be one of {sorted(SOURCE_COVERAGE_STATES)}")
    repositories = source_coverage.get("repositories")
    if not isinstance(repositories, list):
        result.error(f"{label}.repositories must be an array")
        return

    seen: set[tuple[str, str, str]] = set()
    component_statuses: dict[str, list[str]] = {}
    for index, repository in enumerate(repositories):
        row = f"{label}.repositories[{index}]"
        if not isinstance(repository, dict):
            result.error(f"{row} must be an object")
            continue
        _require_keys(
            repository,
            (
                "component",
                "repository",
                "scope",
                "status",
                "revision",
                "acquisition",
                "reason",
                "provenance",
            ),
            row,
            result,
        )
        for key in ("component", "repository", "scope", "reason"):
            if not _nonempty_string(repository.get(key)):
                result.error(f"{row}.{key} must be a non-empty string")
        component = str(repository.get("component", ""))
        identity = (
            component,
            str(repository.get("repository", "")),
            str(repository.get("scope", "")),
        )
        if identity in seen:
            result.error(f"{row} duplicates repository inventory record {identity!r}")
        else:
            seen.add(identity)
        status = repository.get("status")
        acquisition = repository.get("acquisition")
        revision = repository.get("revision")
        if not isinstance(status, str) or status not in SOURCE_COVERAGE_STATES:
            result.error(f"{row}.status must be one of {sorted(SOURCE_COVERAGE_STATES)}")
        else:
            component_statuses.setdefault(component, []).append(str(status))
        if not isinstance(acquisition, str) or acquisition not in SOURCE_ACQUISITION_STATES:
            result.error(
                f"{row}.acquisition must be one of {sorted(SOURCE_ACQUISITION_STATES)}"
            )
        available = isinstance(status, str) and status in {"COMPLETE_SOURCE", "PARTIAL_SOURCE"}
        if available:
            if acquisition == "NONE":
                result.error(f"{row}.acquisition cannot be NONE when source is available")
            if not isinstance(revision, str) or not FULL_GIT_REVISION_RE.match(revision):
                result.error(f"{row}.revision must be a full immutable Git object id")
            _validate_source_provenance(
                repository.get("provenance"),
                f"{row}.provenance",
                result,
                require_nonempty=True,
            )
        elif status == "SOURCE_UNAVAILABLE":
            if acquisition != "NONE":
                result.error(f"{row}.acquisition must be NONE when source is unavailable")
            if revision not in (None, ""):
                result.error(f"{row}.revision must be empty when source is unavailable")
            _validate_source_provenance(
                repository.get("provenance"),
                f"{row}.provenance",
                result,
                require_nonempty=True,
            )
        else:
            _validate_source_provenance(
                repository.get("provenance", []),
                f"{row}.provenance",
                result,
                require_nonempty=False,
            )

    derived = derive_source_aggregate(repositories)
    if isinstance(aggregate, str) and aggregate in SOURCE_COVERAGE_STATES and aggregate != derived:
        result.error(
            f"{label}.aggregate is {aggregate}, but repository inventory derives {derived}"
        )

    mode = manifest.get("mode")
    if mode not in SOURCE_REVIEW_MODES:
        return
    if aggregate == "PENDING":
        message = f"{label}.aggregate remains PENDING"
        result.error(message) if require_complete else result.warn(message)
    if require_complete and not repositories:
        result.error(f"{label}.repositories cannot be empty to complete {mode} mode")
    if require_complete:
        capabilities = manifest.get("capabilities", {})
        for capability_name in ("git_history", "github"):
            capability = capabilities.get(capability_name, {}) if isinstance(capabilities, dict) else {}
            if isinstance(capability, dict) and capability.get("status") == "PENDING":
                result.error(
                    f"review-manifest.json.capabilities.{capability_name}.status must be resolved"
                )

    if require_complete and isinstance(coverage, dict):
        covered_components = {s.get("component") for s in _list(coverage.get("surfaces")) if isinstance(s, dict)}
        for component in component_statuses:
            if component not in covered_components:
                result.error(f"source component {component!r} has no coverage disposition")
        for index, surface in enumerate(_list(coverage.get("surfaces"))):
            if not isinstance(surface, dict):
                continue
            component = str(surface.get("component", ""))
            statuses = component_statuses.get(component)
            if not statuses:
                result.error(
                    f"coverage.json.surfaces[{index}].component {component!r} "
                    "has no source repository inventory record"
                )
                continue
            if set(statuses) == {"SOURCE_UNAVAILABLE"} and surface.get("status") not in {
                "DEFERRED",
                "NOT_APPLICABLE",
            }:
                evidence = _list(surface.get("evidence"))
                if not evidence or not all(
                    isinstance(item, str)
                    and len(item) > len("runtime:")
                    and item.startswith("runtime:")
                    for item in evidence
                ):
                    result.error(
                        f"coverage.json.surfaces[{index}] cannot be {surface.get('status')} "
                        f"because all source for {component!r} is unavailable"
                    )

    if require_complete and aggregate in {"PARTIAL_SOURCE", "SOURCE_UNAVAILABLE"}:
        gaps = context.get("gaps") if isinstance(context, dict) else None
        structured_source_gaps = [
            gap
            for gap in _list(gaps)
            if isinstance(gap, dict)
            and str(gap.get("type", gap.get("kind", ""))).upper() == "SOURCE"
        ]
        unavailable_components = {
            str(record.get("component", ""))
            for record in repositories
            if isinstance(record, dict)
            and record.get("status") == "SOURCE_UNAVAILABLE"
        }
        partial_components = {
            str(record.get("component", ""))
            for record in repositories
            if isinstance(record, dict)
            and record.get("status") == "PARTIAL_SOURCE"
        }
        for component in unavailable_components | partial_components:
            matching_gaps = [
                gap
                for gap in structured_source_gaps
                if gap.get("component") == component
            ]
            if not matching_gaps:
                result.error(
                    f"context.json.gaps requires a named SOURCE gap for component {component!r}"
                )
            elif not any(_nonempty_string(gap.get("reason")) for gap in matching_gaps):
                result.error(f"SOURCE gap for component {component!r} requires a concrete reason")
            surfaces = [
                surface
                for surface in _list(coverage.get("surfaces") if isinstance(coverage, dict) else [])
                if isinstance(surface, dict)
                and (
                    surface.get("component") == component
                    or str(surface.get("component", "")).startswith(component + " ")
                )
            ]
            if not surfaces:
                result.error(
                    f"coverage.json requires at least one surface for missing-source component {component!r}"
                )
            elif not any(surface.get("status") == "DEFERRED" for surface in surfaces):
                result.error(
                    f"coverage.json requires DEFERRED coverage for missing-source component {component!r}"
                )
            affected_ids = {
                str(surface.get("id"))
                for surface in surfaces
                if surface.get("status") == "DEFERRED"
            }
            linked_ids = {
                str(surface_id)
                for gap in matching_gaps
                for surface_id in _list(gap.get("affected_surface_ids"))
            }
            if affected_ids and not affected_ids.issubset(linked_ids):
                result.error(
                    f"SOURCE gap for component {component!r} must link its DEFERRED coverage IDs"
                )
        for component in partial_components:
            if not any(gap.get("component") == component for gap in structured_source_gaps):
                result.error(
                    f"context.json.gaps requires a named SOURCE gap for partial component {component!r}"
                )

    if require_complete and any(
        isinstance(record, dict)
        and record.get("acquisition") in {"GITHUB_MCP", "MIXED"}
        for record in repositories
    ):
        github = manifest.get("capabilities", {}).get("github", {})
        if not isinstance(github, dict) or github.get("status") != "AVAILABLE":
            result.error(
                "capabilities.github.status must be AVAILABLE when source uses GITHUB_MCP"
            )
        github_sources = [
            source
            for source in _list(manifest.get("sources"))
            if isinstance(source, dict) and str(source.get("kind", "")).lower() == "github"
        ]
        if not github_sources:
            result.error("manifest sources require immutable github provenance for GITHUB_MCP source")
        for record in repositories:
            if not isinstance(record, dict) or record.get("acquisition") not in {"GITHUB_MCP", "MIXED"}:
                continue
            repository_name = str(record.get("repository", ""))
            revision = str(record.get("revision", ""))
            matching = [
                source
                for source in github_sources
                if repository_name in str(source.get("location", ""))
                and revision in str(source.get("location", ""))
            ]
            if not matching:
                result.error(
                    f"GITHUB_MCP source for repository {repository_name!r} requires matching immutable github provenance"
                )


def _validate_context(payload: Any, result: ValidationResult) -> None:
    label = "context.json"
    if not _validate_schema(payload, label, result):
        return
    required = (
        "project",
        "purpose",
        "architecture",
        "tech_stack",
        "actors",
        "sensitive_data",
        "environments",
        "domains",
        "authentication",
        "authorization",
        "integrations",
        "trust_boundaries",
        "gaps",
    )
    _require_keys(payload, required, label, result)
    for key in required:
        if key not in payload:
            continue
        if key in {"project", "purpose", "architecture"}:
            if not isinstance(payload[key], str):
                result.error(f"{label}.{key} must be a string")
        elif not isinstance(payload[key], list):
            result.error(f"{label}.{key} must be an array")


def _validate_finding(
    finding: Any,
    index: int,
    seen_ids: set[str],
    result: ValidationResult,
) -> str | None:
    label = f"findings.json.findings[{index}]"
    if not isinstance(finding, dict):
        result.error(f"{label} must be an object")
        return None
    required = (
        "id",
        "title",
        "status",
        "severity",
        "confidence",
        "likelihood",
        "category",
        "root_cause",
        "data_flow",
        "affected_locations",
        "evidence",
        "attack_prerequisites",
        "counterevidence",
        "unknowns",
        "reach",
        "production_exposure",
        "remediation",
        "verification",
        "jira",
    )
    _require_keys(finding, required, label, result)
    finding_id = finding.get("id")
    if not _nonempty_string(finding_id) or not FINDING_ID_RE.match(finding_id):
        result.error(f"{label}.id must match F-NNN")
        finding_id = None
    elif finding_id in seen_ids:
        result.error(f"duplicate finding id: {finding_id}")
    else:
        seen_ids.add(finding_id)
    for key in ("title", "category"):
        if not _nonempty_string(finding.get(key)):
            result.error(f"{label}.{key} must be a non-empty string")
    status = finding.get("status")
    severity = finding.get("severity")
    if status not in FINDING_STATES:
        result.error(f"{label}.status must be one of {sorted(FINDING_STATES)}")
    if severity not in SEVERITIES:
        result.error(f"{label}.severity must be one of {sorted(SEVERITIES)}")
    if finding.get("confidence") not in CONFIDENCES:
        result.error(f"{label}.confidence must be one of {sorted(CONFIDENCES)}")
    _validate_likelihood(
        finding.get("likelihood"), f"{label}.likelihood", result
    )
    if status == "INFO" and severity != "INFO":
        result.error(f"{label}: INFO status requires INFO severity")
    if status == "CONFIRMED" and severity == "INFO":
        result.error(f"{label}: CONFIRMED finding cannot have INFO severity")

    for key in (
        "affected_locations",
        "attack_prerequisites",
        "counterevidence",
        "unknowns",
    ):
        if not isinstance(finding.get(key), list):
            result.error(f"{label}.{key} must be an array")
    _validate_reach(
        finding.get("reach"),
        f"{label}.reach",
        finding_id,
        status,
        result,
    )
    evidence = finding.get("evidence")
    if not isinstance(evidence, dict):
        result.error(f"{label}.evidence must be an object")
        evidence = {}
    for link in EVIDENCE_LINKS:
        _validate_evidence_items(
            evidence.get(link, []),
            f"{label}.evidence.{link}",
            result,
            require_nonempty=status == "CONFIRMED",
        )

    production = finding.get("production_exposure")
    if not isinstance(production, dict):
        result.error(f"{label}.production_exposure must be an object")
    else:
        if production.get("status") not in PRODUCTION_STATES:
            result.error(
                f"{label}.production_exposure.status must be one of "
                f"{sorted(PRODUCTION_STATES)}"
            )
        if not _nonempty_string(production.get("reason")):
            result.error(f"{label}.production_exposure.reason is required")

    verification = finding.get("verification")
    if not isinstance(verification, dict):
        result.error(f"{label}.verification must be an object")
    elif verification.get("status") not in VERIFICATION_STATES:
        result.error(
            f"{label}.verification.status must be one of {sorted(VERIFICATION_STATES)}"
        )
    jira = finding.get("jira")
    if not isinstance(jira, dict):
        result.error(f"{label}.jira must be an object")
    elif jira.get("status") not in JIRA_STATES:
        result.error(f"{label}.jira.status must be one of {sorted(JIRA_STATES)}")

    if status == "CONFIRMED":
        for key in ("root_cause", "data_flow", "remediation"):
            if not _nonempty_string(finding.get(key)):
                result.error(f"{label}.{key} is required for CONFIRMED findings")
        if not _list(finding.get("affected_locations")):
            result.error(f"{label}.affected_locations is required for CONFIRMED findings")
        for location_index, location in enumerate(_list(finding.get("affected_locations"))):
            if not isinstance(location, str) or not LOCATION_RE.match(location):
                result.error(
                    f"{label}.affected_locations[{location_index}] must be path:line, "
                    "path:start-end, or runtime:<id>"
                )
        for unknown_index, unknown in enumerate(_list(finding.get("unknowns"))):
            if isinstance(unknown, dict) and unknown.get("load_bearing") is True:
                result.error(
                    f"{label}.unknowns[{unknown_index}] is load-bearing; "
                    "finding cannot be CONFIRMED"
                )
    elif status in {"CANDIDATE", "DEFERRED"} and not _list(finding.get("unknowns")):
        result.error(f"{label}.{status} requires at least one named unknown")
    elif status == "REJECTED" and not _list(finding.get("counterevidence")):
        result.error(f"{label}.REJECTED requires counterevidence")
    return finding_id


def _validate_findings(payload: Any, result: ValidationResult) -> tuple[set[str], dict[str, str]]:
    label = "findings.json"
    if not _validate_schema(payload, label, result):
        return set(), {}
    if not isinstance(payload.get("findings"), list):
        result.error(f"{label}.findings must be an array")
        return set(), {}
    ids: set[str] = set()
    statuses: dict[str, str] = {}
    for index, finding in enumerate(payload["findings"]):
        finding_id = _validate_finding(finding, index, ids, result)
        if finding_id:
            statuses[finding_id] = str(finding.get("status", ""))
    for index, finding in enumerate(payload["findings"]):
        if not isinstance(finding, dict):
            continue
        reach = finding.get("reach")
        if not isinstance(reach, dict):
            continue
        chains = reach.get("chains", [])
        if not isinstance(chains, list):
            continue
        for chain_index, chain in enumerate(chains):
            if not isinstance(chain, dict):
                continue
            chain_id = chain.get("finding_id")
            if _nonempty_string(chain_id) and chain_id not in ids:
                result.error(
                    f"findings.json.findings[{index}].reach.chains[{chain_index}] "
                    f"references unknown finding id: {chain_id}"
                )
    return ids, statuses


def _validate_coverage(
    payload: Any,
    finding_ids: set[str],
    finding_statuses: dict[str, str],
    result: ValidationResult,
    *,
    require_complete: bool,
) -> set[str]:
    label = "coverage.json"
    if not _validate_schema(payload, label, result):
        return set()
    surfaces = payload.get("surfaces")
    if not isinstance(surfaces, list):
        result.error(f"{label}.surfaces must be an array")
        return set()
    seen: set[str] = set()
    referenced_findings: set[str] = set()
    for index, surface in enumerate(surfaces):
        row = f"{label}.surfaces[{index}]"
        if not isinstance(surface, dict):
            result.error(f"{row} must be an object")
            continue
        _require_keys(
            surface,
            (
                "id",
                "surface",
                "component",
                "risk_families",
                "status",
                "evidence",
                "finding_ids",
                "reason",
            ),
            row,
            result,
        )
        surface_id = surface.get("id")
        if not _nonempty_string(surface_id) or not SURFACE_ID_RE.match(surface_id):
            result.error(f"{row}.id must match S-NNN")
        elif surface_id in seen:
            result.error(f"duplicate coverage surface id: {surface_id}")
        else:
            seen.add(surface_id)
        for key in ("surface", "component", "reason"):
            if not _nonempty_string(surface.get(key)):
                result.error(f"{row}.{key} must be a non-empty string")
        for key in ("risk_families", "evidence", "finding_ids"):
            if not isinstance(surface.get(key), list):
                result.error(f"{row}.{key} must be an array")
        if require_complete:
            if not _strings(surface.get("risk_families")):
                result.error(f"{row}.risk_families must identify applicable risks")
            if surface.get("status") in {"REVIEWED", "REJECTED", "NOT_APPLICABLE", "FINDING"} and not _evidence(surface.get("evidence")):
                result.error(f"{row} requires non-empty evidence for its disposition")
        status = surface.get("status")
        if status not in COVERAGE_STATES:
            result.error(f"{row}.status must be one of {sorted(COVERAGE_STATES)}")
        if status == "PENDING":
            message = f"{row} remains PENDING"
            result.error(message) if require_complete else result.warn(message)
        row_finding_ids = _list(surface.get("finding_ids"))
        for finding_id in row_finding_ids:
            if finding_id not in finding_ids:
                result.error(f"{row} references unknown finding id: {finding_id}")
            else:
                referenced_findings.add(finding_id)
        if status == "FINDING" and not row_finding_ids:
            result.error(f"{row}: FINDING status requires finding_ids")
        if status != "FINDING" and row_finding_ids:
            result.warn(f"{row}: non-FINDING surface references finding_ids")
    for finding_id, status in finding_statuses.items():
        if status == "CONFIRMED" and finding_id not in referenced_findings:
            result.error(f"CONFIRMED finding {finding_id} is not linked from coverage.json")
    return seen


def _validate_optional_artifact(
    payload: Any, filename: str, finding_ids: set[str], result: ValidationResult
) -> None:
    if not _validate_schema(payload, filename, result):
        return
    status = payload.get("status")
    if status not in OPTIONAL_PHASE_STATES:
        result.error(f"{filename}.status must be one of {sorted(OPTIONAL_PHASE_STATES)}")
    if filename == "jira-cross-reference.json":
        base_url = payload.get("base_url")
        if not isinstance(base_url, str):
            result.error(f"{filename}.base_url must be a string")
        elif base_url and not base_url.startswith("https://"):
            # Rendered as a link in reports; refuse other schemes and plaintext transport.
            result.error(f"{filename}.base_url must be empty or an https:// URL")
        if not isinstance(payload.get("queries"), list):
            result.error(f"{filename}.queries must be an array")
    elif filename == "verification.json" and not isinstance(payload.get("target"), str):
        result.error(f"{filename}.target must be a string")
    collection_key = {
        "challenge.json": "challenges",
        "jira-cross-reference.json": "matches",
        "verification.json": "results",
    }[filename]
    records = payload.get(collection_key)
    if not isinstance(records, list):
        result.error(f"{filename}.{collection_key} must be an array")
        return
    seen_record_ids: set[str] = set()
    for index, record in enumerate(records):
        label = f"{filename}.{collection_key}[{index}]"
        if not isinstance(record, dict):
            result.error(f"{label} must be an object")
            continue
        finding_id = record.get("finding_id")
        if finding_id not in finding_ids:
            result.error(f"{label} references unknown finding id: {finding_id}")
        elif finding_id in seen_record_ids:
            result.error(f"{filename} has duplicate record for finding: {finding_id}")
        else:
            seen_record_ids.add(finding_id)
        if filename == "challenge.json":
            if record.get("verdict") not in CHALLENGE_VERDICTS:
                result.error(
                    f"{label}.verdict must be one of {sorted(CHALLENGE_VERDICTS)}"
                )
            if not _nonempty_string(record.get("rationale")):
                result.error(f"{label}.rationale must be a non-empty string")
            for key in ("counterevidence", "residual_unknowns"):
                if not isinstance(record.get(key), list):
                    result.error(f"{label}.{key} must be an array")
        elif filename == "jira-cross-reference.json":
            if record.get("status") not in JIRA_STATES:
                result.error(f"{label}.status must be one of {sorted(JIRA_STATES)}")
            if not isinstance(record.get("tickets"), list):
                result.error(f"{label}.tickets must be an array")
            if not isinstance(record.get("notes"), str):
                result.error(f"{label}.notes must be a string")
        elif filename == "verification.json":
            verification_status = record.get("status")
            if verification_status not in VERIFICATION_STATES:
                result.error(
                    f"{label}.status must be one of {sorted(VERIFICATION_STATES)}"
                )
            if not isinstance(record.get("evidence"), list):
                result.error(f"{label}.evidence must be an array")
            if not _nonempty_string(record.get("analysis")):
                result.error(f"{label}.analysis must be a non-empty string")
            if verification_status != "NOT_TESTED" and not _nonempty_string(
                payload.get("target")
            ):
                result.error(
                    f"{filename}.target is required when verification was attempted"
                )


def _validate_test_plan(
    payload: Any, finding_ids: set[str], result: ValidationResult
) -> dict[str, set[str]]:
    filename = "test-plan.json"
    linked: dict[str, set[str]] = {}
    if not _validate_schema(payload, filename, result):
        return linked
    _require_keys(
        payload,
        (
            "status",
            "profile",
            "environment",
            "safety",
            "access_paths",
            "tests",
            "accounts_and_devices",
            "gaps",
        ),
        filename,
        result,
    )
    if payload.get("status") not in TEST_PLAN_STATES:
        result.error(f"{filename}.status must be one of {sorted(TEST_PLAN_STATES)}")
    for key in ("profile", "environment"):
        if not isinstance(payload.get(key), str):
            result.error(f"{filename}.{key} must be a string")

    safety = payload.get("safety")
    if not isinstance(safety, dict):
        result.error(f"{filename}.safety must be an object")
    else:
        _require_keys(
            safety,
            (
                "authorization_scope",
                "allowed_actions",
                "prohibited_actions",
                "request_limits",
                "credential_handling",
            ),
            f"{filename}.safety",
            result,
        )
        for key in ("authorization_scope", "request_limits", "credential_handling"):
            if key in safety and not isinstance(safety[key], str):
                result.error(f"{filename}.safety.{key} must be a string")
        for key in ("allowed_actions", "prohibited_actions"):
            if key in safety and not isinstance(safety[key], list):
                result.error(f"{filename}.safety.{key} must be an array")

    access_paths = payload.get("access_paths")
    access_ids: set[str] = set()
    access_freshness: dict[str, str] = {}
    access_evidence: dict[str, list[Any]] = {}
    access_base_urls: dict[str, str] = {}
    if not isinstance(access_paths, list):
        result.error(f"{filename}.access_paths must be an array")
    else:
        for index, access in enumerate(access_paths):
            label = f"{filename}.access_paths[{index}]"
            if not isinstance(access, dict):
                result.error(f"{label} must be an object")
                continue
            _require_keys(
                access,
                (
                    "id",
                    "name",
                    "base_url",
                    "path_prefix",
                    "network",
                    "authentication",
                    "credential_reference",
                    "freshness",
                    "evidence",
                ),
                label,
                result,
            )
            access_id = access.get("id")
            if not _nonempty_string(access_id):
                result.error(f"{label}.id must be a non-empty string")
            elif access_id in access_ids:
                result.error(f"duplicate access path id: {access_id}")
            else:
                access_ids.add(access_id)
                access_freshness[access_id] = str(access.get("freshness", ""))
                access_evidence[access_id] = _list(access.get("evidence"))
                access_base_urls[access_id] = str(access.get("base_url", ""))
            if not _nonempty_string(access.get("name")):
                result.error(f"{label}.name must be a non-empty string")
            for key in (
                "base_url",
                "path_prefix",
                "network",
                "authentication",
                "credential_reference",
            ):
                if key in access and not isinstance(access[key], str):
                    result.error(f"{label}.{key} must be a string")
            if access.get("freshness") not in ACCESS_FRESHNESS_STATES:
                result.error(
                    f"{label}.freshness must be one of {sorted(ACCESS_FRESHNESS_STATES)}"
                )
            if not isinstance(access.get("evidence"), list):
                result.error(f"{label}.evidence must be an array")

    tests = payload.get("tests")
    if not isinstance(tests, list):
        result.error(f"{filename}.tests must be an array")
    else:
        seen_test_ids: set[str] = set()
        string_fields = (
            "priority",
            "objective",
            "access_path",
            "method",
            "path",
            "baseline_request",
            "request",
            "controlled_change",
            "expected_vulnerable",
            "expected_secure",
            "cleanup",
            "disposition_reason",
        )
        list_fields = ("prerequisites", "observations", "evidence")
        for index, test in enumerate(tests):
            label = f"{filename}.tests[{index}]"
            if not isinstance(test, dict):
                result.error(f"{label} must be an object")
                continue
            _require_keys(
                test,
                ("id", "finding_id", "status", *string_fields, *list_fields),
                label,
                result,
            )
            test_id = test.get("id")
            if not _nonempty_string(test_id):
                result.error(f"{label}.id must be a non-empty string")
            elif test_id in seen_test_ids:
                result.error(f"duplicate test id: {test_id}")
            else:
                seen_test_ids.add(test_id)
            finding_id = test.get("finding_id")
            if finding_id not in finding_ids:
                result.error(f"{label} references unknown finding id: {finding_id}")
            status = test.get("status")
            if status not in TEST_ENTRY_STATES:
                result.error(f"{label}.status must be one of {sorted(TEST_ENTRY_STATES)}")
            elif isinstance(finding_id, str):
                linked.setdefault(finding_id, set()).add(status)
            for key in string_fields:
                if key in test and not isinstance(test[key], str):
                    result.error(f"{label}.{key} must be a string")
            for key in list_fields:
                if key in test and not isinstance(test[key], list):
                    result.error(f"{label}.{key} must be an array")
            access_id = test.get("access_path")
            if _nonempty_string(access_id) and access_id not in access_ids:
                result.error(f"{label}.access_path references unknown id: {access_id}")
            if status == "READY":
                for key in string_fields:
                    if not _nonempty_string(test.get(key)):
                        result.error(f"{label}.{key} is required for READY tests")
                for key in list_fields:
                    if not _list(test.get(key)):
                        result.error(f"{label}.{key} is required for READY tests")
                if access_freshness.get(str(access_id)) not in {
                    "VERIFIED",
                    "SOURCE_ONLY",
                }:
                    result.error(
                        f"{label}.access_path must be VERIFIED or SOURCE_ONLY "
                        "for READY tests"
                    )
                if not access_evidence.get(str(access_id)):
                    result.error(
                        f"{label}.access_path requires current evidence for READY tests"
                    )
                if not _nonempty_string(access_base_urls.get(str(access_id))):
                    result.error(
                        f"{label}.access_path requires a base URL for READY tests"
                    )
            elif status == "BLOCKED" and not _nonempty_string(test.get("objective")):
                result.error(f"{label}.objective must name what is blocked")

    for key in ("accounts_and_devices", "gaps"):
        if not isinstance(payload.get(key), list):
            result.error(f"{filename}.{key} must be an array")
    if payload.get("status") == "READY":
        for finding_id, dispositions in linked.items():
            if dispositions.difference({"READY", "NOT_APPLICABLE"}):
                result.error(
                    f"{filename}.status cannot be READY while {finding_id} "
                    "has a draft or blocked test"
                )
    return linked


def _source_kinds(manifest: Any) -> set[str]:
    if not isinstance(manifest, dict):
        return set()
    return {
        str(source.get("kind", "")).lower()
        for source in _list(manifest.get("sources"))
        if isinstance(source, dict) and _nonempty_string(source.get("kind"))
    }


def _validate_default_references(
    manifest: Any,
    context: Any,
    findings: list[Any],
    jira_artifact: Any,
    result: ValidationResult,
) -> None:
    if not isinstance(manifest, dict):
        return
    capabilities = manifest.get("capabilities")
    if not isinstance(capabilities, dict):
        return
    source_kinds = _source_kinds(manifest)
    github = capabilities.get("github")
    if isinstance(github, dict):
        github_status = github.get("status")
        if github_status == "PENDING":
            result.error(
                "review-manifest.json.capabilities.github.status must be resolved "
                "after attempting remote source access"
            )
        if github_status == "AVAILABLE" and "github" not in source_kinds:
            result.error(
                "review-manifest.json.sources requires consulted github provenance"
            )

    mode = manifest.get("mode")
    if mode not in DEFAULT_REFERENCE_MODES:
        return
    resolved: dict[str, str] = {}
    for name in ("wiki", "jira"):
        entry = capabilities.get(name)
        if not isinstance(entry, dict):
            result.error(f"review-manifest.json.capabilities.{name} is required")
            continue
        status = entry.get("status")
        resolved[name] = str(status)
        if status in {"PENDING", "NOT_REQUESTED"}:
            result.error(
                f"review-manifest.json.capabilities.{name}.status must be resolved "
                f"for {mode} mode; {status} is not a completed disposition"
            )
        if status == "AVAILABLE" and name not in source_kinds:
            result.error(
                f"review-manifest.json.sources requires consulted {name} provenance"
            )

    if not isinstance(context, dict):
        return
    for key in ("purpose", "architecture"):
        if not _nonempty_string(context.get(key)):
            result.error(f"context.json.{key} is required to complete {mode} mode")

    jira_status = resolved.get("jira")
    if not isinstance(jira_artifact, dict):
        return
    artifact_status = jira_artifact.get("status")
    if jira_status == "AVAILABLE":
        if artifact_status not in {"COMPLETED", "PARTIAL"}:
            result.error(
                "jira-cross-reference.json.status must be COMPLETED or PARTIAL "
                "when Jira is available"
            )
        if not _list(jira_artifact.get("queries")):
            result.error(
                "jira-cross-reference.json.queries must record the exact searches run"
            )
        matches = {
            str(match.get("finding_id")): match
            for match in _list(jira_artifact.get("matches"))
            if isinstance(match, dict)
        }
        for finding in findings:
            if not isinstance(finding, dict) or finding.get("status") not in {
                "CONFIRMED",
                "CANDIDATE",
                "DEFERRED",
            }:
                continue
            finding_id = str(finding.get("id", ""))
            embedded = finding.get("jira")
            embedded_status = (
                embedded.get("status") if isinstance(embedded, dict) else None
            )
            if embedded_status not in {
                "TRACKED",
                "RISK_ACCEPTED",
                "GOVERNANCE_ADJACENT",
                "NOT_IN_JIRA",
            }:
                result.error(
                    f"finding {finding_id} lacks a completed Jira disposition"
                )
            match = matches.get(finding_id)
            if match is None:
                result.error(
                    f"jira-cross-reference.json lacks a match record for {finding_id}"
                )
            elif match.get("status") != embedded_status:
                result.error(
                    f"Jira status mismatch for {finding_id}: finding={embedded_status}, "
                    f"cross-reference={match.get('status')}"
                )
    elif jira_status in {"UNAVAILABLE", "BLOCKED"}:
        if artifact_status != jira_status:
            result.error(
                "jira-cross-reference.json.status must match the Jira capability "
                f"disposition {jira_status}"
            )
        for finding in findings:
            if not isinstance(finding, dict) or finding.get("status") not in {
                "CONFIRMED",
                "CANDIDATE",
                "DEFERRED",
            }:
                continue
            finding_id = str(finding.get("id", ""))
            embedded = finding.get("jira")
            embedded_status = (
                embedded.get("status") if isinstance(embedded, dict) else None
            )
            if embedded_status != jira_status:
                result.error(
                    f"finding {finding_id} Jira status must be {jira_status} "
                    "when the default Jira reference cannot be completed"
                )


def _scan_sensitive_material(payload: Any, label: str, result: ValidationResult) -> None:
    if isinstance(payload, dict):
        forbidden_keys = {
            "authorization_header",
            "raw_authorization",
            "raw_cookie",
            "cookies",
            "password",
            "secret_value",
            "session_token",
        }
        for key, value in payload.items():
            if key.lower() in forbidden_keys and value not in (None, "", [], {}):
                result.error(f"{label} contains forbidden secret-bearing key: {key}")
            _scan_sensitive_material(value, f"{label}.{key}", result)
    elif isinstance(payload, list):
        for index, value in enumerate(payload):
            _scan_sensitive_material(value, f"{label}[{index}]", result)
    elif isinstance(payload, str):
        for pattern in SENSITIVE_PATTERNS:
            if pattern.search(payload):
                result.error(f"{label} appears to contain raw authentication material")
                break


def _validated_session_checkpoint(
    knowledge_dir: Path, manifest: dict, result: ValidationResult
) -> dict[str, Any] | None:
    from session_state import validate_checkpoint_file

    path = Path(str(manifest.get("checkpoint", "")))
    try:
        checkpoint = load_json(path, result) if path.is_file() else None
    except (OSError, UnicodeError) as exc:
        result.error(f"cannot read session checkpoint: {type(exc).__name__}")
        return None
    if not isinstance(checkpoint, dict):
        result.error("session-profile manifest requires an existing valid checkpoint")
        return None

    prior_errors = len(result.errors)
    for key in ("project_id", "intake_id"):
        if checkpoint.get(key) != manifest.get(key):
            result.error(f"session checkpoint {key} differs from manifest")
    if not _same_existing_path(str(checkpoint.get("knowledge_dir", "")), knowledge_dir):
        result.error("session checkpoint Knowledge path differs from manifest bundle")
    if len(result.errors) != prior_errors:
        return None
    try:
        errors = validate_checkpoint_file(path.parent, verify_revisions=True)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        result.error(f"invalid session checkpoint: {type(exc).__name__}")
        return None
    if errors:
        for error in errors:
            result.error(f"session checkpoint: {error}")
        return None

    expected = {repository_key(r) for r in checkpoint["revision_snapshot"]}
    records = [r for r in manifest.get("source_coverage", {}).get("repositories", []) if isinstance(r, dict)]
    actual = {repository_key(r) for r in records}
    # Unavailable components can enter the manifest before they have a checkpoint revision.
    if not {key[:2] for key in expected}.issubset({key[:2] for key in actual}):
        result.error("manifest source inventory must include every classified checkpoint repository")
    if any(repository_key(r) not in expected for r in records if r.get("status") in {"COMPLETE_SOURCE", "PARTIAL_SOURCE"}):
        result.error("manifest source revisions differ from checkpoint revision snapshot")
    return checkpoint if len(result.errors) == prior_errors else None


def _validate_completion_evidence(knowledge_dir: Path, payloads: dict, result: ValidationResult) -> None:
    manifest = payloads.get("review-manifest.json", {})
    mode = manifest.get("mode")
    context = payloads.get("context.json", {})
    coverage = payloads.get("coverage.json", {})
    checkpoint = None
    if manifest.get("orchestration_profile"):
        checkpoint = _validated_session_checkpoint(knowledge_dir, manifest, result)
        result.checkpoint = checkpoint
    if mode not in SOURCE_REVIEW_MODES:
        return
    for field in ("tech_stack", "actors", "sensitive_data", "environments", "authentication", "authorization", "trust_boundaries"):
        if _list(context.get(field)):
            if not all(_nonempty_string(v) or isinstance(v, dict) and _evidence([v]) for v in context[field]):
                result.error(f"context.json.{field} requires meaningful values or evidence objects")
            continue
        applicability = context.get("applicability", {}).get(field, {})
        gaps = [g for g in _list(context.get("gaps")) if isinstance(g, dict) and g.get("field") == field]
        if not (_nonempty_string(applicability.get("reason")) and _evidence(applicability.get("evidence"))) and not any(_nonempty_string(g.get("reason")) and _evidence(g.get("evidence")) for g in gaps):
            result.error(f"context.json.{field} requires context, an evidenced applicability decision, or a named gap")
    agents = manifest.get("capabilities", {}).get("independent_agents", {})
    alias = manifest.get("capabilities", {}).get("subagents", {})
    if alias.get("status") == "AVAILABLE":
        agents = alias
    agent_status = agents.get("status")
    if agent_status not in {"AVAILABLE", "UNAVAILABLE", "BLOCKED"}:
        result.error("independent_agents capability must have a resolved availability disposition")
    authorized = agents.get("authorized")
    if agent_status == "AVAILABLE" and not isinstance(authorized, bool):
        result.error("available independent_agents requires an explicit authorized Boolean")
    challenge = payloads.get("challenge.json", {})
    confirmed = {f.get("id") for f in payloads.get("findings.json", {}).get("findings", []) if isinstance(f, dict) and f.get("status") == "CONFIRMED"}
    if confirmed:
        if agent_status == "AVAILABLE" and authorized is True:
            records = {r.get("finding_id"): r for r in challenge.get("challenges", []) if isinstance(r, dict)}
            if challenge.get("status") not in {"COMPLETED", "PARTIAL"}:
                result.error("confirmed findings require independent challenge results when available and authorized")
            for finding_id in confirmed:
                record = records.get(finding_id, {})
                if record.get("verdict") not in {"CONFIRMED", "DOWNGRADED", "UPGRADED"}:
                    result.error(f"confirmed finding {finding_id} lacks a supporting independent challenge disposition")
        elif challenge.get("status") not in {"NOT_RUN_CAPABILITY_UNAVAILABLE", "UNAVAILABLE", "BLOCKED"} or not _nonempty_string(challenge.get("reason")):
            result.error("unrun finding challenge requires an explicit unavailable/blocked disposition and reason")
    if agent_status == "AVAILABLE" and authorized is True:
        coverage_challenge = challenge.get("coverage", {})
        if mode in DISCOVERY_MODES and (not isinstance(coverage_challenge, dict) or coverage_challenge.get("status") != "PASSED" or not _evidence(coverage_challenge.get("evidence")) or not _nonempty_string(coverage_challenge.get("reason"))):
            result.error("source discovery requires an independent coverage challenge disposition when available and authorized")
        if checkpoint:
            challenged_ids, challenged_coverage = set(), False
            canonical_challenges = {r.get("finding_id"): r for r in challenge.get("challenges", []) if isinstance(r, dict)}
            for dispatch in checkpoint.get("dispatches", []):
                if dispatch.get("status") != "COMPLETED" or str(knowledge_dir / "challenge.json") not in dispatch.get("merged_refs", []):
                    continue
                path = Path(str(dispatch.get("output_ref", "")))
                if not path.is_file():
                    continue
                part = load_json(path, result)
                if not isinstance(part, dict):
                    continue
                raw_records = [part] if isinstance(part.get("finding_id"), str) else _list(part.get("challenges"))
                for raw in raw_records:
                    if not isinstance(raw, dict) or not isinstance(raw.get("finding_id"), str):
                        continue
                    canonical = canonical_challenges.get(raw["finding_id"], {})
                    fields = ("finding_id", "verdict", "rationale", "counterevidence", "residual_unknowns")
                    if canonical and all(raw.get(k) == canonical.get(k) for k in fields):
                        challenged_ids.add(raw["finding_id"])
                raw_coverage = part if part.get("kind") == "COVERAGE_CHALLENGE" else part.get("coverage")
                if isinstance(raw_coverage, dict) and isinstance(coverage_challenge, dict) and raw_coverage.get("status") == "PASSED":
                    challenged_coverage |= all(raw_coverage.get(k) == coverage_challenge.get(k) for k in ("status", "reason", "evidence"))
            if not confirmed.issubset(challenged_ids) or mode in DISCOVERY_MODES and not challenged_coverage:
                result.error("independent finding/coverage claims require completed dispatch outputs merged into challenge.json")
    if mode not in DISCOVERY_MODES:
        return
    units = {u.get("id"): u for u in checkpoint.get("units", []) if isinstance(u, dict)} if checkpoint else {}
    snapshots = {r.get("component"): r for r in checkpoint.get("revision_snapshot", []) if isinstance(r, dict)} if checkpoint else {}
    surface_units = {}
    for surface in _list(coverage.get("surfaces")):
        if not isinstance(surface, dict):
            continue
        sid = surface.get("id")
        assessments = surface.get("risk_assessments")
        if not isinstance(assessments, list) or not assessments:
            result.error(f"coverage {sid} requires one risk_assessment per risk family")
            continue
        families = [a.get("risk_family") for a in assessments if isinstance(a, dict)]
        if not _strings(families) or not _strings(surface.get("risk_families")):
            result.error(f"coverage {sid} risk families must be non-empty strings")
            continue
        if len(families) != len(assessments) or len(set(families)) != len(families) or set(families) != set(surface.get("risk_families", [])):
            result.error(f"coverage {sid} risk_assessments must exactly match its risk_families")
        states = {a.get("status") for a in assessments if isinstance(a, dict) and isinstance(a.get("status"), str)}
        if "PENDING" in states or "DEFERRED" in states and surface.get("status") not in {"DEFERRED", "FINDING"}:
            result.error(f"coverage {sid} hides an unfinished risk assessment")
        for assessment in assessments:
            if not isinstance(assessment, dict):
                continue
            family, state = assessment.get("risk_family"), assessment.get("status")
            label = f"coverage {sid} risk {family}"
            if not isinstance(state, str) or state not in COVERAGE_STATES or state == "PENDING":
                result.error(f"{label} requires a terminal status")
                continue
            if not _nonempty_string(assessment.get("reason")):
                result.error(f"{label} requires a precise reason")
            if state == "DEFERRED":
                if not _strings(assessment.get("unknowns")):
                    result.error(f"{label} requires named unknowns")
            elif not _evidence(assessment.get("evidence")):
                result.error(f"{label} requires non-empty evidence")
            if state in {"REVIEWED", "REJECTED"} and not _strings(assessment.get("controls_reviewed")):
                result.error(f"{label} requires the decisive controls reviewed")
            if state == "FINDING" and (surface.get("status") != "FINDING" or not confirmed.intersection(surface.get("finding_ids", []))):
                result.error(f"{label} requires a FINDING surface linked to a confirmed finding")
            if checkpoint and state in {"REVIEWED", "REJECTED", "FINDING"}:
                ids = assessment.get("unit_ids", [])
                if not _strings(ids):
                    result.error(f"{label} requires completed review unit_ids")
                for unit_id in ids if isinstance(ids, list) else []:
                    unit = units.get(unit_id, {})
                    if unit.get("status") != "DONE" or unit.get("phase") not in {"DISCOVERY", "ELIGIBILITY", "CHALLENGE"} or unit.get("risk_family") != family:
                        result.error(f"{label} references an unfinished, unrelated, or non-review unit {unit_id}")
                    else:
                        surface_units.setdefault((sid, family), []).append(unit)
    inventory = payloads.get(INVENTORY_FILE, {})
    if checkpoint:
        for entry in inventory.get("entries", []) if isinstance(inventory, dict) else []:
            if not isinstance(entry, dict) or entry.get("status") != "IN_SCOPE":
                continue
            root = snapshots.get(entry.get("component"), {}).get("root")
            for family in entry.get("risk_families", []):
                linked = [surface for surface in coverage.get("surfaces", []) if surface.get("id") in entry.get("surface_ids", [])]
                if any(a.get("status") in {"DEFERRED", "NOT_APPLICABLE"} for s in linked for a in s.get("risk_assessments", []) if a.get("risk_family") == family):
                    continue
                paths = {
                    path
                    for sid in entry.get("surface_ids", [])
                    for unit in surface_units.get((sid, family), [])
                    if any(_same_existing_path(root, unit_root) for unit_root in unit.get("repository_roots", []))
                    for path in unit.get("path_scope", [])
                }
                if not set(entry.get("paths", [])).issubset(paths):
                    result.error(f"inventory {entry.get('id')} risk {family} has paths without completed source-review units")


def validate_bundle(knowledge_dir: Path, *, require_complete: bool = True) -> ValidationResult:
    result = ValidationResult()
    payloads = load_bundle(knowledge_dir, result)
    validate_loaded_bundle(knowledge_dir, payloads, result, require_complete=require_complete)
    return result


def validate_loaded_bundle(
    knowledge_dir: Path, payloads: dict[str, Any], result: ValidationResult, *, require_complete: bool
) -> None:
    """Validate the same artifact snapshot that the report will present."""
    knowledge_dir = knowledge_dir.resolve()

    _validate_manifest(payloads.get("review-manifest.json", {}), result)
    _validate_context(payloads.get("context.json", {}), result)
    finding_ids, finding_statuses = _validate_findings(
        payloads.get("findings.json", {}), result
    )
    _validate_coverage(
        payloads.get("coverage.json", {}),
        finding_ids,
        finding_statuses,
        result,
        require_complete=require_complete,
    )
    _validate_source_coverage(
        payloads.get("review-manifest.json", {}),
        payloads.get("context.json", {}),
        payloads.get("coverage.json", {}),
        result,
        require_complete=require_complete,
    )
    for filename in OPTIONAL_FILES:
        if filename in payloads:
            if filename != INVENTORY_FILE:
                _validate_optional_artifact(payloads[filename], filename, finding_ids, result)
    manifest = payloads.get("review-manifest.json", {})
    if isinstance(manifest, dict):
        inventory_coverage = payloads.get("coverage.json", {})
        validate_inventory(payloads.get(INVENTORY_FILE), manifest, inventory_coverage if isinstance(inventory_coverage, dict) else {}, result, require_complete=require_complete)
    test_links = _validate_test_plan(
        payloads.get("test-plan.json", {}), finding_ids, result
    )
    for filename, payload in payloads.items():
        _scan_sensitive_material(payload, filename, result)
    if require_complete:
        manifest = payloads.get("review-manifest.json", {})
        context = payloads.get("context.json", {})
        coverage = payloads.get("coverage.json", {})
        findings = payloads.get("findings.json", {}).get("findings", [])
        mode = manifest.get("mode") if isinstance(manifest, dict) else None
        _validate_completion_evidence(knowledge_dir, payloads, result)
        if mode in {"full", "static", "diff"}:
            if not _list(coverage.get("surfaces")):
                result.error(f"coverage.json.surfaces cannot be empty to complete {mode} mode")
        if mode == "full":
            test_plan = payloads.get("test-plan.json", {})
            if test_plan.get("status") not in {"READY", "PARTIAL"}:
                result.error(
                    "test-plan.json.status must be READY or PARTIAL to complete full mode"
                )
            for finding in findings:
                if finding.get("status") != "CONFIRMED":
                    continue
                finding_id = finding.get("id")
                dispositions = test_links.get(str(finding_id), set())
                if not dispositions.intersection({"READY", "BLOCKED", "NOT_APPLICABLE"}):
                    result.error(
                        f"CONFIRMED finding {finding_id} lacks a non-draft test-plan entry"
                    )
        if mode in {"challenge", "verify"} and not _list(findings):
            result.error(f"findings.json.findings cannot be empty to complete {mode} mode")
        _validate_default_references(
            manifest,
            context,
            findings if isinstance(findings, list) else [],
            payloads.get("jira-cross-reference.json", {}),
            result,
        )


def load_bundle(knowledge_dir: Path, result: ValidationResult | None = None) -> dict[str, Any]:
    bundle: dict[str, Any] = {}
    for filename in (*REQUIRED_FILES, *OPTIONAL_FILES):
        path = knowledge_dir / filename
        if path.exists() or (result is not None and filename in REQUIRED_FILES):
            bundle[filename] = load_json(path, result)
    return bundle
