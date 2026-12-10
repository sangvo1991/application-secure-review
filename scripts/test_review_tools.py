#!/usr/bin/env python3
"""Regression tests for secure-review artifact tools."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

from check_report_links import check_site  # noqa: E402
from init_review import initialize_bundle  # noqa: E402
from merge_challenges import merge_parts  # noqa: E402
from review_common import _same_existing_path, dump_json, load_json, validate_bundle  # noqa: E402


def evidence(location: str, claim: str) -> list[dict[str, str]]:
    return [{"location": location, "claim": claim}]


def confirmed_finding() -> dict:
    return {
        "id": "F-001",
        "title": "Unprotected export exposes another tenant",
        "status": "CONFIRMED",
        "severity": "HIGH",
        "confidence": "HIGH",
        "likelihood": {
            "rating": "MEDIUM",
            "rationale": "Any tenant can reach the route, but exploitation requires another export identifier.",
            "factors": [
                "Eligible attacker population: any authenticated tenant user.",
                "Exposure: the route is present in the production ingress.",
                "Complexity and reliability: one identifier substitution; identifier discovery remains a prerequisite.",
                "Controls: authentication blocks anonymous callers but no tenant ownership check limits access.",
            ],
        },
        "category": "Authorization bypass / IDOR",
        "plain_language_summary": (
            "A signed-in user can change an export ID to view an export belonging "
            "to another tenant."
        ),
        "root_cause": "The export lookup omits tenant ownership enforcement.",
        "data_flow": "tenant-controlled id -> export route -> lookup -> response",
        "affected_locations": ["app/routes.py:40", "app/export.py:88-91"],
        "evidence": {
            "eligible_attacker": evidence("app/routes.py:40", "Any authenticated tenant user can invoke the route."),
            "attacker_controlled_input": evidence("app/routes.py:41", "The request supplies export_id."),
            "entry_point": evidence("deploy/ingress.yaml:22", "The authenticated route is published."),
            "processing": evidence("app/routes.py:44", "export_id is passed unchanged to the service."),
            "controls_reviewed": evidence("app/export.py:87", "The lookup has no tenant predicate or later ownership check."),
            "sink": evidence("app/export.py:88", "The service loads and returns the selected export."),
            "unauthorized_impact": evidence("app/export.py:91", "Another tenant's export bytes are returned."),
        },
        "attack_prerequisites": ["Authenticated tenant account", "Another export identifier"],
        "counterevidence": [],
        "unknowns": [],
        "reach": {
            "identity": "Authenticated tenant user",
            "data": "PRIVATE tenant export contents; one addressable record is proven.",
            "actions": "Download a controlled export owned by another tenant.",
            "escalation": {
                "potential": "MATERIAL",
                "path": [
                    "Authenticated tenant substitutes another tenant's export identifier.",
                    "The service returns export data across the tenant boundary.",
                ],
                "ceiling": "Read-only access to addressable exports belonging to other tenants.",
                "constraints": [
                    "Requires an authenticated tenant account and a target export identifier.",
                    "No write, administrative, or code-execution path is evidenced.",
                ],
                "severity_adjustment": "UNCHANGED",
                "rationale": "The direct cross-tenant confidentiality breach supports HIGH without a second bug.",
            },
            "mitigations": "Authentication limits anonymous access",
        },
        "production_exposure": {
            "status": "YES",
            "reason": "The route is present in the production ingress manifest.",
        },
        "remediation": "Bind the export lookup to the authenticated tenant and add a cross-tenant regression test.",
        "verification": {"status": "NOT_TESTED", "evidence": [], "analysis": "Static evidence only."},
        "jira": {
            "status": "NOT_IN_JIRA",
            "tickets": [],
            "notes": "Project, component, endpoint, and IDOR searches returned no match.",
        },
    }


def ready_test_plan() -> dict:
    return {
        "schema_version": 1,
        "status": "READY",
        "profile": "generic",
        "environment": "beta",
        "safety": {
            "authorization_scope": "Read-only testing with controlled tenant fixtures.",
            "allowed_actions": ["GET controlled export records"],
            "prohibited_actions": ["Create, update, delete, or publish data"],
            "request_limits": "Maximum two comparison requests per identifier.",
            "credential_handling": "Load beta credentials from the approved local curl config.",
        },
        "access_paths": [
            {
                "id": "beta-api",
                "name": "Authenticated beta API",
                "base_url": "https://beta.example.test",
                "path_prefix": "",
                "network": "Company VPN",
                "authentication": "Tenant test session",
                "credential_reference": "Local curl config BETA_REVIEW",
                "freshness": "SOURCE_ONLY",
                "evidence": ["deploy/ingress.yaml:22"],
            }
        ],
        "tests": [
            {
                "id": "T-F-001-A",
                "finding_id": "F-001",
                "status": "READY",
                "priority": "HIGH",
                "objective": "Determine whether tenant A can download tenant B's export.",
                "access_path": "beta-api",
                "method": "GET",
                "path": "/exports/${TEST_EXPORT_ID}",
                "prerequisites": [
                    "Tenant A test session",
                    "Owned and cross-tenant controlled export IDs",
                ],
                "baseline_request": 'curl --config "${AUTH_FILE}" "https://beta.example.test/exports/${OWN_EXPORT_ID}"',
                "request": 'curl --config "${AUTH_FILE}" "https://beta.example.test/exports/${OTHER_EXPORT_ID}"',
                "controlled_change": "Replace only the owned export ID with the controlled cross-tenant ID.",
                "expected_vulnerable": "HTTP 200 returns the other tenant's controlled export bytes.",
                "expected_secure": "HTTP 403 or 404 without export content.",
                "observations": ["Status code", "Content owner marker", "Response length"],
                "cleanup": "None — read-only requests.",
                "disposition_reason": "Current ingress and route evidence support a safe read-only comparison.",
                "evidence": ["deploy/ingress.yaml:22", "app/routes.py:40"],
            }
        ],
        "accounts_and_devices": ["Two controlled beta tenant accounts"],
        "gaps": [],
    }


class ReviewToolsTest(unittest.TestCase):
    def test_existing_artifact_aliases_use_filesystem_identity(self) -> None:
        """Bind-mount aliases must not sever a persisted review-artifact link."""
        with tempfile.TemporaryDirectory() as temp:
            original = Path(temp) / "checkpoint.json"
            alias = Path(temp) / "checkpoint-alias.json"
            original.write_text("{}\n", encoding="utf-8")
            os.link(original, alias)
            self.assertNotEqual(original.resolve(), alias.resolve())
            self.assertTrue(_same_existing_path(original, alias))

    def make_bundle(self, root: Path) -> Path:
        source = root / "source"
        (source / "app").mkdir(parents=True)
        for name in ("routes.py", "export.py"):
            (source / "app" / name).write_text("# synthetic security-review fixture\n" * 100)
        for command in (
            ["init", "-q"], ["add", "."],
            ["-c", "user.name=Fixture", "-c", "user.email=fixture@example.test", "-c", "commit.gpgsign=false", "commit", "-qm", "fixture"],
            ["remote", "add", "origin", "git@example.test:fixture/web.git"],
        ):
            subprocess.run(["git", "-C", str(source), *command], check=True, capture_output=True)
        revision = subprocess.run(["git", "-C", str(source), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
        knowledge = root / "Knowledge"
        initialize_bundle(
            knowledge,
            project="fixture",
            mode="static",
            scope=".",
            revision="deadbeef",
            scope_kind="SYSTEM",
        )
        manifest_path = knowledge / "review-manifest.json"
        manifest = load_json(manifest_path)
        manifest["capabilities"]["git_history"] = {
            "status": "AVAILABLE",
            "reason": "Clean local Git history is available at an immutable revision",
        }
        manifest["capabilities"]["github"] = {
            "status": "NOT_REQUESTED",
            "reason": "All in-scope source is available locally",
        }
        manifest["source_coverage"] = {
            "profile": "source-review-v1",
            "aggregate": "COMPLETE_SOURCE",
            "repositories": [
                {
                    "component": "web",
                    "repository": "git@example.test:fixture/web.git",
                    "scope": ".",
                    "status": "COMPLETE_SOURCE",
                    "revision": revision,
                    "acquisition": "LOCAL",
                    "reason": "Clean synchronized local checkout reviewed in full.",
                    "provenance": [
                        {
                            "location": "app/routes.py:1-100",
                            "claim": "Current web source was reviewed at the recorded revision.",
                        }
                    ],
                }
            ],
        }
        manifest["capabilities"]["wiki"] = {
            "status": "AVAILABLE",
            "reason": "Project wiki is readable through the configured MCP",
        }
        manifest["capabilities"]["independent_agents"] = {
            "status": "UNAVAILABLE", "reason": "No independent reviewer in the fixture.",
        }
        manifest["capabilities"]["jira"] = {
            "status": "AVAILABLE",
            "reason": "Project Jira is readable through the configured MCP",
        }
        manifest["sources"] = [
            {
                "kind": "wiki",
                "location": "wiki://fixture/architecture",
                "claim": "Documents the tenant export workflow and ownership model.",
            },
            {
                "kind": "jira",
                "location": "JQL: project = FIXTURE AND text ~ IDOR",
                "claim": "No existing or in-progress cross-tenant export bug matched.",
            },
        ]
        dump_json(manifest_path, manifest)
        context_path = knowledge / "context.json"
        context = load_json(context_path)
        context.update(
            {
                "purpose": "Serve tenant exports.",
                "architecture": "Web service behind an authenticated ingress.",
                "tech_stack": ["Python"],
                "actors": ["Tenant user"],
                "sensitive_data": ["Tenant export"],
                "environments": ["test", "production"],
                "domains": ["example.test"],
                "authentication": ["Session cookie"],
                "authorization": ["Tenant ownership"],
                "integrations": [],
                "trust_boundaries": ["Browser to web service"],
                "gaps": [],
            }
        )
        dump_json(context_path, context)
        dump_json(
            knowledge / "findings.json",
            {"schema_version": 1, "findings": [confirmed_finding()]},
        )
        dump_json(
            knowledge / "coverage.json",
            {
                "schema_version": 1,
                "surfaces": [
                    {
                        "id": "S-001",
                        "surface": "Export route",
                        "component": "web",
                        "risk_families": ["IDOR"],
                        "status": "FINDING",
                        "evidence": ["app/routes.py:40"],
                        "finding_ids": ["F-001"],
                        "reason": "Confirmed cross-tenant export access.",
                        "inventory_ids": ["I-fixture"],
                        "risk_assessments": [{
                            "risk_family": "IDOR", "status": "FINDING",
                            "evidence": ["app/routes.py:40", "app/export.py:88"],
                            "reason": "Cross-tenant export access is confirmed.",
                            "controls_reviewed": ["Session and tenant-ownership checks"],
                            "unknowns": [], "unit_ids": [],
                        }],
                    }
                ],
            },
        )
        dump_json(
            knowledge / "jira-cross-reference.json",
            {
                "schema_version": 1,
                "status": "COMPLETED",
                "base_url": "https://jira.example.test",
                "queries": [
                    {
                        "jql": "project = FIXTURE AND text ~ IDOR",
                        "result": "No matching tickets",
                    }
                ],
                "matches": [
                    {
                        "finding_id": "F-001",
                        "status": "NOT_IN_JIRA",
                        "tickets": [],
                        "notes": "No duplicate, accepted, or in-progress issue found.",
                    }
                ],
            },
        )
        dump_json(knowledge / "surface-inventory.json", {
            "schema_version": 1, "profile": "surface-inventory-v1",
            "scope_kind": "SYSTEM", "scope_reason": "Entire fixture service.",
            "repositories": [{
                "component": "web", "repository": "git@example.test:fixture/web.git",
                "revision": revision, "root": str(source), "status": "INVENTORIED",
                "tree_paths": ["app/export.py", "app/routes.py"],
                "discovery": {"status": "COMPLETE", "methods": ["Route and caller tracing"], "evidence": ["app/routes.py:40"], "reason": "All fixture entry points inventoried."},
            }],
            "entries": [{
                "id": "I-fixture", "component": "web", "repository": "git@example.test:fixture/web.git",
                "revision": revision, "kind": "PATH_GROUP", "name": "Export service",
                "paths": ["app/export.py", "app/routes.py"], "risk_families": ["IDOR"],
                "status": "IN_SCOPE", "surface_ids": ["S-001"], "reason": "Fixture export input/control/sink.", "evidence": ["app/routes.py:40"],
            }],
        })
        dump_json(knowledge / "challenge.json", {
            "schema_version": 1, "status": "NOT_RUN_CAPABILITY_UNAVAILABLE",
            "reason": "No independent reviewer in the fixture.", "challenges": [],
        })
        return knowledge

    def test_initializer_defaults_wiki_and_jira_to_pending(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            knowledge = Path(temp) / "Knowledge"
            initialize_bundle(
                knowledge,
                project="fixture",
                mode="static",
                scope=".",
                revision="deadbeef",
            )
            manifest = load_json(knowledge / "review-manifest.json")
            self.assertEqual("PENDING", manifest["capabilities"]["wiki"]["status"])
            self.assertEqual("PENDING", manifest["capabilities"]["jira"]["status"])
            self.assertEqual("PENDING", manifest["capabilities"]["github"]["status"])
            self.assertEqual("PENDING", manifest["capabilities"]["git_history"]["status"])
            self.assertEqual("source-review-v1", manifest["source_coverage"]["profile"])
            self.assertEqual("PENDING", manifest["source_coverage"]["aggregate"])
            self.assertEqual([], manifest["source_coverage"]["repositories"])
            jira = load_json(knowledge / "jira-cross-reference.json")
            self.assertEqual("PENDING", jira["status"])

    def test_sessioned_initializer_records_project_binding(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            checkpoint = root / "checkpoint.json"
            checkpoint.write_text("{}\n", encoding="utf-8")
            knowledge = root / "Knowledge"
            initialize_bundle(
                knowledge,
                project="fixture",
                mode="static",
                scope=".",
                revision="0123456789abcdef0123456789abcdef01234567",
                project_id="srp-fixture-001",
                intake_id="sri-fixture-001",
                checkpoint=str(checkpoint),
            )
            manifest = load_json(knowledge / "review-manifest.json")
            self.assertEqual("review-session-v1", manifest["orchestration_profile"])
            self.assertEqual("srp-fixture-001", manifest["project_id"])
            self.assertEqual("sri-fixture-001", manifest["intake_id"])
            self.assertEqual(str(checkpoint.resolve()), manifest["checkpoint"])

    def test_sessioned_initializer_rejects_partial_binding(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaisesRegex(ValueError, "provided together"):
                initialize_bundle(
                    Path(temp) / "Knowledge",
                    project="fixture",
                    mode="static",
                    scope=".",
                    revision="0123456789abcdef0123456789abcdef01234567",
                    project_id="srp-fixture-001",
                )

    def test_source_review_modes_initialize_pending_inventory(self) -> None:
        for mode in ("full", "static", "diff", "challenge"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as temp:
                knowledge = Path(temp) / "Knowledge"
                initialize_bundle(
                    knowledge,
                    project="fixture",
                    mode=mode,
                    scope=".",
                    revision="0123456789abcdef0123456789abcdef01234567",
                )
                manifest = load_json(knowledge / "review-manifest.json")
                self.assertEqual("PENDING", manifest["source_coverage"]["aggregate"])
                self.assertEqual("PENDING", manifest["capabilities"]["git_history"]["status"])
                self.assertEqual("PENDING", manifest["capabilities"]["github"]["status"])

    def test_source_aggregate_and_repository_invariants(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            knowledge = self.make_bundle(Path(temp))
            manifest_path = knowledge / "review-manifest.json"
            manifest = load_json(manifest_path)
            complete = manifest["source_coverage"]["repositories"][0]
            unavailable = {
                "component": "frontend",
                "repository": "git@example.test:fixture/frontend.git",
                "scope": ".",
                "status": "SOURCE_UNAVAILABLE",
                "revision": "",
                "acquisition": "NONE",
                "reason": "SSH and read-only MCP access were blocked.",
                "provenance": [
                    {
                        "location": "runtime:source-acquisition:frontend",
                        "claim": "Both supported acquisition paths failed.",
                    }
                ],
            }
            manifest["source_coverage"] = {
                "profile": "source-review-v1",
                "aggregate": "COMPLETE_SOURCE",
                "repositories": [complete, unavailable],
            }
            dump_json(manifest_path, manifest)
            result = validate_bundle(knowledge)
            self.assertTrue(any("derives PARTIAL_SOURCE" in error for error in result.errors))

            manifest["source_coverage"]["aggregate"] = "PARTIAL_SOURCE"
            dump_json(manifest_path, manifest)
            result = validate_bundle(knowledge)
            self.assertTrue(any("requires a named SOURCE gap" in error for error in result.errors))

            context_path = knowledge / "context.json"
            context = load_json(context_path)
            context["gaps"] = [
                {
                    "type": "SOURCE",
                    "component": "frontend",
                    "reason": "Source blocked",
                    "affected_surface_ids": ["S-002"],
                }
            ]
            dump_json(context_path, context)
            coverage_path = knowledge / "coverage.json"
            coverage = load_json(coverage_path)
            coverage["surfaces"].append(
                {
                    "id": "S-002",
                    "surface": "Frontend rendering",
                    "component": "frontend",
                    "risk_families": ["XSS"],
                    "status": "DEFERRED",
                    "evidence": [],
                    "finding_ids": [],
                    "reason": "Source unavailable.",
                    "inventory_ids": ["I-missing-frontend"],
                    "risk_assessments": [{"risk_family": "XSS", "status": "DEFERRED", "reason": "Source unavailable.", "evidence": [], "controls_reviewed": [], "unknowns": ["Frontend rendering source"], "unit_ids": []}],
                }
            )
            dump_json(coverage_path, coverage)
            inventory_path = knowledge / "surface-inventory.json"
            inventory = load_json(inventory_path)
            inventory["repositories"].append({
                "component": "frontend", "repository": unavailable["repository"], "revision": "",
                "status": "DEFERRED", "tree_paths": [],
                "discovery": {"status": "DEFERRED", "methods": ["Source acquisition"], "evidence": unavailable["provenance"], "reason": unavailable["reason"]},
            })
            inventory["entries"].append({
                "id": "I-missing-frontend", "component": "frontend", "repository": unavailable["repository"], "revision": "",
                "kind": "MISSING_SOURCE", "name": "Missing frontend", "paths": ["<source-unavailable>"],
                "risk_families": ["XSS"], "status": "DEFERRED", "surface_ids": ["S-002"],
                "reason": unavailable["reason"], "evidence": unavailable["provenance"],
            })
            dump_json(inventory_path, inventory)
            self.assertEqual([], validate_bundle(knowledge).errors)

    def test_source_record_requires_full_revision_and_provenance(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            knowledge = self.make_bundle(Path(temp))
            manifest_path = knowledge / "review-manifest.json"
            manifest = load_json(manifest_path)
            record = manifest["source_coverage"]["repositories"][0]
            record["revision"] = "deadbeef"
            record["provenance"] = []
            dump_json(manifest_path, manifest)
            errors = validate_bundle(knowledge).errors
            self.assertTrue(any("full immutable Git object id" in error for error in errors))
            self.assertTrue(any("provenance must contain" in error for error in errors))

    def test_legacy_bundle_warns_without_failing(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            knowledge = self.make_bundle(Path(temp))
            manifest_path = knowledge / "review-manifest.json"
            manifest = load_json(manifest_path)
            manifest.pop("source_coverage")
            dump_json(manifest_path, manifest)
            result = validate_bundle(knowledge)
            self.assertTrue(any("legacy schema-v1 bundle" in error for error in result.errors))
            in_progress = validate_bundle(knowledge, require_complete=False)
            self.assertEqual([], in_progress.errors)
            self.assertTrue(any("legacy schema-v1 bundle" in warning for warning in in_progress.warnings))

    def test_complete_confirmed_finding_validates(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            knowledge = self.make_bundle(Path(temp))
            result = validate_bundle(knowledge)
            self.assertEqual([], result.errors)

    def test_github_fallback_requires_resolution_and_provenance(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            knowledge = self.make_bundle(Path(temp))
            manifest_path = knowledge / "review-manifest.json"
            manifest = load_json(manifest_path)
            manifest["capabilities"]["github"] = {
                "status": "PENDING",
                "reason": "Frontend source is absent locally; access is being checked.",
            }
            dump_json(manifest_path, manifest)
            result = validate_bundle(knowledge)
            self.assertTrue(
                any("capabilities.github.status must be resolved" in error for error in result.errors)
            )

            manifest["capabilities"]["github"] = {
                "status": "AVAILABLE",
                "reason": "Frontend source was read through GitHub MCP.",
            }
            dump_json(manifest_path, manifest)
            result = validate_bundle(knowledge)
            self.assertTrue(
                any("requires consulted github provenance" in error for error in result.errors)
            )

            manifest["sources"].append(
                {
                    "kind": "github",
                    "location": "github://example/frontend@deadbeef/src/view.tsx#L10-L24",
                    "claim": "The response value is rendered through a text-only sink.",
                }
            )
            dump_json(manifest_path, manifest)
            self.assertEqual([], validate_bundle(knowledge).errors)

    def test_default_wiki_and_jira_cannot_remain_unrequested(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            knowledge = self.make_bundle(Path(temp))
            manifest_path = knowledge / "review-manifest.json"
            manifest = load_json(manifest_path)
            manifest["capabilities"]["wiki"] = {
                "status": "NOT_REQUESTED",
                "reason": "Skipped",
            }
            dump_json(manifest_path, manifest)
            result = validate_bundle(knowledge)
            self.assertTrue(
                any("capabilities.wiki.status must be resolved" in error for error in result.errors)
            )

    def test_available_references_require_provenance_and_jira_matches(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            knowledge = self.make_bundle(Path(temp))
            manifest_path = knowledge / "review-manifest.json"
            manifest = load_json(manifest_path)
            manifest["sources"] = []
            dump_json(manifest_path, manifest)
            jira_path = knowledge / "jira-cross-reference.json"
            jira = load_json(jira_path)
            jira["matches"] = []
            dump_json(jira_path, jira)
            result = validate_bundle(knowledge)
            self.assertTrue(
                any("requires consulted wiki provenance" in error for error in result.errors)
            )
            self.assertTrue(
                any("requires consulted jira provenance" in error for error in result.errors)
            )
            self.assertTrue(
                any("lacks a match record for F-001" in error for error in result.errors)
            )

    def test_unavailable_default_references_are_explicit_but_nonblocking(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            knowledge = self.make_bundle(Path(temp))
            manifest_path = knowledge / "review-manifest.json"
            manifest = load_json(manifest_path)
            manifest["capabilities"]["wiki"] = {
                "status": "UNAVAILABLE",
                "reason": "No wiki MCP is configured",
            }
            manifest["capabilities"]["jira"] = {
                "status": "UNAVAILABLE",
                "reason": "No Jira MCP is configured",
            }
            manifest["sources"] = []
            dump_json(manifest_path, manifest)

            findings_path = knowledge / "findings.json"
            findings = load_json(findings_path)
            findings["findings"][0]["jira"] = {
                "status": "UNAVAILABLE",
                "tickets": [],
                "notes": "Jira MCP unavailable; duplicate status is unknown.",
            }
            dump_json(findings_path, findings)
            dump_json(
                knowledge / "jira-cross-reference.json",
                {
                    "schema_version": 1,
                    "status": "UNAVAILABLE",
                    "base_url": "",
                    "queries": [],
                    "matches": [],
                },
            )
            self.assertEqual([], validate_bundle(knowledge).errors)

    def test_missing_sink_proof_rejects_confirmation(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            knowledge = self.make_bundle(Path(temp))
            payload = load_json(knowledge / "findings.json")
            payload["findings"][0]["evidence"]["sink"] = []
            dump_json(knowledge / "findings.json", payload)
            result = validate_bundle(knowledge)
            self.assertTrue(any("evidence.sink" in error for error in result.errors))

    def test_confirmed_finding_requires_structured_reach(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            knowledge = self.make_bundle(Path(temp))
            payload = load_json(knowledge / "findings.json")
            payload["findings"][0]["reach"].pop("actions")
            payload["findings"][0]["reach"]["verification"] = "STATIC ONLY"
            dump_json(knowledge / "findings.json", payload)
            result = validate_bundle(knowledge)
            self.assertTrue(any("reach.actions is required" in error for error in result.errors))
            self.assertTrue(
                any("duplicates the canonical verification" in error for error in result.errors)
            )

    def test_confirmed_finding_requires_likelihood_and_escalation(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            knowledge = self.make_bundle(Path(temp))
            payload = load_json(knowledge / "findings.json")
            payload["findings"][0].pop("likelihood")
            payload["findings"][0]["reach"].pop("escalation")
            dump_json(knowledge / "findings.json", payload)
            result = validate_bundle(knowledge)
            self.assertTrue(any("missing required key: likelihood" in error for error in result.errors))
            self.assertTrue(any("reach.escalation is required" in error for error in result.errors))

    def test_confirmed_finding_allows_unknown_likelihood(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            knowledge = self.make_bundle(Path(temp))
            payload = load_json(knowledge / "findings.json")
            payload["findings"][0]["likelihood"] = {
                "rating": "UNKNOWN",
                "rationale": "Identifier entropy and production request frequency are unavailable.",
                "factors": [
                    "The route is production-exposed to authenticated tenants.",
                    "No evidence establishes how another tenant's identifier can be obtained.",
                ],
            }
            dump_json(knowledge / "findings.json", payload)
            self.assertEqual([], validate_bundle(knowledge).errors)

    def test_no_escalation_requires_downgrade_disposition(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            knowledge = self.make_bundle(Path(temp))
            payload = load_json(knowledge / "findings.json")
            finding = payload["findings"][0]
            finding["reach"]["escalation"] = {
                "potential": "NONE",
                "path": [],
                "ceiling": "No authority beyond the tenant user's existing access.",
                "constraints": ["The operation is already authorized for this identity."],
                "severity_adjustment": "UNCHANGED",
                "rationale": "No additional trust or privilege boundary is crossed.",
            }
            dump_json(knowledge / "findings.json", payload)
            result = validate_bundle(knowledge)
            self.assertTrue(
                any("must be DOWNGRADED when potential is NONE" in error for error in result.errors)
            )

            finding["severity"] = "MEDIUM"
            finding["reach"]["escalation"]["severity_adjustment"] = "DOWNGRADED"
            dump_json(knowledge / "findings.json", payload)
            self.assertEqual([], validate_bundle(knowledge).errors)

    def test_direct_systemic_impact_does_not_require_a_downgrade(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            knowledge = self.make_bundle(Path(temp))
            payload = load_json(knowledge / "findings.json")
            finding = payload["findings"][0]
            finding["severity"] = "CRITICAL"
            finding["reach"]["escalation"] = {
                "potential": "SYSTEMIC",
                "path": [
                    "An unauthenticated network request reaches the execution sink.",
                    "The request directly executes code in the service identity.",
                ],
                "ceiling": "Unauthenticated code execution in the service trust boundary.",
                "constraints": ["Impact is bounded by the service identity and its deployment controls."],
                "severity_adjustment": "UNCHANGED",
                "rationale": "The direct impact already realizes the maximum evidenced ceiling.",
            }
            dump_json(knowledge / "findings.json", payload)
            self.assertEqual([], validate_bundle(knowledge).errors)

    def test_reach_chain_must_reference_a_real_finding(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            knowledge = self.make_bundle(Path(temp))
            payload = load_json(knowledge / "findings.json")
            payload["findings"][0]["reach"]["chains"] = [
                {
                    "finding_id": "F-999",
                    "rationale": "Would combine with another authorization weakness.",
                }
            ]
            dump_json(knowledge / "findings.json", payload)
            result = validate_bundle(knowledge)
            self.assertTrue(any("unknown finding id: F-999" in error for error in result.errors))

    def test_raw_authentication_material_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            knowledge = self.make_bundle(Path(temp))
            payload = load_json(knowledge / "verification.json")
            payload["status"] = "COMPLETED"
            payload["results"] = [
                {
                    "finding_id": "F-001",
                    "status": "CONFIRMED",
                    "evidence": ["Authorization: Bearer abcdefghijklmnopqrstuvwxyz"],
                }
            ]
            dump_json(knowledge / "verification.json", payload)
            result = validate_bundle(knowledge)
            self.assertTrue(any("authentication material" in error for error in result.errors))

    def test_malformed_optional_phase_records_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            knowledge = self.make_bundle(Path(temp))
            dump_json(
                knowledge / "challenge.json",
                {
                    "schema_version": 1,
                    "status": "COMPLETED",
                    "challenges": [
                        {
                            "finding_id": "F-001",
                            "verdict": "RUBBER_STAMPED",
                            "rationale": "",
                            "counterevidence": "none",
                            "residual_unknowns": [],
                        }
                    ],
                },
            )
            dump_json(
                knowledge / "verification.json",
                {
                    "schema_version": 1,
                    "status": "COMPLETED",
                    "target": "",
                    "results": [
                        {
                            "finding_id": "F-001",
                            "status": "CONFIRMED",
                            "evidence": [],
                            "analysis": "",
                        }
                    ],
                },
            )
            result = validate_bundle(knowledge)
            self.assertTrue(any("verdict" in error for error in result.errors))
            self.assertTrue(any("counterevidence" in error for error in result.errors))
            self.assertTrue(any("target is required" in error for error in result.errors))
            self.assertTrue(any("analysis" in error for error in result.errors))

    def test_ready_test_requires_exact_reproduction_fields(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            knowledge = self.make_bundle(Path(temp))
            plan = ready_test_plan()
            plan["tests"][0]["request"] = ""
            dump_json(knowledge / "test-plan.json", plan)
            result = validate_bundle(knowledge)
            self.assertTrue(
                any("tests[0].request is required" in error for error in result.errors)
            )

    def test_ready_test_rejects_unverified_access_path(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            knowledge = self.make_bundle(Path(temp))
            plan = ready_test_plan()
            plan["access_paths"][0]["freshness"] = "UNVERIFIED"
            dump_json(knowledge / "test-plan.json", plan)
            result = validate_bundle(knowledge)
            self.assertTrue(
                any("must be VERIFIED or SOURCE_ONLY" in error for error in result.errors)
            )

    def test_full_review_requires_disposed_test_for_confirmed_finding(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            knowledge = self.make_bundle(Path(temp))
            manifest = load_json(knowledge / "review-manifest.json")
            manifest["mode"] = "full"
            dump_json(knowledge / "review-manifest.json", manifest)
            dump_json(knowledge / "test-plan.json", ready_test_plan())
            self.assertEqual([], validate_bundle(knowledge).errors)

            plan = ready_test_plan()
            plan["status"] = "PARTIAL"
            plan["tests"] = []
            dump_json(knowledge / "test-plan.json", plan)
            result = validate_bundle(knowledge)
            self.assertTrue(
                any("lacks a non-draft test-plan entry" in error for error in result.errors)
            )

    def test_challenge_parts_merge_in_finding_order(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            parts = root / "parts"
            parts.mkdir()
            for finding_id, verdict in (("F-010", "DOWNGRADED"), ("F-002", "CONFIRMED")):
                dump_json(
                    parts / f"{finding_id}.json",
                    {
                        "schema_version": 1,
                        "finding_id": finding_id,
                        "verdict": verdict,
                        "rationale": f"Independent rationale for {finding_id}.",
                        "counterevidence": [],
                        "residual_unknowns": [],
                    },
                )
            output = root / "challenge.json"
            merge_parts(parts, output, status="COMPLETED")
            payload = load_json(output)
            self.assertEqual(
                ["F-002", "F-010"],
                [item["finding_id"] for item in payload["challenges"]],
            )

    def test_challenge_merge_rejects_duplicate_finding_parts(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            parts = root / "parts"
            parts.mkdir()
            part = {
                "schema_version": 1,
                "finding_id": "F-001",
                "verdict": "CONFIRMED",
                "rationale": "Independent rationale.",
                "counterevidence": [],
                "residual_unknowns": [],
            }
            dump_json(parts / "first.json", part)
            dump_json(parts / "second.json", part)
            with self.assertRaisesRegex(ValueError, "duplicate challenge part"):
                merge_parts(parts, root / "challenge.json", status="COMPLETED")

    def test_rendered_site_has_no_broken_local_links(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            knowledge = self.make_bundle(Path(temp))
            findings_path = knowledge / "findings.json"
            findings = load_json(findings_path)
            findings["findings"][0]["jira"] = {
                "status": "TRACKED",
                "tickets": ["FIX-123"],
                "notes": "Existing ticket covers the same root cause and impact.",
            }
            dump_json(findings_path, findings)
            jira_path = knowledge / "jira-cross-reference.json"
            jira = load_json(jira_path)
            jira["matches"][0] = {
                "finding_id": "F-001",
                "status": "TRACKED",
                "tickets": ["FIX-123"],
                "notes": "Existing ticket covers the same root cause and impact.",
            }
            dump_json(jira_path, jira)
            dump_json(knowledge / "test-plan.json", ready_test_plan())
            completed = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT_DIR / "render_reports.py"),
                    "--knowledge-dir",
                    str(knowledge),
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(0, completed.returncode, completed.stdout + completed.stderr)
            self.assertEqual([], check_site(knowledge / "site"))
            rendered = (knowledge / "site" / "secure-review-results.html").read_text(
                encoding="utf-8"
            )
            self.assertIn("F-001", rendered)
            self.assertNotIn("@@BODY@@", rendered)
            reach_start = rendered.index("<h4>Exploitation Reach</h4>")
            reach_end = rendered.index("<h4>Counterevidence</h4>", reach_start)
            reach_html = rendered[reach_start:reach_end]
            self.assertLess(reach_html.index("Identity"), reach_html.index("Data"))
            self.assertLess(reach_html.index("Data"), reach_html.index("Actions"))
            self.assertLess(reach_html.index("Actions"), reach_html.index("Escalation"))
            self.assertIn("MATERIAL", reach_html)
            self.assertIn("Severity adjustment", reach_html)
            self.assertLess(reach_html.index("Actions"), reach_html.index("Mitigations"))
            self.assertNotIn("Verification", reach_html)
            self.assertIn("Likelihood Context", rendered)
            self.assertIn("Eligible attacker population", rendered)
            finding_start = rendered.index('<article class="card finding')
            core_issue_start = rendered.index("<h4>Core Issue</h4>", finding_start)
            data_flow_start = rendered.index("<h4>Data Flow</h4>", finding_start)
            finding_metadata = rendered[finding_start:data_flow_start]
            self.assertLess(core_issue_start, data_flow_start)
            self.assertIn(
                "A signed-in user can change an export ID to view an export belonging "
                "to another tenant.",
                finding_metadata,
            )
            self.assertIn("Technical Root Cause", rendered)
            for row in (
                "Status",
                "Severity",
                "Confidence",
                "Likelihood",
                "Category",
                "Production",
                "Testing",
                "Verification",
                "Jira",
            ):
                self.assertIn(f"<th>{row}</th>", finding_metadata)
            self.assertIn("READY: 1", finding_metadata)
            self.assertIn("NOT_TESTED", finding_metadata)
            self.assertIn(
                'href="beta-manual-testing-guide.html#test-F-001"', finding_metadata
            )
            self.assertNotIn("Back to security finding", finding_metadata)
            self.assertNotIn("Testing and verification entry", rendered)
            self.assertIn("Jira Cross-Reference", rendered)
            self.assertIn("project = FIXTURE AND text ~ IDOR", rendered)
            matrix_start = rendered.index("<h2>Security Finding Impact Matrix</h2>")
            matrix_end = rendered.index("<h2>Findings and Dispositions</h2>", matrix_start)
            matrix_html = rendered[matrix_start:matrix_end]
            for column in (
                "Finding",
                "Status",
                "Severity",
                "Confidence",
                "Likelihood",
                "Escalation",
                "Production",
                "Jira ticket",
                "Exposure reason",
            ):
                self.assertIn(f"<th>{column}</th>", matrix_html)
            self.assertIn('<span class="badge confirmed">CONFIRMED</span>', matrix_html)
            self.assertIn('<span class="badge high">HIGH</span>', matrix_html)
            self.assertIn('<span class="badge medium">MEDIUM</span>', matrix_html)
            self.assertIn('<span class="badge material">MATERIAL</span>', matrix_html)
            self.assertIn('<span class="badge tracked">TRACKED</span>', matrix_html)
            self.assertIn(
                '<a href="https://jira.example.test/browse/FIX-123">FIX-123</a>',
                matrix_html,
            )
            self.assertIn(
                '<span class="badge confirmed">CONFIRMED: 1</span>', rendered
            )
            self.assertNotIn("{&#x27;CONFIRMED&#x27;: 1}", rendered)
            testing = (knowledge / "site" / "beta-manual-testing-guide.html").read_text(
                encoding="utf-8"
            )
            self.assertIn("Environment and Access Matrix", testing)
            self.assertIn("Exact sanitized test request", testing)
            self.assertIn("OTHER_EXPORT_ID", testing)
            self.assertIn("HTTP 403 or 404", testing)
            testing_finding_start = testing.index('<article class="card" id="test-F-001">')
            testing_plan_start = testing.index('<section id="test-case-T-F-001-A">', testing_finding_start)
            testing_metadata = testing[testing_finding_start:testing_plan_start]
            for row in (
                "Status",
                "Severity",
                "Confidence",
                "Likelihood",
                "Category",
                "Production",
                "Testing",
                "Verification",
                "Jira",
            ):
                self.assertIn(f"<th>{row}</th>", testing_metadata)
            self.assertIn("READY: 1", testing_metadata)
            self.assertIn("NOT_TESTED", testing_metadata)
            self.assertIn("Back to security finding", testing_metadata)
            self.assertIn(
                'href="secure-review-results.html#finding-F-001"', testing_metadata
            )
            overview = (knowledge / "site" / "project-overview.html").read_text(
                encoding="utf-8"
            )
            self.assertIn("wiki://fixture/architecture", overview)
            self.assertIn('<section class="source-coverage ', overview)
            for page_name in (
                "data-flow.html",
                "review-coverage.html",
                "environments-and-domains.html",
                "secure-review-results.html",
                "beta-manual-testing-guide.html",
            ):
                page = (knowledge / "site" / page_name).read_text(encoding="utf-8")
                self.assertNotIn('<section class="source-coverage ', page)


if __name__ == "__main__":
    unittest.main()
