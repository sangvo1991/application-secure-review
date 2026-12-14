#!/usr/bin/env python3
"""Behavioral regressions for review breadth, branch selection and completion."""

import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from review_common import dump_json, load_json, validate_bundle
from review_inventory import discover_repository
from render_reports import source_review_qualifier, source_coverage_banner
from select_revision import select_revision
import test_review_tools as fixtures
from test_session_state import executable_scope
from session_state import (
    initialize_project, resume_session, start_unit, finish_unit, advance_phase,
    plan_unit, seal_checkpoint, validate_checkpoint_file,
    start_dispatch, finish_dispatch,
)
from merge_challenges import merge_parts


class CompletenessTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.knowledge = fixtures.ReviewToolsTest().make_bundle(self.root)

    def edit(self, filename, change):
        payload = load_json(self.knowledge / filename)
        change(payload)
        dump_json(self.knowledge / filename, payload)

    def errors(self):
        return validate_bundle(self.knowledge).errors

    def render_findings_page(self):
        subprocess.run(
            [sys.executable, str(Path(__file__).with_name("render_reports.py")), "--knowledge-dir", str(self.knowledge)],
            check=True, capture_output=True, text=True,
        )
        return (self.knowledge / "site" / "secure-review-results.html").read_text(encoding="utf-8")

    def test_available_repository_cannot_disappear_from_coverage(self):
        manifest = load_json(self.knowledge / "review-manifest.json")
        worker = copy.deepcopy(manifest["source_coverage"]["repositories"][0])
        worker.update(component="worker", repository="git@example.test:fixture/worker.git")
        manifest["source_coverage"]["repositories"].append(worker)
        dump_json(self.knowledge / "review-manifest.json", manifest)
        self.assertTrue(any("worker" in e and "no coverage" in e for e in self.errors()))

    def test_source_tree_omission_is_detected(self):
        self.edit("surface-inventory.json", lambda d: d["repositories"][0].update(tree_paths=["app/routes.py"]))
        self.assertTrue(any("immutable Git tree" in e for e in self.errors()))

    def test_source_discovery_creates_pending_hints_and_every_path(self):
        source = self.root / "source"
        (source / "app/routes.py").write_text('@app.get("/exports")\ndef export(): pass\n')
        (source / "apps/public-chat").mkdir(parents=True)
        (source / "apps/public-chat/package.json").write_text('{}\n')
        subprocess.run(["git", "-C", str(source), "add", "."], check=True)
        subprocess.run(["git", "-C", str(source), "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test", "-c", "commit.gpgsign=false", "commit", "-qm", "routes"], check=True)
        revision = subprocess.run(["git", "-C", str(source), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
        record = load_json(self.knowledge / "review-manifest.json")["source_coverage"]["repositories"][0]
        record["revision"] = revision
        repo, entries = discover_repository(record, source)
        self.assertEqual(set(repo["tree_paths"]), {p for e in entries for p in e["paths"]})
        self.assertTrue({"PATH_GROUP", "ENTRY_POINT", "FRONTEND_APP"}.issubset({e["kind"] for e in entries}))
        self.assertTrue(all(e["status"] == "PENDING" and not e["surface_ids"] for e in entries))

    def _commit_fixture(self, files):
        source = self.root / "source"
        for name, text in files.items():
            (source / name).parent.mkdir(parents=True, exist_ok=True)
            (source / name).write_text(text)
        subprocess.run(["git", "-C", str(source), "add", "."], check=True)
        subprocess.run(["git", "-C", str(source), "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test", "-c", "commit.gpgsign=false", "commit", "-qm", "fixture"], check=True)
        record = load_json(self.knowledge / "review-manifest.json")["source_coverage"]["repositories"][0]
        record["revision"] = subprocess.run(["git", "-C", str(source), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
        return discover_repository(record, source)

    def test_framework_registrations_are_hinted(self):
        files = {
            "spring/UserController.java": 'class C {\n  @GetMapping("/users/{id}")\n  User get() {}\n}\n',
            "spring/Listener.kt": '@KafkaListener(topics = ["orders"])\nfun onOrder() {}\n',
            "jaxrs/Resource.java": '@Path("/items")\npublic class R {}\n',
            "laravel/routes/web.php": "<?php\nRoute::post('/login', [A::class, 'b']);\n",
            "django/urls.py": 'urlpatterns = [path("admin/", admin.site.urls)]\n',
            "aspnet/OrdersController.cs": '[HttpDelete("{id}")]\npublic void Remove() {}\n',
            "aspnet/Program.cs": 'app.MapGet("/health", () => "ok");\n',
            "rails/config/routes.rb": "Rails.application.routes.draw do\n  resources :accounts\nend\n",
            "nest/cats.controller.ts": "@Controller('cats')\nexport class Cats {}\n",
        }
        _, entries = self._commit_fixture(files)
        hinted = {p for e in entries if e["kind"] == "ENTRY_POINT" for p in e["paths"]}
        self.assertTrue(set(files).issubset(hinted), set(files) - hinted)

    def test_registration_hints_are_grouped_per_file(self):
        _, entries = self._commit_fixture({"api/routes.py": '@app.get("/a")\ndef a(): pass\n@app.post("/b")\ndef b(): pass\n'})
        hints = [e for e in entries if e["kind"] == "ENTRY_POINT" and e["paths"] == ["api/routes.py"]]
        self.assertEqual(1, len(hints))
        self.assertEqual(["api/routes.py:1", "api/routes.py:3"], [item["location"] for item in hints[0]["evidence"]])

    def test_root_spa_is_detected_and_plain_packages_are_not(self):
        _, entries = self._commit_fixture({
            "package.json": '{"dependencies": {"react": "^18.0.0"}}\n',
            "tools/lint/package.json": '{"devDependencies": {"eslint": "^9"}}\n',
        })
        frontends = {e["paths"][0] for e in entries if e["kind"] == "FRONTEND_APP"}
        self.assertIn("package.json", frontends)
        self.assertNotIn("tools/lint/package.json", frontends)

    def test_inventory_cli_preserves_same_revision_and_invalidates_new_revision(self):
        script = Path(__file__).parent / "inventory_sources.py"
        command = [os.sys.executable, str(script), "--knowledge-dir", str(self.knowledge), "--component", "web", "--root", str(self.root / "source")]
        subprocess.run(command, check=True, capture_output=True)
        self.edit("surface-inventory.json", lambda d: d["entries"][0].update(status="EXCLUDED", reason="Fixture-only exclusion", evidence=["app/routes.py:1"]))
        subprocess.run(command, check=True, capture_output=True)
        self.assertEqual("EXCLUDED", load_json(self.knowledge / "surface-inventory.json")["entries"][0]["status"])
        source = self.root / "source"
        (source / "worker.py").write_text("# new fixture input\n")
        subprocess.run(["git", "-C", str(source), "add", "."], check=True)
        subprocess.run(["git", "-C", str(source), "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test", "-c", "commit.gpgsign=false", "commit", "-qm", "worker"], check=True)
        revision = subprocess.run(["git", "-C", str(source), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
        self.edit("review-manifest.json", lambda d: d["source_coverage"]["repositories"][0].update(revision=revision))
        subprocess.run(command, check=True, capture_output=True)
        entries = load_json(self.knowledge / "surface-inventory.json")["entries"]
        self.assertTrue(all(e["status"] == "PENDING" for e in entries))
        self.assertIn("worker.py", {p for e in entries for p in e["paths"]})

    def test_jira_base_url_must_be_https(self):
        self.edit("jira-cross-reference.json", lambda d: d.update(base_url="javascript:alert(1)"))
        self.assertTrue(any("https:// URL" in e for e in self.errors()))

    def test_reviewed_surface_needs_risks_evidence_and_controls(self):
        self.edit("coverage.json", lambda d: d["surfaces"][0].update(status="REVIEWED", evidence=[], risk_families=[]))
        errors = self.errors()
        self.assertTrue(any("non-empty evidence" in e for e in errors))
        self.assertTrue(any("risk_families" in e for e in errors))

    def test_missing_risk_assessment_is_detected(self):
        self.edit("coverage.json", lambda d: d["surfaces"][0]["risk_families"].append("INJECTION"))
        self.assertTrue(any("exactly match" in e for e in self.errors()))

    def test_core_context_cannot_be_empty_without_an_evidenced_disposition(self):
        self.edit("context.json", lambda d: d.update(authentication=[], trust_boundaries=[]))
        self.assertTrue(any("context.json.authentication" in e for e in self.errors()))
        self.edit("context.json", lambda d: d.update(applicability={
            "authentication": {"reason": "Public unauthenticated fixture", "evidence": ["app/routes.py:40"]},
            "trust_boundaries": {"reason": "No external trust boundary in this fixture", "evidence": ["app/routes.py:1"]},
        }))
        self.assertEqual([], self.errors())

    def test_partial_source_requires_deferred_coverage_links(self):
        def partial(d):
            d["source_coverage"]["aggregate"] = "PARTIAL_SOURCE"
            d["source_coverage"]["repositories"][0]["status"] = "PARTIAL_SOURCE"
        self.edit("review-manifest.json", partial)
        self.edit("context.json", lambda d: d.update(gaps=[{"type": "SOURCE", "component": "web", "reason": "Service files unavailable"}]))
        self.assertTrue(any("DEFERRED coverage" in e for e in self.errors()))

    def test_available_authorized_agents_require_finding_challenge(self):
        self.edit("review-manifest.json", lambda d: d["capabilities"].update(independent_agents={"status": "AVAILABLE", "authorized": True, "reason": "Authorized fixture reviewer"}))
        (self.knowledge / "challenge.json").unlink()
        self.assertTrue(any("independent challenge" in e for e in self.errors()))
        dump_json(self.knowledge / "challenge.json", {"schema_version": 1, "status": "COMPLETED", "coverage": {"status": "PASSED", "reason": "Inventory and negative coverage independently checked", "evidence": ["app/routes.py:40"]}, "challenges": [{"finding_id": "F-001", "verdict": "CONFIRMED", "rationale": "Fixture evidence independently checked", "counterevidence": [], "residual_unknowns": []}]})
        self.assertEqual([], self.errors())

    def test_missing_session_checkpoint_is_detected_without_cli_project_flag(self):
        self.edit("review-manifest.json", lambda d: d.update(orchestration_profile="review-session-v1", project_id="srp-fixture-project", intake_id="sri-fixture-intake", checkpoint=str(self.root / "absent.json")))
        self.assertTrue(any("existing valid checkpoint" in e for e in self.errors()))

    def test_report_separates_source_availability_and_deferred_review(self):
        bundle = {name: load_json(self.knowledge / name) for name in ("review-manifest.json", "coverage.json", "surface-inventory.json")}
        bundle["coverage.json"]["surfaces"][0]["risk_assessments"][0]["status"] = "DEFERRED"
        banner = source_coverage_banner(bundle)
        self.assertNotIn("Complete Source Review", source_review_qualifier(bundle))
        self.assertIn("LIMITED", banner)
        self.assertIn("1 deferred", banner)
        self.assertIn("SYSTEM", banner)

    def test_challenge_merger_accepts_coverage_only_and_preserves_it(self):
        parts = self.root / "parts"
        parts.mkdir()
        coverage = self.root / "coverage-challenge.json"
        dump_json(coverage, {"schema_version": 1, "kind": "COVERAGE_CHALLENGE", "status": "PASSED", "reason": "Fixture inventory checked", "evidence": ["app/routes.py:1"]})
        output = self.root / "merged.json"
        merge_parts(parts, output, status="COMPLETED", coverage_part=coverage)
        self.assertEqual("PASSED", load_json(output)["coverage"]["status"])
        dump_json(parts / "F-001.json", {"schema_version": 1, "finding_id": "F-001", "verdict": "CONFIRMED", "rationale": "Fixture finding checked", "counterevidence": [], "residual_unknowns": []})
        merge_parts(parts, output, status="COMPLETED")
        self.assertEqual("PASSED", load_json(output)["coverage"]["status"])
        self.assertEqual("F-001", load_json(output)["challenges"][0]["finding_id"])

    def session(self):
        scope_root = self.root / "scope-fixtures"
        scope_root.mkdir()
        scope = executable_scope(scope_root)
        source = load_json(self.knowledge / "review-manifest.json")["source_coverage"]["repositories"][0]
        scope["inputs"] = scope["inputs"][:1]
        group = scope["project_groups"][0]
        group["member_input_ids"] = ["I-001"]
        group["repositories"] = [{"component": "web", "remote": source["repository"], "root": str(self.root / "source"), "revision": source["revision"]}]
        scope_path = self.root / "scope.json"
        dump_json(scope_path, scope)
        project = initialize_project(scope_path, group["project_id"], self.root / "runs", host="codex")
        destination = project / "Knowledge"
        for artifact in self.knowledge.iterdir():
            if artifact.is_file():
                (destination / artifact.name).write_bytes(artifact.read_bytes())
        self.knowledge = destination
        self.edit("review-manifest.json", lambda d: d.update(orchestration_profile="review-session-v1", project_id=group["project_id"], intake_id=scope["intake_id"], checkpoint=str(project / "checkpoint.json")))
        resume_session(project, mode="current-intake")
        start_unit(project, "U-001")
        finish_unit(project, "U-001", status="DONE", result_refs=[str(destination / "context.json")])
        return project

    def test_context_only_session_cannot_be_sealed_complete(self):
        with patch.dict(os.environ, {"SECURE_REVIEW_HOST": "codex", "CODEX_THREAD_ID": "test-completeness"}):
            project = self.session()
            with self.assertRaisesRegex(ValueError, "review unit_ids|completed source-review"):
                seal_checkpoint(project, complete=True)
            self.assertEqual("ACTIVE", load_json(project / "checkpoint.json")["session"]["state"])

    def test_interim_findings_show_pending_inventory_and_next_unit(self):
        with patch.dict(os.environ, {"SECURE_REVIEW_HOST": "codex", "CODEX_THREAD_ID": "test-completeness"}):
            project = self.session()
            self.edit("surface-inventory.json", lambda d: d["entries"][0].update(status="PENDING"))
            advance_phase(project, "DISCOVERY", reason="Review the recorded surfaces.")
            unit = plan_unit(
                project, phase="DISCOVERY", focus_kind="SURFACE", focus_id="S-001", risk_family="IDOR",
                repository_roots=[str(self.root / "source")], paths=["app/routes.py"],
                acceptance="Check the access decision", evidence_refs=[str(self.knowledge / "coverage.json")],
                summary="Review export access",
            )
            seal_checkpoint(project)
            page = self.render_findings_page()
            self.assertLess(page.index("Interim review"), page.index("Finding states:"))
            self.assertIn(f"1 inventory entry pending · next unit {unit}", page)
            self.assertNotIn("Final report", page)

    def test_zero_pending_entries_does_not_imply_final(self):
        self.assertIn("Final report", self.render_findings_page())
        self.edit("review-manifest.json", lambda d: d["capabilities"]["jira"].update(status="PENDING"))
        page = self.render_findings_page()
        self.assertIn("Interim review", page)
        self.assertNotIn("Final report", page)

    def test_report_only_manifest_cannot_attest_to_review_completion(self):
        self.edit("review-manifest.json", lambda d: d.update(mode="report"))
        self.assertEqual([], self.errors())
        self.assertIn("Interim review", self.render_findings_page())

    def test_unbound_or_malformed_checkpoint_leaves_report_interim(self):
        with patch.dict(os.environ, {"SECURE_REVIEW_HOST": "codex", "CODEX_THREAD_ID": "test-completeness"}):
            project = self.session()
            path = project / "checkpoint.json"
            checkpoint = load_json(path)
            for change in ({"project_id": "srp-other-project"}, {"units": None}):
                with self.subTest(change=change):
                    dump_json(path, {**checkpoint, **change, "next_action": {"unit_id": "U-999"}})
                    page = self.render_findings_page()
                    self.assertIn("Interim review", page)
                    self.assertNotIn("next unit U-999", page)

    def test_evidenced_source_review_can_be_sealed_complete(self):
        with patch.dict(os.environ, {"SECURE_REVIEW_HOST": "codex", "CODEX_THREAD_ID": "test-completeness"}):
            project = self.session()
            advance_phase(project, "DISCOVERY", reason="Source-derived coverage inventory is already recorded.")
            unit = plan_unit(project, phase="DISCOVERY", focus_kind="SURFACE", focus_id="S-001", risk_family="IDOR", repository_roots=[str(self.root / "source")], paths=["app/export.py", "app/routes.py"], acceptance="Trace tenant authorization and export sink", evidence_refs=[str(self.knowledge / "surface-inventory.json")], summary="Review export tenant boundary")
            start_unit(project, unit)
            self.edit("coverage.json", lambda d: d["surfaces"][0]["risk_assessments"][0].update(unit_ids=[unit]))
            finish_unit(project, unit, status="DONE", result_refs=[str(self.knowledge / "coverage.json")])
            self.assertEqual([], self.errors())
            self.assertIn("Interim review", self.render_findings_page())
            seal_checkpoint(project, complete=True)
            self.assertEqual([], validate_checkpoint_file(project, require_compact=True, verify_revisions=True))
            self.assertEqual([], self.errors())
            self.assertIn("Final report", self.render_findings_page())

    def test_independent_claims_need_matching_completed_dispatch_evidence(self):
        with patch.dict(os.environ, {"SECURE_REVIEW_HOST": "codex", "CODEX_THREAD_ID": "test-completeness"}):
            project = self.session()
            advance_phase(project, "DISCOVERY", reason="Fixture inventory is recorded.")
            unit = plan_unit(project, phase="DISCOVERY", focus_kind="SURFACE", focus_id="S-001", risk_family="IDOR", repository_roots=[str(self.root / "source")], paths=["app/export.py", "app/routes.py"], acceptance="Trace fixture tenant boundary", evidence_refs=[str(self.knowledge / "surface-inventory.json")], summary="Fixture source review")
            start_unit(project, unit)
            self.edit("coverage.json", lambda d: d["surfaces"][0]["risk_assessments"][0].update(unit_ids=[unit]))
            finish_unit(project, unit, status="DONE", result_refs=[str(self.knowledge / "coverage.json")])
            self.edit("review-manifest.json", lambda d: d["capabilities"].update(independent_agents={"status": "AVAILABLE", "authorized": True, "reason": "Synthetic dispatch fixture"}))
            finding_part = {"schema_version": 1, "finding_id": "F-001", "verdict": "CONFIRMED", "rationale": "Synthetic challenge fixture", "counterevidence": [], "residual_unknowns": []}
            coverage_part = {"status": "PASSED", "reason": "Synthetic inventory challenge", "evidence": ["app/routes.py:40"]}
            dump_json(self.knowledge / "challenge.json", {"schema_version": 1, "status": "COMPLETED", "coverage": coverage_part, "challenges": [finding_part]})
            with self.assertRaisesRegex(ValueError, "completed dispatch outputs"):
                seal_checkpoint(project, complete=True)
            advance_phase(project, "CHALLENGE", reason="Fixture finding eligibility is already recorded.")
            unit = plan_unit(project, phase="CHALLENGE", focus_kind="SURFACE", focus_id="S-001", risk_family="IDOR", repository_roots=[str(self.root / "source")], paths=["app/routes.py"], acceptance="Record synthetic independent result", evidence_refs=[str(self.knowledge / "findings.json")], summary="Fixture independent challenge")
            start_unit(project, unit)
            part = self.root / "independent-part.json"
            dispatch = start_dispatch(project, unit_id=unit, purpose="Synthetic regression fixture; no actual agent invoked", output_ref=str(part))
            dump_json(part, {**finding_part, "coverage": coverage_part})
            finish_dispatch(project, dispatch, status="COMPLETED", merged_refs=[str(self.knowledge / "challenge.json")])
            finish_unit(project, unit, status="DONE", result_refs=[str(self.knowledge / "challenge.json")])
            # A contradictory merge cannot claim the raw review supported it.
            self.edit("challenge.json", lambda d: d["challenges"][0].update(rationale="Different from the recorded output"))
            with self.assertRaisesRegex(ValueError, "completed dispatch outputs"):
                seal_checkpoint(project, complete=True)
            self.edit("challenge.json", lambda d: d["challenges"][0].update(rationale=finding_part["rationale"]))
            seal_checkpoint(project, complete=True)
            self.assertEqual([], validate_checkpoint_file(project, require_compact=True, verify_revisions=True))


class BranchSelectionTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.remote = self.root / "remote.git"
        self.source = self.root / "source"
        self.clone = self.root / "clone"
        self.git(self.root, "init", "--bare", "-q", str(self.remote))
        self.git(self.root, "init", "-q", str(self.source))
        self.git(self.source, "config", "user.email", "fixture@example.test")
        self.git(self.source, "config", "user.name", "Fixture")
        self.git(self.source, "config", "commit.gpgsign", "false")
        self.git(self.source, "checkout", "-qb", "develop")
        (self.source / "app.py").write_text("print('fixture')\n")
        self.git(self.source, "add", ".")
        self.git(self.source, "commit", "-qm", "initial")
        self.git(self.source, "branch", "main")
        self.git(self.source, "remote", "add", "origin", str(self.remote))
        self.git(self.source, "push", "-q", "origin", "develop", "main")
        self.git(self.remote, "symbolic-ref", "HEAD", "refs/heads/develop")
        self.git(self.root, "clone", "-q", str(self.remote), str(self.clone))

    def git(self, root, *args):
        return subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True, text=True).stdout.strip()

    def test_current_non_main_default_is_used(self):
        selected = select_revision(self.clone)
        self.assertEqual("develop", selected["selected_branch"])
        self.assertTrue(selected["fetch_succeeded"])

    def test_default_strictly_behind_main_uses_main(self):
        self.git(self.source, "checkout", "-q", "main")
        (self.source / "app.py").write_text("print('new fixture')\n")
        self.git(self.source, "commit", "-qam", "updated main")
        self.git(self.source, "push", "-q", "origin", "main")
        selected = select_revision(self.clone)
        self.assertEqual("main", selected["selected_branch"])
        self.assertEqual("DEFAULT_BEHIND_MAIN", selected["selection_reason"])

    def test_explicit_target_wins_over_fallback(self):
        self.git(self.source, "checkout", "-q", "main")
        (self.source / "app.py").write_text("print('updated')\n")
        self.git(self.source, "commit", "-qam", "updated main")
        self.git(self.source, "push", "-q", "origin", "main")
        self.assertEqual("develop", select_revision(self.clone, target="develop")["selected_branch"])

    def test_deployed_revision_keeps_distinct_provenance_after_branch_fix(self):
        deployed_revision = self.git(self.source, "rev-parse", "HEAD")
        self.git(self.source, "checkout", "-q", "main")
        (self.source / "app.py").write_text("print('fixed on main')\n")
        self.git(self.source, "commit", "-qam", "fix on main")
        self.git(self.source, "push", "-q", "origin", "main")
        selected = select_revision(self.clone, target=deployed_revision,
                                   target_kind="deployed")
        self.assertEqual(deployed_revision, selected["revision"])
        self.assertEqual("DEPLOYED_TARGET", selected["selection_reason"])
        self.assertNotEqual(selected["revision"], selected["main_revision"])

    def test_option_like_target_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "not an option"):
            select_revision(self.clone, target="--output=/tmp/x")

    def test_deployed_target_requires_revision(self):
        with self.assertRaisesRegex(ValueError, "requires --target"):
            select_revision(self.clone, target_kind="deployed")

    def test_unknown_default_uses_main(self):
        self.git(self.remote, "symbolic-ref", "HEAD", "refs/heads/absent")
        selected = select_revision(self.clone)
        self.assertEqual("main", selected["selected_branch"])
        self.assertIn("DEFAULT_UNRESOLVED", selected["selection_reason"])

    def test_empty_default_uses_populated_main(self):
        self.git(self.source, "checkout", "-q", "--orphan", "empty-default")
        self.git(self.source, "rm", "-fq", "app.py")
        self.git(self.source, "commit", "-qm", "empty", "--allow-empty")
        self.git(self.source, "push", "-q", "origin", "empty-default")
        self.git(self.remote, "symbolic-ref", "HEAD", "refs/heads/empty-default")
        selected = select_revision(self.clone)
        self.assertEqual("main", selected["selected_branch"])
        self.assertEqual("DEFAULT_EMPTY_MAIN_POPULATED", selected["selection_reason"])

    def test_divergence_alone_keeps_default(self):
        self.git(self.source, "checkout", "-q", "main")
        (self.source / "main.py").write_text("# main change\n")
        self.git(self.source, "add", ".")
        self.git(self.source, "commit", "-qm", "main change")
        self.git(self.source, "checkout", "-q", "develop")
        (self.source / "develop.py").write_text("# develop change\n")
        self.git(self.source, "add", ".")
        self.git(self.source, "commit", "-qm", "develop change")
        self.git(self.source, "push", "-q", "origin", "develop", "main")
        self.assertEqual("develop", select_revision(self.clone)["selected_branch"])

    def test_main_can_be_fetched_after_global_refspec_failure(self):
        self.git(self.clone, "config", "remote.origin.fetch", "refs/heads/absent:refs/remotes/origin/absent")
        selected = select_revision(self.clone)
        self.assertEqual("main", selected["selected_branch"])
        self.assertEqual("DEFAULT_SYNC_FAILED_FALLBACK_MAIN", selected["selection_reason"])
        self.assertTrue(selected["fetch_succeeded"])

    def test_main_missing_uses_master_as_last_fallback(self):
        self.git(self.source, "branch", "master")
        self.git(self.source, "push", "-q", "origin", "master", ":main")
        self.git(self.remote, "symbolic-ref", "HEAD", "refs/heads/absent")
        self.assertEqual("master", select_revision(self.clone)["selected_branch"])

    def test_failed_network_access_does_not_claim_freshness(self):
        self.git(self.clone, "remote", "set-url", "origin", str(self.root / "missing-remote.git"))
        with self.assertRaisesRegex(ValueError, "could be synchronized"):
            select_revision(self.clone)
        diagnostic = select_revision(self.clone, refresh=False)
        self.assertFalse(diagnostic["fetch_attempted"])
        self.assertFalse(diagnostic["fetch_succeeded"])


if __name__ == "__main__":
    unittest.main()
