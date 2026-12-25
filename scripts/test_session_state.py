#!/usr/bin/env python3
from __future__ import annotations

import os
import shlex
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

from review_common import dump_json
from session_state import (
    CHECKPOINT_SCHEMA_VERSION,
    LEGACY_LIFECYCLE_PROFILE,
    LIFECYCLE_PROFILE,
    MAX_DISPATCHES_PER_CHECKPOINT,
    MAX_DISPATCHES_PER_SESSION,
    MAX_UNITS_PER_CHECKPOINT,
    MAX_UNITS_PER_SESSION,
    advance_phase,
    amend_scope,
    canonical_remote,
    checkpoint_status,
    finish_dispatch,
    finish_unit,
    handoff_commands,
    initialize_project,
    migrate_checkpoint,
    plan_unit,
    resume_command,
    resume_session,
    seal_checkpoint,
    start_dispatch,
    start_unit,
    _same_existing_path,
    upgrade_continuation_policy,
    validate_checkpoint_file,
    validate_checkpoint_payload,
    validate_scope_payload,
)


REV_A = "0123456789abcdef0123456789abcdef01234567"
REV_B = "89abcdef0123456789abcdef0123456789abcdef"


def repository(component: str, root: Path, remote: str, revision: str = REV_A) -> dict:
    return {
        "component": component,
        "root": str(root.resolve()),
        "remote": remote,
        "revision": revision,
    }


def _init_repo(path: Path, remote: str) -> str:
    path.mkdir()
    subprocess.run(["git", "-C", str(path), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(path), "config", "user.email", "test@example.test"], check=True)
    subprocess.run(["git", "-C", str(path), "config", "user.name", "Test"], check=True)
    (path / "README.md").write_text("test\n")
    subprocess.run(["git", "-C", str(path), "add", "README.md"], check=True)
    subprocess.run(["git", "-C", str(path), "commit", "-qm", "initial"], check=True)
    subprocess.run(
        ["git", "-C", str(path), "remote", "add", "origin", remote],
        check=True,
    )
    return subprocess.run(
        ["git", "-C", str(path), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def executable_scope(root: Path, *, classification: str = "SAME_SYSTEM_COMPONENTS") -> dict:
    repo_a = root / "repo-a"
    repo_b = root / "repo-b"
    revision_a = _init_repo(repo_a, "git@example.test:org/api.git")
    revision_b = _init_repo(repo_b, "https://example.test/org/worker.git")
    groups = [
        {
            "project_id": "srp-project-a",
            "name": "system-a",
            "system_key": "system-a",
            "member_input_ids": ["I-001", "I-002"],
            "repositories": [
                repository("api", repo_a, "git@example.test:org/api.git", revision_a),
                repository("worker", repo_b, "https://example.test/org/worker.git", revision_b),
            ],
            "evidence_ids": ["E-001"],
            "related_project_ids": [],
        }
    ]
    if classification != "SAME_SYSTEM_COMPONENTS":
        groups = [
            {
                **groups[0],
                "member_input_ids": ["I-001"],
                "repositories": [groups[0]["repositories"][0]],
                "related_project_ids": ["srp-project-b"],
            },
            {
                "project_id": "srp-project-b",
                "name": "system-b",
                "system_key": "system-b",
                "member_input_ids": ["I-002"],
                "repositories": [groups[0]["repositories"][1]],
                "evidence_ids": ["E-002"],
                "related_project_ids": ["srp-project-a"] if classification == "RELATED_SEPARATE_PROJECTS" else [],
            },
        ]
    return {
        "schema_version": 1,
        "profile": "review-session-v1",
        "intake_id": "sri-intake-001",
        "created_at": "2026-09-23T00:00:00Z",
        "inputs": [
            {"id": "I-001", "kind": "FOLDER", "path": str(repo_a), "sha256": ""},
            {"id": "I-002", "kind": "FOLDER", "path": str(repo_b), "sha256": ""},
        ],
        "evidence": [
            {"id": "E-001", "kind": "BUILD", "location": "repo-a/Dockerfile:1", "claim": "Packages worker", "authority": "AUTHORITATIVE"},
            {"id": "E-002", "kind": "DEPLOYMENT", "location": "repo-b/Chart.yaml:1", "claim": "Independent deployment", "authority": "AUTHORITATIVE"},
        ],
        "relationships": [],
        "classification": classification,
        "project_groups": groups,
        "omitted_in_scope_components": [],
        "ambiguities": [],
        "challenge": {
            "status": "PASSED",
            "method": "INDEPENDENT_AGENT",
            "counter_hypotheses": [],
            "counterevidence": [],
            "resolution": "Grouping survived blind challenge.",
        },
    }


class SessionStateTest(unittest.TestCase):
    def setUp(self) -> None:
        self.environment = patch.dict(
            os.environ,
            {
                "SECURE_REVIEW_HOST": "claude",
                "CLAUDE_CODE_SESSION_ID": "claude-test-session",
            },
        )
        self.environment.start()

    def tearDown(self) -> None:
        self.environment.stop()

    def test_reinitializing_project_is_rejected_without_changes(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            scope = executable_scope(root)
            scope_path = root / "scope.json"
            dump_json(scope_path, scope)
            output_root = root / "runs"
            project_dir = initialize_project(scope_path, "srp-project-a", output_root)
            checkpoint_path = project_dir / "checkpoint.json"
            before = checkpoint_path.read_bytes()
            with self.assertRaisesRegex(ValueError, "already exists"):
                initialize_project(scope_path, "srp-project-a", output_root)
            self.assertEqual(before, checkpoint_path.read_bytes())

    def test_remote_normalization_and_relative_submodule(self) -> None:
        expected = "git.example.test/Org/repo"
        self.assertEqual(expected, canonical_remote("git@git.example.test:Org/repo.git"))
        self.assertEqual(expected, canonical_remote("ssh://git@git.example.test/Org/repo.git"))
        self.assertEqual(expected, canonical_remote("https://git.example.test/Org/repo.git"))
        self.assertEqual(
            "git.example.test/Org/child",
            canonical_remote("../child.git", "git@git.example.test:Org/parent.git"),
        )

    def test_existing_hardlinked_artifacts_are_the_same_path(self) -> None:
        """A persisted path may be reached through equivalent bind-mount aliases."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            original = root / "checkpoint.json"
            alias = root / "checkpoint-alias.json"
            original.write_text("{}", encoding="utf-8")
            os.link(original, alias)
            self.assertNotEqual(str(original.resolve()), str(alias.resolve()))
            self.assertTrue(_same_existing_path(original, alias))

    def test_scope_requires_passed_challenge_and_complete_assignment(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            scope = executable_scope(Path(temp))
            self.assertEqual([], validate_scope_payload(scope))
            scope["challenge"]["status"] = "PENDING"
            self.assertTrue(any("not executable" in error for error in validate_scope_payload(scope)))
            scope["challenge"]["status"] = "PASSED"
            scope["challenge"]["method"] = "NOT_RUN"
            self.assertTrue(any("requires method" in error for error in validate_scope_payload(scope)))
            scope["challenge"]["method"] = "INDEPENDENT_AGENT"
            scope["project_groups"][0]["member_input_ids"] = ["I-001"]
            self.assertTrue(any("assigned exactly once" in error for error in validate_scope_payload(scope)))

    def test_ambiguous_scope_is_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            scope = executable_scope(Path(temp))
            scope["classification"] = "AMBIGUOUS"
            scope["project_groups"] = []
            self.assertTrue(any("cannot be executed" in error for error in validate_scope_payload(scope)))

    def test_independent_projects_get_distinct_handoff_commands(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            scope = executable_scope(root, classification="INDEPENDENT_PROJECTS")
            scope_path = root / "scope.json"
            dump_json(scope_path, scope)
            commands = handoff_commands(scope_path, root / "runs")
            self.assertEqual(2, len(commands))
            self.assertIn("secure-review:srp-project-a", commands[0])
            self.assertIn("secure-review:srp-project-b", commands[1])
            self.assertIn("/application-secure-review", commands[0])
            self.assertIn("Read CLAUDE.md first", commands[0])
            self.assertNotEqual(commands[0], commands[1])

    def test_codex_handoff_uses_the_shared_skill_and_agents_bootstrap(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            scope = executable_scope(root)
            scope_path = root / "scope.json"
            dump_json(scope_path, scope)
            command = handoff_commands(
                scope_path, root / "runs", host="codex"
            )[0]
            project_dir = root / "runs" / scope["intake_id"] / "projects" / "srp-project-a"
            checkpoint = __import__("json").loads(
                (project_dir / "checkpoint.json").read_text()
            )

            parsed = shlex.split(command)
            self.assertEqual("codex", parsed[0])
            self.assertEqual(project_dir.resolve(), Path(parsed[parsed.index("-C") + 1]).resolve())
            self.assertIn("$application-secure-review", parsed[-1])
            self.assertIn("Read AGENTS.md first", parsed[-1])
            self.assertTrue((project_dir / "AGENTS.md").exists())
            self.assertFalse((project_dir / "CLAUDE.md").exists())
            self.assertEqual("codex", checkpoint["runtime_host"])

    def test_handoff_rejects_corrupt_existing_checkpoint(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            scope = executable_scope(root)
            scope_path = root / "scope.json"
            dump_json(scope_path, scope)
            project_dir = initialize_project(scope_path, "srp-project-a", root / "runs")
            (project_dir / "checkpoint.json").write_text("{bad", encoding="utf-8")
            with self.assertRaises(Exception):
                handoff_commands(scope_path, root / "runs")

    def test_same_system_handoff_contains_every_repository(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            scope = executable_scope(root)
            scope_path = root / "scope.json"
            dump_json(scope_path, scope)
            command = handoff_commands(scope_path, root / "runs")[0]
            for repository_record in scope["project_groups"][0]["repositories"]:
                self.assertIn(repository_record["root"], command)

    def test_harness_outside_target_and_prohibits_clear(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            scope = executable_scope(root)
            scope_path = root / "scope.json"
            dump_json(scope_path, scope)
            project_dir = initialize_project(scope_path, "srp-project-a", root / "runs")
            harness = (project_dir / "CLAUDE.md").read_text()
            self.assertIn("Do not use `/clear`", harness)
            self.assertIn("or `/new` in Codex", harness)
            with self.assertRaisesRegex(ValueError, "must not be created inside"):
                initialize_project(scope_path, "srp-project-a", root / "repo-a" / "runs")

    def test_checkpoint_limits_and_compact_gate(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            scope = executable_scope(root)
            scope_path = root / "scope.json"
            dump_json(scope_path, scope)
            project_dir = initialize_project(scope_path, "srp-project-a", root / "runs")
            import json

            checkpoint = json.loads((project_dir / "checkpoint.json").read_text())
            self.assertEqual(CHECKPOINT_SCHEMA_VERSION, checkpoint["schema_version"])
            self.assertEqual("claude", checkpoint["runtime_host"])
            self.assertEqual([], validate_checkpoint_payload(checkpoint, project_dir=project_dir, require_compact=False))
            self.assertTrue(
                any(
                    "SEALED or COMPLETE" in error
                    for error in validate_checkpoint_payload(
                        checkpoint, project_dir=project_dir, require_compact=True
                    )
                )
            )
            self.assertEqual(
                {
                    "units_per_checkpoint": MAX_UNITS_PER_CHECKPOINT,
                    "units_per_session": MAX_UNITS_PER_SESSION,
                    "dispatches_per_checkpoint": MAX_DISPATCHES_PER_CHECKPOINT,
                    "dispatches_per_session": MAX_DISPATCHES_PER_SESSION,
                    "concurrent_dispatches": 2,
                },
                checkpoint["budgets"]["limits"],
            )

    def test_duplicate_fingerprint_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            scope = executable_scope(root)
            scope_path = root / "scope.json"
            dump_json(scope_path, scope)
            project_dir = initialize_project(scope_path, "srp-project-a", root / "runs")
            import json

            checkpoint = json.loads((project_dir / "checkpoint.json").read_text())
            checkpoint["dedup_ledger"] = [
                {"fingerprint": "same", "canonical_id": "C-1"},
                {"fingerprint": "same", "canonical_id": "C-2"},
            ]
            self.assertTrue(any("conflicting canonical" in error for error in validate_checkpoint_payload(checkpoint, project_dir=project_dir, require_compact=False)))

    def _initialize_bundle(self, project_dir: Path) -> None:
        from init_review import initialize_bundle

        checkpoint = __import__("json").loads((project_dir / "checkpoint.json").read_text())
        initialize_bundle(
            project_dir / "Knowledge",
            project="system-a",
            mode="full",
            scope="test scope",
            revision=checkpoint["revision_snapshot"][0]["revision"],
            project_id=checkpoint["project_id"],
            intake_id=checkpoint["intake_id"],
            checkpoint=str(project_dir / "checkpoint.json"),
        )

    def _project(self, root: Path) -> tuple[Path, Path]:
        scope = executable_scope(root)
        scope_path = root / "scope.json"
        dump_json(scope_path, scope)
        project_dir = initialize_project(scope_path, "srp-project-a", root / "runs")
        self._initialize_bundle(project_dir)
        resume_session(project_dir, mode="current-intake")
        return project_dir, scope_path

    def test_phase_transitions_are_forward_and_skips_need_reason(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project_dir, _ = self._project(root)
            with self.assertRaisesRegex(ValueError, "pending unit"):
                advance_phase(project_dir, "DISCOVERY", reason="Coverage is elsewhere.")
            import json

            checkpoint_path = project_dir / "checkpoint.json"
            checkpoint = json.loads(checkpoint_path.read_text())
            checkpoint["units"] = []
            checkpoint["next_action"] = None
            dump_json(checkpoint_path, checkpoint)
            with self.assertRaisesRegex(ValueError, "requires a reason"):
                advance_phase(project_dir, "DISCOVERY")
            advance_phase(project_dir, "DISCOVERY", reason="Context and coverage imported.")
            with self.assertRaisesRegex(ValueError, "move forward"):
                advance_phase(project_dir, "COVERAGE")

    def test_scope_addition_preserves_ledger_and_requires_completed_challenge(self) -> None:
        import json
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project_dir, scope_path = self._project(root)
            start_unit(project_dir, "U-001")
            scope = json.loads(scope_path.read_text())
            extra = root / "repo-extra"
            revision = _init_repo(extra, "git@example.test:org/extra.git")
            scope["project_groups"][0]["repositories"].append(
                repository("extra", extra, "git@example.test:org/extra.git", revision))
            output = root / "amendment-challenge.json"
            dump_json(output, {"status": "PASSED"})
            scope["challenge"]["output_ref"] = str(output)
            dump_json(scope_path, scope)
            before = (project_dir / "checkpoint.json").read_bytes()
            with self.assertRaisesRegex(ValueError, "completed dispatch"):
                amend_scope(project_dir, reason="new source ownership")
            self.assertEqual(before, (project_dir / "checkpoint.json").read_bytes())
            dispatch = start_dispatch(project_dir, unit_id="U-001", purpose="scope", output_ref=str(output))
            finish_dispatch(project_dir, dispatch, status="COMPLETED",
                            merged_refs=[str(project_dir / "Knowledge/context.json")])
            prior = json.loads((project_dir / "checkpoint.json").read_text())
            amend_scope(project_dir, reason="new source ownership")
            after = json.loads((project_dir / "checkpoint.json").read_text())
            self.assertEqual(prior["units"], after["units"])
            self.assertEqual(prior["dispatches"], after["dispatches"])
            self.assertEqual(3, len(after["revision_snapshot"]))
            self.assertEqual([], validate_checkpoint_file(project_dir, verify_revisions=True))
            self.assertIn(str(extra), (project_dir / "CLAUDE.md").read_text())
            scope["project_groups"][0]["repositories"][0]["revision"] = REV_B
            dump_json(scope_path, scope)
            before = (project_dir / "checkpoint.json").read_bytes()
            with self.assertRaisesRegex(ValueError, "cannot remove or revise"):
                amend_scope(project_dir, reason="attempted revision rewrite")
            self.assertEqual(before, (project_dir / "checkpoint.json").read_bytes())

    def test_atomic_unit_validation_rejects_broad_or_large_scope(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project_dir, _ = self._project(root)
            import json

            checkpoint_path = project_dir / "checkpoint.json"
            checkpoint = json.loads(checkpoint_path.read_text())
            checkpoint["units"] = []
            checkpoint["next_action"] = None
            checkpoint["phase"] = "DISCOVERY"
            dump_json(checkpoint_path, checkpoint)
            with self.assertRaisesRegex(ValueError, "broad"):
                plan_unit(
                    project_dir,
                    phase="DISCOVERY",
                    focus_kind="SURFACE",
                    focus_id="S-001",
                    risk_family="AUTHORIZATION",
                    repository_roots=[str(root / "repo-a")],
                    paths=["."],
                    acceptance="Terminal evidence exists.",
                    evidence_refs=[str(project_dir / "Knowledge" / "coverage.json")],
                    summary="Review S-001.",
                )
            with self.assertRaisesRegex(ValueError, "1-20"):
                plan_unit(
                    project_dir,
                    phase="DISCOVERY",
                    focus_kind="SURFACE",
                    focus_id="S-001",
                    risk_family="AUTHORIZATION",
                    repository_roots=[str(root / "repo-a")],
                    paths=[f"f{index}.go" for index in range(21)],
                    acceptance="Terminal evidence exists.",
                    evidence_refs=[str(project_dir / "Knowledge" / "coverage.json")],
                    summary="Review S-001.",
                )

    def test_unit_and_dispatch_lifecycle_records_each_call(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project_dir, _ = self._project(root)
            import json

            checkpoint_path = project_dir / "checkpoint.json"
            checkpoint = json.loads(checkpoint_path.read_text())
            checkpoint["budgets"]["legacy_offsets"] = None
            dump_json(checkpoint_path, checkpoint)
            start_unit(project_dir, "U-001")
            outputs = root / "outputs"
            outputs.mkdir()
            merged = project_dir / "Knowledge" / "challenge.json"
            ids = []
            for number in range(2):
                output = outputs / f"agent-{number}.json"
                dispatch_id = start_dispatch(
                    project_dir,
                    unit_id="U-001",
                    purpose=f"Independent check {number}",
                    output_ref=str(output),
                )
                ids.append(dispatch_id)
            with self.assertRaisesRegex(ValueError, "no more than 2"):
                start_dispatch(
                    project_dir,
                    unit_id="U-001",
                    purpose="Concurrent third call",
                    output_ref=str(outputs / "concurrent-third.json"),
                )
            for number, dispatch_id in enumerate(ids):
                output = outputs / f"agent-{number}.json"
                output.write_text("{}\n")
                finish_dispatch(
                    project_dir,
                    dispatch_id,
                    status="COMPLETED",
                    merged_refs=[str(merged)],
                )
            self.assertEqual(["D-001", "D-002"], ids)
            third_output = outputs / "third.json"
            third_id = start_dispatch(
                project_dir,
                unit_id="U-001",
                purpose="Third sequential call",
                output_ref=str(third_output),
            )
            third_output.write_text("{}\n")
            finish_dispatch(
                project_dir,
                third_id,
                status="COMPLETED",
                merged_refs=[str(merged)],
            )
            action, usage = checkpoint_status(
                __import__("json").loads((project_dir / "checkpoint.json").read_text())
            )
            self.assertEqual("CONTINUE", action)
            self.assertEqual(3, usage["dispatches_this_checkpoint"])
            finish_unit(
                project_dir,
                "U-001",
                status="DONE",
                result_refs=[str(project_dir / "Knowledge" / "coverage.json")],
            )

    def test_failed_dispatch_requires_reason(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project_dir, _ = self._project(root)
            start_unit(project_dir, "U-001")
            dispatch_id = start_dispatch(
                project_dir,
                unit_id="U-001",
                purpose="Independent check",
                output_ref=str(root / "agent.json"),
            )
            with self.assertRaisesRegex(ValueError, "requires a reason"):
                finish_dispatch(
                    project_dir,
                    dispatch_id,
                    status="FAILED",
                    merged_refs=[],
                )
            finish_dispatch(
                project_dir,
                dispatch_id,
                status="FAILED",
                merged_refs=[],
                reason="Agent API failed.",
            )

    def test_seal_detects_artifact_tampering_and_same_session_preserves_run(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project_dir, _ = self._project(root)
            start_unit(project_dir, "U-001")
            finish_unit(
                project_dir,
                "U-001",
                status="DONE",
                result_refs=[str(project_dir / "Knowledge" / "coverage.json")],
            )
            plan_unit(
                project_dir,
                phase="CONTEXT",
                focus_kind="CONTROL",
                focus_id="CONTEXT_GAP",
                risk_family="CONTEXT_AND_COVERAGE",
                repository_roots=[str(root / "repo-a")],
                paths=["docs/architecture.md"],
                acceptance="Context gap is resolved.",
                evidence_refs=[str(project_dir / "Knowledge" / "context.json")],
                summary="Resolve one context gap.",
            )
            import json

            before = json.loads((project_dir / "checkpoint.json").read_text())
            run_id = before["session"]["run_id"]
            seal_id = seal_checkpoint(project_dir)
            self.assertEqual([], validate_checkpoint_file(project_dir, require_compact=True))
            resume_session(
                project_dir, mode="same-session", expected_seal=seal_id
            )
            after = json.loads((project_dir / "checkpoint.json").read_text())
            self.assertEqual(run_id, after["session"]["run_id"])
            start_unit(project_dir, "U-002")
            finish_unit(
                project_dir,
                "U-002",
                status="DONE",
                result_refs=[str(project_dir / "Knowledge" / "context.json")],
            )
            plan_unit(
                project_dir,
                phase="CONTEXT",
                focus_kind="CONTROL",
                focus_id="CONTEXT_SECOND",
                risk_family="CONTEXT_AND_COVERAGE",
                repository_roots=[str(root / "repo-a")],
                paths=["docs/security.md"],
                acceptance="Second context gap is resolved.",
                evidence_refs=[str(project_dir / "Knowledge" / "context.json")],
                summary="Resolve another context gap.",
            )
            second_seal = seal_checkpoint(project_dir)
            (project_dir / "Knowledge" / "context.json").write_text("{}\n")
            errors = validate_checkpoint_file(project_dir, require_compact=True)
            self.assertTrue(any("changed after sealing" in error for error in errors))
            with self.assertRaisesRegex(ValueError, "invalid checkpoint"):
                resume_session(
                    project_dir,
                    mode="new-session",
                    expected_seal=second_seal,
                )

    def test_seal_failure_does_not_persist_partial_seal(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project_dir, _ = self._project(root)
            start_unit(project_dir, "U-001")
            finish_unit(
                project_dir,
                "U-001",
                status="DONE",
                result_refs=[str(project_dir / "Knowledge" / "coverage.json")],
            )
            plan_unit(
                project_dir,
                phase="CONTEXT",
                focus_kind="CONTROL",
                focus_id="NEXT",
                risk_family="CONTEXT_AND_COVERAGE",
                repository_roots=[str(root / "repo-a")],
                paths=["docs/next.md"],
                acceptance="Next context unit is complete.",
                evidence_refs=[str(project_dir / "Knowledge" / "context.json")],
                summary="Continue context.",
            )
            import json

            manifest_path = project_dir / "Knowledge" / "review-manifest.json"
            original_manifest = manifest_path.read_text()
            manifest_path.write_text("{}\n")
            with self.assertRaisesRegex(ValueError, "cannot be sealed"):
                seal_checkpoint(project_dir)
            checkpoint = json.loads((project_dir / "checkpoint.json").read_text())
            self.assertEqual("ACTIVE", checkpoint["session"]["state"])
            self.assertIsNone(checkpoint["checkpoint_seal"])
            manifest_path.write_text(original_manifest)

    def test_new_session_changes_run_id_and_resets_usage(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project_dir, _ = self._project(root)
            start_unit(project_dir, "U-001")
            finish_unit(
                project_dir,
                "U-001",
                status="DONE",
                result_refs=[str(project_dir / "Knowledge" / "coverage.json")],
            )
            plan_unit(
                project_dir,
                phase="CONTEXT",
                focus_kind="CONTROL",
                focus_id="NEXT",
                risk_family="CONTEXT_AND_COVERAGE",
                repository_roots=[str(root / "repo-a")],
                paths=["docs/next.md"],
                acceptance="Next context unit is complete.",
                evidence_refs=[str(project_dir / "Knowledge" / "context.json")],
                summary="Continue context.",
            )
            import json

            old_run = json.loads((project_dir / "checkpoint.json").read_text())["session"]["run_id"]
            seal_id = seal_checkpoint(project_dir)
            with patch.dict(os.environ, {"CLAUDE_CODE_SESSION_ID": "new-test-session"}):
                new_run = resume_session(
                    project_dir, mode="new-session", expected_seal=seal_id
                )
            self.assertNotEqual(old_run, new_run)
            checkpoint = json.loads((project_dir / "checkpoint.json").read_text())
            action, usage = checkpoint_status(checkpoint)
            self.assertEqual("CONTINUE", action)
            self.assertEqual(0, usage["units_this_session"])
            self.assertEqual(0, usage["dispatches_this_session"])

    def test_resume_command_uses_the_recorded_claude_host(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project_dir, _ = self._project(root)
            start_unit(project_dir, "U-001")
            finish_unit(
                project_dir,
                "U-001",
                status="DONE",
                result_refs=[str(project_dir / "Knowledge" / "coverage.json")],
            )
            plan_unit(
                project_dir,
                phase="CONTEXT",
                focus_kind="CONTROL",
                focus_id="NEXT",
                risk_family="CONTEXT_AND_COVERAGE",
                repository_roots=[str(root / "repo-a")],
                paths=["docs/next.md"],
                acceptance="Next context unit is complete.",
                evidence_refs=[str(project_dir / "Knowledge" / "context.json")],
                summary="Continue context review.",
            )
            seal_id = seal_checkpoint(project_dir)

            command = resume_command(project_dir)

            self.assertTrue(command.startswith("cd "))
            self.assertIn(" claude ", command)
            self.assertIn("/application-secure-review", command)
            self.assertIn("Read CLAUDE.md first", command)
            self.assertIn(f"--expected-seal {seal_id}", command)

    def test_resume_command_uses_the_recorded_codex_host(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            scope = executable_scope(root)
            scope_path = root / "scope.json"
            dump_json(scope_path, scope)
            project_dir = initialize_project(
                scope_path, "srp-project-a", root / "runs", host="codex"
            )
            self._initialize_bundle(project_dir)
            with patch.dict(os.environ, {"CODEX_SESSION_ID": "codex-test-session"}):
                resume_session(project_dir, mode="current-intake")
            start_unit(project_dir, "U-001")
            finish_unit(
                project_dir,
                "U-001",
                status="DONE",
                result_refs=[str(project_dir / "Knowledge" / "coverage.json")],
            )
            plan_unit(
                project_dir,
                phase="CONTEXT",
                focus_kind="CONTROL",
                focus_id="NEXT",
                risk_family="CONTEXT_AND_COVERAGE",
                repository_roots=[str(root / "repo-a")],
                paths=["docs/next.md"],
                acceptance="Next context unit is complete.",
                evidence_refs=[str(project_dir / "Knowledge" / "context.json")],
                summary="Continue context review.",
            )
            seal_id = seal_checkpoint(project_dir)

            parsed = shlex.split(resume_command(project_dir))

            self.assertEqual("codex", parsed[0])
            self.assertEqual(str(project_dir), parsed[parsed.index("-C") + 1])
            self.assertIn("$application-secure-review", parsed[-1])
            self.assertIn("Read AGENTS.md first", parsed[-1])
            self.assertIn(f"--expected-seal {seal_id}", parsed[-1])

    def test_many_units_continue_without_forced_handoff(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project_dir, _ = self._project(root)
            import json

            total = MAX_UNITS_PER_SESSION + 4
            for number in range(1, total + 1):
                unit_id = f"U-{number:03d}"
                start_unit(project_dir, unit_id)
                finish_unit(
                    project_dir,
                    unit_id,
                    status="DONE",
                    result_refs=[str(project_dir / "Knowledge" / "coverage.json")],
                )
                next_id = plan_unit(
                    project_dir,
                    phase="CONTEXT",
                    focus_kind="CONTROL",
                    focus_id=f"CONTEXT_{number + 1}",
                    risk_family="CONTEXT_AND_COVERAGE",
                    repository_roots=[str(root / "repo-a")],
                    paths=[f"docs/context-{number + 1}.md"],
                    acceptance="The bounded context unit is terminal.",
                    evidence_refs=[str(project_dir / "Knowledge" / "context.json")],
                    summary="Continue bounded context review.",
                )
                self.assertEqual(f"U-{number + 1:03d}", next_id)
                checkpoint = json.loads((project_dir / "checkpoint.json").read_text())
                action, usage = checkpoint_status(checkpoint)
                self.assertEqual("CONTINUE", action)
                self.assertEqual(number, usage["units_this_session"])

            self.assertEqual(total, usage["units_this_session"])

    def test_upgrade_legacy_seal_to_rolling_policy_preserves_history(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project_dir, _ = self._project(root)
            import json

            checkpoint_path = project_dir / "checkpoint.json"
            checkpoint = json.loads(checkpoint_path.read_text())
            checkpoint["lifecycle_profile"] = LEGACY_LIFECYCLE_PROFILE
            dump_json(checkpoint_path, checkpoint)

            seal_id = ""
            for number in range(1, 5):
                unit_id = f"U-{number:03d}"
                start_unit(project_dir, unit_id)
                finish_unit(
                    project_dir,
                    unit_id,
                    status="DONE",
                    result_refs=[str(project_dir / "Knowledge" / "coverage.json")],
                )
                plan_unit(
                    project_dir,
                    phase="CONTEXT",
                    focus_kind="CONTROL",
                    focus_id=f"CONTEXT_{number + 1}",
                    risk_family="CONTEXT_AND_COVERAGE",
                    repository_roots=[str(root / "repo-a")],
                    paths=[f"docs/context-{number + 1}.md"],
                    acceptance="The bounded context unit is terminal.",
                    evidence_refs=[str(project_dir / "Knowledge" / "context.json")],
                    summary="Continue bounded context review.",
                )
                if number % MAX_UNITS_PER_CHECKPOINT == 0:
                    seal_id = seal_checkpoint(project_dir)
                    if number < 4:
                        resume_session(
                            project_dir,
                            mode="same-session",
                            expected_seal=seal_id,
                        )

            checkpoint = json.loads(checkpoint_path.read_text())
            legacy_limits = dict(checkpoint["budgets"]["limits"])
            legacy_limits["units_per_session"] = 4
            checkpoint["budgets"]["limits"] = legacy_limits
            checkpoint["checkpoint_seal"]["budget_action"] = "NEW_SESSION_REQUIRED"
            dump_json(checkpoint_path, checkpoint)

            upgraded_seal = upgrade_continuation_policy(project_dir)
            upgraded = json.loads(checkpoint_path.read_text())
            action, usage = checkpoint_status(upgraded)

            self.assertEqual("CP-0003", upgraded_seal)
            self.assertEqual(LIFECYCLE_PROFILE, upgraded["lifecycle_profile"])
            self.assertEqual(8, upgraded["budgets"]["limits"]["units_per_session"])
            self.assertEqual(seal_id, upgraded["seal_history"][-1]["id"])
            self.assertEqual(upgraded_seal, upgraded["checkpoint_seal"]["id"])
            self.assertEqual("CONTINUE", upgraded["checkpoint_seal"]["budget_action"])
            self.assertEqual("RESUME_REQUIRED", action)
            self.assertEqual(4, usage["units_this_session"])
            resumed_run = resume_session(
                project_dir,
                mode="same-session",
                expected_seal=upgraded_seal,
            )
            self.assertEqual(upgraded["session"]["run_id"], resumed_run)
            resumed = json.loads(checkpoint_path.read_text())
            self.assertEqual("CONTINUE", checkpoint_status(resumed)[0])

    def test_more_than_six_dispatches_remain_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project_dir, _ = self._project(root)
            import json

            checkpoint_path = project_dir / "checkpoint.json"
            checkpoint = json.loads(checkpoint_path.read_text())
            checkpoint["budgets"]["legacy_offsets"] = None
            dump_json(checkpoint_path, checkpoint)
            outputs = root / "outputs"
            outputs.mkdir()
            start_unit(project_dir, "U-001")
            total = MAX_DISPATCHES_PER_SESSION + 2
            for sequence in range(1, total + 1):
                output = outputs / f"agent-{sequence}.json"
                dispatch_id = start_dispatch(
                    project_dir,
                    unit_id="U-001",
                    purpose=f"Independent check {sequence}",
                    output_ref=str(output),
                )
                self.assertEqual(f"D-{sequence:03d}", dispatch_id)
                output.write_text("{}\n")
                finish_dispatch(
                    project_dir,
                    dispatch_id,
                    status="COMPLETED",
                    merged_refs=[str(project_dir / "Knowledge" / "challenge.json")],
                )
                checkpoint = json.loads(checkpoint_path.read_text())
                action, usage = checkpoint_status(checkpoint)
                self.assertEqual("CONTINUE", action)
                self.assertEqual(sequence, usage["dispatches_this_session"])
            checkpoint = json.loads(checkpoint_path.read_text())
            action, usage = checkpoint_status(checkpoint)
            self.assertEqual("CONTINUE", action)
            self.assertEqual(total, usage["dispatches_this_session"])
            self.assertEqual(total, len(checkpoint["dispatches"]))

    def test_resume_rejects_repository_revision_drift(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project_dir, _ = self._project(root)
            start_unit(project_dir, "U-001")
            finish_unit(
                project_dir,
                "U-001",
                status="DONE",
                result_refs=[str(project_dir / "Knowledge" / "coverage.json")],
            )
            plan_unit(
                project_dir,
                phase="CONTEXT",
                focus_kind="CONTROL",
                focus_id="NEXT",
                risk_family="CONTEXT_AND_COVERAGE",
                repository_roots=[str(root / "repo-a")],
                paths=["docs/next.md"],
                acceptance="The next unit is ready.",
                evidence_refs=[str(project_dir / "Knowledge" / "context.json")],
                summary="Continue context review.",
            )
            seal_id = seal_checkpoint(project_dir)
            repo = root / "repo-a"
            (repo / "drift.txt").write_text("drift\n")
            subprocess.run(["git", "-C", str(repo), "add", "drift.txt"], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-qm", "drift"], check=True)
            with self.assertRaisesRegex(ValueError, "revision drift"):
                resume_session(
                    project_dir,
                    mode="new-session",
                    expected_seal=seal_id,
                )

    def test_new_session_requires_different_runtime_identity(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project_dir, _ = self._project(root)
            start_unit(project_dir, "U-001")
            finish_unit(
                project_dir,
                "U-001",
                status="DONE",
                result_refs=[str(project_dir / "Knowledge" / "coverage.json")],
            )
            plan_unit(
                project_dir,
                phase="CONTEXT",
                focus_kind="CONTROL",
                focus_id="NEXT",
                risk_family="CONTEXT_AND_COVERAGE",
                repository_roots=[str(root / "repo-a")],
                paths=["docs/next.md"],
                acceptance="Next unit is bounded.",
                evidence_refs=[str(project_dir / "Knowledge" / "context.json")],
                summary="Continue context.",
            )
            seal_id = seal_checkpoint(project_dir)
            with self.assertRaisesRegex(ValueError, "different Claude Code session"):
                resume_session(
                    project_dir,
                    mode="new-session",
                    expected_seal=seal_id,
                )

    def test_migrate_v1_checkpoint_is_conservative_and_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            scope = executable_scope(root)
            scope_path = root / "scope.json"
            dump_json(scope_path, scope)
            project_dir = initialize_project(scope_path, "srp-project-a", root / "runs")
            import json

            current = json.loads((project_dir / "checkpoint.json").read_text())
            legacy = {
                "schema_version": 1,
                "orchestration_profile": "review-session-v1",
                "project_id": current["project_id"],
                "intake_id": current["intake_id"],
                "classification_path": current["classification_path"],
                "knowledge_dir": current["knowledge_dir"],
                "phase": "DISCOVERY",
                "revision_snapshot": current["revision_snapshot"],
                "units": [
                    {
                        "id": "U-001",
                        "status": "DONE",
                        "owner": "PRIMARY",
                        "repository_roots": [str(root / "repo-a")],
                        "path_scope": ["."],
                        "surface_ids": ["S-001", "S-002"],
                        "risk_family": "AUTHORIZATION",
                        "acceptance": "Legacy broad unit.",
                        "evidence_refs": [str(scope_path)],
                        "invalidation_reason": "",
                    }
                ],
                "dedup_ledger": [],
                "dispatch": {
                    "max_concurrent": 2,
                    "max_per_checkpoint": 2,
                    "max_per_session": 6,
                    "session_id": "",
                    "used_this_session": 6,
                    "used_since_checkpoint": 0,
                    "active": [],
                    "history": [{"purpose": "five summarized rows", "status": "COMPLETED"}],
                    "nested_delegation": False,
                },
                "pending_merges": [],
                "artifact_hashes": {},
                "safe_to_compact": False,
                "last_safe_checkpoint": None,
                "next_action": {
                    "unit_id": "U-001",
                    "summary": "Legacy next action",
                    "evidence_refs": [str(scope_path)],
                },
                "updated_at": "2026-09-24T00:00:00Z",
            }
            dump_json(project_dir / "checkpoint.json", legacy)
            self.assertTrue(migrate_checkpoint(project_dir))
            migrated = json.loads((project_dir / "checkpoint.json").read_text())
            self.assertEqual(2, migrated["schema_version"])
            self.assertTrue(migrated["units"][0]["legacy_scope"])
            self.assertEqual(6, migrated["budgets"]["legacy_offsets"]["dispatches_this_session"])
            self.assertTrue((project_dir / "checkpoint.json.v1.bak").exists())
            self.assertFalse(migrate_checkpoint(project_dir))


if __name__ == "__main__":
    unittest.main()
