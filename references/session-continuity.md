# Token-Efficient Cross-Host Session Continuity

The same lifecycle supports Claude Code and Codex. An assistant session may bind to
at most one immutable `project_id`. One project can span multiple repositories and
sessions. Related or independent projects never share a session merely to save
setup work.

The lifecycle script detects the host from `CLAUDE_CODE_SESSION_ID`,
`CODEX_SESSION_ID`, or `CODEX_THREAD_ID`. Outside either host, or if detection is
ambiguous, set `SECURE_REVIEW_HOST=claude` or `SECURE_REVIEW_HOST=codex`. The
checkpoint records the host so subsequent commands cannot silently change command
syntax or bootstrap conventions.

## Harness location

By default, create durable state under the invoking working directory:

```text
<working-directory>/secure-review-runs/<intake-id>/
  scope-classification.json
  projects/<project-id>/
    CLAUDE.md or AGENTS.md
    checkpoint.json
    Knowledge/
```

Resolve the harness to an absolute path when initializing lifecycle state. Keep
generated state and `Knowledge/` artifacts separate from source files, and do not
overwrite unrelated repository files or user changes. Use the active host's home
root only when the user requests an external workspace or the working directory
cannot safely hold generated artifacts:

```text
Claude Code: ~/.claude/secure-review-runs/<intake-id>/
Codex:       ~/.codex/secure-review-runs/<intake-id>/
```

Use `CLAUDE.md` for Claude Code and `AGENTS.md` for Codex as the harness bootstrap.
The bootstrap is a short stable index with IDs, paths, resume order, and controlled
continuation rules. Changing facts belong in canonical JSON and checkpoint state.

Use `scripts/session_state.py` for all lifecycle changes. A skill can print a
handoff command but cannot compact, switch, or create the user's interactive
session itself.

## Checkpoint lifecycle v2

Checkpoint schema v2 uses `lifecycle_profile: rolling-checkpoint-v2`. Its operational
state is a ledger rather than manually maintained counters:

- `session`: run ID, lifecycle state, origin, and checkpoint generation;
- `units`: bounded work records and their legal transitions;
- `dispatches`: one record per actual agent invocation or retry;
- `budgets`: advisory usage thresholds retained for measurement and legacy compatibility;
- `pending_merges`, `dedup_ledger`, and exactly one bounded `next_action` while work
  remains;
- `checkpoint_seal`: generated artifact hashes, usage snapshot and continuation
  identity.

Do not hand-edit lifecycle fields, timestamps, counters, hashes, or seals. Schema-v1
checkpoints remain readable but lifecycle mutation requires `migrate-checkpoint`.
Migration preserves a `.v1.bak`, marks broad historical units as legacy, and charges
old counters conservatively.

## Atomic units

Source-discovery completion is also gated by `surface-inventory.json` and per-risk
coverage links described in `coverage-completeness.md`. Context-only units and
terminal ledger counts cannot establish source review. The inventory is canonical,
included in seals, and reconciled to classified repositories/revisions. Persist
`risk_assessments[].unit_ids` before closing source-review units; completed units
must cover each obligation's root/paths and risk family. Continue with the next
unfinished inventory/risk obligation rather than treating no currently planned
unit as completion. Legacy bundles remain readable but strict completion requires
evidence-based migration; do not synthesize prior work or alter completed reports.

A new unit has exactly:

- one lifecycle phase;
- one focus kind: `SURFACE`, `TRUST_BOUNDARY`, or `CONTROL`;
- one focus ID and one risk family;
- one path group of no more than 20 explicitly named paths;
- evidence references and a concrete acceptance condition;
- one or more canonical result references before terminal closure.

Broad `.` scope is permitted only for intake/context. A cross-repository unit is
permitted only for one end-to-end flow within the same project ID.

Legal transitions are:

```text
PENDING -> ACTIVE -> DONE
                  -> BLOCKED
                  -> INVALIDATED
```

Only one unit may be active and only one future unit may be pending. Do not repeat a
terminal unit while revisions and sealed artifact hashes match. Invalidation must
name revision, scope, policy, new evidence, cross-component trace, or challenge
contradiction.

Use this sequence:

```bash
python3 scripts/session_state.py status --project-dir <project-dir>
python3 scripts/session_state.py plan-unit ...
python3 scripts/session_state.py start-unit --project-dir <project-dir> --unit-id U-NNN
# perform bounded work and persist canonical results
python3 scripts/session_state.py finish-unit --project-dir <project-dir> \
  --unit-id U-NNN --status DONE --result-ref <absolute-canonical-json>
```

## Agent dispatches

Every actual independent-agent call, retry, or resumed call has a separate record:

```text
ACTIVE -> COMPLETED
       -> FAILED
       -> INTERRUPTED
```

Call `dispatch-start` immediately before launching the agent and
`dispatch-finish` after its result has been persisted and merged. `COMPLETED`
requires a hashed immutable isolated output path and a canonical merge reference.
A mutable canonical artifact must never be used as the dispatch output itself.
`FAILED` and `INTERRUPTED` require a reason. Never collapse multiple calls into one
descriptive history row.

## Rolling continuation

Nested delegation is forbidden and no more than two independent dispatches may be
active at once. These are integrity and isolation constraints. Historical unit and
dispatch thresholds remain in the checkpoint only as advisory measurements; they
never stop work under `rolling-checkpoint-v2`.

`status` derives usage from ledger records and returns:

- `CONTINUE`: the active review may keep working;
- `RESUME_REQUIRED`: the checkpoint is sealed and must be resumed;
- `COMPLETE`: no review work remains.

Continue bounded units and recorded dispatches autonomously until the review is
complete, the user stops it, or the host imposes a genuine execution limit. Do not
seal or return control merely because two/eight units or two/six dispatches have
accumulated.

Legacy schema-v2 checkpoints using `budget-handoff-v1` remain valid. Upgrade a
sealed legacy checkpoint with `upgrade-continuation-policy --project-dir
<project-dir>`. The command validates artifact hashes, dispatch outputs,
classification binding, and repository revisions; preserves the old seal in
`seal_history`; and issues a rolling seal. `upgrade-budget-limits` is a deprecated
alias.

## Phase transitions

When intake/context discovers additional repositories in the same system before
source discovery, save and independently challenge the amended classification,
merge and finish its dispatch, then run `session_state.py amend-scope --project-dir
<project-dir> --reason '<source evidence for additions>'`. This command preserves
the ledger and existing revision bindings, validates the added checkouts, and
refreshes the harness. It cannot remove repositories, change existing revisions,
or revise a source review already in progress.

The ordered phases are:

```text
INTAKE -> CONTEXT -> COVERAGE -> DISCOVERY -> ELIGIBILITY -> CHALLENGE
       -> JIRA -> TEST_PLAN -> VERIFICATION -> REPORTING -> COMPLETE
```

`phase-boundary` moves only forward, only with no active/pending unit, and requires
a reason when phases are skipped. Only a successful completion seal may enter
`COMPLETE`.

## Safe seal and compact gate

Seal only for explicit compaction, handoff, or completion. Before sealing, wait for
the current foreground tool operation and every recorded agent to return. A
non-complete seal requires:

1. no active unit or dispatch;
2. every agent result merged or explicitly failed/interrupted;
3. every completed unit has canonical result references;
4. no challenge or dedup merge is pending;
5. canonical JSON validates with pending coverage allowed;
6. project, intake, manifest and repository bindings are valid;
7. exactly one pending bounded unit and matching `next_action` remain;
8. artifact hashes are recomputed by the script.

Run:

```bash
python3 scripts/session_state.py seal-checkpoint --project-dir <project-dir>
python3 scripts/session_state.py validate-checkpoint \
  --project-dir <project-dir> --compact-ready --verify-revisions
```

Compact readiness is derived from a `SEALED` checkpoint and recomputed hashes, not a
Boolean assertion. Editing canonical artifacts after sealing invalidates the gate
until resealed. A completion seal uses strict artifact validation, sets
`next_action` to null, and enters `COMPLETE`.

## Continuation choices

These paths are available for explicit compaction or handoff; usage totals do not
trigger them.

### Same-session compact

Emit:

```text
/compact Preserve project_id <id>. Resume from <absolute-checkpoint> at seal <seal-id>.
```

After compaction, run:

```bash
python3 scripts/session_state.py resume-session \
  --project-dir <project-dir> --mode same-session --expected-seal <seal-id>
```

This advances the checkpoint generation and preserves the run ID and usage ledger.

### Fresh-session handoff

Run:

```bash
python3 scripts/session_state.py resume-command --project-dir <project-dir>
```

The generated shell-quoted command uses `claude` plus `/application-secure-review` on
Claude Code, or `codex` plus `$application-secure-review` on Codex. It names the seal and resumes
through `--mode new-session`. The command must run under a different non-empty host
session identity; the same runtime identity is rejected. A new run ID resets
per-run usage but retains historical ledger entries. Use this path only when
requested or genuinely required by the host, not as a routine budget reset.

Do not use `/clear` in Claude Code or `/new` in Codex as a review-continuation
shortcut. Use the generated handoff command so the fresh session starts from the
sealed checkpoint and external harness rather than conversational history.

When the host compacts automatically, reload the external bootstrap, checkpoint,
`next_action`, and bounded evidence and continue in the same agentic run. A manual
seal/resume is unnecessary unless lifecycle state was explicitly sealed.

## Resume validation

Every continuation uses an expected seal as an optimistic-concurrency guard and:

1. reads the host-specific external bootstrap, checkpoint, scope classification and manifest;
2. validates project/review/intake IDs and refuses another project ID;
3. recomputes sealed artifact hashes;
4. compares repository HEADs with the immutable revision snapshot;
5. loads only `next_action` and its evidence references;
6. executes no terminal unit again.

Revision drift fails closed. Invalidate only affected units and negative coverage in
a deliberate new checkpoint; never mix revisions silently.

## Initial and multi-project routing

For a newly initialized single project, bind the intake session with:

```bash
python3 scripts/session_state.py resume-session \
  --project-dir <project-dir> --mode current-intake
```

The mandatory independent scope challenge is conservatively charged when applicable.
The existing `handoff` command is only for pristine projects produced during intake
routing. Once work starts, use a sealed `resume-command` instead.

When intake produces multiple project IDs, print one command per project with every
same-system repository added, state that review execution has not started, and stop
the current session.
