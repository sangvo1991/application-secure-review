# Git and Diff Review

Use an explicit comparison whenever possible.

## Source synchronization evidence

Before reviewing history or a diff, apply the source synchronization preflight in
`SKILL.md`. Resolve the remote default branch as the current source snapshot unless
the user selected another target. Separately identify active deployment revisions
from release manifests, image digests, deployment records, or other direct evidence.
Review an evidenced active revision for exposure claims even if branch HEAD is newer.
The current working directory is a valid source location when the user authorizes
using it, but do not
represent an unverified stale or feature branch as freshly synchronized code. Record
for each checkout:

- trusted remote, resolved remote default branch, and reviewed branch (without
  embedded credentials);
- worktree state and upstream relationship;
- immutable revision before synchronization;
- the exact `git pull --ff-only` outcome, or why pulling was safely skipped;
- immutable revision actually reviewed and its role (source snapshot, selected
  target, or active deployment), with evidence for any deployment binding.

Preserve the user's `main` fallback policy. An explicitly selected branch/revision
always wins. Otherwise use the resolved remote default; fall back to `main` when
default resolution fails, the default cannot be synchronized but an independent
fetch of `main` succeeds, its tree is empty while `main` has source, or the fetched
default is a strict ancestor of a populated `main`. Record both immutable SHAs and
the exact evidence. If `main` is absent, try `master`. Divergence or commit age alone
does not prove a default stale. Never turn a failed fetch into a freshness claim.

Use the deterministic selector before checkout/pull:

```bash
python3 <skill-dir>/scripts/select_revision.py --root <checkout>
# Explicit user target:
python3 <skill-dir>/scripts/select_revision.py --root <checkout> --target <branch-or-sha>
# Evidenced active deployment target:
python3 <skill-dir>/scripts/select_revision.py --root <checkout> \
  --target <branch-or-sha> --target-kind deployed
```

It fetches and resolves remote HEAD, selects a revision and emits sanitized JSON;
it does not switch or modify the worktree. Preserve this result as acquisition
provenance, then perform the safe checkout/pull procedure below. The
`--target-kind deployed` option labels the selector's provenance; the caller must
supply the actual deployment evidence. `--offline` is for diagnostics and tests
only and makes no freshness claim. If branch metadata still
conflicts with delivery evidence, retain the conflict and resolve the review target
instead of assuming every newer or differently named branch is authoritative.

Prioritize the SSH protocol (`git@host:owner/repo.git`) for both cloning and
`git pull --ff-only`; fall back to authenticated HTTPS only when SSH is unavailable
or blocked, and record which transport was used.

Never discard changes, force-update, or imply that a failed/blocked pull produced
fresh source. If the user authorized current-directory work, use the existing
checkout when it can be safely fetched/pulled or when the user explicitly accepts
the recorded local-state limitation. If the existing checkout cannot be safely
switched or pulled and the user did not authorize continuing there, preserve it and
create a separate clean checkout from the freshly fetched remote branch. If fresh
local source cannot be obtained, clone it from trusted project context; if that
fails, use read-only GitHub MCP source at the remote branch's immutable revision and
record exact retrieved paths and immutable provenance. The limitation of narrow
remote retrieval is review breadth, not weaker evidence for the files actually
retrieved. Stop source-dependent conclusions if every freshness path fails.

Apply synchronization separately to every repository in the source inventory,
including static and source-based challenge modes. If one cannot be acquired,
continue independent review of available repositories, set `PARTIAL_SOURCE`, and
defer conclusions depending on the missing repository.

Use `fixed_in_current_code` for a source-snapshot claim when that revision proves
the fix. For a live issue, first check whether the vulnerable revision is still an
active in-scope deployment. If deployment state is unavailable, report the
source-level fix and keep live exposure unknown; do not claim that every
environment is remediated.

## Range selection

Prefer, in order:

1. user-supplied base and head;
2. release tag to target revision;
3. merge base with the target branch;
4. a documented time or commit window derived from project context.

Do not silently treat `HEAD~10` or the last twenty commits as complete history.
If forced to use a heuristic window, label it and record what falls outside scope.

## Review procedure

1. Record base, head, revision type, authorship metadata, and changed paths.
2. Identify added or modified entry points, controls, sinks, dependencies, and
   deployment settings.
3. Compare each change with surrounding patterns and tests.
4. Look for removed or weakened validation, authorization, cryptography, parser
   hardening, error handling, and environment gates.
5. Check incomplete migrations and callers still using the old security contract.
6. Attribute a finding to a commit only when the vulnerable behavior is proven in
   that diff or history.

For repository-wide review, history is a supporting discovery source; it does not
replace current-code reachability analysis.
