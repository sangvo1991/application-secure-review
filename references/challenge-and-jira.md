# Independent Challenge and Jira

## Capability and independence gate

Run an independent challenge only when agent/reviewer capability exists and
delegation is authorized. Prefer the highest-capability reasoning model permitted
by user constraints, policy, availability, and budget; enable extended reasoning
when supported. Record what actually ran. Never hardcode a vendor model name or
claim independence when the primary reviewer performed the challenge.

Resolve `capabilities.independent_agents` and, when available, `authorized` explicitly.
For confirmed findings, completion requires supporting independent dispositions
when authorized; otherwise `challenge.json` records the concrete unavailable or
blocked reason. Never use an unrun `NOT_REQUESTED` state to imply validation.

Also challenge the source-derived inventory, scope exclusions and negative coverage
before completing source-discovery modes. Give raw scope/source evidence and the
inventory/coverage, without a desired completeness verdict. The challenger writes
an isolated part with `schema_version: 1`, `kind: COVERAGE_CHALLENGE`, `status:
PASSED|NEEDS_REVIEW|BLOCKED`, `reason` and nonempty `evidence`. `PASSED` means the
declared inventory and dispositions survived review, not that deferred questions
were resolved or the application has no vulnerabilities. Merge it with
`merge_challenges.py --coverage-part <isolated-file>`; use an empty findings-parts
directory for a coverage-only challenge. The merger preserves existing coverage
results on later finding merges. Sessioned independent claims require completed
dispatch output records merged into `challenge.json`.

Give the challenger:

- one finding record and its raw cited evidence;
- read-only repository and deployment evidence at the immutable revision;
- review scope, applicable security policy, and finding-eligibility contract;
- the per-finding challenge-part contract.

Do not provide the desired verdict, suspected mistake, primary review narrative,
or severity preference. Repository access is necessary because curated evidence
may omit framework controls, global filters, callers, and counterevidence.

If a challenger lacks source for a repository needed to inspect a load-bearing
control or counterexample, return `NEEDS_REVIEW`, name the repository, and preserve
the primary finding as `DEFERRED` where appropriate. Do not call the challenge
complete merely because the missing source also affected the primary review.

## Scheduling and output isolation

At most two challenge dispatches may be active concurrently, and delegation may not
nest. Scope-classification challenges count in the usage ledger, but accumulated
dispatch totals do not force a checkpoint or new assistant session.

Prefer one fresh challenger for each critical/high or materially distinct finding.
Group lower-risk findings only when they share a trust boundary
or control and the review remains independently attributable. Run one aggregate
blind-spot pass only when shared-control/cross-finding risk
justifies it. Return aggregate observations as an isolated working artifact; the
primary reviewer must route net-new claims through the eligibility gate. Repeating
a challenge requires a recorded evidence, revision, scope, policy, or contradiction
invalidation reason.

Each challenger writes one isolated JSON part, never `findings.json`, HTML, or the
shared `challenge.json` file:

```json
{
  "schema_version": 1,
  "finding_id": "F-001",
  "verdict": "CONFIRMED",
  "rationale": "Concise evidence-based rationale",
  "counterevidence": [],
  "residual_unknowns": []
}
```

Use verdict `CONFIRMED`, `DOWNGRADED`, `UPGRADED`, `REJECTED`, or
`NEEDS_REVIEW`. Do not allow concurrent agents to write the same artifact.

Wait for all scheduled challengers to complete or record their failure state. Then
merge parts deterministically and validate the bundle:

```bash
python3 <skill-dir>/scripts/merge_challenges.py \
  --parts-dir <isolated-parts-dir> \
  --output Knowledge/challenge.json \
  --status COMPLETED
python3 <skill-dir>/scripts/validate_review.py --knowledge-dir Knowledge
```

If no independent reviewer is permitted or available, record
`NOT_RUN_CAPABILITY_UNAVAILABLE`; do not self-review and label it independent.

## Challenge axes

1. eligible attacker and prerequisite acquisition;
2. edge or listener reachability;
3. attacker control surviving transformations;
4. framework, gateway, deployment, and downstream controls;
5. sink consumption of the controlled value;
6. concrete unauthorized impact;
7. qualitative likelihood context versus evidence confidence;
8. maximum escalation ceiling, path feasibility, and required downgrade when
   escalation is absent or unresolved;
9. production exposure and severity;
10. sibling instances and evidenced vulnerability chains.

## Jira cross-reference

Query Jira read-only by default in `full`, `static`, `diff`, and `challenge`
modes unless it is unavailable, blocked, or the user explicitly forbids access.
Do not create, edit, transition, or comment on tickets without explicit authority.

Run two passes:

1. Context pass: search project/service, active components, recently changed
   features, security defects, and non-closed work to identify known or in-progress
   design changes before reviewing code.
2. Finding pass: for each surviving finding, search project/component plus exact
   endpoint or class, root cause, attacker boundary, and vulnerability class.

Read plausible ticket bodies before matching. Classify a ticket as duplicate or
in progress only when it covers the same service, root cause, boundary, and impact;
record its workflow state in notes.

Statuses:

- `TRACKED`: same service, root cause, boundary, and impact.
- `RISK_ACCEPTED`: an authoritative ticket explicitly accepts this risk.
- `GOVERNANCE_ADJACENT`: related control exists but does not track this code flaw.
- `NOT_IN_JIRA`: searches completed without a valid match.
- `UNAVAILABLE`: Jira could not be queried.
- `BLOCKED`: Jira exists but access or policy prevented the query.
- `NOT_REQUESTED`: only a mode outside the default-reference set or an explicit
  user exclusion; it is not valid completion for default review modes.

Record exact queries and null results. Never treat a username, generic word, or
same vulnerability class in another product as a match. Link ticket keys using
the Jira base URL discovered for the project; do not hardcode it in the core skill.
