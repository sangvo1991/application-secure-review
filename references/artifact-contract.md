# Artifact Contract

Structured JSON is canonical. Generated HTML is disposable and reproducible.

## review-manifest.json

Required keys:

- `schema_version`: `1`
- `project`, `mode`, `scope`, `revision`, `created_at`, `updated_at`
- `capabilities`: object whose values contain `status` and `reason`
- `sources`: evidence sources consulted, using `kind`, `location`, and `claim`
- `source_coverage`: additive `source-review-v1` profile described below
- for a sessioned review: `orchestration_profile: review-session-v1`, `project_id`,
  `intake_id`, and absolute `checkpoint`

### Review-session orchestration profile

A token-efficient sessioned review has one immutable project binding shared by the
host-specific external bootstrap (`CLAUDE.md` in Claude Code or `AGENTS.md` in
Codex), `checkpoint.json`, scope-classification project group, and review manifest.
Legacy/non-session bundles may omit this additive profile. If any orchestration
field is present, all are required and must match.

`scope-classification.json` is the canonical intake relationship graph: normalized
inputs, authoritative evidence, canonical repository entities/checkouts,
deployables, typed relationships, runtime systems, review units, classification,
ambiguities/contradictions/exclusions/overrides, and challenge disposition. Only a
`PASSED` non-ambiguous classification is executable; every input and authoritative
in-scope component must be assigned exactly once.

`checkpoint.json` is canonical operational state: project/intake IDs, classification
and Knowledge paths, immutable revision snapshot, bounded units, candidate dedup
ledger, dispatch counters/history, pending merges, artifact hashes, compact state,
and exactly one bounded next action. The generated external bootstrap is only a
stable index; do not duplicate changing findings/context there.

Source aggregation uses unique canonical repositories and required revision roles,
not folder or checkout-occurrence count. A sibling checkout and nested submodule of
the same remote remain one repository entity. Separate independent/related project
IDs cannot share one manifest/session; same-system source components cannot be
omitted.

### Source coverage profile

New bundles include:

```json
{
  "source_coverage": {
    "profile": "source-review-v1",
    "aggregate": "PENDING",
    "repositories": []
  }
}
```

Each repository record requires `component`, `repository`, `scope`, `status`,
`revision`, `acquisition`, `reason`, and `provenance`. Status is `PENDING`,
`COMPLETE_SOURCE`, `PARTIAL_SOURCE`, or `SOURCE_UNAVAILABLE`; acquisition is
`LOCAL`, `GITHUB_MCP`, `MIXED`, or `NONE`.

Complete/partial source requires a full immutable Git object ID and provenance.
Unavailable source requires `NONE`, an empty revision, and provenance describing
the failed acquisition attempt. Aggregate state is derived deterministically:
empty/any pending -> `PENDING`; all complete -> `COMPLETE_SOURCE`; all unavailable
-> `SOURCE_UNAVAILABLE`; every other resolved combination -> `PARTIAL_SOURCE`.

In source-review modes, completion forbids pending/empty inventories. Every coverage
component must appear in the repository inventory. All-unavailable components must
be `DEFERRED` or `NOT_APPLICABLE` unless the row is supported exclusively by named
runtime evidence. Partial/unavailable aggregate state requires a named source gap.

Legacy schema-v1 bundles without `source_coverage` remain readable and renderable
with `--allow-pending`, but cannot satisfy the strict completion gate until migrated.
Renderers show `UNKNOWN — legacy bundle`; never infer complete source
from findings, top-level revision, manifest sources, GitHub capability, or reviewed
coverage. `UNKNOWN` is renderer-only and must not be written into canonical JSON.

Wiki and Jira begin `PENDING` in `full`, `static`, `diff`, and `challenge` modes.
Completion requires each to resolve to `AVAILABLE`, `UNAVAILABLE`, or `BLOCKED`.
An available source requires consulted provenance; unavailable/blocked states
require a concrete capability reason.

`github` is a conditional read-only source capability. Leave it `NOT_REQUESTED`
when all source needed for the review is local. If a ticket- or inventory-listed component needed
for an in-scope evidence chain is missing locally, resolve it to `AVAILABLE`,
`UNAVAILABLE`, or `BLOCKED` after attempting GitHub MCP access. Record consulted
remote files in `sources` with `kind: github` and an immutable repository revision.

## context.json

Required keys:

- `schema_version`: `1`
- `project`, `purpose`, `architecture`, `tech_stack`
- `actors`, `sensitive_data`, `environments`, `domains`
- `authentication`, `authorization`, `integrations`, `trust_boundaries`
- `gaps`

Use evidence objects with `location`, `claim`, and optional `confidence`.

## coverage.json

Source discovery modes also require `surface-inventory.json`; read
`coverage-completeness.md` for its source-derived path/entry-point obligations,
repository/revision bindings, scope kind and evidence-based exclusions. It is
canonical and included in checkpoint hashes. Legacy bundles may omit it for draft
rendering but cannot claim completed discovery coverage.

Required keys: `schema_version` and `surfaces`.

Each surface requires:

- stable `id` such as `S-001`;
- `surface`, `component`, and `risk_families`;
- `status`: `PENDING`, `REVIEWED`, `FINDING`, `REJECTED`,
  `NOT_APPLICABLE`, or `DEFERRED`;
- `evidence`, `finding_ids`, and `reason`.

Completion forbids `PENDING`. `FINDING` requires at least one valid finding ID.
All available source components need coverage; each row links `inventory_ids`
reciprocally and includes one `risk_assessments` record per risk family. Terminal
negative conclusions require nonempty evidence and decisive controls; deferred
risks require named unknowns. Sessioned conclusions name completed bounded review
units whose root/path scopes cover the source obligations. Missing/partial source
gaps link actual deferred surface IDs. Availability is not review breadth.

## findings.json

Required keys: `schema_version` and `findings`.

Each finding requires:

- `id`, `title`, `status`, `severity`, `confidence`, `likelihood`, and `category`;
- `root_cause`, `data_flow`, `affected_locations`, and `evidence`;
- `attack_prerequisites`, `counterevidence`, `unknowns`, and `reach`;
- `production_exposure`, `remediation`, `verification`, and `jira`.

Optionally include `plain_language_summary`: one short, non-technical, evidence-
grounded sentence that states the core issue. It must respect the finding's current
status and must not turn a candidate, deferred record, rejected claim, or
informational item into a confirmed vulnerability. Reports use it as the primary
reader-facing explanation; when it is absent, they show the canonical `root_cause`
instead of inventing a new conclusion.

`likelihood` contains `rating`, `rationale`, and `factors`. `reach` uses required
`identity`, `actions`, `mitigations`, and structured `escalation` fields plus
conditional `data`, `network`, `blast_radius`, and `chains`. Escalation contains
`potential`, `path`, `ceiling`, `constraints`, `severity_adjustment`, and
`rationale`. Each chain identifies another
`finding_id` and its concrete rationale.
Verification is not duplicated inside `reach`.

For any confidentiality claim, `reach.data` must identify the exact exposed fields
and whether evidence classifies them as public or private, including the affected
population or best supported upper bound.

For `CONFIRMED`, every evidence link defined in `finding-eligibility.md` must be
non-empty, severity cannot be `INFO`, and no load-bearing unknown may remain.

Finding `production_exposure` uses `status: YES|NO|UNKNOWN|NOT_APPLICABLE` and
`reason`. A source-only confirmed finding may use `UNKNOWN` and must say that its
impact depends on the reviewed revision and configuration being deployed. `YES`
requires evidence binding that revision and route to the named environment; a
newer branch fix alone cannot establish `NO` for an older active deployment.
Record consulted deployment or release evidence in `review-manifest.json.sources`
with its stable location and claim, identify the affected environment and revision
in `context.json`, and cite that provenance in the finding's exposure reason.

## test-plan.json

Required keys: `schema_version`, `status`, `profile`, `environment`, `safety`,
`access_paths`, `tests`, `accounts_and_devices`, and `gaps`. Each test contains
`id`, `finding_id`, `status`, `priority`, `objective`, `access_path`, `method`,
`path`, `prerequisites`, `baseline_request`, `request`, `controlled_change`,
`expected_vulnerable`, `expected_secure`, `observations`, `cleanup`, and
`evidence`, plus `disposition_reason`. A `READY` entry requires all reproduction
fields and a `VERIFIED` or `SOURCE_ONLY` access path with evidence.

Each `access_paths` record uses `id`, `name`, `base_url`, `path_prefix`, `network`,
`authentication`, `credential_reference`, `freshness`, and `evidence`. Freshness is
`VERIFIED`, `SOURCE_ONLY`, `UNVERIFIED`, or `STALE`. A ready test needs a verified
or source-only path with evidence, plus a sanitized baseline and payload request;
otherwise give the test an explicit blocked/not-applicable disposition. Evidence
locations conventionally use `path:line`, an immutable remote reference or
`runtime:<id>`; use a JSON artifact's relevant line when citing saved acquisition.

## Optional artifacts

- `challenge.json`: `schema_version`, `status`, and `challenges`. Each challenge
  contains `finding_id`, `verdict`, `rationale`, `counterevidence`, and
  `residual_unknowns`.
- `jira-cross-reference.json`: `schema_version`, `status`, `base_url`, `queries`,
  and `matches`. Each match contains `finding_id`, `status`, `tickets`, and
  `notes`.
- `verification.json`: `schema_version`, `status`, `target`, and `results`. Each
  result contains `finding_id`, `status`, sanitized `evidence`, and `analysis`.
  A non-`NOT_TESTED` result requires a named target.

Use capability states rather than fabricating empty success. Optional status values
include `PENDING`, `COMPLETED`, `PARTIAL`, `UNAVAILABLE`, `BLOCKED`, and
`NOT_REQUESTED`. Jira `PENDING` must be resolved before completing a default
review mode. When Jira is available, record exact queries (including null results)
and one consistent match disposition for every surviving finding.
