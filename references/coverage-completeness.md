# Review breadth and completion

Read before creating coverage. Finding eligibility and discovery completeness are
separate gates. A low finding count does not measure breadth; acquiring a repository
does not mean its application surfaces have been reviewed.

## Declare the boundary

Set `surface-inventory.json.scope_kind` to `SYSTEM`, `TICKET`, `PATHS`, or `DIFF`
and provide `scope_reason`. `full` is a workflow mode, not a promise that a ticket's
scope covers the whole product. For a whole-project request, discover all delivered
components and applications from source/build/deployment evidence; tickets are
context and must not silently narrow that request. Record exclusions with evidence.
An explicit diff remains a diff; surrounding controls and callers still need tracing.

## Generate the denominator

After recording source acquisition and immutable revisions in the manifest, run
for each available local component:

```bash
python3 <skill-dir>/scripts/inventory_sources.py --knowledge-dir <Knowledge> \
  --component <component> --root <checkout> \
  --scope-kind SYSTEM --scope-reason '<actual requested scope>'
```

For an unavailable component, omit `--root`; the command creates a missing-source
obligation. Resolve the reason, affected risk families and deferred coverage rather
than excluding it. Partial source needs an additional `MISSING_SOURCE` deferred
entry for paths that could not be obtained.

The command reads the pinned Git tree and committed blobs without switching or
editing the checkout. It creates path groups of at most 20 paths plus registration
and frontend application/package hints. A file with several registration matches
produces one `ENTRY_POINT` obligation whose evidence lists every matching line.
Hints cover common Flask/FastAPI, Express/NestJS, Go, Spring/JAX-RS, Laravel,
Django, ASP.NET, Rails/Sinatra, cloud-function and queue/scheduler listener
registrations; a `package.json` is a frontend hint under `apps/` or `packages/`, or
anywhere it declares a browser framework dependency. These start `PENDING`. Re-running at the
same revision preserves existing dispositions; a new revision creates new IDs.
Do not run it against a sealed bundle without deliberately reopening/invalidation
through the lifecycle. Do not automatically migrate old `REVIEWED` labels into new
evidence. Same-checkpoint continuation retains completed units and their links.

Pattern hints are not exhaustive. For each repository, inspect actual framework
registration, generated/dynamic routes, background jobs, queues, uploads, indirect
inputs, frontend apps, build/deployment and sensitive controls. Add obligations for
surfaces not detected by the patterns. Resolve false positives with an evidenced
exclusion. Complete `repositories[].discovery` with methods, evidence and a precise
reason. No historical count, time limit or completed candidate set ends discovery.

Every tracked path must appear in at least one obligation. Grouping support code,
tests, assets and documentation is allowed; excluding them requires a reason and
evidence. An entire source tree must not disappear through a broad unsupported
exclusion. Explain how tests/contracts/configuration inform the associated controls.
Every application in a monorepo needs a disposition even if it shares middleware.

For MCP-only source, build the same structure from an immutable remote tree. Record
`tree_evidence` with exact revision/provenance; do not invent a local root. A narrow
retrieval is partial source, even if every retrieved file was reviewed. Preserve
unretrieved-path obligations as deferred; it cannot support repository-wide negatives.

## Canonical structure

`surface-inventory.json` uses schema version 1 and profile `surface-inventory-v1`:

```json
{
  "schema_version": 1,
  "profile": "surface-inventory-v1",
  "scope_kind": "SYSTEM",
  "scope_reason": "Entire delivered export service",
  "repositories": [{
    "component": "api",
    "repository": "git@example.test:org/api.git",
    "revision": "<full immutable Git object ID>",
    "root": "/absolute/local/checkout",
    "status": "INVENTORIED",
    "tree_paths": ["app/routes.py"],
    "discovery": {
      "status": "COMPLETE",
      "methods": ["Enumerated framework registrations and callers"],
      "evidence": ["app/routes.py:1-50"],
      "reason": "All registered and indirect inputs have obligations"
    }
  }],
  "entries": [{
    "id": "I-stable-id",
    "component": "api",
    "repository": "git@example.test:org/api.git",
    "revision": "<same immutable Git object ID>",
    "kind": "PATH_GROUP",
    "name": "Export route",
    "paths": ["app/routes.py"],
    "risk_families": ["TENANT_AUTHORIZATION"],
    "status": "IN_SCOPE",
    "surface_ids": ["S-001"],
    "reason": "Tenant-controlled export identifier crosses ownership boundary",
    "evidence": ["app/routes.py:20"]
  }]
}
```

Repository status: `PENDING`, `INVENTORIED`, `DEFERRED`. Discovery status: `PENDING`,
`COMPLETE`, `DEFERRED`. Entry kinds: `PATH_GROUP`, `ENTRY_POINT`, `FRONTEND_APP`,
`MISSING_SOURCE`. Entry status: `PENDING`, `IN_SCOPE`, `EXCLUDED`, `DEFERRED`.
`EXCLUDED` requires reason/evidence and has no surface links; all other terminal
entries link coverage and risk families. Deferred discovery has a deferred obligation.
Repository identities and revisions must exactly match the manifest. Local tree
lists are checked against Git at completion; a component with zero implementation
paths requires a scope decision or a source gap, not a clean-review assertion.

Coverage rows retain their existing fields and add `inventory_ids` and
`risk_assessments`. One assessment is required for each declared risk family:

```json
{
  "risk_family": "TENANT_AUTHORIZATION",
  "status": "REVIEWED",
  "reason": "Lookup binds export ownership to the authenticated tenant",
  "evidence": ["app/routes.py:20-35"],
  "controls_reviewed": ["Authenticated tenant predicate on export lookup"],
  "unknowns": [],
  "unit_ids": ["U-002"]
}
```

Use the coverage status vocabulary. `REVIEWED`/`REJECTED` require the decisive
controls and evidence; missing evidence cannot become a negative conclusion.
`DEFERRED` requires named unknowns. `NOT_APPLICABLE` needs applicability evidence.
Assess every applicable family, not only the family of the first candidate. When
one family remains deferred, preserve that state in the row or a finding row's
per-risk breakdown; never hide it behind `REVIEWED`.

Sessioned `REVIEWED`/`REJECTED`/`FINDING` assessments name completed `DISCOVERY`,
`ELIGIBILITY`, or `CHALLENGE` units of the same risk family. Their roots and explicit
path scopes cover the obligation's paths. Persist these links before finishing the
unit. Context-only units, blocked/invalidated units and references to any arbitrary
existing JSON file do not prove review. Cross-session continuation through the same
checkpoint preserves the links. Cross-bundle reuse must be re-established with
revision/control evidence and bounded review units; copying terminal labels is not
a supported migration.

After each unit, select the next pending inventory obligation or risk assessment,
then plan/start it through `session_state.py`. Continue until every declared
obligation has a supported disposition. Before finishing, challenge the inventory,
exclusions and negative coverage as well as surviving findings when an independent
reviewer is available and authorized. Record actual independent invocations through
the dispatch ledger; otherwise retain the concrete capability limitation.

## Context, capability and report semantics

Core security context needs actual values/evidence. Where a field is inapplicable,
use `context.applicability.<field>` with `reason` and `evidence`; where it is unknown,
record a gap with `field`, `reason` and `evidence`. Empty arrays alone are insufficient.

Resolve `capabilities.independent_agents` to `AVAILABLE`, `UNAVAILABLE`, or `BLOCKED`.
An available capability also records `authorized: true|false`. Confirmed findings
need independent challenge dispositions when available and authorized; otherwise
`challenge.json` names the unavailable/blocked/not-run state and concrete reason.
Delegation authority comes from the session's applicable instructions, not a value
written into this JSON.

`COMPLETE_SOURCE` means all declared source is available. Report source availability,
inventory obligations, per-risk completion, deferred questions and live verification
separately. A finished assessment may have explicit limitations; it cannot describe
those surfaces as reviewed or the entire project as completely reviewed. Old bundles
without this inventory remain readable/renderable as drafts with unknown breadth.
Strict completion requires evidence-based migration, not synthetic success records.
