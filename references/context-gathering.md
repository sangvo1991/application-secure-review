# Context Gathering

Build enough system context to prioritize realistic attack paths before deep
source review.

## Evidence roles and order

Use an available ticket or project inventory first to establish scope, then treat implementation
source as the primary evidence for behavior. Wiki and Jira remain default read-only
reference checks in `full`, `static`, `diff`, and `challenge` modes; query them only
when a relevant project mapping is known. Prefer claim evidence
in this order:

1. Current application source, tests, schemas, migrations, generated contracts, and
   build configuration at an immutable reviewed revision.
2. Current ingress, gateway, service mesh, Kubernetes, Terraform, and other
   deployment configuration for exposure claims.
3. Authorized runtime observations for the exact environment and behavior.
4. Repository security policy and scoped instructions.
5. Wiki documentation for business intent, workflows, architecture, and ownership.
6. Jira/backlog evidence for known defects, accepted risks, and active work.
7. Other architecture and operations documentation.

An authoritative project inventory can establish component/repository scope when
current and in scope, but it is not proof of source behavior. For a ticket ID, URL,
or name, follow the read-only lookup, disambiguation, continuation, and provenance procedure
in `project-intake.md`. Saved `.mht`/`.mhtml` files remain valid standalone inputs;
MIME-decode the HTML payload before parsing. Before grouping inputs, apply
`project-intake.md`: normalize repository identities, preserve checkout/revision
roles, identify deployables and
build/runtime/control/data relationships, challenge the grouping, and map every
component to one review unit and runtime system. A source record may participate in
a linked review unit without being an independent runtime system. Documentation must
not override source or deployment evidence. Label claims `PROVEN`, `DOCUMENTED`,
`INFERRED`, `UNKNOWN`, or `CONTRADICTED`.

For every consulted wiki or Jira source, add a structured manifest source with
`kind`, `location`, and the claim it supports. Never copy private content that is
unrelated to the reviewed project.

## Repository inventory and source acquisition

Create a source-coverage repository record for every ticket- or inventory-listed in-scope
component before candidate discovery. Do not limit acquisition attempts to code
already known to be load-bearing: an unavailable repository can hide entry points,
controls, and sinks. When source is absent locally:

1. Set `capabilities.github` to `PENDING` and attempt read-only access through the
   configured GitHub MCP. Discover the available MCP operations instead of
   assuming tool names.
2. Resolve the repository and requested branch/tag to a commit SHA. The source
   synchronization preflight in `SKILL.md` applies first: clone a missing in-scope
   checkout and run a safe `git pull --ff-only` when local source is available and
   clean. Use GitHub MCP here only when checkout synchronization is unavailable,
   blocked, or insufficient. In that fallback, retrieve the minimum tree, source
   files, configuration, generated contracts, and tests needed for the evidence
   chain.
3. Record the outcome as `AVAILABLE`, `UNAVAILABLE`, or `BLOCKED`, with a concrete
   reason. For every consulted remote file, add manifest provenance with
   `kind: github`, an immutable location such as
   `github://owner/repository@<commit>/path/to/file#L10-L24`, and the claim it
   supports.
4. Immutable remote source is primary evidence for the exact files retrieved, but
   record its reviewed breadth; narrow retrieval does not prove repository-wide
   negative coverage.
5. If access cannot resolve a load-bearing fact, preserve the gap and mark the
   affected coverage or candidate `DEFERRED`. Do not confirm a finding from the
   local half of a cross-component flow alone.

Trace contracts in both directions when behavior crosses repositories: route and
authorization, serialization and encoding, persistence or messaging, client
parsing, framework escaping, and the final security-sensitive sink. For reflected
XSS, backend reflection is discovery evidence; confirmation also requires the
actual frontend/browser consumer, rendering context, relevant escaping or
sanitization controls, and executable impact. A safe text sink or mandatory
encoding is counterevidence.

## Required context

Capture in `context.json`:

- business purpose and user-facing features;
- deployable components and repositories;
- languages, frameworks, data stores, queues, caches, and model providers;
- public, authenticated, admin, internal, batch, webhook, and asynchronous entry
  points;
- environments and how configuration differs;
- end-user, operator, and service identities;
- authentication and session mechanisms;
- authorization ownership and enforcement points;
- sensitive data and business-critical operations;
- external integrations and outbound network paths;
- trust boundaries with evidence and unresolved gaps.

## Exposure rules

- A controller route proves in-code registration, not Internet exposure.
- A container port proves a listener exists, not that an eligible attacker reaches
  it.
- An `internal` name is not an access control.
- A gateway is a mitigation only when its route and authentication behavior are
  evidenced for the affected deployment.
- Client route guards do not prove backing API authorization.

## Secret-management rule

Do not assume a secret is compromised. Also do not treat the words `KMS`, `Vault`,
or `Kubernetes Secret` as complete proof. Verify, when relevant and available:

- the application actually retrieves the secret from the named store;
- production does not fall back to a hardcoded or default credential;
- secret values are not logged, returned, or embedded into client artifacts;
- deployment access is appropriately scoped in the reviewed configuration.

Record unavailable IAM or runtime facts as gaps rather than vulnerabilities.
