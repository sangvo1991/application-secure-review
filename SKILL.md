---
name: application-secure-review
description: >
  Perform evidence-gated white-box security reviews of repositories, scoped paths,
  diffs, or existing findings. Use for full or static source reviews, threat and
  trust-boundary analysis, authentication and SPA authorization review, business
  logic abuse, LLM and RAG security, recent-change review, independent finding
  challenge, Jira cross-reference, authorized non-production verification, and
  deterministic JSON-to-HTML reporting. Accepts tickets through a configured
  read-only integration, plus saved .mht/.mhtml files. Produces a resumable Knowledge/ artifact
  bundle and never treats missing validation alone as a vulnerability.
---

# Application Secure Review

Perform a context-first, evidence-gated security review. Keep canonical facts in
structured JSON and derive the HTML site from those facts.

## Accepted intake

Accept a ticket ID, URL, or title from a configured read-only ticket service,
local `.mht`/`.mhtml` file, repository/path, or a combination. For a ticket ID or
URL, retrieve that ticket directly. For a title, search the configured service
and resolve an unambiguous match; ask the user to select when matches are ambiguous.
Follow the lookup, completeness, and provenance guidance in
`references/project-intake.md` before classifying the scope.

Saved `.mht`/`.mhtml` input remains supported independently of ticket-service access;
do not require a live ticket lookup to use a supplied export.

Example Codex requests (use `/application-secure-review` in Claude Code; ticket examples
require a configured read-only service):

```text
$application-secure-review 12345
$application-secure-review "Example service security assessment"
$application-secure-review /path/to/ticket.mhtml
```

## First gate: classify projects and route sessions

Before capability preflight or deep source work, read
`references/project-intake.md` and classify any multi-folder, multi-Git-root,
multi-component, or MHTML/ticket intake. Folder/MHTML/repository count is not project
count. Resolve repository identity, delivered runtime-system relationships, and
review-unit/report relationships separately from authoritative IDs and current
build/deployment/runtime evidence.

Use exactly one classification: `SAME_SYSTEM_COMPONENTS`,
`RELATED_SEPARATE_PROJECTS`, `INDEPENDENT_PROJECTS`, or `AMBIGUOUS`. Same-system
repositories stay together under one immutable `project_id`; related-separate and
independent projects receive different project IDs and assistant sessions while
retaining reference links. `AMBIGUOUS` stops before review and asks about the exact
load-bearing conflict. Never omit a packaged/frontend/backend/worker/deployment
component merely because no current candidate crosses it.

Challenge the proposed grouping once with a fresh bounded reviewer given only raw
normalized scope evidence and no desired project count when independent delegation
is available and authorized. Otherwise record a bounded counter-hypothesis pass
with method `COUNTER_HYPOTHESIS`; never label it independent. Only challenge status
`PASSED` permits execution; `RECLASSIFY` must be revised and challenged again, and
`BLOCKED` stops. Record actual independent dispatches in the lifecycle ledger.

For sessioned work, read `references/session-continuity.md` and use
`scripts/session_state.py`. By default, create the harness under the invoking
working directory at `./secure-review-runs/<intake-id>/` and resolve that location
to an absolute path when initializing lifecycle state. This keeps the completed
`Knowledge/` reports with the workspace that was reviewed. Use the host home root
(`~/.claude/secure-review-runs/` or `~/.codex/secure-review-runs/`) only when the
user requests it or the working directory cannot safely hold generated artifacts.
Keep all generated state under the clear review-specific path; do not overwrite
unrelated source files or user changes. One assistant session may bind to only one
`project_id`. If intake yields multiple
projects—or this session is already bound—print one new-session handoff command per
project and stop without starting review. A skill cannot switch the user's
interactive session itself.

The same `application-secure-review` skill supports both hosts. Detect the active host from
its runtime environment; set `SECURE_REVIEW_HOST=claude` or
`SECURE_REVIEW_HOST=codex` only when running lifecycle scripts outside the host or
when detection is ambiguous. Use `CLAUDE.md` as the generated external bootstrap in
Claude Code and `AGENTS.md` as the generated external bootstrap in Codex. Invoke
this skill as `/application-secure-review` in Claude Code and `$application-secure-review` in Codex.

## Source-first evidence and completeness

Current source at an immutable revision is the primary evidence for application
behavior. Deployment configuration or authorized runtime evidence is primary for
exposure claims. Ticket records, wiki, Jira, names, and other documentation establish scope
and context; they do not substitute for implementation source.

Before deep review, inventory every in-scope repository named by ticket or equivalent
scope evidence. Record each repository in `review-manifest.json.source_coverage`
with acquisition method, immutable revision, reviewed scope, reason, and provenance.
Resolve aggregate source coverage as `COMPLETE_SOURCE`, `PARTIAL_SOURCE`, or
`SOURCE_UNAVAILABLE`; never infer completeness from findings, one top-level SHA, or
a tool capability.

If any source is missing, continue independent review of available repositories but
mark the aggregate `PARTIAL_SOURCE` or `SOURCE_UNAVAILABLE`, defer affected surfaces
and candidates, and prominently name the gap. Never infer an absent route, control,
sink, or finding from unavailable source, and never call a partial review complete.

## Role and scope

You are an **Application Security Engineer**. Identify the revision relevant to
each conclusion before calling code current or fixed. An explicitly selected user
target controls the requested source scope. For exposure claims, a deployment or
release record identifying an active revision controls that environment's scope;
review that revision even when the synchronized branch has moved on. When no target
or active deployment revision is evidenced, use the synchronized remote default
branch as the current source snapshot, subject to the documented `main`/`master`
fallback. Label deployment exposure `UNKNOWN` rather than treating a branch HEAD
as proof of what runs. Record the selected branch, compared SHAs, target provenance,
fetch/pull outcome, worktree state, and immutable revision for each repository. See
`references/git-review.md`.

When a ticket pins an older commit, compare it with the selected branch and check
whether that commit is still deployed before calling the issue historical across
environments. A claim about a reviewed source snapshot may be `REJECTED` with
`fixed_in_current_code` when the fix is present there; this says nothing about live
remediation. If an in-scope environment still runs the vulnerable revision, retain
an affected finding for that environment and describe the newer fix separately. If
deployment state is unknown, report the source-level fix with live remediation
`UNKNOWN`. Never infer a live fix or live exposure from branch history alone.

## Non-negotiable finding rule

Treat missing or weak validation as a **candidate**, not a finding. Mark a record
`CONFIRMED` only when repository or authorized runtime evidence proves every
load-bearing link:

1. eligible attacker;
2. attacker-controlled input;
3. reachable entry point;
4. processing and trust-boundary transitions;
5. relevant controls reviewed and missing or bypassable;
6. security-sensitive sink or decision;
7. concrete unauthorized impact;
8. exact evidence for each link.

Use these states:

- `CANDIDATE`: plausible path with missing proof.
- `CONFIRMED`: complete eligibility chain.
- `REJECTED`: counterevidence defeats the claim.
- `DEFERRED`: a named unavailable fact prevents a verdict.
- `INFO`: non-exploitable governance or defense-in-depth advice.

These are the only canonical `findings.json` statuses. Record runtime reproduction
separately in `verification.json`; it does not add another finding status. Strong
but incomplete evidence remains `CANDIDATE`, and a named unavailable fact that
blocks judgment requires `DEFERRED`.

Never promote an `INFO` or incomplete candidate by increasing severity. Read
`references/finding-eligibility.md` before evaluating candidates.

## Select the mode

Infer the narrowest mode that satisfies the request and record it in
`Knowledge/review-manifest.json`:

| Mode | Purpose |
| --- | --- |
| `full` | Context, repository review, challenge, optional Jira, testing guide |
| `static` | Context and source review without live requests |
| `diff` | Security review of an explicit or evidence-derived base/head range |
| `challenge` | Independently reassess existing structured findings |
| `verify` | Safely verify existing findings in an authorized non-production target |
| `report` | Validate artifacts and regenerate the HTML site |

Do not silently change modes. Live access, Jira writes, or destructive actions
require authority beyond a static review.

## Capability preflight

Before substantive work:

1. Resolve the requested system scope, mode, output path, and complete component/
   repository inventory from ticket or equivalent evidence before deep review.
   Unknown repository mappings are source gaps, not evidence that no code exists.
   Resolve the remote default branch and apply the evidenced fallback policy in
   `references/git-review.md` (use `scripts/select_revision.py`) for the current
   source snapshot. Also resolve any user-selected or evidenced active deployment
   revision as a separate review target. A non-default local branch is not
   implicitly authoritative. Compare a ticket-pinned commit with the selected
   source snapshot and deployment evidence; do not assume that a newer branch
   revision has reached every environment.
2. Synchronize every in-scope repository before reading it. A source-review mode
   does not proceed from a known-stale checkout without recording that limitation:
   fetch and attempt a safe update of each selected branch first. The current
   working directory or existing checkout is a valid review source when the user
   authorizes working there; prefer updating it in place when that can be done
   safely. Update the corresponding source-coverage repository record after every
   acquisition attempt.
   - If an in-scope checkout is missing, resolve its trusted repository URL from
     user-supplied context, a configured ticket service, or the project wiki and clone it. Prefer the SSH
     protocol (`git@host:owner/repo.git`) for cloning and pulling; fall back to the
     authenticated HTTPS transport already configured for the host only when SSH is
     unavailable or blocked. Never place a token in a command, prompt, remote URL,
     or artifact. If a clone cannot be obtained, attempt the read-only GitHub MCP
     fallback and record the gap.
   - For an existing checkout whose remote uses HTTPS, prefer pulling over SSH when
     an SSH remote for the same repository is available or can be configured;
     otherwise use the existing transport. Do not rewrite the persisted remote
     without recording the change.
   - For every existing or newly cloned checkout, first record the remote, current
     branch, immutable `HEAD`, worktree status, and remote default branch. Fetch the
     remote, and select the revision using the default/fallback evidence policy
     unless the user named another target.
   - When the selected branch is already checked out and has an upstream, run
     `git pull --ff-only` before reading source if doing so will not overwrite user
     changes. Record the pre-pull SHA, exact pull outcome, and post-pull immutable
     SHA.
   - When the user's checkout is dirty, detached, on another branch, lacks an
     upstream, diverges, or cannot be safely switched/pulled, preserve user changes.
     If the user has authorized working in the current checkout, continue there only
     after recording the exact branch/HEAD/worktree limitation; otherwise create a
     separate clean checkout or worktree from the freshly fetched selected remote
     branch, update that checkout with `git pull --ff-only`, and review it instead.
     Do not claim freshness unless the recorded synchronization evidence supports it.
   - If fetch or pull fails and no fresh remote checkout or read-only GitHub source
     can be obtained, record the concrete blocker and stop source-dependent
     conclusions. Never claim freshness when synchronization failed.
3. Derive aggregate source status from the repository inventory:
   - `COMPLETE_SOURCE`: every repository in scope is available at an immutable
     current revision for the declared scope;
   - `PARTIAL_SOURCE`: some, but not all, source is available or complete;
   - `SOURCE_UNAVAILABLE`: no implementation repository can be reviewed.
   GitHub MCP availability is only a tool capability, not source completeness.
4. Inventory availability of source history, the configured ticket source, GitHub MCP, wiki, Jira,
   subagents, Burp, network access, and a non-production target.
5. In `full`, `static`, `diff`, and `challenge` modes, treat wiki and Jira as
   default reference checks. Search them only when the project context identifies
   a relevant site or project mapping; do not search an unrelated connected account.
   Initialize them `PENDING`, attempt project-scoped read-only access when mapped, then
   resolve each to `AVAILABLE`, `UNAVAILABLE`, or `BLOCKED` with a reason.
   Record `UNAVAILABLE` with the missing mapping when none is established.
   `NOT_REQUESTED` is not a completed disposition for these modes.
6. Record other capabilities as `AVAILABLE`, `UNAVAILABLE`, `NOT_REQUESTED`, or
   `BLOCKED` with a reason. Missing capabilities must not erase static results.
7. Locate repository security policy and scoped instruction files.
8. Initialize missing canonical artifacts with:

   ```bash
   # Standalone legacy/non-session review
   python3 <skill-dir>/scripts/init_review.py --knowledge-dir Knowledge \
     --project <name> --mode <mode> --scope <scope> --revision <revision> \
     --scope-kind <SYSTEM|TICKET|PATHS|DIFF>

   # External session harness (required form)
   python3 <skill-dir>/scripts/init_review.py --knowledge-dir <harness>/Knowledge \
     --project <name> --mode <mode> --scope <scope> --revision <revision> \
     --project-id <project-id> --intake-id <intake-id> \
     --checkpoint <harness>/checkpoint.json --scope-kind <SYSTEM|TICKET|PATHS|DIFF>
   ```

Never place credentials, cookies, raw authorization headers, or secret values in
prompts or artifacts. Refer to an approved local secret source by name.

## Canonical artifacts

Use `Knowledge/` as the default output directory:

```text
Knowledge/
  review-manifest.json
  context.json
  coverage.json
  surface-inventory.json      # source-derived obligations and explicit scope
  findings.json
  test-plan.json              # manual reproduction plan
  challenge.json              # optional
  jira-cross-reference.json   # optional
  verification.json           # optional
  site/                       # generated, never canonical
```

Read `references/artifact-contract.md` before creating or changing these files.
Do not make HTML the only copy of a fact. A challenger writes one isolated
challenge part; the primary reviewer validates and merges parts into
`challenge.json`. Challengers never edit findings or HTML directly.

## Workflow

### 1. Build system context

Read `references/context-gathering.md`. Gather business purpose, architecture,
actors, sensitive data, environments, ingress, authentication, authorization,
external integrations, and trust boundaries before prioritizing code paths.

When project context identifies a relevant wiki site, query it for product intent,
user journeys, architecture, ownership, and environment design. Record consulted
pages and claims in manifest sources. If no relevant site is mapped, or wiki MCP
is missing or inaccessible, record `UNAVAILABLE` or `BLOCKED` with the concrete
reason and continue from source/deployment evidence.

Reconcile every ticket- or inventory-listed in-scope component with the repository inventory before
deep review, even when no current candidate crosses it; otherwise missing source
can hide undiscovered attack surfaces. Attempt fresh local acquisition first, then
the read-only GitHub MCP fallback in `references/context-gathering.md`. Pin remote
source to an immutable revision and record exact retrieved paths and review breadth.
A narrow remote file set can prove cited claims but cannot support repository-wide
negative coverage.

Prefer direct deployment and source evidence over names or assumptions. Treat a
credential store as a mitigation only after its use and relevant deployment
controls are evidenced; never assume compromise merely to create impact.

### 2. Create and maintain coverage

Read `references/coverage-completeness.md`. Declare whether the request covers a
whole system, ticket, paths or diff; workflow mode `full` does not establish whole
product scope. Generate `surface-inventory.json` from each pinned source tree using
`scripts/inventory_sources.py`; reconcile every tracked path, discovered entry
point and frontend/runtime component to an evidenced scope/coverage disposition.
Complete framework-aware discovery beyond the script's hints. A surface never
created cannot be detected by a zero-`PENDING` check alone.

Inventory deployable/runtime components and attack surfaces in `coverage.json`.
Include public, authenticated, admin, internal, asynchronous, file-processing,
client-side, and indirect-input surfaces. Assign risk families before deep review.

Every row starts `PENDING` and ends as `REVIEWED`, `FINDING`, `REJECTED`,
`NOT_APPLICABLE`, or `DEFERRED` with evidence and a precise reason. Sink counts
or a list of findings do not prove coverage.

Link `inventory_ids` reciprocally and record one `risk_assessments` entry per
applicable risk family, with evidence, decisive controls, unknowns and completed
review-unit links. After each unit, plan the next unfinished obligation. Acquiring
all source or finishing the current candidate list does not end discovery.

Coverage is bounded by source availability. Every coverage component must match a
source inventory component. If source is unavailable, add component-level
`DEFERRED` rows naming what could not be inventoried. Never use `REVIEWED`,
`REJECTED`, or `NOT_APPLICABLE` to hide missing code. Negative coverage is valid
only for source/configuration actually reviewed at its recorded immutable revision.

For an access-control conclusion, name the decision the server made and cite the
implementation that allowed or denied it. Role assignment, account revocation and
object access are distinct decisions. Apply the guidance in
`references/authz-and-spa.md` before marking one of them `REVIEWED`.

### 3. Discover and trace candidates

Read `references/security-review-checklist.md`. Follow inputs through all
meaningful transformations and controls to sinks or security decisions. Search
callers, shared helpers, framework middleware, gateway configuration, deployment
profiles, tests, and indirect persistence or queue paths.

Trace relevant flows across component and repository boundaries. For example,
when backend-controlled or attacker-controlled response data may reach a browser,
inspect the corresponding frontend consumer and rendering sink before deciding
whether reflected XSS is eligible. Use the GitHub MCP fallback when that consumer
is listed in the project inventory but missing locally.

Conditionally read:

- `references/discovery-patterns.md` after identifying the implementation stack;
  load only the matching language/framework sections.
- `references/authz-and-spa.md` for any privileged API or JS/TS SPA.
- `references/llm-security.md` for any model, agent, RAG, prompt, or tool use.
- `references/git-review.md` for `full` or `diff` mode when Git is available.

Create a `CANDIDATE` as soon as a plausible security path appears. Preserve
counterevidence and unknowns instead of writing around them.

### 4. Apply the eligibility gate

For every candidate:

1. Build the complete evidence chain defined in
   `references/finding-eligibility.md`.
2. Check global filters, authorization middleware, proxy rewrites, feature and
   environment gates, egress controls, downstream validation, and safe APIs.
3. For any secret/credential/token/key leakage candidate, follow the value's
   producer, storage, consumer, authentication semantics, and key custody in
   `references/finding-eligibility.md`. Classify it as usable cleartext, reversible
   encoding, encryption, hash, placeholder, or unresolved from evidence. Treat
   length and entropy only as discovery hints; gate severity on attacker reach and
   whether the exposed value can actually grant access or be recovered.
4. Distinguish deployed reachability from in-code reachability.
5. Set confidence independently from severity.
6. Record qualitative exploit likelihood separately from confidence: name the
   attacker population, exposure, prerequisites, complexity, reliability, and
   controls that make exploitation more or less practical. Use `UNKNOWN` when
   available evidence cannot support a rating; do not invent a numerical
   probability or false certainty from static evidence.
7. Trace escalation from the named attacker's starting privilege to the maximum
   evidenced impact ceiling, including immediate impact and valid chains. If
   escalation is `NONE` or `UNKNOWN`, exclude speculative escalation from severity
   and record a downgrade. Do not downgrade an already-realized major impact merely
   because it needs no second bug; classify that impact as `MATERIAL` or `SYSTEMIC`.
8. Keep unresolved chains `CANDIDATE` or `DEFERRED`; reject defeated claims.

Do not infer exploitability from a dangerous function name, an internal route, a
client-side flag, or missing validation without the rest of the chain.

### 5. Challenge surviving findings

Read `references/challenge-and-jira.md`. When independent-agent capability is
available and delegation is authorized, give a fresh reviewer only the finding,
raw evidence, read-only repository access at the immutable revision, scope, and
applicable policy. Do not disclose the desired verdict or prior reasoning. Merge
isolated results deterministically with `scripts/merge_challenges.py`.

When no independent reviewer is available, record `NOT_RUN_CAPABILITY_UNAVAILABLE`.
Do not claim independent validation.
Resolve `independent_agents` availability and, when available, its `authorized`
Boolean explicitly. Before completion, include inventory exclusions and negative
coverage in the independent challenge scope when delegation is authorized.

### 6. Cross-reference Jira when available

Use Jira read-only by default in `full`, `static`, `diff`, and `challenge` modes.
Search for existing, duplicate, accepted, and in-progress bugs using project,
service, component, root cause, endpoint, and vulnerability class. Compare the
actual ticket boundary and impact; keyword overlap is not a match. Record exact
queries and null results. If Jira MCP is missing or access fails, record
`UNAVAILABLE` or `BLOCKED`, never silent `NOT_REQUESTED`.

### 7. Prepare or perform live verification

Read `references/testing-guide.md` and `references/live-verification.md`.
Generate a concrete `test-plan.json` in `full` mode. For each confirmed finding,
include the current non-production access path, prerequisites, an exact sanitized
curl or raw HTTP request, a baseline comparison, the single controlled change,
expected vulnerable and secure outcomes, observations to capture, and cleanup.

Send live requests only in `verify` mode or when the user explicitly authorizes
verification against a named non-production target.

When an authorized Burp/proxy capability is available, conditionally read
`references/live-verification-burp.md`; discover the actual tool names before use.

Never test production, mutate data, bypass access controls outside the authorized
test design, or request secrets in chat. Prefer baseline-versus-payload comparisons
and read-only endpoints. Record sanitized evidence in `verification.json`.

### 8. Validate and render

Run:

```bash
python3 <skill-dir>/scripts/validate_review.py --knowledge-dir Knowledge
python3 <skill-dir>/scripts/render_reports.py --knowledge-dir Knowledge
python3 <skill-dir>/scripts/check_report_links.py Knowledge/site
```

Fix validation and link errors before declaring completion. Read
`references/reporting-contract.md` for report semantics and severity guidance.
For sessioned reviews, render the site again after the completion seal so the
findings page shows the final status.
Both finding-oriented reports must start each finding detail with the shared
metadata table, including canonical Testing and Verification states; do not leave
those states only in a trailing link or prose block. Keep the reports reciprocal:
the findings-page Testing row links to the testing-guide entry, and the testing-guide
Testing row explicitly links back to the corresponding security finding.

## Token-efficient execution and handoff

Read `references/session-continuity.md` and use `scripts/session_state.py` for every
sessioned review lifecycle transition. Do not hand-edit units, dispatch counters,
phases, timestamps, hashes, seals, or session state.

Split review into atomic units: exactly one deployable/path group, one surface,
trust boundary or control, one risk family, and no more than 20 explicitly named
paths. Before doing unit work, run `status`, then create and start it with
`plan-unit` and `start-unit`. Persist evidence, counterevidence, unknowns and the
current disposition in canonical JSON, then close it with `finish-unit`. Do not
rerun a completed unit while its repository revision and sealed artifact hashes
match; redispatch requires a named invalidation reason such as revision, scope or
policy change, new evidence, cross-component trace, or challenge contradiction.

Bracket every independent-agent invocation, including retries and resumed agents,
with one distinct `dispatch-start` and `dispatch-finish` record. A completed dispatch
must persist its output and merge it into canonical JSON. Scope and finding
challenges count. Never nest delegation.

At most two independent dispatches may be active concurrently, and delegation may
not nest. Unit and dispatch totals are usage measurements, not stop conditions.
Run `status` before lifecycle transitions and continue autonomously while it reports
`CONTINUE`; do not pause merely because a historical count or checkpoint generation
threshold was reached.

Seal only for explicit compaction, handoff, or completion. Before a non-complete
seal, plan exactly one next bounded unit, wait for foreground work and recorded
agents, and merge their results. Validate with `validate-checkpoint --compact-ready`.
For same-session compaction, emit `/compact Preserve project_id <id>. Resume from
<checkpoint> at seal <seal-id>.` and then use `resume-session --mode same-session
--expected-seal <seal-id>`. Use `resume-command` and `--mode new-session` only when
the user requests a fresh session or the host genuinely requires one.

After automatic host compaction, continue from the host-specific external bootstrap
(`CLAUDE.md` or `AGENTS.md`), checkpoint, classification, manifest, `next_action`,
and only its bounded evidence. Do not reconstruct completed work from a transcript
summary or ask the user to perform a manual handoff solely because compaction
occurred. Use scripts for deterministic inventory, formatting and validation and
reserve agents for genuinely independent work.

## Completion gate

Complete only when:

- context includes evidence, gaps, and trust boundaries;
- source-derived inventory exactly reconciles classified repositories, immutable
  revisions, tracked paths, discovered surfaces and explicit scope exclusions;
- every available component has coverage; every applicable risk has an evidenced
  disposition, and sessioned source conclusions link completed bounded review units;
- no coverage row remains `PENDING`;
- every confirmed finding passes all eligibility links;
- every finding records likelihood context; every confirmed finding records an
  evidenced escalation ceiling and the resulting severity adjustment;
- every candidate has a current disposition and named unknowns;
- wiki and Jira default references have resolved capability states, provenance,
  and Jira query/match records when available;
- every ticket- or inventory-listed in-scope component is reconciled to a repository record;
- every source record has a terminal status, immutable revision when available,
  reviewed scope, acquisition method, and concrete reason/provenance;
- aggregate source status matches the repository records and is not `PENDING`;
- every partial/unavailable repository is named in a source context gap and linked
  to `DEFERRED` coverage; dependent candidates remain `DEFERRED`;
- source availability, review breadth, deferred questions and live verification
  are reported separately; `COMPLETE_SOURCE` alone never means complete review;
- `full` mode has a non-draft test-plan entry for every confirmed finding, or an
  explicit blocked/not-applicable reason;
- challenge, Jira, and verification accurately say run, unavailable, blocked, or
  not requested;
- structured artifacts validate;
- generated pages and deep links resolve;
- `project-overview.html` begins with the source-coverage banner and repository matrix;
- the final response begins with aggregate source status, acquired/total repository
  count, missing repository names, affected surfaces, and scope-qualified results;
- the final response identifies artifact/report paths and distinguishes static
  conclusions from live verification.

## Safety and integrity

- Preserve the target repository unless the user asks for fixes.
- Use read-only static analysis by default.
- Never invent deployment exposure, credentials, Jira tickets, verification
  results, or negative coverage.
- Never use a secured-secret compromise as an attacker prerequisite without a
  separate evidenced acquisition path.
- Do not expose unrelated Jira content or sensitive project information.
- Do not let report formatting determine finding validity.
