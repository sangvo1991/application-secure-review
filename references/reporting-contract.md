# Reporting Contract

Render the site from validated structured artifacts.

For sessioned reviews, show the resolved project/system boundary before ordinary
context: project and review-unit IDs, classification, member deployables and unique
canonical repositories, typed relationships to linked review units, evidence,
ambiguities/contradictions, exclusions and user overrides. Never merge independent
project findings or source counts for portfolio convenience. Separate linked
software reports may share one system inventory, but must identify which review
unit owns each finding and which cross-repository flow supports it.

## Source completeness banner

`project-overview.html` begins, immediately after its heading and before summaries,
with a prominent source-coverage banner and repository matrix. Show:

- aggregate `COMPLETE_SOURCE`, `PARTIAL_SOURCE`, `SOURCE_UNAVAILABLE`, or `PENDING`;
- available repositories / total repositories;
- component, repository, declared scope, source status, acquisition method,
  immutable revision, reason/limitation, and provenance;
- a warning that confirmed findings remain valid only within their evidenced scope.
- declared system/ticket/path/diff scope, pending inventory obligations, pending and
  deferred surfaces, per-risk dispositions and the separate live-verification state.

Use green for complete, amber for partial/pending, red for unavailable, and an
explicit `UNKNOWN — legacy bundle` warning when the source profile is absent. Text
must convey status without relying on color. Never hide missing source only in the
capability or context-gap sections.

Other pages do not repeat the source-coverage banner or repository matrix. Preserve
source-state qualifications wherever they affect findings, coverage, deferred work,
or source-backed conclusions.

On `secure-review-results.html`, put the review status above the finding totals.
Show **Interim review** while completion is outstanding. Include the pending
inventory count and next pending unit when available from the bound checkpoint.
Use **Final report** only after strict validation of the rendered artifacts for
the declared scope and, for a sessioned review, a validated completion seal.
Render again after the completion seal to publish the final session report.
Keep the original review mode in the manifest when regenerating reports. A
`report`-only manifest cannot establish completion of the underlying review.

`COMPLETE_SOURCE` means all inventoried source is available; label it “All
Inventoried Source Available”, never “Complete Source Review”. Show review breadth
independently and retain unknown breadth for legacy bundles without source-derived
inventory. A completed assessment with deferred questions has explicit limitations.

Qualify findings headings and empty results by source state. Do not use an
unqualified “Source Code Review,” “complete review,” or “no findings” conclusion for
partial, unavailable, pending, or legacy source. Prefer “Partial Source Review: no
confirmed findings in available source; missing repositories prevent complete
assessment.” A runnable test plan does not cure missing source coverage.

## Finding presentation

For each record, start the finding detail with one metadata table. Use the same
metadata table in both `secure-review-results.html` and
`beta-manual-testing-guide.html`; place it immediately after the finding heading,
before any data-flow, reproduction, or evidence content. Include:

- status, severity, confidence, qualitative likelihood rating, category, and
  production exposure;
- `Testing`, summarized from every `test-plan.json` entry for the finding. In
  `secure-review-results.html`, link it to the testing-guide detail; in
  `beta-manual-testing-guide.html`, show an explicit reciprocal “Back to security
  finding” link to the corresponding finding anchor;
- `Verification`, taken from `verification.json` when present (falling back to the
  finding's canonical verification object), including status and concise analysis
  or reason;
- Jira disposition and ticket links.

Then show:

- a concise `Core Issue` explanation immediately after the metadata table. Use the
  source-grounded, plain-language summary when recorded; otherwise use the
  canonical root cause. Keep the current finding status explicit and do not invent
  a simpler claim that changes the evidence-backed conclusion;
- complete source-to-processing-to-control-to-sink-to-impact flow;
- exact code or deployment evidence and affected locations;
- attacker identity, prerequisites, reachable data/actions, escalation path and
  ceiling, severity adjustment, mitigations, and residual unknowns;
- counterevidence and challenge verdict;
- verification and Jira states, including unavailable or not requested;
- specific remediation and validation tests.

Render exploitation reach in this order: Identity, Data, Actions, Network, Blast
Radius, Escalation, Chains, and Mitigations. Render likelihood as a rating plus its
rationale and concrete factors, preserving `UNKNOWN` when evidence cannot support
a practical likelihood rating. Require Identity, Actions, Escalation, and
Mitigations for confirmed findings; omit irrelevant conditional rows. Render
verification from its canonical record, never from a duplicate
`reach.verification` value.

Do not present candidates, deferred records, rejected claims, or informational
notes as confirmed vulnerabilities. Preserve them in separate report sections.

## Severity guidance

- `CRITICAL`: broadly reachable compromise of a major trust boundary with severe
  execution, authentication, or cross-tenant impact and few prerequisites.
- `HIGH`: substantial unauthorized data or action impact with realistic reach.
- `MEDIUM`: meaningful but constrained impact, privilege, scope, or complexity.
- `LOW`: narrow security impact with strong prerequisites or mitigations.
- `INFO`: governance or defense-in-depth without demonstrated exploitability.

Calibrate from evidence rather than fixed vulnerability-name mappings.
Keep likelihood, confidence, and severity distinct. Show the maximum evidenced
escalation ceiling. `NONE` or `UNKNOWN` escalation requires a severity downgrade;
do not count hypothetical chains. Direct major impact is itself escalation from
the attacker's starting authority and need not depend on a second bug.
A proven unauthenticated RCE or broad, sensitive data breach may already realize
the `SYSTEMIC` ceiling and must not be downgraded merely because no worse follow-on
impact exists; calibrate narrower disclosures to their evidenced scope.
For confidentiality findings, show the public/private classification evidence,
exact fields, affected population, and exposure duration. Already-public data in
the same context is not a breach by itself. Meaningful production exposure of
highly sensitive employee-detail data may be `CRITICAL` when the fields,
population, attacker reach, and duration support it. Do not assign severity from
the employee label alone. Cite applicable regulatory context before claiming a
specific fine.

## Site pages

Generate:

- `project-overview.html`
- `review-coverage.html` (source-derived obligations, exclusions and per-risk evidence)
- `data-flow.html`
- `environments-and-domains.html`
- `secure-review-results.html`
- `beta-manual-testing-guide.html`

Every page must share navigation and escape untrusted artifact text. Findings and
testing entries must cross-link using stable finding IDs. Jira URLs must be built
from the recorded base URL and validated ticket keys.

The testing page must render the non-production access matrix and safety scope,
then show, for each finding: target lane, prerequisites, exact sanitized request,
baseline, controlled change, vulnerable-versus-secure expectations, observations,
cleanup, evidence, and any live-verification result. Never replace missing test
details with generic finding metadata.

## Summary

Report counts by finding status and severity, coverage disposition, challenge,
Jira, and verification state. State how many confirmed findings affect production.
Before the detailed findings, render a security finding impact matrix with one
row per finding and columns for finding, status, severity, confidence, likelihood,
escalation potential, production exposure, Jira disposition and linked ticket(s),
and exposure reason.
Do not let unavailable optional capabilities make the static findings disappear.
Render state/severity/coverage counts as labeled badges rather than escaped JSON or
Python dictionary strings. Show consulted wiki/Jira provenance and the exact Jira
queries, null results, ticket links, duplicate/in-progress notes, and per-finding
dispositions.
