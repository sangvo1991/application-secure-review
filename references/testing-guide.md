# Manual Testing Guide Contract

Build the testing guide from `test-plan.json`; do not synthesize generic prose
from finding titles. The guide must let an authorized reviewer reproduce or
disprove each finding without reverse-engineering the report.

Render the same source-completeness banner and repository matrix used by the other
report pages before testing content. A runnable runtime test does not cure missing
implementation coverage; keep source status separate from test readiness.

## Environment and access matrix

Record every relevant non-production lane separately:

- human-facing application, API, admin/CMS, internal ingress, gateway, Swagger,
  embedded web flow, or device application;
- exact base URL and path prefix;
- network prerequisite such as VPN or company network;
- authentication mechanism and credential **reference**, never its value;
- evidence location and freshness state: `VERIFIED`, `SOURCE_ONLY`,
  `UNVERIFIED`, or `STALE`.

Do not merge lanes with different gateways or authentication requirements. A dev
ingress, main ingress, and service gateway are different test targets.

## Finding-specific test entry

Start every finding-specific section with the same finding metadata table used in
`secure-review-results.html`. It appears immediately after the linked finding
heading and before the reproduction plan. The table must include finding status,
severity, confidence, likelihood, category, production exposure, summarized
`Testing` status, `Verification` status plus concise analysis/reason, and Jira.
The `Testing` row must include an explicit reciprocal “Back to security finding”
link to `secure-review-results.html#finding-<finding-id>`. Keep the full
live-verification evidence and analysis later in the section; the top table is the
quick status view, not a substitute for those details.

Create one entry for every confirmed finding. Include:

1. objective and priority;
2. target lane, HTTP method, and exact path;
3. prerequisites, identity/role, controlled test data, and credential reference;
4. a harmless baseline request;
5. an exact sanitized curl command or raw HTTP request using placeholders such as
   `${BETA_BASE_URL}`, `${AUTH_FILE}`, and `${TEST_RECORD_ID}`;
6. the single variable changed from baseline to payload;
7. expected vulnerable response and expected secure response;
8. status code, response fields, timing, headers, and server-side effects to
   capture;
9. cleanup or `None — read-only`;
10. source/deployment evidence supporting the route and test design.
11. a disposition reason explaining why the test is ready, blocked, or not
    applicable.

Prefer commands that load credentials from an approved local source. Never put a
reusable token, cookie, authorization header value, employee identity, or secret
in the artifact. Do not use shell examples that print credentials.

## Disposition

Use `READY` only when the route, target lane, and prerequisites are supported by
current evidence. Use `BLOCKED` with the missing fact when a request cannot yet be
made safe and exact. Use `NOT_APPLICABLE` when runtime testing cannot prove the
finding. Keep unfinished entries `DRAFT`; a full review is not complete with a
draft entry for a confirmed finding.

## Quality gate

Reject a guide that contains only prerequisites and verification status. Reject
placeholder text such as "test the endpoint," requests without expected outcomes,
or an endpoint copied from an old profile without a freshness label.
