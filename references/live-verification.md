# Live Verification

Live verification is optional and requires a named, authorized non-production
target. Static review authority does not imply permission to send requests.

## Preflight

Record:

- target environment and base URL;
- authorization owner and scope;
- allowed identities and test data;
- prohibited endpoints and actions;
- proxy or Burp availability;
- credential reference, never the credential value;
- rollback or cleanup expectations.

Stop if the target is production, ambiguous, or outside the approved scope.

## Safe testing

- Prefer read-only list, view, preview, validation, and dry-run endpoints.
- Compare a baseline request with one minimal changed variable.
- Avoid create, update, delete, publish, payment, notification, and bulk actions.
- Do not exfiltrate real secrets or other users' data; use controlled test records.
- Use out-of-band callbacks only when explicitly approved.
- Bound timeouts, request counts, payload sizes, and concurrency.
- Sanitize cookies, authorization headers, tokens, PII, and internal secrets from
  logs and reports.

## Differential techniques

Change one variable between a harmless baseline and the test request. Keep target,
identity, headers, payload shape, and timing conditions stable unless one is the
variable under test. Repeat the baseline after the test when transient state could
confound the result.

For timing-based network or SSRF observations:

1. Use approved positive and negative control destinations.
2. Bound timeouts and request counts before sending traffic.
3. Collect repeated samples and compare distributions or medians; never classify
   one fast/slow pair as proof.
4. Separate DNS, connect, TLS, first-byte, and total time when tooling permits.
5. Treat retries, proxy behavior, caches, asynchronous work, and rate limiting as
   confounders. Return `INCONCLUSIVE` when they cannot be controlled.

For out-of-band callbacks, require explicit approval for the callback service and
data-handling boundary. Use a unique non-secret correlation value per test, bound
the polling window, and record the callback protocol, source, timestamp, and match.
Never place credentials, PII, internal response bodies, or production data in an
out-of-band payload.

## Result states

- `CONFIRMED`: response evidence proves the predicted unauthorized behavior.
- `NOT_EXPLOITABLE`: a control prevents the exact tested path.
- `PARTIAL`: a primitive is present but the claimed impact is not established.
- `INCONCLUSIVE`: runtime result cannot decide the claim.
- `NOT_TESTED`: no authorized test was performed.

Record date, target label, sanitized request, status/timing summary, and analysis.
Do not store reusable credentials or raw session material.

Use the corresponding `test-plan.json` entry as the test design. If runtime
conditions require changing the method, path, payload, identity, or expected
outcome, update the plan and revalidate it before sending the request.
