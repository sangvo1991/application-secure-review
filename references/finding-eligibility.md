# Finding Eligibility

Use this contract for every candidate. Absence of validation or presence of a
dangerous API is discovery evidence, not proof of a vulnerability.

## Required proof links

Store evidence for these keys under `finding.evidence`:

| Key | Required proof |
| --- | --- |
| `eligible_attacker` | Actor and realistic starting privilege permitted by scope |
| `attacker_controlled_input` | Exact value or object the attacker controls |
| `entry_point` | Registered path in the reviewed revision by which the value enters; cite deployment routing separately when claiming live exposure |
| `processing` | Relevant calls, transformations, persistence, and trust crossings |
| `controls_reviewed` | Framework, application, gateway, deployment, and downstream controls |
| `sink` | Concrete security-sensitive operation or decision consuming the value |
| `unauthorized_impact` | Specific confidentiality, integrity, authorization, or execution outcome |

Every evidence item must contain an exact `location` and a concise `claim` that
states what the cited evidence proves. Prefer `path:line` or `path:start-end`.
Runtime evidence may use a stable request or observation identifier instead.

## Verdict rules

### CONFIRMED

Require all proof links, a concrete root cause, affected locations, production
exposure analysis, remediation, and no unresolved load-bearing unknown for the
stated target. A complete source-level path may be `CONFIRMED` with
`production_exposure.status: UNKNOWN` when deployment evidence is unavailable;
word the impact as conditional on that revision being deployed. A claim of live
exposure requires evidence binding the reviewed revision, route, and relevant
configuration to the named environment. Runtime reproduction is recorded
separately in `verification.json`.

Record `likelihood` separately from severity and confidence:

- `rating`: `LOW`, `MEDIUM`, `HIGH`, or `UNKNOWN`; confirmed exploitability does
  not imply that practical exploitation likelihood is known;
- `rationale`: a qualitative conclusion tied to evidence, not a fabricated
  probability; for `UNKNOWN`, name the missing operational or exposure evidence;
- `factors`: concrete context covering the eligible attacker population,
  deployment exposure and frequency, prerequisites, exploit complexity and
  reliability, and controls or monitoring that reduce practical exploitation.

Record `reach` with this stable shape:

- required: `identity`, `actions`, `mitigations`, and `escalation`;
- conditional: `data`, `network`, `blast_radius`, and `chains`.

`escalation` measures the total expansion from the named attacker's starting
authority to the maximum evidenced confidentiality, integrity, availability,
identity, tenant, privilege, or execution boundary. It includes the bug's direct
impact; it is not limited to post-exploitation chaining. Use:

- `potential`: `NONE`, `LIMITED`, `MATERIAL`, `SYSTEMIC`, or `UNKNOWN`;
- `path`: ordered evidence-based steps to the ceiling, empty only for `NONE` or
  `UNKNOWN`;
- `ceiling`: the maximum proven impact or privilege reached;
- `constraints`: prerequisites and controls that stop wider escalation;
- `severity_adjustment`: `DOWNGRADED` or `UNCHANGED`;
- `rationale`: why the path and ceiling justify that adjustment.

`NONE` means the bug does not materially expand the attacker's existing authority;
`UNKNOWN` means the expansion could not be resolved. Both require
`severity_adjustment: DOWNGRADED`: rate only the lower, independently proven
impact and state which unevidenced escalation assumptions were excluded. Do not
record a hypothetical pre-adjustment severity; report only the final supported
severity. Do not call a direct cross-tenant breach, account takeover, or code
execution `NONE` merely because no second weakness is necessary. A `LIMITED`,
`MATERIAL`, or `SYSTEMIC` path does not automatically increase severity; each step
must be evidenced and usable by the same attacker.

A proven unauthenticated RCE or broad, sensitive data breach normally realizes a
`SYSTEMIC` ceiling directly; the lack of a worse follow-on state is not a downgrade
reason. Scope still matters: a narrow single-record disclosure is not equivalent
to a broad breach merely because both can be described as data exposure.

For confidentiality impact, first classify the exposed fields using project data
policy, intended publication, and actual context:

- `PUBLIC`: intentionally available to the public in the same fields and context.
  A known restaurant listing already published on a public map is not a data
  breach by itself; reject the confidentiality claim unless aggregation, hidden
  fields, or a different context creates a separate unauthorized impact.
- `PRIVATE`: non-public personal, employee, customer, credential, financial,
  health, or internal business data. Calibrate severity from the actual fields,
  affected population, attacker reach, access duration, and applicable policy.
  Broad exposure of highly sensitive private data may be `CRITICAL`; the label
  `employee` alone does not determine severity.

Record the classification evidence, affected population, field sensitivity,
tenant or identity scope, and exposure duration. Cite applicable policy or legal
context before naming a specific government fine; do not invent jurisdiction or
penalties from the word `private` alone.

Use strings or lists for the ordinary reach fields. Store `chains` as a list of
objects containing a real `finding_id` and a concise `rationale`. Do not invent a
chain merely to increase severity. Do not place verification state in `reach`;
use the canonical finding/verification records so the status cannot drift.

### CANDIDATE

Use when a real primitive or plausible path exists but route, control behavior,
sink consumption, production configuration, or impact is not proven.

### REJECTED

Require decisive counterevidence, such as parameterized query binding, canonical
path containment, a mandatory server-side role check, trusted re-derivation of an
identity value, an unreachable route, or a production gate excluding the code.

An issue absent from a reviewed source snapshot may be `REJECTED` with
`fixed_in_current_code` when that revision proves the fix. This is a source-target
verdict, not a live-remediation claim. A newer branch fix alone does not prove that
deployed code is fixed. When deployment state is unknown, describe the source-level
fix and keep live remediation status unknown. When an active in-scope deployment
still uses the vulnerable revision, assess that target separately and do not reject
its issue as historical.

### DEFERRED

Name the exact missing fact and why available source cannot resolve it. Examples:

- gateway configuration is maintained in an unavailable repository;
- generated route table is absent;
- production feature mapping is external;
- runtime behavior depends on an unavailable provider.

Unavailable source is not counterevidence. Never infer that a route, sink, caller,
authorization control, or sanitizer is absent because its repository could not be
reviewed. If a load-bearing link crosses unavailable source, keep the finding
`DEFERRED`. A finding fully supported by available source may remain confirmed in a
`PARTIAL_SOURCE` review, but its wording must not imply system-wide coverage.

### INFO

Use for hardening or governance without a realistic unauthorized outcome. Never
give `INFO` a vulnerability severity higher than `INFO`.

## Secret and credential leakage: establish what the value permits

For a secret-shaped value in source, config, logs, responses, or model context,
first identify who can read it and how the application or provider uses it. Do not
infer encryption, hashing, or usability from length, entropy, block alignment,
prefix, or appearance alone. Random bearer tokens can look like ciphertext, and
encrypted values need not be block aligned. Such properties are discovery hints.

Trace the value's producer and consumer, decoding or verification path, relevant
provider documentation, key custody, and whether the same attacker can obtain the
prerequisites for use. Classify the value as `PLAINTEXT_USABLE`, `ENCODED`,
`ENCRYPTED`, `HASHED`, `PLACEHOLDER`, or unresolved:

- `PLAINTEXT_USABLE` or `ENCODED`: a bearer or password value, or a reversible
  encoding without a secret key. Continue the normal evidence chain, including
  attacker reach and the access the value grants. Do not assume an old committed
  credential is still accepted.
- `ENCRYPTED`: show the encryption or decryption path. Assess whether the same
  attacker can access the key or a service that decrypts or accepts the ciphertext.
  If not, do not rate it as a usable credential leak; if key custody is unknown,
  retain a candidate or deferred record.
- `HASHED`: show the hash's role. Check whether the hash itself is accepted as a
  credential, whether an offline attack is feasible given salt and work factor,
  and what access a recovered secret would grant. A hash is not automatically safe
  or automatically exploitable.
- `PLACEHOLDER`: reject the credential-leak claim when provenance confirms a
  fixture, example, or dummy value.

If the classification or validity is unresolved, retain `CANDIDATE` or `DEFERRED`
with the missing fact. Do not raise severity to compensate for uncertainty.

Never confirm live validity by authenticating with the value unless live
verification is explicitly authorized; absent that, record validity as an unknown
and do not assume the credential is active. In evidence and artifacts, record the
value's length, encoding, classification, and the reasoning — **never** paste the
full secret; use a short fingerprint or masked prefix.

## Challenge questions

Before confirmation, answer:

1. Can the named attacker acquire every prerequisite without assuming another
   secure system is already compromised?
2. Does edge or listener configuration expose the exact handler?
3. Does the controlled value survive decoding, normalization, and re-derivation?
4. Which control should stop the path, and why does it fail here?
5. Does the sink actually consume that value in a security-relevant way?
6. What exact data, action, identity, tenant, or execution boundary is affected?
7. Does the vulnerable configuration appear in production or only elsewhere?
8. How practical is exploitation for the named attacker, and which evidence
   supports each likelihood factor?
9. What is the maximum evidenced escalation ceiling, and can the same attacker
   complete every step without assuming another compromise?
10. If escalation is absent or unresolved, was severity downgraded to the
    independently proven impact?
11. What evidence would disprove or materially reduce the claim?
12. If the impact is a secret/credential leak: what code or provider accepts the
    value, can this attacker use or recover it, and what evidence supports that
    conclusion beyond its length or apparent format?

## Severity

Set severity after eligibility. Consider attacker privilege, exposure, complexity,
required configuration, blast radius, data sensitivity, persistence, and existing
mitigations. Calibrate to the maximum evidenced escalation ceiling. When
escalation is `NONE` or `UNKNOWN`, downgrade and exclude hypothetical chains from
the rating. Do not classify solely by vulnerability name or multiply qualitative
likelihood and impact into a fake precision score.
