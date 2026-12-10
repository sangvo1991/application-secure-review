# Security Review Checklist

Use this as discovery routing. Promote only through the finding eligibility gate.
After identifying the stack, load only the relevant sections of
`discovery-patterns.md`; signatures are search aids, never automatic findings.

## Inputs

Inventory direct and indirect attacker influence:

- HTTP path, query, body, headers, cookies, multipart content, and filenames;
- RPC, GraphQL, WebSocket, and gRPC messages;
- queues, webhooks, scheduled jobs, event streams, and callbacks;
- database values originally written by users;
- uploaded files, archives, documents, images, XML, YAML, and serialized objects;
- external pages, wiki content, emails, documents, and retrieved RAG material;
- configuration, tenant metadata, feature flags, and provider responses that a
  lower-trust actor can modify.

For each input, record type, bounds, decoding, normalization, validation, owner,
and trust-boundary transitions.

## Sinks and broken decisions

Trace candidates to:

- SQL, NoSQL, search queries, filters, and expression languages;
- shell commands, interpreters, templates, eval, reflection, and plugin loading;
- filesystem reads, writes, archive extraction, and resource selection;
- outbound HTTP, DNS, sockets, redirects, callbacks, and cloud metadata;
- HTML, script, style, URL, Markdown, headers, logs, and exported documents;
- unsafe object, XML, YAML, archive, image, media, and document parsing;
- cryptographic key, nonce, algorithm, signature, and comparison decisions;
- authentication, authorization, ownership, tenancy, workflow, and approval
  decisions;
- LLM prompts, retrieved context, tool calls, rendered output, and model routing.

## Controls

Check controls at the point where they matter:

- allowlists, type and range checks, canonicalization, and normalization;
- parameter binding and context-appropriate output encoding;
- server-side role, ownership, tenant, and state-transition checks;
- gateway, middleware, interceptor, policy, and filter ordering;
- feature and environment gates, fail-open behavior, and fallback defaults;
- sandboxing, egress restrictions, parser hardening, timeouts, and resource limits;
- deduplication, idempotency, replay protection, locking, and transaction scope.

## Business logic

Review value and workflow manipulation:

- client-supplied price, amount, entitlement, quota, identity, or status;
- negative, zero, overflow, precision, currency, and unit conversions;
- skipped approval or verification stages;
- replay, duplicate reward, partial failure, and cancellation races;
- TOCTOU between authorization or limit checks and mutation;
- enumeration, batch amplification, rate limits, and cross-tenant aggregation;
- self-service privilege changes and recovery flows.

## Data confidentiality

For every disclosure candidate, identify the exact fields, intended audience,
affected identities or tenants, record count or upper bound, and exposure duration.
Distinguish data intentionally public in the same context from private data. An
already-public restaurant listing is not a confidentiality breach by itself.
Private employee-detail exposure can be critical when production reach and a
meaningful affected population are evidenced. Check project classification policy
and applicable privacy context; do not infer a specific fine without evidence.

## Repository history and dependencies

Search current source and relevant history for hardcoded secrets, removed controls,
unsafe defaults, incomplete migrations, security-sensitive dependency changes,
and test/debug endpoints. Validate dependency claims against authoritative data
when available; do not invent a CVE from a version string. For any secret-shaped
value found, do not treat its mere presence as a confirmed leak: run the
secret/credential surface analysis in `finding-eligibility.md` to establish its
producer, consumer, acceptance semantics, attacker reach, and key custody before
setting status or severity. Length and entropy are hints, not classification proof.

## Negative coverage

Record why a reviewed surface produced no finding. Cite the decisive safe control,
not merely `no issue found`.

Never record negative coverage for an unavailable or partially retrieved repository.
Use `DEFERRED` and name the missing component, repository, and risk families that
could not be assessed.
