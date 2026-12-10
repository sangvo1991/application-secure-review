# Authorization and SPA Review

Apply this reference whenever the project exposes privileged operations or a
Vue, React, Angular, or similar client.

## Authentication

Trace token or session creation, validation, rotation, expiry, revocation, issuer,
audience, signature, cookie attributes, CSRF behavior, and principal binding.
Check bypass routes, filter ordering, alternate protocols, fallback credentials,
and error paths.

## Authorization

Build a matrix of actor, operation, object, tenant, required permission, and the
server-side enforcement location. Test the design statically for:

- horizontal object access by identifier substitution;
- vertical access to admin or operator functionality;
- cross-tenant reads, writes, searches, exports, and aggregates;
- batch endpoints that validate only one item;
- later workflow stages callable without earlier authorization or approval;
- service endpoints exposed through unexpected ingress paths;
- opt-in authorization annotations or route metadata that handlers can omit.

For opt-in enforcement, enumerate privileged handlers and prove each gate. A
missing annotation is a candidate until route exposure and unauthorized impact
are established.

## SPA trust boundary

For each privileged screen:

1. Identify route and component guards.
2. Identify mutable client state such as `isAdmin`, roles, allowlists, or feature
   flags.
3. Identify every backing API and data request.
4. Prove the server independently authorizes the operation and object.
5. Check tokens or secrets exposed to the browser for excess privilege.

A client-only guard is a broken security boundary only when the backing operation
is reachable and lacks an independent server control. Do not report UI visibility
alone as privilege escalation.

## Downstream identity trust

When a header, claim, or user identifier is attacker-influenced, prove the exact
downstream decision that trusts it. Check whether a trusted proxy strips and
re-derives headers, the server uses verified token claims instead, or a later
lookup rebinds the principal.
