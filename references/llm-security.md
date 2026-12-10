# LLM and Agent Security

Apply when source constructs prompts, retrieves context for a model, renders model
output, selects models/providers, or allows models to invoke tools.

## Data-flow inventory

Trace separately:

- user input to system, developer, user, and tool messages;
- external or stored content into retrieved context;
- model output into browsers, databases, files, commands, queries, or tools;
- model-selected tool arguments into authorization and execution boundaries;
- user-controlled model, provider, cost, retention, and data-region selection.

## Direct and indirect injection

Check role separation, template interpolation, delimiter design, instruction/data
confusion, conversation imports, shared prompts, and whether a lower-trust actor
can influence retrieved documents, web pages, mail, wiki content, or database
records.

Prompt injection alone is not automatically a vulnerability. Prove what policy or
trust boundary the model can cross and what action or disclosure follows.

## Tool and agent boundaries

- Enforce authorization outside the model for every tool call.
- Validate tool arguments and object ownership server-side.
- Treat model output as untrusted input.
- Check confirmation gates, tool allowlists, recursion, delegated agents, and
  confused-deputy paths.
- Check whether retrieved content can cause cross-user, cross-tenant, or secret
  disclosure.

## Guardrails

Verify input and output controls across streaming, non-streaming, alternate model,
batch, retry, fallback, and error paths. Determine whether guardrails are mandatory
or opt-in. Do not equate content moderation with authorization or data isolation.

## Output handling

Check Markdown/HTML sanitization, links, attachments, code execution, queries,
file paths, shell commands, logs, and shared conversation exports. Identify second-
order use of stored model output.

## Severity

Base severity on the resulting unauthorized action or disclosure, not the phrase
`prompt injection`. System-prompt leakage without sensitive data or a stronger
boundary impact is normally low or informational.
