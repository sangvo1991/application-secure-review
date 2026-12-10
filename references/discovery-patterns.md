# Concrete Discovery Patterns

Use only the sections matching the repository stack. These are grep seeds for
locating review candidates, not vulnerability signatures. Trace every match
through `finding-eligibility.md`, including callers, controls, deployment, and
impact. Record decisive safe controls as negative coverage.

## HTTP and RPC inputs

- JVM/Spring: `@RequestParam`, `@PathVariable`, `@RequestBody`,
  `@RequestHeader`, `@CookieValue`, `MultipartFile`, `ServerWebExchange`.
- Java/Jakarta: `getParameter(`, `getHeader(`, `getCookies(`,
  `getInputStream(`.
- JavaScript/TypeScript: `req.params`, `req.query`, `req.body`, `req.headers`,
  `request.json(`, `searchParams.get(`, GraphQL resolver arguments.
- Python: `request.args`, `request.form`, `request.files`, `request.json`,
  FastAPI `Query(`, `Path(`, `Body(`, `Header(`, and dependency parameters.
- Go: `r.URL.Query(`, `r.FormValue(`, `mux.Vars(`, `json.Decoder`, gRPC request
  getters.

Also trace queues, webhooks, database values, uploaded files, retrieved documents,
and provider responses back to the actor who can influence them.

## Query and expression construction

Search for:

- SQL fragments near concatenation, formatting, interpolation, or template
  expansion: `SELECT`, `INSERT`, `UPDATE`, `DELETE`, `WHERE`, `ORDER BY`;
- JDBC `Statement.execute`, `createStatement`, `createNativeQuery`, JPA
  `nativeQuery = true`, query-builder raw fragments, and dynamic table/column names;
- JavaScript template strings passed to database clients; Python f-strings or
  `%`/`.format(` passed to `execute`; Go `fmt.Sprintf` passed to query methods;
- SpEL or other expression evaluators: `parseExpression`,
  `StandardEvaluationContext`, `eval`, template compilation, and script engines.

Check parameter binding, allowlisted identifiers, trusted constant construction,
ORM semantics, and whether the controlled value actually enters the expression.
A native query, `readValue`, or `${...}` text alone proves nothing; `${...}` may
be a property placeholder rather than an evaluated attacker-controlled expression.

## Commands and interpreters

- JVM: `Runtime.getRuntime().exec`, `ProcessBuilder`, `ScriptEngine`, Groovy shell.
- JavaScript/TypeScript: `child_process.exec`, `execFile`, `spawn`, `eval`,
  `Function(`.
- Python: `os.system`, `subprocess.*` with `shell=True`, `eval`, `exec`.
- Go: `exec.Command`, shell wrappers such as `sh -c`.

Distinguish argument-vector execution from shell parsing, then trace executable,
arguments, environment, working directory, and privilege.

## Files, paths, and archives

Search for path joins/resolution, file reads/writes, archive entry names, and
extraction loops: `Paths.get`, `Path.resolve`, `File(`, `ZipEntry.getName`,
`zipfile.extract`, `tarfile.extract`, `archive/zip`, and multipart filenames.

For Zip Slip and traversal candidates, verify decoding and normalization order,
symlink behavior, destination containment after canonicalization, overwrite
behavior, and whether the attacker controls the archive or path component.

## Deserialization and parser configuration

- Jackson: `ObjectMapper.readValue`, `activateDefaultTyping`,
  `enableDefaultTyping`, polymorphic annotations, custom type resolvers.
- JVM native/XML/YAML: `ObjectInputStream`, `XMLInputFactory`,
  `DocumentBuilderFactory`, `SAXParserFactory`, SnakeYAML constructors.
- Python: `pickle.loads`, unsafe YAML loaders, XML parsers with entity/network
  support.
- JavaScript/TypeScript: dynamic object merging, YAML/XML parsers, template
  compilation, and schema-less deserialization feeding security decisions.

For `readValue`, prove attacker-controlled bytes, reachable type selection or an
unsafe gadget path, missing parser restrictions, and concrete impact.

## Network, response, and authorization sinks

- Outbound clients and URL construction: `RestTemplate`, `WebClient`, `fetch(`,
  `axios`, `requests`, `http.Client`, redirect builders, DNS/socket APIs.
- Browser/output sinks: `innerHTML`, `dangerouslySetInnerHTML`, template raw/HTML
  helpers, response-header setters, redirects, Markdown renderers.
- Authorization decisions: `permitAll`, route metadata, `@PreAuthorize`, custom
  admin annotations, ownership lookups, tenant filters, and mutable client roles.

For every match, inspect global middleware, proxy routing, allowlists, output
encoding, server-side authorization, egress controls, and production feature gates.
