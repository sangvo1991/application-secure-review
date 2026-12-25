# Changelog

Notable changes to the skill, its artifact contract, and its helper scripts.
Entries that change a JSON artifact or checkpoint contract are marked **Contract**.

## Unreleased

### Added
- Source inventory registration hints for Spring MVC/WebFlux, JAX-RS, servlets,
  NestJS, Laravel, Django, ASP.NET (attributes and minimal APIs), Rails/Sinatra,
  and Kafka/Rabbit/JMS/SQS/scheduler listeners. `.mjs`, `.cjs`, and `.scala`
  files are scanned.
- A `package.json` anywhere in the tree (outside `node_modules`) is a
  `FRONTEND_APP` hint when it declares a browser framework dependency.
- Content-Security-Policy and `no-referrer` policy in generated report pages.

### Changed
- The skill is now named `application-secure-review`. Installations using the
  former `application-secure-view` or `secure-review` directory can follow the
  [upgrade instructions](README.md#update-an-existing-installation).
- `LICENSE` names the licensor in a `Required Notice` line.
- **Contract:** a file with several registration matches now yields one
  `ENTRY_POINT` obligation listing every matching line as evidence, instead of
  one obligation per line. Re-inventory produces new IDs for these entries.
- **Contract:** `jira-cross-reference.json.base_url` must be empty or `https://`.
- Inventory reads committed blobs through one `git cat-file --batch` process.
- Lifecycle locking works on Windows (`msvcrt`) as well as POSIX (`fcntl`).
- Paths in generated resume commands and session bootstraps are shell-quoted.
- `select_revision.py` rejects an explicit target that begins with `-`.
