# Application Secure Review

Application Secure Review provides the `application-secure-review` skill for context-first, evidence-gated white-box security reviews in Claude Code and Codex. It reviews source at immutable Git revisions, tracks source availability and review breadth in canonical JSON, independently challenges eligible findings when authorized, and generates a self-contained HTML report site.

It is designed to avoid a common review failure: treating missing validation, a dangerous function name, or inaccessible source as proof of a vulnerability.

For the architecture, file map, and development history, see the [project analysis](project-analysis.html).

## Key properties

- **Source-first:** implementation claims come from immutable reviewed revisions; deployment or authorized runtime evidence binds a revision to live exposure. A branch fix alone does not prove live remediation.
- **Evidence-gated findings:** a finding is confirmed only when attacker eligibility, controlled input, reachable entry point, transformations, reviewed controls, sink, and unauthorized impact are all evidenced.
- **Explicit uncertainty:** incomplete paths remain `CANDIDATE` or `DEFERRED`; missing source is shown prominently rather than hidden.
- **Project-aware intake:** ticket IDs or names from a configured service, saved MHTML exports, folders, repositories, and components are classified before deep review as same-system, related-separate, independent, or ambiguous.
- **Source-derived coverage:** an inventory of tracked paths and discovered surfaces is reconciled with per-risk evidence before a review is called complete.
- **Resumable sessions:** one project per assistant session, bounded units, recorded agent dispatches, durable checkpoints, safe compaction, and optional fresh-session handoff.
- **Reproducible reporting:** structured JSON is canonical; HTML is generated and validated from those artifacts.
- **Safe by default:** static/read-only analysis unless live verification is explicitly authorized against a named non-production target.

## Review modes

| Mode | Purpose |
|---|---|
| `full` | Context, source review, challenge, Jira cross-reference, and manual testing guide |
| `static` | Context and source review without live requests |
| `diff` | Security review of a specific base/head range |
| `challenge` | Independent reassessment of structured findings |
| `verify` | Authorized, bounded verification against a named non-production target |
| `report` | Validate canonical artifacts and regenerate HTML reports |

## Installation

This repository has no organization-specific service requirement. Ticket, wiki,
issue-tracker, and proxy integrations are used only when configured and relevant
to the project being reviewed.

### New installation

```bash
git clone https://github.com/sangvo1991/application-secure-review.git \
  ~/.claude/skills/application-secure-review
```

For Codex, clone the same repository under `~/.codex/skills/application-secure-review` instead. Restart the host or start a new session so it discovers the skill.

### Public repository use

Keep generated `Knowledge/` bundles, session checkpoints, ticket exports, proxy
captures, and local credentials out of public commits. These files can contain
source excerpts or assessment details from the applications under review. The
included `.gitignore` excludes common local outputs; review the staged file list
before every push. See [PUBLIC_RELEASE.md](PUBLIC_RELEASE.md) for a clean-history
publication procedure and [SECURITY.md](SECURITY.md) for private reporting guidance.

### Update an existing installation

From your installed skill directory, update `origin` if it still points to the old GitHub URL.

```bash
git remote set-url origin https://github.com/sangvo1991/application-secure-review.git
```

For SSH checkouts, use `git@github.com:sangvo1991/application-secure-review.git` as the remote URL. Pull updates from the same directory.

```bash
git pull --ff-only
```

If your installation directory is named `application-secure-view` or `secure-review`, rename it to `application-secure-review` inside the same host's `skills` directory after pulling. Restart the host or start a new session so it discovers the new name. Update script paths in any existing review bootstraps and regenerate saved handoff or resume commands from the updated installation.

If your existing installation is an unversioned local copy, preserve it and compare before replacing it.

## Usage

Run the skill from the project workspace. Claude Code uses `/application-secure-review` and Codex uses `$application-secure-review`.

```text
/application-secure-review
$application-secure-review
```

Examples:

```text
/application-secure-review Review the current repository in static mode.
$application-secure-review Review the current repository in static mode.
```

```text
/application-secure-review Review the authentication changes between origin/main and HEAD.
```

```text
/application-secure-review Challenge the findings already recorded in Knowledge/findings.json.
```

```text
/application-secure-review Verify F-002 against the named beta environment using read-only requests only.
```

You can also supply an ID or name from a configured ticket service, or a saved
`.mht`/`.mhtml` export. Live ticket lookup requires a read-only integration
available in the host; no particular ticket provider is required.

Live application requests are not sent unless the request explicitly authorizes verification and identifies a non-production target.

## Multi-project and multi-component intake

Before source acquisition, the skill separates three concepts:

1. repository identity;
2. delivered runtime-system composition;
3. review/report ownership.

It uses available project and component identifiers, canonical Git remotes,
submodules, build and deployment composition, API/data/control flows, and trust
boundaries. Folder names or a common parent directory do not establish one project.

The intake result is one of:

- `SAME_SYSTEM_COMPONENTS`
- `RELATED_SEPARATE_PROJECTS`
- `INDEPENDENT_PROJECTS`
- `AMBIGUOUS`

A bounded challenge checks the proposed grouping before execution. An independent reviewer is used when available and authorized; otherwise the reviewer records a counter-hypothesis pass. Ambiguous or conflicting scope stops for clarification. Same-system repositories remain in one project session; related or independent systems get separate project IDs and sessions.

## Resumable reviews

By default, long reviews keep their generated state in a review-specific directory under the invoking workspace:

```text
<working-directory>/secure-review-runs/<intake-id>/
├── scope-classification.json
└── projects/<project-id>/
    ├── CLAUDE.md or AGENTS.md
    ├── checkpoint.json
    └── Knowledge/
```

The host home directory is used when requested or when the working directory cannot safely hold generated artifacts. The bootstrap file is `CLAUDE.md` in Claude Code and `AGENTS.md` in Codex. Generated state stays under the review-specific path and does not replace project-owned instructions.

Work is recorded as atomic units and agent dispatches. Delegation limits are:

- at most two active independent dispatches;
- no nested delegation.

Historical unit and dispatch totals are measurements, not stop conditions. The skill seals a checkpoint for explicit compaction, handoff, or completion. A resumed session reads the stable bootstrap, checkpoint, manifest, and only the next unit's evidence.

`/compact` is used only after a validated seal in Claude Code. The workflow does not use `/clear` or Codex `/new` as a continuation shortcut.

The helper utility is available directly when diagnosing orchestration state:

```bash
python3 scripts/session_state.py --help
```

It supports:

- `init-intake`
- `validate-scope`
- `init-project`
- `validate-checkpoint`
- `status`, `plan-unit`, `start-unit`, and `finish-unit`
- `dispatch-start` and `dispatch-finish`
- `phase-boundary` and `seal-checkpoint`
- `resume-session` and `resume-command`
- checkpoint migration and policy upgrade commands

## Output

The default canonical bundle is:

```text
Knowledge/
├── review-manifest.json
├── context.json
├── coverage.json
├── surface-inventory.json
├── findings.json
├── test-plan.json
├── challenge.json
├── jira-cross-reference.json
├── verification.json
└── site/
    ├── project-overview.html
    ├── review-coverage.html
    ├── data-flow.html
    ├── environments-and-domains.html
    ├── secure-review-results.html
    └── beta-manual-testing-guide.html
```

Canonical facts live in JSON. Files under `site/` are generated artifacts.

The overview begins with source availability and repository provenance. The coverage page shows source-derived obligations, exclusions, and per-risk evidence. Source availability, review breadth, and live verification are reported separately.

The findings page shows **Interim review** while completion is pending. It shows **Final report** after strict validation and, for a resumable review, a validated completion seal. Render again after sealing to publish the final status.

## Finding states

| State | Meaning |
|---|---|
| `CANDIDATE` | A plausible path still lacks load-bearing proof |
| `CONFIRMED` | The complete evidence chain is supported |
| `REJECTED` | Counterevidence defeats the claim |
| `DEFERRED` | A named unavailable fact prevents a verdict |
| `INFO` | Governance or defense-in-depth advice without an exploitable path |

Confidence, severity, exploit likelihood, production exposure, and verification status are tracked separately.

## Capability behavior

The workflow can use available read-only capabilities for:

- Git history and current source;
- configured ticket integrations and MHTML scope evidence;
- GitHub source fallback;
- wiki architecture and product context;
- Jira duplicate or known-risk searches;
- independent review agents;
- authorized proxy/Burp evidence in verification mode.

Unavailable tools do not erase static findings. Their absence is recorded as `UNAVAILABLE` or `BLOCKED`, with dependent conclusions deferred where necessary.

Wiki and Jira operations are read-only unless the user grants separate explicit authority. Credentials, cookies, bearer tokens, and raw secret values must never be written into review artifacts.

## Validation and report generation

For an existing bundle:

```bash
python3 scripts/validate_review.py --knowledge-dir Knowledge
python3 scripts/render_reports.py --knowledge-dir Knowledge
python3 scripts/check_report_links.py Knowledge/site
```

For work in progress:

```bash
python3 scripts/validate_review.py \
  --knowledge-dir Knowledge \
  --allow-pending
```

For an external session harness:

```bash
python3 scripts/validate_review.py \
  --knowledge-dir <harness>/Knowledge \
  --project-dir <harness> \
  --allow-pending
```

## Development

Run the complete regression suite and compilation checks:

```bash
python3 -m unittest discover -s scripts -p 'test_*.py' -v
python3 -m py_compile scripts/*.py
```

Lifecycle locking uses `fcntl` on POSIX and `msvcrt` on Windows. Notable changes are listed in
[CHANGELOG.md](CHANGELOG.md).

The suite covers artifact validation, source-completeness rules, report links, scope challenge gates, repository normalization, project/session isolation, checkpoint seals, dispatch records, handoff commands, and candidate deduplication.

For a blind evaluation of the skill's authorization conclusions, use the
[account-state review fixture](evals/account-state/README.md).

## Repository structure

```text
.
├── LICENSE                     # Noncommercial license and liability terms
├── PUBLIC_RELEASE.md          # Public release process
├── CHANGELOG.md               # Notable changes
├── SECURITY.md                # Private vulnerability reporting
├── SKILL.md                    # Claude Code and Codex workflow
├── agents/                     # Skill metadata
├── assets/                     # Self-contained HTML template
├── evals/                      # Blind review evaluation fixtures
├── project-analysis.html       # Project overview
├── references/                 # Contracts and conditional review guidance
└── scripts/                    # Initialization, validation, rendering, and tests
```

Important references include:

- `references/project-intake.md`
- `references/session-continuity.md`
- `references/coverage-completeness.md`
- `references/artifact-contract.md`
- `references/finding-eligibility.md`
- `references/security-review-checklist.md`
- `references/challenge-and-jira.md`
- `references/testing-guide.md`

## Security and integrity principles

- Preserve reviewed repositories unless the user asks for fixes.
- Do not infer absence of vulnerabilities from unavailable source.
- Do not call a review complete when required source or coverage is missing.
- Do not promote an incomplete candidate by assigning a higher severity.
- Do not manufacture production exposure or test results.
- Do not treat report formatting as finding evidence.
- Keep generated state under a clear review-specific path without overwriting source files or user changes.

## License

This project is free to use, modify, and share for noncommercial purposes under the
[PolyForm Noncommercial License 1.0.0](LICENSE). Commercial use is not licensed.
The software is provided as is, without warranty or liability for damages to the
extent permitted by law. This is a public source license, not an OSI-approved open
source license.
