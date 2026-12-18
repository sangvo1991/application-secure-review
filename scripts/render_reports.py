#!/usr/bin/env python3
"""Render a safe, cross-linked HTML site from secure-review JSON artifacts."""

from __future__ import annotations

import argparse
from collections import Counter
from html import escape
from pathlib import Path
from typing import Any
from urllib.parse import urljoin

from review_common import EVIDENCE_LINKS, ValidationResult, load_bundle, validate_loaded_bundle


PAGES = (
    ("project-overview.html", "Overview"),
    ("review-coverage.html", "Review Coverage"),
    ("data-flow.html", "Data Flow"),
    ("environments-and-domains.html", "Environments"),
    ("secure-review-results.html", "Security Findings"),
    ("beta-manual-testing-guide.html", "Testing Guide"),
)
TEMPLATE_PATH = Path(__file__).resolve().parents[1] / "assets" / "report-template.html"


def h(value: Any) -> str:
    return escape(str(value if value is not None else ""), quote=True)


def badge(value: Any) -> str:
    text = str(value or "UNKNOWN")
    css = "".join(character.lower() if character.isalnum() else "-" for character in text)
    return f'<span class="badge {h(css)}">{h(text)}</span>'


def count_badges(counts: Counter[str]) -> str:
    if not counts:
        return '<span class="muted">None</span>'
    rendered = []
    for name, count in sorted(counts.items()):
        css = "".join(
            character.lower() if character.isalnum() else "-" for character in name
        )
        rendered.append(
            f'<span class="badge {h(css)}">{h(name)}: {h(count)}</span>'
        )
    return " ".join(rendered)


def source_coverage_view(bundle: dict[str, Any]) -> dict[str, Any]:
    manifest = bundle.get("review-manifest.json", {})
    source = manifest.get("source_coverage") if isinstance(manifest, dict) else None
    if not isinstance(source, dict):
        return {
            "state": "UNKNOWN",
            "repositories": [],
            "legacy": True,
            "profile": "",
        }
    repositories = source.get("repositories")
    return {
        "state": str(source.get("aggregate") or "PENDING"),
        "repositories": repositories if isinstance(repositories, list) else [],
        "legacy": False,
        "profile": str(source.get("profile") or ""),
    }


def source_review_qualifier(bundle: dict[str, Any]) -> str:
    return {
        "COMPLETE_SOURCE": "All Inventoried Source Available",
        "PARTIAL_SOURCE": "Partial Source Available",
        "SOURCE_UNAVAILABLE": "Source Unavailable",
        "PENDING": "Source Coverage Pending",
        "UNKNOWN": "Source Coverage Unknown — Legacy Bundle",
    }.get(source_coverage_view(bundle)["state"], "Source Coverage Unknown")


def source_no_findings_message(bundle: dict[str, Any]) -> str:
    return {
        "COMPLETE_SOURCE": (
            "No findings are recorded for the inventoried source scope. Review the "
            "surface dispositions before drawing a clean-security conclusion."
        ),
        "PARTIAL_SOURCE": (
            "No findings are recorded in available source, but missing repositories "
            "or paths prevent a complete assessment."
        ),
        "SOURCE_UNAVAILABLE": (
            "No source-backed finding conclusion can be made because implementation "
            "source was unavailable."
        ),
        "PENDING": "Findings are not final while the source inventory remains unresolved.",
        "UNKNOWN": (
            "No findings are recorded, but this legacy bundle does not establish "
            "source completeness."
        ),
    }.get(source_coverage_view(bundle)["state"], "No findings are recorded.")


def source_coverage_banner(bundle: dict[str, Any]) -> str:
    view = source_coverage_view(bundle)
    state = view["state"]
    repositories = view["repositories"]
    available = sum(
        isinstance(item, dict)
        and item.get("status") in {"COMPLETE_SOURCE", "PARTIAL_SOURCE"}
        for item in repositories
    )
    total = len(repositories)
    surfaces = bundle.get("coverage.json", {}).get("surfaces", [])
    pending = sum(s.get("status") == "PENDING" for s in surfaces)
    deferred = sum(s.get("status") == "DEFERRED" or any(a.get("status") == "DEFERRED" for a in s.get("risk_assessments", []) if isinstance(a, dict)) for s in surfaces)
    inventory = bundle.get("surface-inventory.json", {})
    entries = inventory.get("entries", [])
    inventory_pending = sum(e.get("status") == "PENDING" for e in entries)
    risks_incomplete = any(not s.get("risk_assessments") or any(a.get("status") == "PENDING" for a in s.get("risk_assessments", [])) for s in surfaces)
    breadth = "UNKNOWN — source-derived inventory absent"
    if inventory.get("repositories"):
        breadth = "IN_PROGRESS" if pending or inventory_pending or risks_incomplete or not entries or any(r.get("discovery", {}).get("status") not in {"COMPLETE", "DEFERRED"} for r in inventory["repositories"]) else "LIMITED" if deferred or any(e.get("status") == "DEFERRED" for e in entries) or state != "COMPLETE_SOURCE" else "Terminal dispositions recorded; inspect per-risk evidence"
    review_summary = (
        f"<p><strong>Review breadth:</strong> {h(breadth)}. "
        f"{h(len(surfaces))} surfaces; {h(pending)} pending; {h(deferred)} deferred; "
        f"{h(inventory_pending)} inventory obligations pending.</p>"
        f"<p><strong>Declared scope:</strong> {h(inventory.get('scope_kind') or 'UNSPECIFIED')} — {h(bundle.get('review-manifest.json', {}).get('scope'))}. "
        "Source availability does not establish completed review or live verification.</p>"
        f"<p><strong>Live verification:</strong> {badge(bundle.get('verification.json', {}).get('status') or 'NOT_RECORDED')}. "
        "Static conclusions apply only to the evidenced code and scope.</p>"
    )
    if view["legacy"]:
        message = (
            "This legacy bundle has no per-repository source inventory. Source "
            "completeness is UNKNOWN and must not be inferred from findings or coverage."
        )
    elif state == "COMPLETE_SOURCE":
        message = (
            "Every inventoried in-scope repository has immutable source provenance. "
            "Findings remain valid only within their evidenced scope."
        )
    elif state == "PARTIAL_SOURCE":
        message = (
            "Important: only part of the in-scope source was available. Findings remain "
            "valid only within their evidenced repositories; missing source may hide "
            "additional attack surfaces, controls, or findings."
        )
    elif state == "SOURCE_UNAVAILABLE":
        message = (
            "Critical limitation: implementation source was unavailable. No complete "
            "source-backed security conclusion can be made."
        )
    else:
        message = "Source inventory is still pending. Review conclusions are not final."
    rows = "".join(
        "<tr>"
        f"<td>{h(item.get('component'))}</td>"
        f"<td><code>{h(item.get('repository'))}</code></td>"
        f"<td><code>{h(item.get('scope'))}</code></td>"
        f"<td>{badge(item.get('status'))}</td>"
        f"<td>{badge(item.get('acquisition'))}</td>"
        f"<td><code>{h(item.get('revision') or '—')}</code></td>"
        f"<td>{h(item.get('reason'))}</td>"
        f"<td>{describe(item.get('provenance'))}</td>"
        "</tr>"
        for item in repositories
        if isinstance(item, dict)
    )
    if not rows:
        rows = (
            '<tr><td colspan="8" class="muted">No repository records are available. '
            "This is unresolved, not complete source coverage.</td></tr>"
        )
    css_state = "".join(
        character.lower() if character.isalnum() else "-" for character in state
    )
    return (
        f'<section class="source-coverage {h(css_state)}">'
        f"<h2>Source Coverage {badge(state)}</h2>"
        f"<p><strong>Available repositories:</strong> {h(available)} / {h(total)}</p>"
        f"<p>{h(message)}</p>"
        + review_summary +
        '<div class="table-scroll"><table><thead><tr>'
        "<th>Component</th><th>Repository</th><th>Scope</th><th>Source status</th>"
        "<th>Acquisition</th><th>Revision</th><th>Reason / limitation</th>"
        "<th>Provenance</th></tr></thead>"
        f"<tbody>{rows}</tbody></table></div></section>"
    )


def location_list(values: Any) -> str:
    if not isinstance(values, list) or not values:
        return '<span class="muted">None recorded</span>'
    return "<br>".join(f"<code>{h(value)}</code>" for value in values)


def describe(value: Any) -> str:
    if value in (None, "", [], {}):
        return '<span class="muted">None recorded</span>'
    if isinstance(value, str):
        return h(value)
    if isinstance(value, list):
        return "<ul>" + "".join(f"<li>{describe(item)}</li>" for item in value) + "</ul>"
    if isinstance(value, dict):
        preferred = []
        for key in ("id", "name", "description", "claim", "location", "reason", "status"):
            if value.get(key) not in (None, "", [], {}):
                preferred.append(f"<strong>{h(key.replace('_', ' ').title())}:</strong> {describe(value[key])}")
        if preferred:
            return "<br>".join(preferred)
        return "<ul>" + "".join(
            f"<li><strong>{h(key)}:</strong> {describe(item)}</li>"
            for key, item in value.items()
        ) + "</ul>"
    return h(value)


def evidence_table(items: Any) -> str:
    if not isinstance(items, list) or not items:
        return '<p class="muted">No evidence recorded.</p>'
    rows = []
    for item in items:
        if isinstance(item, dict):
            rows.append(
                f"<tr><td><code>{h(item.get('location', ''))}</code></td>"
                f"<td>{h(item.get('claim', ''))}</td></tr>"
            )
        else:
            rows.append(f'<tr><td colspan="2">{h(item)}</td></tr>')
    return "<table><thead><tr><th>Location</th><th>Claim</th></tr></thead><tbody>" + "".join(rows) + "</tbody></table>"


def render_likelihood(likelihood: Any) -> str:
    if not isinstance(likelihood, dict):
        return '<p class="muted">No likelihood context recorded.</p>'
    return (
        "<table><tbody>"
        f"<tr><th>Rating</th><td>{badge(likelihood.get('rating'))}</td></tr>"
        f"<tr><th>Rationale</th><td>{h(likelihood.get('rationale'))}</td></tr>"
        f"<tr><th>Factors</th><td>{describe(likelihood.get('factors'))}</td></tr>"
        "</tbody></table>"
    )


def render_escalation(escalation: Any) -> str:
    if not isinstance(escalation, dict):
        return describe(escalation)
    return (
        "<table><tbody>"
        f"<tr><th>Potential</th><td>{badge(escalation.get('potential'))}</td></tr>"
        f"<tr><th>Path</th><td>{describe(escalation.get('path'))}</td></tr>"
        f"<tr><th>Ceiling</th><td>{h(escalation.get('ceiling'))}</td></tr>"
        f"<tr><th>Constraints</th><td>{describe(escalation.get('constraints'))}</td></tr>"
        "<tr><th>Severity adjustment</th>"
        f"<td>{badge(escalation.get('severity_adjustment'))}</td></tr>"
        f"<tr><th>Rationale</th><td>{h(escalation.get('rationale'))}</td></tr>"
        "</tbody></table>"
    )


def render_reach(reach: Any) -> str:
    if not isinstance(reach, dict) or not reach:
        return '<p class="muted">No exploitation reach recorded.</p>'
    fields = (
        ("identity", "Identity"),
        ("data", "Data"),
        ("actions", "Actions"),
        ("network", "Network"),
        ("blast_radius", "Blast Radius"),
        ("escalation", "Escalation"),
        ("chains", "Chains"),
        ("mitigations", "Mitigations"),
    )
    rows = []
    for key, label in fields:
        value = reach.get(key)
        if value in (None, "", [], {}):
            if key == "data":
                value = reach.get("read")
        if value not in (None, "", [], {}):
            rendered = (
                render_escalation(value) if key == "escalation" else describe(value)
            )
            rows.append(f"<tr><th>{h(label)}</th><td>{rendered}</td></tr>")
    known = {key for key, _ in fields} | {"read", "verification"}
    for key, value in reach.items():
        if key not in known and value not in (None, "", [], {}):
            rows.append(
                f"<tr><th>{h(key.replace('_', ' ').title())}</th>"
                f"<td>{describe(value)}</td></tr>"
            )
    if not rows:
        return '<p class="muted">No exploitation reach recorded.</p>'
    return "<table><tbody>" + "".join(rows) + "</tbody></table>"


def nav(current: str) -> str:
    links = []
    for filename, label in PAGES:
        class_attr = ' class="active"' if filename == current else ""
        links.append(f'<a href="{h(filename)}"{class_attr}>{h(label)}</a>')
    return '<nav class="site">' + "".join(links) + "</nav>"


def page(template: str, title: str, current: str, body: str) -> str:
    return (
        template.replace("@@TITLE@@", h(title))
        .replace("@@NAV@@", nav(current))
        .replace("@@BODY@@", body)
    )


def section_table(title: str, values: Any) -> str:
    return f"<h2>{h(title)}</h2>{describe(values)}"


def render_overview(bundle: dict[str, Any], project: str) -> str:
    context = bundle["context.json"]
    manifest = bundle["review-manifest.json"]
    capability_rows = "".join(
        f"<tr><td>{h(name)}</td><td>{badge(entry.get('status'))}</td>"
        f"<td>{h(entry.get('reason', ''))}</td></tr>"
        for name, entry in manifest.get("capabilities", {}).items()
        if isinstance(entry, dict)
    )
    source_rows = "".join(
        f"<tr><td>{h(source.get('kind'))}</td>"
        f"<td><code>{h(source.get('location'))}</code></td>"
        f"<td>{h(source.get('claim'))}</td></tr>"
        if isinstance(source, dict)
        else f'<tr><td colspan="3">{h(source)}</td></tr>'
        for source in manifest.get("sources", [])
    ) or '<tr><td colspan="3" class="muted">No evidence sources recorded.</td></tr>'
    return (
        f"<h1>Project Overview — {h(project)}</h1>"
        + source_coverage_banner(bundle)
        + '<div class="summary">'
        f"<p><strong>Mode:</strong> {badge(manifest.get('mode'))} "
        f"<strong>Scope:</strong> <code>{h(manifest.get('scope'))}</code> "
        f"<strong>Revision:</strong> <code>{h(manifest.get('revision'))}</code></p>"
        f"<p><strong>Purpose:</strong> {h(context.get('purpose'))}</p>"
        f"<p><strong>Architecture:</strong> {h(context.get('architecture'))}</p>"
        "</div>"
        + section_table("Technology Stack", context.get("tech_stack"))
        + section_table("Actors", context.get("actors"))
        + section_table("Sensitive Data", context.get("sensitive_data"))
        + section_table("External Integrations", context.get("integrations"))
        + "<h2>Capability Preflight</h2><table><thead><tr><th>Capability</th><th>Status</th><th>Reason</th></tr></thead>"
        f"<tbody>{capability_rows}</tbody></table>"
        + "<h2>Consulted Evidence Sources</h2><table><thead><tr><th>Kind</th><th>Location</th><th>Claim</th></tr></thead>"
        f"<tbody>{source_rows}</tbody></table>"
        + section_table("Known Context Gaps", context.get("gaps"))
    )


def render_data_flow(bundle: dict[str, Any], project: str) -> str:
    context = bundle["context.json"]
    findings = bundle["findings.json"].get("findings", [])
    boundary_rows = "".join(
        f"<tr><td>{describe(item)}</td></tr>" for item in context.get("trust_boundaries", [])
    ) or '<tr><td class="muted">No trust boundaries recorded.</td></tr>'
    flows = []
    for finding in findings:
        finding_id = finding.get("id", "")
        flows.append(
            '<div class="card">'
            f'<h3><a href="secure-review-results.html#finding-{h(finding_id)}">'
            f"{h(finding_id)} — {h(finding.get('title'))}</a> {badge(finding.get('status'))}</h3>"
            f'<div class="flow">{h(finding.get("data_flow"))}</div>'
            "</div>"
        )
    return (
        f"<h1>Data Flow and Trust Boundaries — {h(project)}</h1>"
        + "<h2>Trust Boundaries</h2><table><thead><tr><th>Boundary and Evidence</th></tr></thead>"
        f"<tbody>{boundary_rows}</tbody></table>"
        "<h2>Finding Data Flows</h2>"
        + ("".join(flows) or '<p class="muted">No finding flows recorded.</p>')
    )


def render_coverage(bundle: dict[str, Any], project: str) -> str:
    inventory = bundle.get("surface-inventory.json", {})
    entries = inventory.get("entries", [])
    surfaces = bundle.get("coverage.json", {}).get("surfaces", [])
    known_surfaces = {s.get("id") for s in surfaces}
    inventory_rows = []
    for entry in entries:
        links = " ".join(
            f'<a href="#surface-{h(sid)}">{h(sid)}</a>' if sid in known_surfaces else h(sid)
            for sid in entry.get("surface_ids", [])
        )
        inventory_rows.append(
            f'<tr id="inventory-{h(entry.get("id"))}"><td>{h(entry.get("id"))}<br>{h(entry.get("kind"))}</td>'
            f'<td>{h(entry.get("component"))}<br>{h(entry.get("name"))}</td>'
            f'<td>{describe(entry.get("paths"))}</td><td>{describe(entry.get("risk_families"))}</td>'
            f'<td>{badge(entry.get("status"))}<br>{h(entry.get("reason"))}</td>'
            f'<td>{links}</td><td>{describe(entry.get("evidence"))}</td></tr>'
        )
    risk_cards = []
    for surface in surfaces:
        rows = "".join(
            f'<tr><td>{h(a.get("risk_family"))}</td><td>{badge(a.get("status"))}</td>'
            f'<td>{h(a.get("reason"))}<br>{describe(a.get("controls_reviewed"))}</td>'
            f'<td>{describe(a.get("evidence"))}</td><td>{describe(a.get("unknowns"))}</td>'
            f'<td>{describe(a.get("unit_ids"))}</td></tr>'
            for a in surface.get("risk_assessments", [])
        ) or '<tr><td colspan="6">Per-risk evidence is absent; review breadth is not established.</td></tr>'
        risk_cards.append(
            f'<section id="surface-{h(surface.get("id"))}"><h3>{h(surface.get("id"))} — {h(surface.get("surface"))}</h3>'
            f'<p>{badge(surface.get("status"))} {h(surface.get("reason"))}</p>'
            '<table><thead><tr><th>Risk family</th><th>Status</th><th>Reason / controls</th><th>Evidence</th><th>Unknowns</th><th>Review units</th></tr></thead>'
            f'<tbody>{rows}</tbody></table></section>'
        )
    return (
        f"<h1>Review Coverage — {h(project)}</h1>"
        + f"<p><strong>Scope decision:</strong> {h(inventory.get('scope_reason') or 'Not recorded')}</p>"
        + '<h2>Source-derived obligations and exclusions</h2><table><thead><tr><th>ID / kind</th><th>Component / surface</th><th>Paths</th><th>Risk families</th><th>Disposition</th><th>Coverage</th><th>Evidence</th></tr></thead>'
        + '<tbody>' + ("".join(inventory_rows) or '<tr><td colspan="7">Source-derived inventory absent. Legacy coverage does not establish review breadth.</td></tr>')
        + '</tbody></table><h2>Per-risk review evidence</h2>' + "".join(risk_cards)
    )


def render_environments(bundle: dict[str, Any], project: str) -> str:
    context = bundle["context.json"]
    return (
        f"<h1>Environments and Domains — {h(project)}</h1>"
        + section_table("Environments", context.get("environments"))
        + section_table("Domains and Ingress", context.get("domains"))
        + section_table("Authentication", context.get("authentication"))
        + section_table("Authorization", context.get("authorization"))
    )


def challenge_map(bundle: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        str(item.get("finding_id")): item
        for item in bundle.get("challenge.json", {}).get("challenges", [])
        if isinstance(item, dict)
    }


def verification_map(bundle: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        str(item.get("finding_id")): item
        for item in bundle.get("verification.json", {}).get("results", [])
        if isinstance(item, dict)
    }


def test_plan_map(bundle: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    mapped: dict[str, list[dict[str, Any]]] = {}
    for item in bundle.get("test-plan.json", {}).get("tests", []):
        if isinstance(item, dict):
            mapped.setdefault(str(item.get("finding_id")), []).append(item)
    return mapped


def test_status_summary(finding_tests: list[dict[str, Any]]) -> str:
    statuses = Counter(
        str(item.get("status", "UNKNOWN"))
        for item in finding_tests
        if isinstance(item, dict)
    )
    return count_badges(statuses)


def finding_metadata_table(
    bundle: dict[str, Any],
    finding: dict[str, Any],
    finding_tests: list[dict[str, Any]],
    verification: dict[str, Any],
    *,
    testing_guide: bool = False,
) -> str:
    finding_id = str(finding.get("id", ""))
    production = finding.get("production_exposure", {})
    test_summary = (
        test_status_summary(finding_tests)
        if finding_tests
        else '<span class="muted">No test entry</span>'
    )
    testing = (
        f'{test_summary} &middot; <a href="secure-review-results.html#finding-{h(finding_id)}">'
        "Back to security finding</a>"
        if testing_guide
        else f'<a href="beta-manual-testing-guide.html#test-{h(finding_id)}">'
        f"{test_summary}</a>"
    )
    verification_status = badge(verification.get("status"))
    verification_analysis = verification.get("analysis") or verification.get("reason")
    if verification_analysis:
        verification_status += f" {h(verification_analysis)}"
    return (
        '<table class="finding-metadata"><tbody>'
        f"<tr><th>Status</th><td>{badge(finding.get('status'))}</td></tr>"
        f"<tr><th>Severity</th><td>{badge(finding.get('severity'))}</td></tr>"
        f"<tr><th>Confidence</th><td>{badge(finding.get('confidence'))}</td></tr>"
        f"<tr><th>Likelihood</th><td>{badge(finding.get('likelihood', {}).get('rating'))}</td></tr>"
        f"<tr><th>Category</th><td>{h(finding.get('category'))}</td></tr>"
        f"<tr><th>Production</th><td>{badge(production.get('status'))} {h(production.get('reason'))}</td></tr>"
        f"<tr><th>Testing</th><td>{testing}</td></tr>"
        f"<tr><th>Verification</th><td>{verification_status}</td></tr>"
        f"<tr><th>Jira</th><td>{badge(finding.get('jira', {}).get('status'))} "
        f"{jira_ticket_links(bundle, finding)}</td></tr>"
        "</tbody></table>"
    )


def ticket_links(bundle: dict[str, Any], tickets: Any) -> str:
    tickets = tickets if isinstance(tickets, list) else []
    base_url = str(bundle.get("jira-cross-reference.json", {}).get("base_url", "")).rstrip("/")
    links = []
    for ticket in tickets:
        key = str(ticket)
        if base_url and key.replace("-", "").isalnum() and "-" in key:
            links.append(f'<a href="{h(urljoin(base_url + "/", "browse/" + key))}">{h(key)}</a>')
        else:
            links.append(h(key))
    return ", ".join(links) or '<span class="muted">No ticket</span>'


def jira_ticket_links(bundle: dict[str, Any], finding: dict[str, Any]) -> str:
    jira = finding.get("jira", {}) if isinstance(finding.get("jira"), dict) else {}
    return ticket_links(bundle, jira.get("tickets", []))


def plain_language_summary(finding: dict[str, Any]) -> str:
    """Return the concise, source-grounded explanation for a finding.

    Older bundles predate ``plain_language_summary``. Their canonical root cause is
    still the most concise supported explanation, so use it rather than inventing a
    new conclusion while rendering the report.
    """
    summary = finding.get("plain_language_summary")
    if isinstance(summary, str) and summary.strip():
        return summary.strip()
    root_cause = finding.get("root_cause")
    if isinstance(root_cause, str) and root_cause.strip():
        return root_cause.strip()
    title = finding.get("title")
    return str(title).strip() if title is not None else "No concise explanation recorded."


def render_jira_cross_reference(bundle: dict[str, Any]) -> str:
    jira = bundle.get("jira-cross-reference.json", {})
    queries = jira.get("queries", [])
    query_html = describe(queries)
    rows = "".join(
        f'<tr><td><a href="#finding-{h(match.get("finding_id"))}">'
        f"{h(match.get('finding_id'))}</a></td>"
        f"<td>{badge(match.get('status'))}</td>"
        f"<td>{ticket_links(bundle, match.get('tickets'))}</td>"
        f"<td>{h(match.get('notes'))}</td></tr>"
        for match in jira.get("matches", [])
        if isinstance(match, dict)
    ) or '<tr><td colspan="4" class="muted">No Jira match records.</td></tr>'
    return (
        "<h2>Jira Cross-Reference</h2>"
        f"<p><strong>Status:</strong> {badge(jira.get('status'))}</p>"
        f"<h3>Exact Queries and Results</h3>{query_html}"
        "<table><thead><tr><th>Finding</th><th>Disposition</th>"
        "<th>Ticket(s)</th><th>Duplicate / workflow notes</th></tr></thead>"
        f"<tbody>{rows}</tbody></table>"
    )


def render_finding(
    bundle: dict[str, Any],
    finding: dict[str, Any],
    challenges: dict[str, dict[str, Any]],
    verifications: dict[str, dict[str, Any]],
    tests: dict[str, list[dict[str, Any]]],
) -> str:
    finding_id = str(finding.get("id", ""))
    status = str(finding.get("status", ""))
    verification = verifications.get(finding_id, finding.get("verification", {}))
    finding_tests = tests.get(finding_id, [])
    challenge = challenges.get(finding_id)
    metadata = finding_metadata_table(bundle, finding, finding_tests, verification)
    core_issue = plain_language_summary(finding)
    root_cause = str(finding.get("root_cause") or "").strip()
    technical_root_cause = (
        f"<h4>Technical Root Cause</h4><p>{h(root_cause)}</p>"
        if root_cause and core_issue != root_cause
        else ""
    )
    evidence_sections = []
    evidence = finding.get("evidence", {})
    for link in EVIDENCE_LINKS:
        evidence_sections.append(
            f"<h4>{h(link.replace('_', ' ').title())}</h4>"
            + evidence_table(evidence.get(link, []))
        )
    challenge_html = ""
    if challenge:
        challenge_html = (
            '<div class="warning"><h4>Independent Challenge</h4>'
            f"<p>{badge(challenge.get('verdict'))} {h(challenge.get('rationale', ''))}</p>"
            f"<div><strong>Counterevidence:</strong> {describe(challenge.get('counterevidence', []))}</div>"
            f"<div><strong>Residual unknowns:</strong> {describe(challenge.get('residual_unknowns', []))}</div>"
            "</div>"
        )
    return (
        f'<article class="card finding {h(status.lower())}" id="finding-{h(finding_id)}">'
        f"<h3>{h(finding_id)} — {h(finding.get('title'))} {badge(status)} {badge(finding.get('severity'))}</h3>"
        + metadata
        + f"<h4>Core Issue</h4><p>{h(core_issue)}</p>"
        + f'<h4>Data Flow</h4><div class="flow">{h(finding.get("data_flow"))}</div>'
        + technical_root_cause
        + f"<h4>Affected Locations</h4><p>{location_list(finding.get('affected_locations'))}</p>"
        + "<h4>Eligibility Evidence</h4>"
        + "".join(evidence_sections)
        + f"<h4>Attack Prerequisites</h4>{describe(finding.get('attack_prerequisites'))}"
        + f"<h4>Likelihood Context</h4>{render_likelihood(finding.get('likelihood'))}"
        + f"<h4>Exploitation Reach</h4>{render_reach(finding.get('reach'))}"
        + f"<h4>Counterevidence</h4>{describe(finding.get('counterevidence'))}"
        + f"<h4>Unknowns</h4>{describe(finding.get('unknowns'))}"
        + f"<h4>Remediation</h4><p>{h(finding.get('remediation'))}</p>"
        + challenge_html
        + "</article>"
    )


def finding_navigator(
    ordered_findings: list[dict[str, Any]], anchor_prefix: str = "finding-"
) -> str:
    """Floating, borderless shortcut list to each finding article.

    Highlights the article currently in view while scrolling, jumps to it on
    click, and auto-hides after five idle seconds (reappearing on any user
    activity). Used on the findings page (``finding-`` anchors) and the testing
    guide (``test-`` anchors).
    """
    if not ordered_findings:
        return ""
    items = []
    for finding in ordered_findings:
        finding_id = str(finding.get("id", ""))
        if not finding_id:
            continue
        title = str(finding.get("title", ""))
        short = title if len(title) <= 42 else title[:41].rstrip() + "…"
        anchor = f"{anchor_prefix}{finding_id}"
        items.append(
            f'<li><a href="#{h(anchor)}" '
            f'data-finding-id="{h(anchor)}">'
            f'<span class="finding-shortcut-id">{h(finding_id)}</span>'
            f'<span class="finding-shortcut-title">{h(short)}</span></a></li>'
        )
    if not items:
        return ""
    aside = (
        '<aside class="finding-navigator" aria-label="Finding shortcuts">'
        "<h2>Findings</h2><ul>" + "".join(items) + "</ul></aside>"
    )
    script = """<script>
  (() => {
  const init = () => {
    const links = [...document.querySelectorAll(".finding-navigator a[data-finding-id]")];
    const findings = links
      .map((link) => document.getElementById(link.dataset.findingId))
      .filter((finding) => finding !== null);
    if (findings.length === 0) return;
    document.body.classList.add("has-finding-navigator");
    const linkById = new Map(links.map((link) => [link.dataset.findingId, link]));
    const nav = document.querySelector(".finding-navigator");
    let currentId = "";
    let frame = 0;
    let idleTimer = 0;
    const showNav = () => {
      nav?.classList.remove("idle-hidden");
      window.clearTimeout(idleTimer);
      idleTimer = window.setTimeout(() => nav?.classList.add("idle-hidden"), 5000);
    };
    const setCurrent = (finding) => {
      if (finding.id === currentId) return;
      currentId = finding.id;
      findings.forEach((item) => item.classList.toggle("current-finding", item === finding));
      links.forEach((link) => {
        if (link.dataset.findingId === finding.id) link.setAttribute("aria-current", "location");
        else link.removeAttribute("aria-current");
      });
      linkById.get(finding.id)?.scrollIntoView({ block: "nearest" });
    };
    const updateCurrent = () => {
      frame = 0;
      const marker = Math.min(window.innerHeight * 0.28, 220);
      const passed = findings.filter((finding) => finding.getBoundingClientRect().top <= marker);
      setCurrent(passed.at(-1) ?? findings[0]);
    };
    const scheduleUpdate = () => {
      if (frame !== 0) return;
      frame = requestAnimationFrame(updateCurrent);
    };
    links.forEach((link) => {
      link.addEventListener("click", (event) => {
        const finding = document.getElementById(link.dataset.findingId);
        if (finding === null) return;
        event.preventDefault();
        finding.scrollIntoView({ behavior: "smooth", block: "start" });
        history.replaceState(null, "", `#${finding.id}`);
        setCurrent(finding);
      });
    });
    const MAX_SCALE = 1.05;
    const REACH = 96;
    let baseCenters = [];
    let pointerY = null;
    let magFrame = 0;
    const measureCenters = () => {
      const wasScaled = pointerY !== null;
      if (wasScaled) links.forEach((link) => link.style.setProperty("--mag", "1"));
      baseCenters = links.map((link) => {
        const rect = link.getBoundingClientRect();
        return rect.top + rect.height / 2;
      });
    };
    const applyMagnify = () => {
      magFrame = 0;
      if (pointerY === null) return;
      for (let i = 0; i < links.length; i += 1) {
        const distance = Math.abs(pointerY - baseCenters[i]);
        const factor = Math.max(0, 1 - distance / REACH);
        links[i].style.setProperty("--mag", (1 + (MAX_SCALE - 1) * factor).toFixed(3));
      }
    };
    const queueMagnify = (clientY) => {
      pointerY = clientY;
      if (magFrame === 0) magFrame = requestAnimationFrame(applyMagnify);
    };
    const resetMagnify = () => {
      pointerY = null;
      if (magFrame !== 0) {
        cancelAnimationFrame(magFrame);
        magFrame = 0;
      }
      nav?.classList.add("mag-reset");
      links.forEach((link) => link.style.setProperty("--mag", "1"));
      window.setTimeout(() => nav?.classList.remove("mag-reset"), 200);
    };
    if (nav) {
      measureCenters();
      nav.addEventListener("pointermove", (event) => queueMagnify(event.clientY), { passive: true });
      nav.addEventListener("pointerenter", () => measureCenters());
      nav.addEventListener("pointerleave", resetMagnify);
    }
    ["pointerdown", "pointermove", "keydown", "scroll", "touchstart", "wheel"].forEach((eventName) =>
      window.addEventListener(eventName, showNav, { passive: true }),
    );
    window.addEventListener("scroll", scheduleUpdate, { passive: true });
    window.addEventListener("resize", () => { showNav(); measureCenters(); scheduleUpdate(); });
    nav?.addEventListener("keydown", (event) => {
      if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
      const index = links.indexOf(document.activeElement);
      if (index < 0) return;
      event.preventDefault();
      const offset = event.key === "ArrowDown" ? 1 : -1;
      links[(index + offset + links.length) % links.length].focus();
    });
    updateCurrent();
    showNav();
  };
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
  })();
</script>"""
    return aside + script


def findings_review_status(bundle: dict[str, Any], completion: ValidationResult | None) -> str:
    manifest = bundle["review-manifest.json"]
    entries = bundle.get("surface-inventory.json", {}).get("entries", [])
    pending = sum(entry.get("status") == "PENDING" for entry in entries)
    checkpoint = completion.checkpoint if completion and completion.checkpoint else {}
    session_state = checkpoint.get("session", {}).get("state")
    session_finished = not manifest.get("orchestration_profile") or (
        session_state == "COMPLETE" and (checkpoint.get("checkpoint_seal") or {}).get("budget_action") == "COMPLETE"
    )
    report_only = manifest.get("mode") == "report"
    if completion and completion.ok and session_finished and not pending and not report_only:
        return (
            '<p class="review-status final"><strong>Final report</strong> · '
            'Strict validation passed for the declared scope.</p>'
        )

    details = []
    if pending:
        noun = "entry" if pending == 1 else "entries"
        details.append(f"{pending:,} inventory {noun} pending")
    next_action = checkpoint.get("next_action") or {}
    unit_id = next_action.get("unit_id")
    if unit_id and any(
        unit.get("id") == unit_id and unit.get("status") == "PENDING" for unit in checkpoint.get("units", [])
    ):
        details.append(f"next unit {h(unit_id)}")
    if not details:
        if report_only:
            details.append("the original review mode is unavailable")
        elif session_state in {"ACTIVE", "SEALED"}:
            details.append("session in progress")
        else:
            details.append("completion has not been validated")
    return '<p class="review-status interim"><strong>Interim review</strong> · ' + " · ".join(details) + "</p>"


def render_findings(
    bundle: dict[str, Any], project: str, *, completion: ValidationResult | None = None
) -> str:
    findings = bundle["findings.json"].get("findings", [])
    coverage = bundle["coverage.json"].get("surfaces", [])
    status_counts = Counter(str(item.get("status")) for item in findings)
    severity_counts = Counter(str(item.get("severity")) for item in findings if item.get("status") == "CONFIRMED")
    coverage_counts = Counter(str(item.get("status")) for item in coverage)
    production_count = sum(
        1
        for item in findings
        if item.get("status") == "CONFIRMED"
        and item.get("production_exposure", {}).get("status") == "YES"
    )
    production_rows = "".join(
        f'<tr><td><a href="#finding-{h(item.get("id"))}">{h(item.get("id"))} — {h(item.get("title"))}</a></td>'
        f"<td>{badge(item.get('status'))}</td>"
        f"<td>{badge(item.get('severity'))}</td>"
        f"<td>{badge(item.get('confidence'))}</td>"
        f"<td>{badge(item.get('likelihood', {}).get('rating'))}</td>"
        f"<td>{badge(item.get('reach', {}).get('escalation', {}).get('potential'))}</td>"
        f"<td>{badge(item.get('production_exposure', {}).get('status'))}</td>"
        f"<td>{badge(item.get('jira', {}).get('status'))} {jira_ticket_links(bundle, item)}</td>"
        f"<td>{h(item.get('production_exposure', {}).get('reason'))}</td></tr>"
        for item in findings
    ) or (
        '<tr><td colspan="9" class="muted">'
        + h(source_no_findings_message(bundle))
        + "</td></tr>"
    )
    coverage_rows = "".join(
        f"<tr><td>{h(item.get('id'))}</td><td>{h(item.get('surface'))}</td>"
        f"<td>{h(item.get('component'))}</td><td>{badge(item.get('status'))}</td>"
        f"<td>{h(item.get('reason'))}</td></tr>"
        for item in coverage
    ) or '<tr><td colspan="5" class="muted">No coverage surfaces recorded.</td></tr>'
    challenge_phase = bundle.get("challenge.json", {}).get("status", "NOT_REQUESTED")
    jira_phase = bundle.get("jira-cross-reference.json", {}).get("status", "NOT_REQUESTED")
    verification_phase = bundle.get("verification.json", {}).get("status", "NOT_REQUESTED")
    summary = (
        '<div class="summary">'
        f"<p><strong>Finding states:</strong> {count_badges(status_counts)}</p>"
        f"<p><strong>Confirmed severities:</strong> {count_badges(severity_counts)}</p>"
        f"<p><strong>Coverage:</strong> {count_badges(coverage_counts)}</p>"
        f"<p><strong>Production impact:</strong> {production_count} confirmed finding(s)</p>"
        f"<p><strong>Challenge:</strong> {badge(challenge_phase)} "
        f"<strong>Jira:</strong> {badge(jira_phase)} "
        f"<strong>Verification:</strong> {badge(verification_phase)}</p>"
        "</div>"
    )
    challenges = challenge_map(bundle)
    verifications = verification_map(bundle)
    tests = test_plan_map(bundle)
    order = {"CONFIRMED": 0, "CANDIDATE": 1, "DEFERRED": 2, "INFO": 3, "REJECTED": 4}
    ordered_findings = sorted(
        findings, key=lambda item: (order.get(item.get("status"), 9), item.get("id", ""))
    )
    rendered = "".join(
        render_finding(bundle, item, challenges, verifications, tests)
        for item in ordered_findings
    )
    return (
        finding_navigator(ordered_findings)
        + f"<h1>Security Findings — {h(project)} {h(source_review_qualifier(bundle))}</h1>"
        + findings_review_status(bundle, completion)
        + summary
        + "<h2>Security Finding Impact Matrix</h2><table><thead><tr>"
        "<th>Finding</th><th>Status</th><th>Severity</th><th>Confidence</th>"
        "<th>Likelihood</th><th>Escalation</th><th>Production</th>"
        "<th>Jira ticket</th><th>Exposure reason</th></tr></thead>"
        f"<tbody>{production_rows}</tbody></table>"
        + "<h2>Findings and Dispositions</h2>"
        + (rendered or f'<p class="muted">{h(source_no_findings_message(bundle))}</p>')
        + "<h2>Reviewed Surfaces</h2><table><thead><tr><th>ID</th><th>Surface</th><th>Component</th><th>Status</th><th>Reason</th></tr></thead>"
        f"<tbody>{coverage_rows}</tbody></table>"
        + render_jira_cross_reference(bundle)
    )


def render_testing(bundle: dict[str, Any], project: str) -> str:
    findings = bundle["findings.json"].get("findings", [])
    order = {"CONFIRMED": 0, "CANDIDATE": 1, "DEFERRED": 2, "INFO": 3, "REJECTED": 4}
    findings = sorted(
        findings, key=lambda item: (order.get(item.get("status"), 9), item.get("id", ""))
    )
    plan = bundle["test-plan.json"]
    verifications = verification_map(bundle)
    tests = test_plan_map(bundle)
    access_paths = {
        str(item.get("id")): item
        for item in plan.get("access_paths", [])
        if isinstance(item, dict)
    }
    access_rows = "".join(
        "<tr>"
        f"<td><code>{h(item.get('id'))}</code><br>{h(item.get('name'))}</td>"
        f"<td>{badge(item.get('freshness'))}</td>"
        f"<td><code>{h(item.get('base_url'))}{h(item.get('path_prefix'))}</code></td>"
        f"<td>{h(item.get('network'))}</td>"
        f"<td>{h(item.get('authentication'))}</td>"
        f"<td>{h(item.get('credential_reference'))}</td>"
        f"<td>{describe(item.get('evidence'))}</td>"
        "</tr>"
        for item in plan.get("access_paths", [])
        if isinstance(item, dict)
    ) or '<tr><td colspan="7" class="muted">No access paths recorded.</td></tr>'

    entries = []
    for finding in findings:
        finding_id = str(finding.get("id", ""))
        verification = verifications.get(finding_id, finding.get("verification", {}))
        finding_tests = tests.get(finding_id, [])
        metadata = finding_metadata_table(
            bundle, finding, finding_tests, verification, testing_guide=True
        )
        if not finding_tests:
            entries.append(
                f'<article class="card" id="test-{h(finding_id)}">'
                f'<h3><a href="secure-review-results.html#finding-{h(finding_id)}">'
                f"{h(finding_id)} — {h(finding.get('title'))}</a></h3>"
                + metadata
                + '<div class="warning">No finding-specific test plan is recorded. '
                "Do not infer a runnable request from the finding alone.</div></article>"
            )
            continue
        rendered_tests = []
        for test in finding_tests:
            access = access_paths.get(str(test.get("access_path")), {})
            baseline = test.get("baseline_request", "")
            request = test.get("request", "")
            rendered_tests.append(
                f'<section id="test-case-{h(test.get("id"))}">'
                f"<h4>{h(test.get('id'))} {badge(test.get('status'))} "
                f"{badge(test.get('priority'))}</h4>"
                f"<p><strong>Objective:</strong> {h(test.get('objective'))}</p>"
                "<table><tbody>"
                f"<tr><th>Access lane</th><td><code>{h(test.get('access_path'))}</code> — "
                f"{h(access.get('name', 'Unknown'))} {badge(access.get('freshness'))}</td></tr>"
                f"<tr><th>Endpoint</th><td><code>{h(test.get('method'))} "
                f"{h(test.get('path'))}</code></td></tr>"
                f"<tr><th>Prerequisites</th><td>{describe(test.get('prerequisites'))}</td></tr>"
                f"<tr><th>Controlled change</th><td>{h(test.get('controlled_change'))}</td></tr>"
                f"<tr><th>Disposition</th><td>{h(test.get('disposition_reason'))}</td></tr>"
                f"<tr><th>Cleanup</th><td>{h(test.get('cleanup'))}</td></tr>"
                "</tbody></table>"
                "<h5>Harmless baseline request</h5>"
                + (f"<pre><code>{h(baseline)}</code></pre>" if baseline else '<p class="muted">Not recorded.</p>')
                + "<h5>Exact sanitized test request</h5>"
                + (f"<pre><code>{h(request)}</code></pre>" if request else '<p class="muted">Not recorded.</p>')
                + "<h5>Decision oracle</h5><table><thead><tr>"
                "<th>Vulnerable outcome</th><th>Secure outcome</th></tr></thead><tbody><tr>"
                f"<td>{h(test.get('expected_vulnerable'))}</td>"
                f"<td>{h(test.get('expected_secure'))}</td></tr></tbody></table>"
                f"<h5>Capture</h5>{describe(test.get('observations'))}"
                f"<h5>Test-design evidence</h5>{describe(test.get('evidence'))}"
                "</section>"
            )
        entries.append(
            f'<article class="card" id="test-{h(finding_id)}">'
            f'<h3><a href="secure-review-results.html#finding-{h(finding_id)}">'
            f"{h(finding_id)} — {h(finding.get('title'))}</a></h3>"
            + metadata
            + "".join(rendered_tests)
            + "<h4>Live verification result</h4>"
            f"<p><strong>Status:</strong> {badge(verification.get('status'))}</p>"
            f"<p><strong>Sanitized evidence:</strong> {describe(verification.get('evidence', []))}</p>"
            f"<p><strong>Analysis:</strong> {h(verification.get('analysis', 'Not tested.'))}</p>"
            "</article>"
        )
    safety = plan.get("safety", {})
    return (
        finding_navigator(findings, anchor_prefix="test-")
        + f"<h1>Non-production Testing Guide — {h(project)}</h1>"
        + '<div class="warning"><strong>Safety:</strong> Use only an authorized non-production target. '
        "Do not copy credentials into this report or perform destructive requests.</div>"
        '<div class="summary">'
        f"<p><strong>Plan:</strong> {badge(plan.get('status'))} "
        f"<strong>Profile:</strong> <code>{h(plan.get('profile'))}</code> "
        f"<strong>Environment:</strong> <code>{h(plan.get('environment'))}</code></p>"
        f"<p><strong>Authorization scope:</strong> {h(safety.get('authorization_scope'))}</p>"
        f"<div><strong>Allowed:</strong> {describe(safety.get('allowed_actions'))}</div>"
        f"<div><strong>Prohibited:</strong> {describe(safety.get('prohibited_actions'))}</div>"
        f"<p><strong>Limits:</strong> {h(safety.get('request_limits'))}</p>"
        f"<p><strong>Credentials:</strong> {h(safety.get('credential_handling'))}</p>"
        "</div>"
        "<h2>Environment and Access Matrix</h2>"
        "<table><thead><tr><th>Lane</th><th>Freshness</th><th>Base URL / Prefix</th>"
        "<th>Network</th><th>Authentication</th><th>Credential reference</th>"
        f"<th>Evidence</th></tr></thead><tbody>{access_rows}</tbody></table>"
        f"<h2>Test Accounts and Devices</h2>{describe(plan.get('accounts_and_devices'))}"
        f"<h2>Known Testing Gaps</h2>{describe(plan.get('gaps'))}"
        "<h2>Finding-specific Reproduction Plans</h2>"
        + ("".join(entries) or '<p class="muted">No finding-specific tests recorded.</p>')
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--knowledge-dir", type=Path, default=Path("Knowledge"))
    parser.add_argument("--output-dir", type=Path)
    return parser


def main() -> int:
    args = build_parser().parse_args()
    result = ValidationResult()
    bundle = load_bundle(args.knowledge_dir, result)
    validate_loaded_bundle(args.knowledge_dir, bundle, result, require_complete=False)
    for warning in result.warnings:
        print(f"WARNING: {warning}")
    if not result.ok:
        for error in result.errors:
            print(f"ERROR: {error}")
        print("Refusing to render invalid canonical artifacts.")
        return 1
    completion = ValidationResult()
    validate_loaded_bundle(args.knowledge_dir, bundle, completion, require_complete=True)
    manifest = bundle["review-manifest.json"]
    project = str(manifest.get("project", "Application Secure Review"))
    output_dir = args.output_dir or args.knowledge_dir / "site"
    output_dir.mkdir(parents=True, exist_ok=True)
    template = TEMPLATE_PATH.read_text(encoding="utf-8")
    bodies = {
        "project-overview.html": render_overview(bundle, project),
        "review-coverage.html": render_coverage(bundle, project),
        "data-flow.html": render_data_flow(bundle, project),
        "environments-and-domains.html": render_environments(bundle, project),
        "secure-review-results.html": render_findings(bundle, project, completion=completion),
        "beta-manual-testing-guide.html": render_testing(bundle, project),
    }
    for filename, label in PAGES:
        destination = output_dir / filename
        destination.write_text(
            page(template, f"{label} — {project}", filename, bodies[filename]),
            encoding="utf-8",
        )
        print(destination)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
