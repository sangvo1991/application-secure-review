#!/usr/bin/env python3
"""Source-derived review obligations and review-breadth validation.

Discovery hints are deliberately conservative, not an AST or a security verdict.
Every tracked path remains accountable even when no registration pattern matches.
"""

from __future__ import annotations

import hashlib
from pathlib import Path, PurePosixPath
import re
import subprocess
from typing import Any
from urllib.parse import urlsplit


INVENTORY_FILE = "surface-inventory.json"
INVENTORY_PROFILE = "surface-inventory-v1"
DISCOVERY_MODES = {"full", "static", "diff"}
SCOPE_KINDS = {"SYSTEM", "TICKET", "PATHS", "DIFF"}
ENTRY_KINDS = {"PATH_GROUP", "ENTRY_POINT", "FRONTEND_APP", "MISSING_SOURCE"}
REGISTRATION = re.compile(
    # Flask/FastAPI/Celery-style decorators and Go/Express/ASP.NET minimal-API calls.
    r"(?:@\w[\w.]*\.(?:get|post|put|delete|patch|route|websocket|task)\s*\("
    r"|\b\w[\w.]*\.(?:GET|POST|PUT|DELETE|PATCH|Any|HandleFunc|Handle|handle|use|route|Router|Cron|AddFunc"
    r"|Map(?:Get|Post|Put|Delete|Patch|Methods|Hub|Grpc\w*|Controllers?|Fallback\w*))\s*\("
    r"|\b(?:app|router|server)\.(?:get|post|put|delete|patch|all)\s*\("
    r"|\b(?:onRequest|onCall|onSchedule|onMessagePublished)\s*\("
    # Spring MVC/WebFlux/messaging, JAX-RS and servlets.
    r"|@(?:Get|Post|Put|Delete|Patch|Request|Message|Subscribe)Mapping\b"
    r"|@(?:Path\s*\(|GET\b|POST\b|PUT\b|DELETE\b|PATCH\b|WebServlet\b)"
    # Message, queue and scheduler listeners.
    r"|@(?:KafkaListener|RabbitListener|JmsListener|SqsListener|StreamListener|Scheduled|EventListener)\b"
    # NestJS controllers, handlers and microservice patterns.
    r"|@(?:Controller|Get|Post|Put|Delete|Patch|All|MessagePattern|EventPattern|Resolver|Query|Mutation)\s*\("
    # Laravel routes.
    r"|\bRoute::(?:get|post|put|patch|delete|options|any|match|resource|apiResource|group|middleware|prefix)\s*\("
    # Django URLconf.
    r"|\b(?:re_)?path\s*\(\s*r?[\"']|\burl\s*\(\s*r?[\"']\^"
    # ASP.NET attribute routing.
    r"|\[(?:Http(?:Get|Post|Put|Delete|Patch)|Route|ApiController)\b"
    # Rails/Sinatra route DSL at line start.
    r"|^\s*(?:get|post|put|patch|delete|match|resources?|namespace|root)\s+[\"':]"
    r")"
)
FRONTEND_DEPENDENCIES = re.compile(rb'"(?:react|react-dom|vue|@angular/core|svelte|next|nuxt|preact|solid-js|@remix-run/react)"\s*:')
TEXT_SUFFIXES = {".py", ".go", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".java", ".kt", ".scala", ".rb", ".php", ".cs"}
MAX_BLOB_BYTES = 2_000_000


def canonical_repository(remote: str) -> str:
    """Compare credential-free SSH/HTTPS identities without changing owner case."""
    value = remote.strip().rstrip("/")
    if "://" in value:
        parsed = urlsplit(value)
        value = (parsed.hostname or "").lower() + "/" + parsed.path.lstrip("/")
    else:
        value = re.sub(r"^[^/@]+@", "", value)
        if ":" in value:
            host, path = value.split(":", 1)
            value = host.lower() + "/" + path.lstrip("/")
    return value[:-4] if value.endswith(".git") else value


def repository_key(record: dict) -> tuple[str, str, str]:
    return (str(record.get("component", "")), canonical_repository(str(record.get("repository", record.get("remote", "")))), str(record.get("revision", "")))


def git(root: Path, *args: str) -> bytes:
    return subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True).stdout


def tracked_paths(root: Path, revision: str) -> list[str]:
    return sorted(p.decode("utf-8", "surrogateescape") for p in git(root, "ls-tree", "-r", "--name-only", "-z", revision).split(b"\0") if p)


class BlobReader:
    """Read many committed blobs through one `git cat-file --batch` process."""

    def __init__(self, root: Path, revision: str) -> None:
        self.root, self.revision = root, revision
        self.process = subprocess.Popen(["git", "-C", str(root), "cat-file", "--batch"],
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    def read(self, path: str) -> bytes | None:
        if "\n" in path:  # The batch protocol is line-oriented.
            return git(self.root, "show", f"{self.revision}:{path}")
        assert self.process.stdin and self.process.stdout
        self.process.stdin.write(f"{self.revision}:{path}\n".encode("utf-8", "surrogateescape"))
        self.process.stdin.flush()
        header = self.process.stdout.readline().split()
        if len(header) != 3 or header[1] != b"blob":
            return None
        content = self.process.stdout.read(int(header[2]))
        self.process.stdout.read(1)  # trailing newline
        return content

    def close(self) -> None:
        if self.process.stdin:
            self.process.stdin.close()
        self.process.wait()
        if self.process.stdout:
            self.process.stdout.close()

    def __enter__(self) -> "BlobReader":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


def _is_frontend_package(path: str, reader: BlobReader) -> bool:
    parts = PurePosixPath(path).parts
    if parts[-1] != "package.json" or "node_modules" in parts:
        return False
    if len(parts) >= 3 and parts[0] in {"apps", "packages"}:
        return True
    content = reader.read(path)
    return bool(content) and len(content) <= MAX_BLOB_BYTES and bool(FRONTEND_DEPENDENCIES.search(content))


def new_inventory(scope_kind: str = "", scope_reason: str = "") -> dict:
    return {"schema_version": 1, "profile": INVENTORY_PROFILE, "scope_kind": scope_kind, "scope_reason": scope_reason, "repositories": [], "entries": []}


def discover_repository(record: dict, root: Path) -> tuple[dict, list[dict]]:
    """Read committed blobs only; return pending obligations, never clean coverage."""
    revision = str(record["revision"])
    paths = tracked_paths(root, revision)
    repo = {key: record[key] for key in ("component", "repository", "revision")}
    repo.update(root=str(root.resolve()), status="INVENTORIED", tree_paths=paths,
                discovery={"status": "PENDING", "methods": [], "evidence": [], "reason": "Confirm registration hints, dynamic/indirect entry points, runtime components and exclusions."})
    entries = []

    def add(kind, names, label, lines=(1,)):
        identity = "\0".join((*repository_key(repo), kind, label))
        entries.append({
            "id": "I-" + hashlib.sha256(identity.encode()).hexdigest()[:16],
            "component": repo["component"], "repository": repo["repository"], "revision": revision,
            "kind": kind, "name": label, "paths": names, "risk_families": [],
            "status": "PENDING", "surface_ids": [], "reason": "",
            "evidence": [{"location": f"{names[0]}:{line}", "claim": "Tracked path or registration hint at the pinned revision; reviewer disposition required."} for line in lines],
        })

    groups = {}
    for path in paths:
        groups.setdefault(str(PurePosixPath(path).parent), []).append(path)
    for directory, names in sorted(groups.items()):
        for offset in range(0, len(names), 20):
            add("PATH_GROUP", names[offset:offset + 20], f"{directory} paths {offset + 1}-{min(offset + 20, len(names))}")
    with BlobReader(root, revision) as reader:
        for path in paths:
            if _is_frontend_package(path, reader):
                parent = str(PurePosixPath(path).parent)
                add("FRONTEND_APP", [path], f"Application/package {'(root)' if parent == '.' else parent}")
            if PurePosixPath(path).suffix not in TEXT_SUFFIXES:
                continue
            content = reader.read(path)
            if content is None or len(content) > MAX_BLOB_BYTES or b"\0" in content:
                continue  # The path group still requires disposition.
            lines = [n for n, value in enumerate(content.decode("utf-8", "replace").splitlines(), 1) if REGISTRATION.search(value)]
            if lines:
                # One obligation per file; each matching line is listed as evidence.
                add("ENTRY_POINT", [path], f"Registration hints {path}", lines)
    return repo, entries


def validate_inventory(inventory: Any, manifest: dict, coverage: dict, result: Any, *, require_complete: bool) -> None:
    """Validate the denominator independently from reviewer-authored coverage rows."""
    required = manifest.get("mode") in DISCOVERY_MODES
    gate = result.error if require_complete and required else result.warn
    if not isinstance(inventory, dict):
        gate(f"{INVENTORY_FILE} is required to establish review breadth; legacy coverage is UNKNOWN")
        return
    if inventory.get("schema_version") != 1 or inventory.get("profile") != INVENTORY_PROFILE:
        result.error(f"{INVENTORY_FILE} has an invalid schema/profile")
    if inventory.get("scope_kind") not in SCOPE_KINDS or not _text(inventory.get("scope_reason")):
        gate(f"{INVENTORY_FILE} requires explicit scope_kind and scope_reason")
    if inventory.get("scope_kind") == "DIFF" and manifest.get("mode") != "diff":
        gate("DIFF inventory cannot establish full/static repository review breadth")
    repositories, entries = inventory.get("repositories"), inventory.get("entries")
    if not isinstance(repositories, list) or not isinstance(entries, list):
        result.error(f"{INVENTORY_FILE}.repositories and entries must be arrays")
        return
    source_coverage = manifest.get("source_coverage", {})
    sources = [r for r in source_coverage.get("repositories", []) if isinstance(r, dict)] if isinstance(source_coverage, dict) and isinstance(source_coverage.get("repositories"), list) else []
    expected = {repository_key(r) for r in sources}
    actual = {repository_key(r) for r in repositories if isinstance(r, dict)}
    if expected != actual or len(actual) != len(repositories):
        gate("surface inventory repository identities/revisions must exactly match source_coverage")
    surfaces = {s.get("id"): s for s in coverage.get("surfaces", []) if isinstance(s, dict)}
    mapped_paths = {key: set() for key in actual}
    linked_surfaces, seen_ids = set(), set()
    for entry in entries:
        if not isinstance(entry, dict):
            result.error("inventory entries must be objects")
            continue
        label = f"inventory entry {entry.get('id')}"
        if not _text(entry.get("id")):
            result.error(f"{label} requires a unique string id")
            continue
        if entry.get("id") in seen_ids:
            result.error(f"{label} requires a unique id")
        seen_ids.add(entry.get("id"))
        key = repository_key(entry)
        if key not in actual:
            result.error(f"{label} has no matching inventory repository/revision")
        paths = entry.get("paths")
        if not _strings(paths) or not _text(entry.get("kind")) or entry.get("kind") not in ENTRY_KINDS:
            gate(f"{label} requires explicit paths and a valid kind")
        else:
            mapped_paths.setdefault(key, set()).update(paths)
        state = entry.get("status")
        if not isinstance(state, str) or state not in {"PENDING", "IN_SCOPE", "EXCLUDED", "DEFERRED"}:
            result.error(f"{label} has an invalid status")
            continue
        if state == "PENDING":
            gate(f"{label} remains PENDING")
        elif state in {"IN_SCOPE", "DEFERRED", "EXCLUDED"}:
            if not _text(entry.get("reason")) or not _evidence(entry.get("evidence")):
                gate(f"{label} requires reason and evidence for disposition")
            if state == "EXCLUDED":
                if entry.get("surface_ids"):
                    gate(f"{label}: excluded entries cannot claim reviewed surfaces")
                continue
            if not _strings(entry.get("risk_families")) or not _strings(entry.get("surface_ids")):
                gate(f"{label} requires risk_families and linked surface_ids")
            for surface_id in entry.get("surface_ids", []) if _strings(entry.get("surface_ids")) else []:
                surface = surfaces.get(surface_id)
                if not surface or surface.get("component") != entry.get("component"):
                    gate(f"{label} references an absent or different-component surface {surface_id}")
                    continue
                linked_surfaces.add(surface_id)
                if entry.get("id") not in surface.get("inventory_ids", []):
                    gate(f"{label} requires reciprocal coverage.inventory_ids on {surface_id}")
                if state == "DEFERRED" and surface.get("status") != "DEFERRED":
                    gate(f"{label} requires DEFERRED coverage")
            ids = entry.get("surface_ids") if _strings(entry.get("surface_ids")) else []
            risks = entry.get("risk_families") if _strings(entry.get("risk_families")) else []
            linked_risks = {risk for sid in ids for risk in surfaces.get(sid, {}).get("risk_families", []) if isinstance(risk, str)}
            if not set(risks).issubset(linked_risks):
                gate(f"{label} has risk families missing from linked coverage")
    for repo in repositories:
        if not isinstance(repo, dict):
            result.error("inventory repositories must be objects")
            continue
        key = repository_key(repo)
        tree = repo.get("tree_paths")
        discovery = repo.get("discovery", {})
        if not isinstance(tree, list) or not all(_text(p) for p in tree) or len(tree) != len(set(tree)):
            gate(f"inventory {key[0]} requires unique tree_paths")
            continue
        if not isinstance(repo.get("status"), str) or repo.get("status") not in {"PENDING", "INVENTORIED", "DEFERRED"}:
            result.error(f"inventory {key[0]} has an invalid status")
        if repo.get("status") == "PENDING":
            gate(f"inventory {key[0]} remains PENDING")
        if not isinstance(discovery, dict) or not isinstance(discovery.get("status"), str) or discovery.get("status") not in {"COMPLETE", "DEFERRED"}:
            gate(f"inventory {key[0]} requires a terminal discovery disposition")
        elif not _strings(discovery.get("methods")) or not _evidence(discovery.get("evidence")) or not _text(discovery.get("reason")):
            gate(f"inventory {key[0]} discovery requires methods, evidence and reason")
        if not set(tree).issubset(mapped_paths.get(key, set())):
            gate(f"inventory {key[0]} has tracked paths without dispositions")
        if repo.get("status") == "INVENTORIED" and not mapped_paths.get(key):
            gate(f"inventory {key[0]} has no path obligations; an empty tree needs an evidenced exclusion or source gap")
        root = repo.get("root")
        if root and not _text(root):
            result.error(f"inventory {key[0]} root must be a local path string")
            root = None
        source = next((r for r in sources if repository_key(r) == key), {})
        if source.get("acquisition") in {"LOCAL", "MIXED"} and not root:
            gate(f"inventory {key[0]} requires its local root to verify the immutable path inventory")
        if not root and source.get("acquisition") == "GITHUB_MCP" and not _evidence(repo.get("tree_evidence")):
            gate(f"inventory {key[0]} requires immutable remote tree_evidence")
        if root and require_complete and required:
            try:
                if tracked_paths(Path(root), key[2]) != sorted(tree):
                    gate(f"inventory {key[0]} tree_paths differ from the immutable Git tree")
            except (OSError, subprocess.SubprocessError) as exc:
                gate(f"cannot verify inventory Git tree for {key[0]}: {type(exc).__name__}")
        if repo.get("status") == "DEFERRED" or isinstance(discovery, dict) and discovery.get("status") == "DEFERRED":
            if not any(e.get("status") == "DEFERRED" and repository_key(e) == key for e in entries if isinstance(e, dict)):
                gate(f"inventory {key[0]} requires a linked DEFERRED obligation")
    if required:
        for sid in surfaces:
            if sid not in linked_surfaces:
                gate(f"coverage surface {sid} is not linked from the source-derived inventory")
        for surface in surfaces.values():
            ids = surface.get("inventory_ids", [])
            if not _strings(ids) or not set(ids).issubset(seen_ids):
                gate(f"coverage surface {surface.get('id')} requires valid inventory_ids")


def _text(value):
    return isinstance(value, str) and bool(value.strip())


def _strings(value):
    return isinstance(value, list) and bool(value) and all(_text(v) for v in value)


def _evidence(value):
    return isinstance(value, list) and bool(value) and all(
        (_text(v) if isinstance(v, str) else isinstance(v, dict) and _text(v.get("location")) and _text(v.get("claim"))) for v in value
    )
