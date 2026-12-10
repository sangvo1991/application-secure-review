#!/usr/bin/env python3
"""Check local links, anchors, and duplicate IDs in generated HTML reports."""

from __future__ import annotations

import argparse
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit


class LinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.hrefs: list[str] = []
        self.ids: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(attrs)
        if attributes.get("id"):
            self.ids.append(str(attributes["id"]))
        if tag == "a" and attributes.get("href"):
            self.hrefs.append(str(attributes["href"]))


def parse_html(path: Path) -> LinkParser:
    parser = LinkParser()
    parser.feed(path.read_text(encoding="utf-8"))
    return parser


def check_site(site_dir: Path) -> list[str]:
    site_dir = site_dir.resolve()
    html_files = sorted(site_dir.glob("*.html"))
    if not html_files:
        return [f"no HTML files found in {site_dir}"]
    parsed = {path: parse_html(path) for path in html_files}
    errors: list[str] = []
    for path, document in parsed.items():
        duplicates = sorted({item for item in document.ids if document.ids.count(item) > 1})
        for duplicate in duplicates:
            errors.append(f"{path.name}: duplicate id #{duplicate}")
        for href in document.hrefs:
            split = urlsplit(href)
            if split.scheme or split.netloc:
                continue
            raw_path = unquote(split.path)
            target = path if not raw_path else (path.parent / raw_path).resolve()
            try:
                target.relative_to(site_dir)
            except ValueError:
                errors.append(f"{path.name}: local link escapes report site: {href}")
                continue
            if not target.is_file():
                errors.append(f"{path.name}: missing local link target: {href}")
                continue
            if split.fragment:
                target_document = parsed.get(target)
                if target_document is None:
                    try:
                        target_document = parse_html(target)
                    except (OSError, UnicodeDecodeError):
                        errors.append(f"{path.name}: anchor target is not readable HTML: {href}")
                        continue
                if unquote(split.fragment) not in target_document.ids:
                    errors.append(f"{path.name}: missing anchor target: {href}")
    return errors


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("site_dir", nargs="?", type=Path, default=Path("Knowledge/site"))
    return parser


def main() -> int:
    args = build_parser().parse_args()
    errors = check_site(args.site_dir)
    for error in errors:
        print(f"ERROR: {error}")
    if errors:
        print(f"Link validation failed: {len(errors)} error(s)")
        return 1
    print(f"Validated local links in {args.site_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
