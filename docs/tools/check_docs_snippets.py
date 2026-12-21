#!/usr/bin/env python3
"""Documentation snippet checker for VC-K.

Enforces the documentation rules of DEVELOPMENT.md that a script can check:

* Code fences in README.md and docs/docs contain only pymdownx.snippets include lines. Shell commands and XML excerpts
  are the only exceptions, because nothing in this build could run them.
* Every include names a region (or a generated file), in the one file of the base paths of docs/zensical.toml that
  holds it. Whether the region exists at all is left to the strict build (`zensical build --strict`), which fails on it.
* Region ids are unique, every region is closed and used.
* The number of annotation markers in a snippet matches the numbered list below it.
* `legacy-` regions live in docs/examples/migration-legacy, and nowhere else.
* Links have a meaningful text instead of "here".

Usage: python3 -I docs/tools/check_docs_snippets.py [--root DIR]
Standard library only (Python 3.11 or later, for tomllib).
"""

from __future__ import annotations

import argparse
import re
import sys
import tomllib
from pathlib import Path

VERBATIM_LANGUAGES = {"bash", "shell", "xml"}
SOURCE_SUFFIXES = {".kt", ".java", ".swift"}
GENERATED_SUFFIXES = {".json", ".yaml", ".txt"}
GENERATED_PAGES = ("docs/docs/CHANGELOG.md", "docs/docs/dokka/")
LEGACY_BUILD = "docs/examples/migration-legacy/"
MIGRATION_GUIDE = "docs/docs/migration.md"

MARKER_RE = re.compile(r"--8<--\s*\[(start|end):([A-Za-z0-9_.-]+)\]")
INCLUDE_RE = re.compile(r'^\s*--8<--\s+"([^"]+)"\s*$')
FENCE_RE = re.compile(r"^(\s*)(`{3,}|~{3,})\s*([\w+-]*)")
ANNOTATION_RE = re.compile(r"(?:/\*|//|#)\s*\((\d+)\)")
LIST_ITEM_RE = re.compile(r"^(\s*)\d+\.\s")
VAGUE_LINK_RE = re.compile(r"\[\s*here\b[^\]]*\]\(", re.IGNORECASE)


class Checker:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.errors: list[str] = []
        self.regions: dict[str, tuple[str, str]] = {}  # id -> (file relative to root, text)
        self.used: set[str] = set()

    def error(self, where: str, message: str) -> None:
        self.errors.append(f"{where}: {message}")

    def relative(self, file: Path) -> str:
        return file.resolve().relative_to(self.root).as_posix()

    def base_paths(self) -> list[Path]:
        """The base paths of pymdownx.snippets, which are relative to docs/, where zensical runs."""
        config = tomllib.loads((self.root / "docs/zensical.toml").read_text(encoding="utf-8"))
        snippets = config.get("project", {}).get("markdown_extensions", {}).get("pymdownx", {}).get("snippets", {})
        paths = snippets.get("base_path")
        if not paths:
            self.error("docs/zensical.toml", "no pymdownx.snippets base_path found")
            return []
        return [(self.root / "docs" / p).resolve() for p in ([paths] if isinstance(paths, str) else paths)]

    def collect_regions(self, base_paths: list[Path]) -> None:
        files = {f for base in base_paths if base.is_dir() for f in base.rglob("*") if f.suffix in SOURCE_SUFFIXES}
        for file in sorted(files):
            rel = self.relative(file)
            open_regions: dict[str, list[str]] = {}
            for number, line in enumerate(file.read_text(encoding="utf-8").splitlines(), 1):
                marker = MARKER_RE.search(line)
                if not marker:
                    for lines in open_regions.values():
                        lines.append(line)
                    continue
                kind, region = marker.groups()
                if kind == "start":
                    if region in self.regions or region in open_regions:
                        self.error(f"{rel}:{number}", f"duplicate region id '{region}'")
                    if region.startswith("legacy-") != rel.startswith(LEGACY_BUILD):
                        self.error(f"{rel}:{number}", f"'{region}': `legacy-` regions belong into {LEGACY_BUILD}, others do not")
                    open_regions[region] = []
                elif region in open_regions:
                    self.regions.setdefault(region, (rel, "\n".join(open_regions.pop(region))))
                else:
                    self.error(f"{rel}:{number}", f"end marker without start for '{region}'")
            for region in open_regions:
                self.error(rel, f"region '{region}' is never closed")

    def pages(self) -> list[Path]:
        pages = [self.root / "README.md", *sorted((self.root / "docs/docs").rglob("*.md"))]
        return [p for p in pages if not self.relative(p).startswith(GENERATED_PAGES)]

    def resolve(self, where: str, page: str, target: str, base_paths: list[Path]) -> str:
        """Returns the text an include line is replaced with, as far as it is known before the build."""
        path, _, region = target.partition(":")
        if not region:
            if Path(path).suffix not in GENERATED_SUFFIXES:
                self.error(where, f"include '{target}' names no region")
            return ""
        if region not in self.regions:
            return ""  # zensical build --strict fails on it
        self.used.add(region)
        file, text = self.regions[region]
        candidates = [self.relative(base / path) for base in base_paths if (base / path).is_file()]
        if candidates != [file]:
            self.error(where, f"'{path}' resolves to {candidates or 'nothing'}, but region '{region}' lives in {file}")
        if region.startswith("legacy-") and page != MIGRATION_GUIDE:
            self.error(where, f"'{region}' shows a removed API, which belongs into {MIGRATION_GUIDE}")
        return text

    def check_annotations(self, where: str, text: str, after: list[str]) -> None:
        markers = [int(n) for n in ANNOTATION_RE.findall(text)]
        if markers != list(range(1, len(markers) + 1)):
            self.error(where, f"annotation markers are not numbered consecutively: {markers}")
        items, indent = 0, None
        for line in after:
            if not line.strip():
                continue
            item = LIST_ITEM_RE.match(line)
            if item and (indent is None or len(item.group(1)) == indent):
                indent = len(item.group(1))
                items += 1
            elif indent is None or len(line) - len(line.lstrip()) <= indent:
                break
        if markers and items != len(markers):
            self.error(where, f"{len(markers)} annotation marker(s), but {items} numbered item(s) below the snippet")

    def check_page(self, page: Path, base_paths: list[Path]) -> None:
        rel = self.relative(page)
        lines = page.read_text(encoding="utf-8").splitlines()
        i = 0
        while i < len(lines):
            if VAGUE_LINK_RE.search(lines[i]):
                self.error(f"{rel}:{i + 1}", "link text 'here' says nothing about the target")
            fence = FENCE_RE.match(lines[i])
            if not fence:
                i += 1
                continue
            ticks, language, start = fence.group(2), fence.group(3).lower(), i
            closing = re.compile(rf"^\s*{re.escape(ticks[0])}{{{len(ticks)},}}\s*$")
            i += 1
            included, verbatim = [], 0
            while i < len(lines) and not closing.match(lines[i]):
                include = INCLUDE_RE.match(lines[i])
                if include:
                    included.append(self.resolve(f"{rel}:{i + 1}", rel, include.group(1), base_paths))
                elif lines[i].strip():
                    verbatim += 1
                i += 1
            if verbatim and language not in VERBATIM_LANGUAGES:
                self.error(f"{rel}:{start + 1}", f"{verbatim} line(s) of verbatim {language or 'plain'} code; include a tested region")
            self.check_annotations(f"{rel}:{start + 1}", "\n".join(included), lines[i + 1:])
            i += 1

    def run(self) -> int:
        base_paths = self.base_paths()
        self.collect_regions(base_paths)
        pages = self.pages()
        for page in pages:
            self.check_page(page, base_paths)
        for region in sorted(self.regions.keys() - self.used):
            self.error(self.regions[region][0], f"region '{region}' is not used by any page")
        for error in self.errors:
            print(error, file=sys.stderr)
        print(f"{len(pages)} pages, {len(self.regions)} regions, {len(self.errors)} problem(s)")
        return 1 if self.errors else 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    sys.exit(Checker(parser.parse_args().root.resolve()).run())
