#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
"""Offline Markdown link checker (CI "docs" job, `make docs-check`).

Checks every relative link and image in the repository's ``*.md`` files: the target file or
directory must exist, and a ``#fragment`` must match a heading in the target using GitHub's
anchor rules. External ``http(s)``/``mailto`` links are left to lychee in CI.

Usage: python3 tools/check_links.py [ROOT]
Exit status: 0 if all links resolve, 1 otherwise.
"""

from __future__ import annotations

import os
import re
import sys
from typing import Dict, List, Set

SKIP_DIRS = {".git", "_out", "_run", "_edk2ws", "third_party", "node_modules", ".venv", "venv", ".pytest_cache"}
LINK_RX = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
HEADING_RX = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")
CODE_FENCE_RX = re.compile(r"^\s*(```|~~~)")


def github_slug(text: str) -> str:
    """Return the anchor GitHub generates for a heading text."""
    text = re.sub(r"<[^>]+>", "", text)  # inline HTML (e.g. project-name markers)
    text = re.sub(r"[`*_~]|\[([^\]]*)\]\([^)]*\)", lambda m: m.group(1) or "", text)
    out = []
    for ch in text.strip().lower():
        if ch.isalnum() or ch in "-_":
            out.append(ch)
        elif ch == " ":
            out.append("-")
    return "".join(out)


def anchors(path: str, cache: Dict[str, Set[str]]) -> Set[str]:
    """Collect the heading anchors of a Markdown file (duplicates get -1, -2 ...)."""
    if path in cache:
        return cache[path]
    seen: Dict[str, int] = {}
    result: Set[str] = set()
    in_code = False
    with open(path, encoding="utf-8") as f:
        for line in f:
            if CODE_FENCE_RX.match(line):
                in_code = not in_code
                continue
            m = None if in_code else HEADING_RX.match(line)
            if m:
                slug = github_slug(m.group(2))
                n = seen.get(slug, 0)
                result.add(slug if n == 0 else "%s-%d" % (slug, n))
                seen[slug] = n + 1
    cache[path] = result
    return result


def md_files(root: str) -> List[str]:
    """All Markdown files below root, skipping build and vendored directories."""
    found = []
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        found += [os.path.join(base, f) for f in files if f.endswith(".md")]
    return sorted(found)


def check(root: str) -> List[str]:
    """Return a list of human-readable problems (empty when everything resolves)."""
    problems: List[str] = []
    cache: Dict[str, Set[str]] = {}
    for md in md_files(root):
        in_code = False
        with open(md, encoding="utf-8") as f:
            lines = f.readlines()
        for no, line in enumerate(lines, 1):
            if CODE_FENCE_RX.match(line):
                in_code = not in_code
                continue
            if in_code:
                continue
            for target in LINK_RX.findall(re.sub(r"`[^`]*`", "", line)):
                if re.match(r"^[a-z][a-z0-9+.-]*:", target, re.I):
                    continue  # http:, https:, mailto: ...
                path, _, frag = target.partition("#")
                dest = os.path.normpath(os.path.join(os.path.dirname(md), path)) if path else md
                rel = os.path.relpath(md, root)
                if not os.path.exists(dest):
                    problems.append("%s:%d: missing target %s" % (rel, no, target))
                elif frag and dest.endswith(".md") and frag.lower() not in anchors(dest, cache):
                    problems.append("%s:%d: missing anchor #%s in %s" % (rel, no, frag, os.path.relpath(dest, root)))
    return problems


def main(argv=None) -> int:
    """CLI entry point."""
    argv = sys.argv[1:] if argv is None else argv
    root = os.path.abspath(argv[0] if argv else os.path.join(os.path.dirname(__file__), ".."))
    problems = check(root)
    for p in problems:
        print(p)
    print("check_links: %d file(s), %d problem(s)" % (len(md_files(root)), len(problems)))
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
