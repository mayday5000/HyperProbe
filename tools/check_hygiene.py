#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
"""Repository hygiene gate run by `make check-hygiene`.

Enforces seven invariants in one fast pass (stdlib-only):
  1. Zero empty, malformed, or stray Doxygen tags under HyperProbePkg/.
  2. All TOML configs validate with 0 errors via hyperprobe_tools.config.
  3. 100% EDK2 .inf [Sources] sync (HyperProbe.inf & HyperProbeCxxLib.inf).
  4. 100% SPDX-License-Identifier headers across project source files.
  5. Zero numeric #define constants in .c/.cpp implementation files.
  6. Offline Markdown relative link & anchor verification (tools/check_links.py).
  7. Every non-ASCII glyph used in UI C/C++ string literals exists in FontTerminus8x16.c.
"""

from __future__ import annotations

import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def check_doxygen() -> list[str]:
    errs: list[str] = []
    empty_rx = re.compile(r"^\s*\*\s*(@return\s*$|@param\s+[A-Za-z_][A-Za-z0-9_]*\s*$)")
    param_rx = re.compile(r"@param(?:\[(?:in|out|in,out)\])?\s+(\S+)")
    ident_rx = re.compile(r"^(?:[A-Za-z_][A-Za-z0-9_]*|\.\.\.)$")
    bad_brief_rx = re.compile(r"@brief\s+(?:Sizeof|Dp Node Len|HP\s+(?:WARN|INFO|ERR|DBG))\b")
    for p in sorted((ROOT / "HyperProbePkg").rglob("*")):
        if not p.is_file() or p.suffix not in (".c", ".cpp", ".h", ".hpp"):
            continue
        rel = p.relative_to(ROOT).as_posix()
        for lineno, line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if empty_rx.search(line) or bad_brief_rx.search(line):
                errs.append(f"doxygen: {rel}:{lineno}: {line.strip()}")
                continue
            m = param_rx.search(line)
            if m and not ident_rx.match(m.group(1)):
                errs.append(f"doxygen: {rel}:{lineno}: invalid @param token {m.group(1)!r}: {line.strip()}")
    return errs


def check_configs() -> list[str]:
    sys.path.insert(0, str(ROOT / "tools"))
    from hyperprobe_tools import config as hp_cfg  # noqa: E402

    errs: list[str] = []
    patterns = [
        ROOT / "config" / "hyperprobe.toml",
        *sorted((ROOT / "config" / "examples").glob("*.toml")),
        *sorted((ROOT / "config" / "labs").glob("*.toml")),
    ]
    for p in patterns:
        if not p.is_file():
            continue
        rel = p.relative_to(ROOT).as_posix()
        try:
            data = hp_cfg.load(str(p))
            cfg_errs, _ = hp_cfg.validate(data)
            for e in cfg_errs:
                errs.append(f"config: {rel}: {e}")
        except Exception as exc:  # noqa: BLE001
            errs.append(f"config: {rel}: parse failed: {exc}")
    return errs


def check_inf_sync() -> list[str]:
    errs: list[str] = []
    pairs = [
        (ROOT / "HyperProbePkg/Application/HyperProbe", ROOT / "HyperProbePkg/Application/HyperProbe/HyperProbe.inf"),
        (ROOT / "HyperProbePkg/Library/HyperProbeCxxLib", ROOT / "HyperProbePkg/Library/HyperProbeCxxLib/HyperProbeCxxLib.inf"),
    ]
    for base_dir, inf_path in pairs:
        inf_text = inf_path.read_text(encoding="utf-8")
        m = re.search(r"\[Sources\](.*?)(?:\n\[|\Z)", inf_text, re.S)
        listed = set()
        if m:
            for line in m.group(1).splitlines():
                s = line.split("#")[0].strip()
                if s:
                    listed.add(s)
        actual = {
            p.relative_to(base_dir).as_posix()
            for p in base_dir.rglob("*")
            if p.is_file() and p.suffix in (".c", ".cpp", ".nasm", ".h", ".hpp")
        }
        rel_inf = inf_path.relative_to(ROOT).as_posix()
        for item in sorted(actual - listed):
            errs.append(f"inf: {rel_inf} missing {item}")
        for item in sorted(listed - actual):
            errs.append(f"inf: {rel_inf} lists nonexistent {item}")
    return errs


def check_spdx() -> list[str]:
    errs: list[str] = []
    exts = {".c", ".cpp", ".h", ".hpp", ".nasm", ".py", ".sh", ".ps1"}
    scan_roots = [ROOT / "HyperProbePkg", ROOT / "tools", ROOT / "tests", ROOT / "scripts", ROOT / "setup"]
    for sr in scan_roots:
        if not sr.exists():
            continue
        for p in sorted(sr.rglob("*")):
            if not p.is_file() or p.suffix not in exts:
                continue
            rel = p.relative_to(ROOT).as_posix()
            if "third_party/" in rel or rel.endswith("FontTerminus8x16.c"):
                continue
            head = "\n".join(p.read_text(encoding="utf-8", errors="replace").splitlines()[:40])
            if "SPDX-License-Identifier:" not in head:
                errs.append(f"spdx: missing SPDX-License-Identifier in {rel}")
    return errs


def check_numeric_defines() -> list[str]:
    errs: list[str] = []
    rx = re.compile(
        r"^\s*#define\s+[A-Za-z_][A-Za-z0-9_]*\s+(?:0x[0-9A-Fa-f]+[uUlL]*|[0-9]+[uUlL]*|\([0-9xA-Fa-f|&<>~+\- uUlL]+\))\s*(?:/\*.*|//.*)?$"
    )
    for base in (ROOT / "HyperProbePkg/Application", ROOT / "HyperProbePkg/Library"):
        for p in sorted(base.rglob("*")):
            if not p.is_file() or p.suffix not in (".c", ".cpp"):
                continue
            rel = p.relative_to(ROOT).as_posix()
            for lineno, line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                if rx.match(line):
                    errs.append(f"macro: {rel}:{lineno}: use enum/constexpr instead of numeric #define: {line.strip()}")
    return errs


def check_docs_links() -> list[str]:
    proc = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "check_links.py")],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        msg = (proc.stdout + proc.stderr).strip()
        return [f"links: {msg}"]
    return []


def check_ui_font_glyphs() -> list[str]:
    """Ensure every non-ASCII codepoint inside UI string literals exists in FontTerminus8x16.c."""
    font_path = ROOT / "HyperProbePkg/Application/HyperProbe/Ui/FontTerminus8x16.c"
    if not font_path.is_file():
        return ["font: FontTerminus8x16.c missing"]
    supported = {int(m, 16) for m in re.findall(r"\{\s*0x([0-9A-Fa-f]{4})\s*,", font_path.read_text(encoding="utf-8"))}
    str_rx = re.compile(r'"(?:\\.|[^"\\])*"')
    errs: list[str] = []
    ui_dirs = [
        ROOT / "HyperProbePkg/Application/HyperProbe/Ui",
        ROOT / "HyperProbePkg/Library/HyperProbeCxxLib/Ui",
    ]
    for d in ui_dirs:
        if not d.exists():
            continue
        for p in sorted(d.rglob("*")):
            if not p.is_file() or p.suffix not in (".c", ".cpp", ".h", ".hpp") or p.name == "FontTerminus8x16.c":
                continue
            rel = p.relative_to(ROOT).as_posix()
            for lineno, line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                for lit in str_rx.findall(line):
                    for ch in lit:
                        cp = ord(ch)
                        if cp >= 0x80 and cp not in supported:
                            errs.append(
                                f"font: {rel}:{lineno}: U+{cp:04X} ({ch!r}) not in FontTerminus8x16.c: {lit}"
                            )
    return errs


def main() -> int:
    all_errs = (
        check_doxygen()
        + check_configs()
        + check_inf_sync()
        + check_spdx()
        + check_numeric_defines()
        + check_docs_links()
        + check_ui_font_glyphs()
    )
    if all_errs:
        for e in all_errs:
            print(f"ERROR: {e}", file=sys.stderr)
        print(f"hygiene FAILED ({len(all_errs)} issue(s))", file=sys.stderr)
        return 1
    print("hygiene OK (doxygen, configs, EDK2 .inf sync, SPDX, zero numeric #define, docs links, UI font glyphs)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
