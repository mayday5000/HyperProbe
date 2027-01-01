# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
"""Small shared helpers."""

from __future__ import annotations

import os
import re
import shutil
import struct
import subprocess
import sys
from typing import List, Optional, Sequence

_SIZE_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([KMGT]?)(i?B)?\s*$", re.I)


def parse_size(text) -> int:
    """'512M', '1G', '1048576' -> bytes (binary units)."""
    if isinstance(text, int):
        return text
    m = _SIZE_RE.match(str(text))
    if not m:
        raise ValueError("bad size: %r" % (text,))
    mult = {"": 1, "K": 1 << 10, "M": 1 << 20, "G": 1 << 30, "T": 1 << 40}[m.group(2).upper()]
    return int(float(m.group(1)) * mult)


def which(*names: str) -> Optional[str]:
    for n in names:
        p = shutil.which(n)
        if p:
            return p
    return None


def run(cmd: Sequence[str], check: bool = True, capture: bool = False, **kw) -> subprocess.CompletedProcess:
    log("$ " + " ".join(_q(c) for c in cmd))
    return subprocess.run(
        list(cmd),
        check=check,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.STDOUT if capture else None,
        **kw,
    )


def _q(s: str) -> str:
    return s if re.match(r"^[\w./:=+,@-]+$", s) else '"%s"' % s


def log(msg: str) -> None:
    print("[hyperprobe] " + msg, file=sys.stderr)


def die(msg: str, code: int = 2):
    log("error: " + msg)
    raise SystemExit(code)


def is_wsl() -> bool:
    try:
        with open("/proc/version") as f:
            return "microsoft" in f.read().lower()
    except OSError:
        return False


def is_windows() -> bool:
    return os.name == "nt"


def u16(b, o=0):
    return struct.unpack_from("<H", b, o)[0]


def u32(b, o=0):
    return struct.unpack_from("<I", b, o)[0]


def u64(b, o=0):
    return struct.unpack_from("<Q", b, o)[0]


def split_add(spec: str):
    """'host/path:dest/in/image' (Windows drive letters tolerated)."""
    m = re.match(r"^([A-Za-z]:[\\/][^:]*|[^:]+):(.+)$", spec)
    if not m:
        raise ValueError("expected SRC:DEST, got %r" % spec)
    return m.group(1), m.group(2)


def norm_dest(p: str) -> str:
    p = p.replace("\\", "/")
    return "/" + "/".join(x for x in p.split("/") if x and x != ".")


def first_existing(paths: List[str]) -> Optional[str]:
    for p in paths:
        if p and os.path.exists(os.path.expanduser(p)):
            return os.path.expanduser(p)
    return None
