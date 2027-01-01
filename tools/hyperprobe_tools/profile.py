# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
"""Introspection profiles (versioned JSON) consumed by HyperProbe.efi.

  { "format": "hyperprobe-profile", "version": 1, "os": "linux"|"windows",
    "release": "...", "source": {...},
    "symbols": {"name": "0xffffffff..."},          # link-time (unslid) addresses
    "offsets": {"struct.member": int},
    "enums":   {"ENUM_MEMBER": int} }

Sources: Linux BTF (+ System.map or /proc/kallsyms), Volatility 3 ISF JSON
(dwarf2json for Linux, pdbconv for Windows PDBs), or a Windows PE's PDB
identity (symbol server key) when only the binary is at hand.
"""

from __future__ import annotations

import json
import lzma
import os
import re
from typing import Dict, Optional

from .btf import Btf

FORMAT, VERSION = "hyperprobe-profile", 1
X86_64_DEFAULT_TEXT = 0xFFFFFFFF81000000

LINUX_SYMBOLS = [
    "_text",
    "_stext",
    "_etext",
    "entry_SYSCALL_64",
    "init_task",
    "sys_call_table",
    "modules",
    "selinux_state",
    "selinux_enforcing",
    "kernel_locked_down",
    "security_hook_heads",
    "linux_banner",
    "kprobe_table",
    "idt_table",
    "init_top_pgt",
    "__start___ex_table",
    "lsm_names",
    "ima_policy_flag",
]

LINUX_OFFSETS = {
    "task_struct.tasks": ("task_struct", "tasks"),
    "task_struct.pid": ("task_struct", "pid"),
    "task_struct.tgid": ("task_struct", "tgid"),
    "task_struct.comm": ("task_struct", "comm"),
    "task_struct.cred": ("task_struct", "cred"),
    "task_struct.real_cred": ("task_struct", "real_cred"),
    "task_struct.mm": ("task_struct", "mm"),
    "task_struct.seccomp": ("task_struct", "seccomp"),
    "cred.uid": ("cred", "uid"),
    "cred.euid": ("cred", "euid"),
    "cred.cap_effective": ("cred", "cap_effective"),
    "cred.cap_permitted": ("cred", "cap_permitted"),
    "cred.security": ("cred", "security"),
    "module.list": ("module", "list"),
    "module.name": ("module", "name"),
    "mm_struct.pgd": ("mm_struct", "pgd"),
}
LINUX_ENUMS = [("lockdown_reason", "LOCKDOWN_INTEGRITY_MAX"), ("lockdown_reason", "LOCKDOWN_CONFIDENTIALITY_MAX")]


def _read_symbols(sysmap: Optional[str], kallsyms: Optional[str]) -> Dict[str, int]:
    syms: Dict[str, int] = {}
    path = sysmap or kallsyms
    if not path:
        return syms
    with open(path, errors="replace") as f:
        for line in f:
            parts = line.split()
            if len(parts) >= 3 and parts[2] in LINUX_SYMBOLS and parts[2] not in syms:
                syms[parts[2]] = int(parts[0], 16)
    if kallsyms and not sysmap:
        if all(v == 0 for v in syms.values()):
            raise ValueError("kallsyms addresses are zero - read it as root (kptr_restrict)")
        slide = syms.get("_text", X86_64_DEFAULT_TEXT) - X86_64_DEFAULT_TEXT
        syms = {k: v - slide for k, v in syms.items()}  # store unslid addresses
    return syms


def linux_release_from(path: str) -> str:
    with open(path, "rb") as f:
        data = f.read()
    m = re.search(rb"Linux version ([\x21-\x7e]+) ", data)
    return m.group(1).decode() if m else ""


def linux_profile(
    btf_path: str, sysmap: Optional[str] = None, kallsyms: Optional[str] = None, release: Optional[str] = None
) -> Dict:
    b = Btf.from_file(btf_path)
    offs: Dict[str, int] = {}
    for key, (st, mem) in LINUX_OFFSETS.items():
        v = b.member_offset(st, mem)
        if v is not None:
            offs[key] = v
    # module text base/size moved in 6.4: core_layout.{base,size} -> mem[MOD_TEXT].{base,size}
    base = b.member_offset("module", "core_layout.base")
    if base is not None:
        offs["module.core_base"], offs["module.core_size"] = base, b.member_offset("module", "core_layout.size")
    else:
        mem = b.member_offset("module", "mem")
        mb, ms = b.member_offset("module_memory", "base"), b.member_offset("module_memory", "size")
        if None not in (mem, mb, ms):
            text = b.enum_value("mod_mem_type", "MOD_TEXT") or 0
            stride = b.sizeof(b.struct_id("module_memory"))
            offs["module.core_base"] = mem + text * stride + mb
            offs["module.core_size"] = mem + text * stride + ms
    enums = {m: v for e, m in LINUX_ENUMS for v in [b.enum_value(e, m)] if v is not None}
    syms = _read_symbols(sysmap, kallsyms)
    rel = release or ""
    if not rel and btf_path.startswith("/sys/kernel/btf"):
        rel = os.uname().release  # profiling the running kernel
    elif not rel:
        rel = linux_release_from(btf_path)
    return {
        "format": FORMAT,
        "version": VERSION,
        "os": "linux",
        "release": rel,
        "source": {"btf": os.path.basename(btf_path), "symbols": os.path.basename(sysmap or kallsyms or "")},
        "symbols": {k: "0x%x" % v for k, v in sorted(syms.items())},
        "offsets": dict(sorted(offs.items())),
        "enums": enums,
        "features": {
            "randstruct_safe": True,
            "note": "offsets come from BTF, so CONFIG_RANDSTRUCT layouts are handled",
        },
    }


def from_isf(isf_path: str, os_hint: Optional[str] = None) -> Dict:
    """Convert a Volatility 3 ISF (json or json.xz) to a HyperProbe profile."""
    opener = lzma.open if isf_path.endswith(".xz") else open
    with opener(isf_path, "rt") as f:
        isf = json.load(f)
    types, symbols = isf.get("user_types", {}), isf.get("symbols", {})
    meta = isf.get("metadata", {})
    is_win = os_hint == "windows" or "windows" in meta or "_EPROCESS" in types
    want = (
        {
            "_EPROCESS": [
                "ActiveProcessLinks",
                "UniqueProcessId",
                "Token",
                "ImageFileName",
                "Protection",
                "SignatureLevel",
                "Pcb",
            ],
            "_KPROCESS": ["DirectoryTableBase"],
            "_KLDR_DATA_TABLE_ENTRY": ["InLoadOrderLinks", "DllBase", "SizeOfImage", "BaseDllName"],
            "_TOKEN": ["Privileges", "UserAndGroups", "IntegrityLevelIndex"],
            "_KUSER_SHARED_DATA": ["NtBuildNumber", "NtMajorVersion", "NtMinorVersion"],
        }
        if is_win
        else {k.split(".")[0]: [] for k in LINUX_OFFSETS}
    )
    offs = {}
    for st, fields in want.items():
        t = types.get(st)
        if not t:
            continue
        for fname, fd in t.get("fields", {}).items():
            if not fields or fname in fields:
                key = "%s.%s" % (st.lstrip("_").lower() if is_win else st, fname)
                if is_win or key in LINUX_OFFSETS:
                    offs[key] = fd.get("offset")
    wsyms = (
        [
            "PsLoadedModuleList",
            "PsActiveProcessHead",
            "KiSystemCall64",
            "KiSystemCall64Shadow",
            "KeServiceDescriptorTable",
            "PspCreateProcessNotifyRoutine",
            "SeCiCallbacks",
            "g_CiOptions",
            "HvlpReferenceTscPage",
        ]
        if is_win
        else LINUX_SYMBOLS
    )
    syms = {n: "0x%x" % symbols[n]["address"] for n in wsyms if n in symbols and "address" in symbols[n]}
    return {
        "format": FORMAT,
        "version": VERSION,
        "os": "windows" if is_win else "linux",
        "release": json.dumps(meta.get("windows", meta.get("linux", {})).get("pdb", {}))[:96] if is_win else "",
        "source": {"isf": os.path.basename(isf_path)},
        "symbols": syms,
        "offsets": dict(sorted(offs.items())),
    }


def validate(p: Dict) -> list:
    errs = []
    if p.get("format") != FORMAT:
        errs.append("format must be %r" % FORMAT)
    if p.get("version") != VERSION:
        errs.append("unsupported version %r" % p.get("version"))
    if p.get("os") not in ("linux", "windows"):
        errs.append("os must be linux|windows")
    for k, v in (p.get("symbols") or {}).items():
        if not re.match(r"^0x[0-9a-fA-F]+$", str(v)):
            errs.append("symbol %s: %r not a hex string" % (k, v))
    if p.get("os") == "linux":
        for need in ("task_struct.tasks", "task_struct.pid", "task_struct.comm", "task_struct.cred"):
            if need not in (p.get("offsets") or {}):
                errs.append("missing offset %s" % need)
    return errs
