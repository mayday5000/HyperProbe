# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
"""hyperprobe.toml loader shared with the firmware app's TOML subset.

Uses tomllib (3.11+) or tomli when present; otherwise a small fallback parser
that understands exactly the subset HyperProbe.efi accepts (sections incl.
dotted [target.x], basic/literal strings, ints incl. 0x.., bools, arrays).
"""

from __future__ import annotations

import os
import re
from typing import Any, Dict, List, Tuple

KINDS = {"iso", "efi", "kernel", "wic", "img", "fit", "uboot", "dtb", "qemu", "remote", "sim", "petalinux"}
VALID_ARCHES = {"x86_64", "x64", "i386", "aarch64", "arm64", "armv7", "riscv64", "riscv32"}
#: [target.*] kind = "petalinux": mode -> required transport
PETALINUX_MODES = {"qemu": "gdb", "board": "uart+jtag"}
NATIVE_KINDS = {"iso", "efi", "kernel"}
EXT_KIND = {
    ".iso": "iso",
    ".efi": "efi",
    ".wic": "wic",
    ".img": "wic",
    ".itb": "fit",
    ".fit": "fit",
    ".dtb": "dtb",
    ".bin": "uboot",
}


def _fallback_loads(text: str) -> Dict[str, Any]:
    root: Dict[str, Any] = {}
    cur = root
    for ln, line in enumerate(text.splitlines(), 1):
        s = _strip_comment(line).strip()
        if not s:
            continue
        m = re.match(r"^\[([A-Za-z0-9_.\-]+)\]$", s)
        if m:
            cur = root
            for part in m.group(1).split("."):
                cur = cur.setdefault(part, {})
            continue
        m = re.match(r"^([A-Za-z0-9_\-]+)\s*=\s*(.+)$", s)
        if not m:
            raise ValueError("line %d: cannot parse %r" % (ln, line))
        cur[m.group(1)] = _value(m.group(2).strip(), ln)
    return root


def _strip_comment(line: str) -> str:
    out, q = [], None
    for c in line:
        if q:
            out.append(c)
            if c == q:
                q = None
        elif c in "\"'":
            q = c
            out.append(c)
        elif c == "#":
            break
        else:
            out.append(c)
    return "".join(out)


def _value(v: str, ln: int):
    if v.startswith('"') and v.endswith('"'):
        return bytes(v[1:-1], "utf-8").decode("unicode_escape")
    if v.startswith("'") and v.endswith("'"):
        return v[1:-1]
    if v.startswith("[") and v.endswith("]"):
        inner = v[1:-1].strip()
        return [_value(x.strip(), ln) for x in re.findall(r'"[^"]*"|\'[^\']*\'|[^,\s]+', inner)] if inner else []
    if v in ("true", "false"):
        return v == "true"
    try:
        return int(v.replace("_", ""), 0)
    except ValueError:
        raise ValueError("line %d: bad value %r" % (ln, v)) from None


def loads(text: str) -> Dict[str, Any]:
    try:
        import tomllib  # type: ignore

        return tomllib.loads(text)
    except ImportError:
        pass
    try:
        import tomli  # type: ignore

        return tomli.loads(text)
    except ImportError:
        return _fallback_loads(text)


def load(path: str) -> Dict[str, Any]:
    with open(path, encoding="utf-8-sig") as f:
        return loads(f.read())


def targets(cfg: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    out = {}
    for name, t in (cfg.get("target") or {}).items():
        t = dict(t)
        if "kind" not in t:
            p = t.get("path") or t.get("iso") or t.get("image") or ""
            t["kind"] = "kernel" if t.get("kernel") else EXT_KIND.get(os.path.splitext(p)[1].lower(), "efi")
        if t["kind"] == "petalinux":
            t.setdefault("arch", "aarch64")
            t.setdefault("transport", PETALINUX_MODES.get(t.get("mode", "qemu"), "gdb"))
        t.setdefault("arch", "x86_64")
        t.setdefault("transport", "native")
        t["native"] = t["arch"] == "x86_64" and t["kind"] in NATIVE_KINDS and t["transport"] == "native"
        out[name] = t
    return out


def _validate_petalinux(name: str, t: Dict[str, Any]) -> List[str]:
    """Check a ``kind = "petalinux"`` target (docs/EMBEDDED.md "PetaLinux").

    Keys: ``project`` (PetaLinux project dir) or ``images`` (its images/linux dir), ``mode`` =
    qemu (petalinux-boot --qemu, optional ``qemu_binary`` = qemu-xilinx) | board (JTAG via
    xsdb/hw_server + UART), ``boot`` = kernel | u-boot.
    """
    errs = []
    if not (t.get("project") or t.get("images")):
        errs.append("[target.%s] kind=petalinux needs project= or images=" % name)
    mode = t.get("mode", "qemu")
    if mode not in PETALINUX_MODES:
        errs.append("[target.%s] mode must be qemu|board" % name)
    if t.get("boot", "kernel") not in ("kernel", "u-boot"):
        errs.append("[target.%s] boot must be kernel|u-boot" % name)
    if mode == "board" and not t.get("uart"):
        errs.append("[target.%s] mode=board needs uart= (serial console of the board)" % name)
    return errs


def validate(cfg: Dict[str, Any]) -> Tuple[List[str], List[str]]:
    errors, warnings = [], []
    boot = cfg.get("boot") or {}
    boot_arch = boot.get("target_arch") or boot.get("arch")
    if boot_arch is not None and (not isinstance(boot_arch, str) or boot_arch.lower() not in VALID_ARCHES):
        errors.append("[boot].target_arch = %r: expected one of %s" % (boot_arch, "|".join(sorted(VALID_ARCHES))))
    boot_file = boot.get("target_file") or boot.get("file")
    if boot_file is not None:
        if not isinstance(boot_file, str):
            errors.append("[boot].target_file must be a string path (e.g. 'fs0:\\EFI\\BOOT\\BOOTX64.EFI')")
        elif boot_file and "\\" in boot_file and not re.match(r"^(fs\d+:)?\\", boot_file):
            warnings.append("[boot].target_file = %r: firmware paths should start with \\ or fsN:\\" % boot_file)
    bios_image = boot.get("bios_image") or boot.get("bios")
    if bios_image is not None and not isinstance(bios_image, str):
        errors.append("[boot].bios_image must be a string path (host .fd path or 'fsN:\\path\\bios.fd')")
    host = cfg.get("host") or {}
    for hk in ("ovmf_code", "ovmf_vars"):
        hv = host.get(hk)
        if hv is not None and not isinstance(hv, str):
            errors.append("[host].%s must be a string file path" % hk)
    ts = targets(cfg)
    default = boot.get("default", "")
    if default and default not in ts and not (default == "attached" and boot_file):
        errors.append("[boot].default = %r has no [target.%s] section" % (default, default))
    elif default and default in ts and not ts[default]["native"]:
        warnings.append("default target %r is not natively bootable by HyperProbe.efi; the TUI will be shown" % default)
    for n, t in ts.items():
        if t["kind"] not in KINDS:
            errors.append("[target.%s] unknown kind %r" % (n, t["kind"]))
        if not isinstance(t["arch"], str) or t["arch"].lower() not in VALID_ARCHES:
            errors.append("[target.%s] unknown arch %r (expected %s)" % (n, t["arch"], "|".join(sorted(VALID_ARCHES))))
        if t["kind"] == "petalinux":
            errors += _validate_petalinux(n, t)
        if t["kind"] == "kernel" and not t.get("kernel"):
            errors.append("[target.%s] kind=kernel needs kernel=" % n)
        if t["kind"] in ("iso", "efi") and not (t.get("path") or t.get("iso")):
            errors.append("[target.%s] needs path=" % n)
        for k in ("path", "kernel", "initrd", "dtb", "loader"):
            v = t.get(k, "")
            if isinstance(v, str) and "\\" in v and not re.match(r"^(fs\d+:)?\\", v):
                warnings.append("[target.%s] %s=%r: firmware paths should start with \\ or fsN:\\" % (n, k, v))
    vmm = cfg.get("vmm") or {}
    if vmm.get("vmware_cpuid") and not vmm.get("hide_hypervisor", False):
        warnings.append(
            "vmware_cpuid=true replaces the hypervisor vendor leaf; Hyper-V enlightenments "
            "(Windows VBS/HVCI) cannot be offered at the same time"
        )
    if vmm.get("backend", "auto") not in ("auto", "svm", "vmx", "off"):
        errors.append("[vmm].backend must be auto|svm|vmx|off")
    if vmm.get("vsm_mode", "auto") not in ("auto", "l0", "l1", "off"):
        errors.append("[vmm].vsm_mode must be auto|l0|l1|off")
    if vmm.get("evmcs_mode", "disable") not in ("disable", "parse"):
        errors.append("[vmm].evmcs_mode must be disable|parse")
    for k in ("nested_virt", "nested_vmx"):
        if k in vmm and not isinstance(vmm[k], bool):
            errors.append("[vmm].%s must be true|false" % k)
    ui = cfg.get("ui") or {}
    if ui.get("mode", "auto") not in ("auto", "always", "never"):
        errors.append("[ui].mode must be auto|always|never")
    if ui.get("renderer", "auto") not in ("auto", "gop", "text"):
        errors.append("[ui].renderer must be auto|gop|text")
    plat = cfg.get("platform") or {}
    if plat.get("smu", "auto") not in ("auto", "off"):
        errors.append("[platform].smu must be auto|off")
    for k in ("smu_writes", "trap_smn"):
        if k in plat and not isinstance(plat[k], bool):
            errors.append("[platform].%s must be true|false" % k)
    if plat.get("smu_writes"):
        warnings.append(
            "[platform].smu_writes=true: write-type SMU messages become available behind the dry-run/apply modal"
        )
    for k in plat:
        if k not in ("smu", "smu_writes", "trap_smn"):
            warnings.append("[platform] unknown key %r" % k)
    e2, w2 = validate_break(cfg.get("break") or {}, (cfg.get("host") or {}).get("runner", ""))
    return errors + e2, warnings + w2


# [break] grammar - must match Debug/BreakPolicy.c
BREAK_RULES = {
    "ring3": (r"^(off|first-user-process|process:\"?[^\"]+\"?)$", 'off | first-user-process | process:"name"'),
    "ring0": (
        r"^(off|kernel-entry|start_kernel|first-exception|symbol:\"?[A-Za-z_][\w.]*\"?)$",
        'off | kernel-entry | start_kernel | symbol:"name" | first-exception',
    ),
    "ring_1": (r"^(off|vmm-launch|exit:\"?[a-z0-9_,\- ]+\"?)$", 'off | vmm-launch | exit:"cpuid,msr,ept-violation"'),
    "ring_2": (r"^(off|sw-smi|smi:(0x)?[0-9a-fA-F]{1,2}|smm-entry)$", "off | sw-smi | smi:0xNN | smm-entry"),
    "ring_3": (r"^(off|me-psp-access)$", "off | me-psp-access"),
    "vtl": (r"^(off|vtl:(0|1|any))$", "off | vtl:0 | vtl:1 | vtl:any"),
    "session": (r"^(off|session:([0-9]{1,5}|any))$", "off | session:0 | session:1 | session:<N> | session:any"),
}
EXIT_NAMES = {
    "cpuid",
    "msr",
    "msr-read",
    "msr-write",
    "ept-violation",
    "npf",
    "io",
    "cr",
    "cr3",
    "hlt",
    "invlpg",
    "vmcall",
    "vmmcall",
    "exception",
    "nmi",
    "intr",
    "xsetbv",
    "rdtsc",
    "triple-fault",
    "init",
    "sipi",
}


def validate_break(br: Dict[str, Any], runner: str = "") -> Tuple[List[str], List[str]]:
    errors, warnings = [], []
    for k, v in br.items():
        if k not in BREAK_RULES:
            errors.append("[break] unknown key %r (ring3, ring0, ring_1, ring_2, ring_3, vtl, session)" % k)
            continue
        rx, grammar = BREAK_RULES[k]
        if not isinstance(v, str) or not re.match(rx, v):
            errors.append("[break].%s = %r: expected %s" % (k, v, grammar))
            continue
        if k == "ring_1" and v.startswith("exit:"):
            bad = [x for x in v[5:].strip('"').replace(" ", "").split(",") if x and x not in EXIT_NAMES]
            if bad:
                errors.append("[break].ring_1 unknown exit reason(s) %s" % ", ".join(bad))
        if k == "ring_2" and v == "smm-entry" and runner not in ("", "qemu"):
            warnings.append("[break].ring_2 = smm-entry needs the QEMU backend (SMM is above the VMM on real HW)")
        if k == "ring_3" and v != "off":
            warnings.append("[break].ring_3 traps guest *accesses* to HECI/PSP; CSME/PSP itself is never paused")
    return errors, warnings
