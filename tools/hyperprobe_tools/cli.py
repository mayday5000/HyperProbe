# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
"""`python -m hyperprobe_tools <command>` - HyperProbe host tooling CLI."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from typing import List, Optional

from . import __version__, config, fatimg, gpt, isoimg, osdetect, ovmfvars, pe, profile, qemu, sbkeys, vmx
from .util import die, log, norm_dest, parse_size, split_add

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
EFI_CANDIDATES = [
    os.path.join(REPO, "_out", "HyperProbe.efi"),
    os.path.join(REPO, "Build", "HyperProbePkg", "DEBUG_GCC5", "X64", "HyperProbe.efi"),
    os.path.join(REPO, "Build", "HyperProbePkg", "DEBUG_VS2022", "X64", "HyperProbe.efi"),
]


def _efi(path: Optional[str]) -> str:
    if path:
        return path
    for c in EFI_CANDIDATES:
        if os.path.exists(c):
            return c
    die("HyperProbe.efi not found - build it (make / scripts/build.sh) or pass --efi")


def _selftest_config(cfg: str, vmm: bool = False) -> str:
    """Copy `cfg` with ``[debug] selftest = true`` (and optionally ``selftest_vmm = true``)
    so HyperProbe runs self tests and leaves QEMU through isa-debug-exit (CI smoke tests)."""
    import re
    import tempfile

    with open(cfg, encoding="utf-8") as f:
        text = f.read()

    if re.search(r"(?m)^\s*selftest\s*=", text):
        text = re.sub(r"(?m)^(\s*selftest\s*=\s*)\S+", r"\1true", text, count=1)
    elif "\n[debug]" in "\n" + text:
        text = text.replace("[debug]", "[debug]\nselftest = true", 1)
    else:
        text += "\n[debug]\nselftest = true\n"
    if vmm:
        if re.search(r"(?m)^\s*selftest_vmm\s*=", text):
            text = re.sub(r"(?m)^(\s*selftest_vmm\s*=\s*)\S+", r"\1true", text, count=1)
        else:
            text = text.replace("[debug]", "[debug]\nselftest_vmm = true", 1)
    fd, path = tempfile.mkstemp(prefix="hyperprobe-selftest-", suffix=".toml")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    return path


def _tree(a) -> fatimg.FatTree:
    """Standard HyperProbe ESP layout."""
    t = fatimg.FatTree()
    efi = _efi(a.efi)
    t.add("/EFI/HyperProbe/HyperProbe.efi", efi)
    if a.shell:
        t.add("/EFI/BOOT/BOOTX64.EFI", a.shell)  # UEFI shell first; startup.nsh launches us
        t.add("/startup.nsh", os.path.join(REPO, "config", "startup.nsh"))
    elif not a.no_default:
        t.add("/EFI/BOOT/BOOTX64.EFI", efi)  # removable-media default path
    cfg = a.config or os.path.join(REPO, "config", "hyperprobe.toml")
    if os.path.exists(cfg):
        errs, warns = config.validate(config.load(cfg))
        for w in warns:
            log("config warning: " + w)
        if errs:
            die("config errors:\n  " + "\n  ".join(errs))
        if getattr(a, "selftest", False) or getattr(a, "selftest_vmm", False):
            cfg = _selftest_config(cfg, vmm=getattr(a, "selftest_vmm", False))
        t.add("/EFI/HyperProbe/hyperprobe.toml", cfg)
    for p in a.profile or []:
        t.add("/EFI/HyperProbe/profiles/" + os.path.basename(p), p)
    if a.keys:
        for f in sorted(os.listdir(a.keys)):
            if f.endswith((".auth", ".esl", ".cer")):
                t.add("/EFI/HyperProbe/keys/" + f, os.path.join(a.keys, f))
    for g in a.guest or []:
        t.add("/images/" + os.path.basename(g), g)
    for spec in a.add or []:
        src, dst = split_add(spec)
        if os.path.isdir(src):
            t.add_dir(src, norm_dest(dst))
        else:
            t.add(norm_dest(dst), src)
    return t


def cmd_esp(a) -> int:
    t = _tree(a)
    need = t.total_bytes()
    size = parse_size(a.size) if a.size else max(64 << 20, int(need * 1.3) + (16 << 20))
    if need > size:
        die("content %d MiB exceeds --size" % (need >> 20))
    if a.raw_fat:
        g = fatimg.write_fat_image(a.out, t, size, label=a.label)
    else:
        gpt.write_esp_disk(a.out, t, size, label=a.label)
        g = fatimg.choose_geometry(size)
    log(
        "wrote %s (%s, FAT%d, %d MiB, %d MiB used)"
        % (a.out, "raw FAT" if a.raw_fat else "GPT+ESP", g.fat_type, size >> 20, need >> 20)
    )
    return 0


def cmd_iso(a) -> int:
    t = _tree(a)
    guest_big = [g for g in (a.guest or []) if os.path.getsize(g) > (3 << 30)]
    efi_size = (
        parse_size(a.efi_image_size) if a.efi_image_size else max(8 << 20, int(t.total_bytes() * 1.25) + (2 << 20))
    )
    tmp = a.out + ".efiboot.img"
    fatimg.write_fat_image(tmp, t, efi_size, label=a.label, fat_type=None)
    b = isoimg.IsoBuilder(a.label)
    b.set_efi_boot_image("/EFI/HyperProbe/efiboot.img", tmp)

    # also expose the files on the ISO 9660 side (handy for inspection / fs browsing)
    def walk(n, prefix=""):
        for c in n.children.values():
            p = prefix + "/" + c.name
            if c.is_dir:
                walk(c, p)
            else:
                b.add(p, c.src)

    walk(t.root)
    if guest_big:
        log("note: guest images > 3 GiB are better attached as a separate disk/CD (FAT/ISO 4 GiB limits)")
    b.write(a.out, hybrid=not a.no_hybrid)
    os.remove(tmp)
    log("wrote %s (El Torito UEFI%s)" % (a.out, "" if a.no_hybrid else " + hybrid MBR"))
    return 0


def cmd_ls(a) -> int:
    with open(a.image, "rb") as f:
        head = f.read(0x8010)
        if osdetect.sniff(head) == "iso":
            r = isoimg.IsoReader(f)
            for p, isdir, lba, size in r.walk():
                print("%s%s %12d  lba %d" % (p, "/" if isdir else "", size, lba))
            bi = r.efi_boot_image()
            if bi:
                print("[El Torito EFI image @%#x, %d bytes]" % bi)
                r2 = fatimg.FatReader(f, bi[0])
                for p, isdir, size in r2.walk():
                    print("  efiboot.img:%s%s %d" % (p, "/" if isdir else "", size))
            return 0
        esp = gpt.find_esp(f)
        off = esp[0] if esp else 0
        r = fatimg.FatReader(f, off)
        print("FAT%d label=%r%s" % (r.type, r.label, " (ESP in GPT @%#x)" % off if esp else ""))
        for p, isdir, size in r.walk():
            print("%s%s %d" % (p, "/" if isdir else "", size))
    return 0


def cmd_config(a) -> int:
    cfg = config.load(a.file)
    errs, warns = config.validate(cfg)
    for n, t in config.targets(cfg).items():
        print(
            "  %-16s kind=%-7s arch=%-8s %s"
            % (n, t["kind"], t["arch"], "native" if t["native"] else "host:" + t["transport"])
        )
    for w in warns:
        print("warning: " + w)
    for e in errs:
        print("error: " + e)
    return 1 if errs else 0


def cmd_keys(a) -> int:
    if a.action == "gen":
        sbkeys.gen_keys(a.dir)
        sbkeys.build_var_files(a.dir, extra_db=a.extra_db or [], extra_kek=a.extra_kek or [])
    elif a.action == "auth":
        sbkeys.build_var_files(
            a.dir, extra_db=a.extra_db or [], extra_kek=a.extra_kek or [], dbx_hashes=a.dbx_hash or []
        )
    elif a.action == "show":
        with open(a.dir, "rb") as f:
            for t, owner, payload in sbkeys.parse_esl(f.read()):
                print(t, owner, len(payload), "bytes")
    return 0


def cmd_sign(a) -> int:
    out = a.out or a.input
    if out == a.input:
        tmp = a.input + ".signed"
        sbkeys.sign_efi(a.input, tmp, a.key, a.cert)
        shutil.move(tmp, a.input)
    else:
        sbkeys.sign_efi(a.input, out, a.key, a.cert)
    return 0


def cmd_hash(a) -> int:
    print(sbkeys.authenticode_sha256(a.input))
    return 0


def cmd_vars(a) -> int:
    ovmfvars.make_vars(a.out, template=a.template, key_dir=a.keys, ms_keys=a.ms, extra_db=a.extra_db or [])
    return 0


def cmd_vmx(a) -> int:
    p = vmx.write_vm(
        a.out_dir,
        name=a.name,
        iso=a.iso,
        esp_raw=a.esp,
        memory_mb=a.memory,
        cpus=a.smp,
        secure_boot=a.secure_boot,
        guest_os=a.guest_os,
        debug_stub_port=a.debug_port,
        serial=a.serial,
        hide_hv_bit=a.hide_hv,
        restrict_backdoor=a.restrict_backdoor,
    )
    log("wrote " + p)
    return 0


def _qemu_opts(a) -> dict:
    return dict(
        qemu=a.qemu,
        config=getattr(a, "config", None),
        accel=a.accel,
        cpu_vendor=a.cpu_vendor,
        cpu=a.cpu,
        secure_boot=a.secure_boot,
        ovmf_code=a.ovmf_code or getattr(a, "bios", None),
        ovmf_vars=a.ovmf_vars,
        esp=a.esp,
        esp_dir=a.esp_dir,
        iso=a.iso,
        disks=a.disk,
        memory=a.memory,
        smp=a.smp,
        serial=a.serial,
        debugcon=a.debugcon,
        ovmf_log=a.ovmf_log,
        gdb=a.gdb or a.wait_gdb,
        wait_gdb=a.wait_gdb,
        gdb_port=a.gdb_port,
        qmp=a.qmp,
        monitor=a.monitor,
        tpm=a.tpm,
        workdir=a.workdir,
        net=a.net,
        extra=a.extra,
        smm=getattr(a, "smm", False),
        smm_ram_file=getattr(a, "smm_ram_file", None),
    )


def cmd_qemu(a) -> int:
    os.makedirs(a.workdir, exist_ok=True)
    o = _qemu_opts(a)
    if a.smoke:
        return 0 if qemu.smoke(o, marker=a.marker, timeout=a.timeout, selftest=not a.no_selftest) else 1
    return qemu.run(o, dry_run=a.dry_run)


def cmd_companion(a) -> int:
    cfg = config.load(a.config)
    t = config.targets(cfg).get(a.target) or die("no [target.%s]" % a.target)
    cmd = qemu.companion_cmd(t["arch"], t, gdb_port=a.gdb_port, qmp_port=a.qmp)
    print(" ".join(cmd))
    if a.dry_run:
        return 0
    import subprocess

    return subprocess.call(cmd)


def cmd_nmi(a) -> int:
    print(json.dumps(qemu.qmp(a.qmp, "human-monitor-command", {"command-line": "nmi"})))
    return 0


def cmd_profile(a) -> int:
    if a.action == "linux":
        p = profile.linux_profile(a.btf, sysmap=a.sysmap, kallsyms=a.kallsyms, release=a.release)
    elif a.action == "isf":
        p = profile.from_isf(a.input, os_hint=a.os)
    else:
        with open(a.input) as f:
            p = json.load(f)
        errs = profile.validate(p)
        print("\n".join(errs) or "ok")
        return 1 if errs else 0
    errs = profile.validate(p)
    for e in errs:
        log("profile warning: " + e)
    text = json.dumps(p, indent=2) + "\n"
    if a.out:
        with open(a.out, "w") as f:
            f.write(text)
        log("wrote " + a.out)
    else:
        sys.stdout.write(text)
    return 0


def cmd_pe(a) -> int:
    with open(a.input, "rb") as f:
        info = pe.pe_info(f.read())
    info.pop("sections", None)
    print(json.dumps(info, indent=2))
    if a.fetch_pdb:
        if "pdb_name" not in info:
            die("no CodeView record")
        log("downloaded " + pe.fetch_pdb(info, a.cache))
    return 0


def cmd_detect(a) -> int:
    print(json.dumps(osdetect.detect(a.input), indent=2, default=str))
    return 0


def _media_args(p):
    p.add_argument("--efi", help="HyperProbe.efi (default: _out/ or EDK2 Build/)")
    p.add_argument("--config", help="hyperprobe.toml (default: config/hyperprobe.toml)")
    p.add_argument("--shell", help="UEFI Shell.efi to install as BOOTX64.EFI (+ startup.nsh)")
    p.add_argument("--no-default", action="store_true", help="don't install HyperProbe as \\EFI\\BOOT\\BOOTX64.EFI")
    p.add_argument(
        "--selftest",
        action="store_true",
        help="set [debug] selftest = true in the ESP copy of the config (CI smoke tests)",
    )
    p.add_argument(
        "--selftest-vmm",
        action="store_true",
        help="set [debug] selftest_vmm = true (live VMM launch + CPUID/VMMCALL + devirt smoke)",
    )
    p.add_argument("--guest", action="append", help="guest .iso/.efi/bzImage copied to \\images\\")
    p.add_argument("--profile", action="append", help="profile JSON copied to \\EFI\\HyperProbe\\profiles\\")
    p.add_argument("--keys", help="dir with .auth/.esl/.cer copied to \\EFI\\HyperProbe\\keys\\")
    p.add_argument("--add", action="append", help="SRC:DEST extra file or directory")
    p.add_argument("--label", default="HYPERPROBE")


def cmd_fetch_os(a) -> int:
    """List or download example guest images (fetchos.py)."""
    from . import fetchos

    if not a.names or a.names == ["list"]:
        print("\n".join(fetchos.listing()))
        return 0
    for n in a.names:
        p = fetchos.fetch(n, a.dest, dry_run=a.dry_run)
        if p:
            print(p)
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="hyperprobe", description="HyperProbe host tooling %s" % __version__)
    sub = ap.add_subparsers(dest="cmd")
    sub.required = True

    p = sub.add_parser("esp", help="build an ESP disk image (GPT) or raw FAT image")
    _media_args(p)
    p.add_argument("--out", required=True)
    p.add_argument("--size", help="e.g. 256M (default: content + margin, >= 64M)")
    p.add_argument("--raw-fat", action="store_true", help="write a bare FAT image (no GPT)")
    p.set_defaults(fn=cmd_esp)

    p = sub.add_parser("iso", help="build a bootable hybrid ISO (El Torito UEFI)")
    _media_args(p)
    p.add_argument("--out", required=True)
    p.add_argument("--efi-image-size", help="size of the embedded FAT image")
    p.add_argument("--no-hybrid", action="store_true")
    p.set_defaults(fn=cmd_iso)

    p = sub.add_parser("ls", help="list an ESP/FAT/ISO image")
    p.add_argument("image")
    p.set_defaults(fn=cmd_ls)

    p = sub.add_parser("config", help="validate hyperprobe.toml")
    p.add_argument("file")
    p.set_defaults(fn=cmd_config)

    p = sub.add_parser("keys", help="Secure Boot lab keys: gen | auth | show")
    p.add_argument("action", choices=["gen", "auth", "show"])
    p.add_argument("dir", help="key directory (or .esl file for show)")
    p.add_argument("--extra-db", action="append", help="extra db cert (e.g. Microsoft UEFI CA)")
    p.add_argument("--extra-kek", action="append")
    p.add_argument("--dbx-hash", action="append", help="sha256 hex to put in dbx")
    p.set_defaults(fn=cmd_keys)

    p = sub.add_parser("sign", help="sign an EFI binary (sbsign/osslsigncode)")
    p.add_argument("input")
    p.add_argument("--key", required=True)
    p.add_argument("--cert", required=True)
    p.add_argument("--out")
    p.set_defaults(fn=cmd_sign)

    p = sub.add_parser("hash", help="Authenticode SHA-256 of a PE (for db/dbx)")
    p.add_argument("input")
    p.set_defaults(fn=cmd_hash)

    p = sub.add_parser("vars", help="create OVMF VARS (optionally with enrolled lab keys)")
    p.add_argument("--out", required=True)
    p.add_argument("--template")
    p.add_argument("--keys")
    p.add_argument("--ms", action="store_true", help="also enroll Microsoft KEK/db (shim/Windows)")
    p.add_argument("--extra-db", action="append")
    p.set_defaults(fn=cmd_vars)

    p = sub.add_parser("vmx", help="generate a VMware .vmx (nested virt, gdb stub, serial)")
    p.add_argument("--out-dir", required=True)
    p.add_argument("--name", default="HyperProbe")
    p.add_argument("--iso")
    p.add_argument("--esp", help="raw GPT ESP image (wrapped as flat vmdk)")
    p.add_argument("--memory", type=int, default=4096)
    p.add_argument("--smp", type=int, default=2)
    p.add_argument("--secure-boot", action="store_true")
    p.add_argument("--guest-os", default="other5xlinux-64")
    p.add_argument("--debug-port", type=int, default=8864)
    p.add_argument("--serial", default="file")
    p.add_argument("--hide-hv", action="store_true")
    p.add_argument("--restrict-backdoor", action="store_true")
    p.set_defaults(fn=cmd_vmx)

    p = sub.add_parser("qemu", help="run (or smoke-test) HyperProbe under QEMU/OVMF")
    p.add_argument("--qemu")
    p.add_argument("--config", help="hyperprobe.toml (reads [boot].bios_image and [host].ovmf_code/ovmf_vars)")
    p.add_argument("--accel", default="auto", choices=["auto", "kvm", "tcg", "whpx"])
    p.add_argument("--cpu-vendor", default="amd", choices=["amd", "intel"])
    p.add_argument("--cpu")
    p.add_argument("--secure-boot", action="store_true")
    p.add_argument("--bios", help="BIOS/OVMF firmware image override (alias for --ovmf-code)")
    p.add_argument("--ovmf-code")
    p.add_argument("--ovmf-vars")
    p.add_argument("--esp")
    p.add_argument("--esp-dir")
    p.add_argument("--iso")
    p.add_argument("--disk", action="append")
    p.add_argument("--memory", default="2048")
    p.add_argument("--smp", type=int, default=2)
    p.add_argument("--serial", default="stdio", help="stdio | path")
    p.add_argument("--debugcon")
    p.add_argument("--ovmf-log")
    p.add_argument("--gdb", action="store_true")
    p.add_argument("--wait-gdb", action="store_true")
    p.add_argument("--gdb-port", type=int, default=1234)
    p.add_argument("--qmp", type=int)
    p.add_argument("--monitor", type=int)
    p.add_argument("--tpm", action="store_true")
    p.add_argument("--net", action="store_true")
    p.add_argument("--smm", action="store_true", help="q35 smm=on even without --secure-boot")
    p.add_argument("--smm-ram-file", metavar="PATH", help="back guest RAM with a shared file (SMRAM dump, docs/SMM.md)")
    p.add_argument("--workdir", default=os.path.join(REPO, "_run"))
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--smoke", action="store_true")
    p.add_argument("--marker", default="HYPERPROBE: READY")
    p.add_argument(
        "--no-selftest", action="store_true", help="smoke: pass on the serial marker instead of isa-debug-exit"
    )
    p.add_argument("--timeout", type=int, default=120)
    p.add_argument("extra", nargs=argparse.REMAINDER, help="-- extra qemu args")
    p.set_defaults(fn=cmd_qemu)

    p = sub.add_parser("companion", help="launch the QEMU companion for an ARM/RISC-V target")
    p.add_argument("target")
    p.add_argument("--config", default=os.path.join(REPO, "config", "hyperprobe.toml"))
    p.add_argument("--gdb-port", type=int, default=1234)
    p.add_argument("--qmp", type=int, default=4444)
    p.add_argument("--dry-run", action="store_true")
    p.set_defaults(fn=cmd_companion)

    p = sub.add_parser("nmi", help="inject an NMI via QMP (break-in)")
    p.add_argument("--qmp", type=int, default=4444)
    p.set_defaults(fn=cmd_nmi)

    p = sub.add_parser("profile", help="introspection profiles: linux | isf | check")
    p.add_argument("action", choices=["linux", "isf", "check"])
    p.add_argument("--btf", default="/sys/kernel/btf/vmlinux")
    p.add_argument("--sysmap")
    p.add_argument("--kallsyms")
    p.add_argument("--release")
    p.add_argument("--input")
    p.add_argument("--os", choices=["linux", "windows"])
    p.add_argument("--out")
    p.set_defaults(fn=cmd_profile)

    p = sub.add_parser("pe", help="PE/PDB identity (+ optional symbol-server download)")
    p.add_argument("input")
    p.add_argument("--fetch-pdb", action="store_true")
    p.add_argument("--cache", default=os.path.join(REPO, "_symbols"))
    p.set_defaults(fn=cmd_pe)

    p = sub.add_parser("fetch-os", help="download + verify example guest OS images (official sources)")
    p.add_argument("names", nargs="*", help="catalog names, or 'list'")
    p.add_argument("--dest", default=os.path.join("..", "_run", "images"))
    p.add_argument("--dry-run", action="store_true", help="resolve URL + checksum only")
    p.set_defaults(fn=cmd_fetch_os)

    p = sub.add_parser("detect", help="identify boot media / kernel / loader / initrd / WIM")
    p.add_argument("input")
    p.set_defaults(fn=cmd_detect)
    return ap


def main(argv: Optional[List[str]] = None) -> int:
    a = build_parser().parse_args(argv)
    if getattr(a, "extra", None) and a.extra[:1] == ["--"]:
        a.extra = a.extra[1:]
    return a.fn(a)
