# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
"""Host-side OS/boot-stage-relevant detection from boot media and binaries.

Mirrors HyperProbe.efi's in-memory detection (src Introspect/OsDetect.c) so a
target can be classified *before* booting it: which OS family, which loader
chain (shim/grub/systemd-boot/bootmgfw/U-Boot), Secure Boot readiness (signed?
SBAT?), and kernel release - used to pick a profile automatically.
"""

from __future__ import annotations

import gzip
import io
import lzma
import os
import re
import struct
from typing import Dict

from . import isoimg, pe

COMPRESSION_MAGIC = {
    b"\x1f\x8b": "gzip",
    b"\xfd7zXZ": "xz",
    b"\x28\xb5\x2f\xfd": "zstd",
    b"BZh": "bzip2",
    b"\x89LZO": "lzo",
    b"\x02\x21\x4c\x18": "lz4-legacy",
    b"\x04\x22\x4d\x18": "lz4",
    b"\x5d\x00\x00": "lzma",
}


def sniff(data: bytes) -> str:
    if data[:2] == b"MZ":
        return "pe"
    if data[:4] == b"\x7fELF":
        return "elf"
    if data[:6] in (b"070701", b"070702"):
        return "cpio"
    if data[:8] == b"MSWIM\0\0\0":
        return "wim"
    if len(data) > 0x8006 and data[0x8001:0x8006] == b"CD001":
        return "iso"
    if data[:4] == b"\xd0\x0d\xfe\xed":
        return "dtb-or-fit"
    if data[:4] == b"\x27\x05\x19\x56":
        return "uimage"
    if len(data) > 0x206 and data[0x202:0x206] == b"HdrS":
        return "bzimage"
    for m, n in COMPRESSION_MAGIC.items():
        if data.startswith(m):
            return n
    if data[0x1FE:0x200] == b"\x55\xaa" and data[0x200:0x208] == b"EFI PART":
        return "gpt-disk"
    return "unknown"


def detect_pe(data: bytes) -> Dict:
    info = pe.pe_info(data)
    s = data
    role = "efi-app"
    if b"HYPERPROBE: READY" in s:
        role = "hyperprobe"
    elif b"GNU GRUB" in s or b"grub_" in s[: 1 << 20]:
        # Checked before shim: GRUB's shim_lock verifier module also contains "shim_lock".
        role = "grub"
    elif b"MokList" in s or b"shim_lock" in s or info.get("pdb_name", "").startswith("shim"):
        role = "shim"
    elif b"systemd-boot" in s or b"#### LoaderInfo: systemd-boot" in s:
        role = "systemd-boot"
    elif b"bootmgfw" in s.lower()[: 4 << 20] or info.get("pdb_name", "").lower().startswith("bootmgfw"):
        role = "windows-bootmgr"
    elif b"U-Boot" in s[: 4 << 20]:
        role = "u-boot-efi"
    elif b"Linux version" in s or b"HdrS" in s[0x200:0x210]:
        role = "linux-efi-stub"
    elif info.get("pdb_name", "").lower() in ("ntkrnlmp.pdb", "ntoskrnl.pdb", "ntkrpamp.pdb"):
        role = "windows-kernel"
    out = {
        "type": "pe",
        "role": role,
        "signed": info["signed"],
        "sbat": info.get("sbat"),
        "subsystem": info["subsystem"],
        "machine": hex(info["machine"]),
    }
    for k in ("pdb_name", "pdb_guid", "pdb_age", "symsrv_url"):
        if k in info:
            out[k] = info[k]
    m = re.search(rb"Linux version ([\x21-\x7e]+) ", s)
    if m:
        out["linux_release"] = m.group(1).decode()
    return out


def detect_bzimage(data: bytes) -> Dict:
    ver_off = struct.unpack_from("<H", data, 0x20E)[0]
    rel = data[ver_off + 0x200 : ver_off + 0x200 + 128].split(b"\0")[0].decode("ascii", "replace")
    proto = struct.unpack_from("<H", data, 0x206)[0]
    return {
        "type": "bzimage",
        "os": "linux",
        "release": rel.split()[0] if rel else "",
        "banner": rel,
        "boot_protocol": "%d.%02d" % (proto >> 8, proto & 0xFF),
        "efi_stub": data[:2] == b"MZ",
    }


def detect_wim(data: bytes) -> Dict:
    """WIM header -> XML metadata (UTF-16) with product/version/build."""
    out = {"type": "wim", "os": "windows"}
    xml_off = struct.unpack_from("<Q", data, 0x48 + 24 + 8)[0] if len(data) > 0x80 else 0
    m = re.search("<BUILD>(\\d+)</BUILD>".encode("utf-16-le"), data)
    if m:
        out["build"] = int(m.group(1).decode("utf-16-le"))
        out["product"] = "Windows 11" if out["build"] >= 22000 else "Windows 10" if out["build"] >= 10240 else "Windows"
    n = re.search("<NAME>([^<]{1,80})</NAME>".encode("utf-16-le"), data)
    if n:
        out["edition"] = n.group(1).decode("utf-16-le", "replace")
    out["xml_offset"] = xml_off
    return out


def detect_initrd(data: bytes) -> Dict:
    kind = sniff(data)
    out = {"type": "initrd", "compression": kind if kind != "cpio" else "none"}
    raw = data
    try:
        if kind == "gzip":
            raw = gzip.GzipFile(fileobj=io.BytesIO(data)).read(4 << 20)
        elif kind == "xz":
            raw = lzma.LZMADecompressor().decompress(data, max_length=4 << 20)
    except Exception:
        pass
    names = re.findall(rb"070701[0-9A-F]{104}([ -~]{1,100}?)\x00", raw[: 4 << 20])
    names = [n.decode() for n in names[:4000]]
    out["entries_seen"] = len(names)
    hints = [n for n in names if re.search(r"lib/modules/[^/]+", n)]
    if hints:
        out["linux_release"] = re.search(r"lib/modules/([^/]+)", hints[0]).group(1)
    out["has_microcode"] = any("microcode" in n for n in names)
    out["dracut"] = any("dracut" in n for n in names)
    out["casper_or_live"] = any(("casper" in n or "live" in n) for n in names)
    return out


def detect_iso(path: str) -> Dict:
    with open(path, "rb") as f:
        r = isoimg.IsoReader(f)
        files = {p.upper(): (isdir, lba, size) for p, isdir, lba, size in r.walk()}
        out = {"type": "iso", "volume_id": r.volume_id, "el_torito_efi": r.efi_boot_image() is not None}

        def has(p: str) -> bool:
            return p.upper() in files

        if has("/sources/install.wim") or has("/sources/install.esd") or has("/sources/boot.wim"):
            out["os"] = "windows"
            out["loader"] = "bootmgfw (\\EFI\\BOOT\\BOOTX64.EFI)"
            if has("/sources/boot.wim"):
                out["wim"] = detect_wim(r.read("/sources/boot.wim", 1 << 20))
        elif has("/casper") or has("/live") or has("/isolinux") or has("/boot/grub") or has("/images/pxeboot"):
            out["os"] = "linux"
            for p in ("/.disk/info", "/.treeinfo"):
                if has(p):
                    out["distro"] = r.read(p, 4096).decode("utf-8", "replace").strip().splitlines()[0][:120]
            for k in ("/casper/vmlinuz", "/live/vmlinuz", "/images/pxeboot/vmlinuz", "/boot/vmlinuz"):
                if has(k):
                    out["kernel"] = detect_bzimage(r.read(k, 1 << 16))
                    break
        else:
            out["os"] = "unknown"
        boot = [p for p in files if p.startswith("/EFI/BOOT/") and p.endswith(".EFI")]
        out["efi_loaders"] = sorted(boot)
        if "/EFI/BOOT/BOOTX64.EFI" in files:
            out["bootx64"] = detect_pe(r.read("/EFI/BOOT/BOOTX64.EFI"))
        return out


def detect(path: str) -> Dict:
    with open(path, "rb") as f:
        head = f.read(1 << 16)
    kind = sniff(head)
    if kind == "iso":
        return detect_iso(path)
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        data = f.read(min(size, 64 << 20))
    if kind == "pe":
        if len(data) > 0x206 and data[0x202:0x206] == b"HdrS":
            d = detect_bzimage(data)
            d.update({"pe": detect_pe(data)})
            return d
        return detect_pe(data)
    if kind == "bzimage":
        return detect_bzimage(data)
    if kind == "wim":
        return detect_wim(data)
    if kind in ("cpio", "gzip", "xz", "zstd", "lz4", "lzma", "bzip2"):
        return detect_initrd(data)
    if kind == "elf":
        m = re.search(rb"Linux version ([\x21-\x7e]+) ", data)
        return {
            "type": "elf",
            "os": "linux" if m else "unknown",
            "release": m.group(1).decode() if m else "",
            "btf": data.find(b"\x9f\xeb\x01\x00") >= 0,
        }
    return {"type": kind}
