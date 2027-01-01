#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
"""smm_parse.py - list SMI handlers and SMM drivers in an SMRAM dump (docs/SMM.md).

Input: a raw SMRAM/TSEG dump (smram_dump.py) and its physical base address.
Parses EDK2 PiSmmCore structures (layouts checked against tianocore/edk2 master,
MdeModulePkg/Core/PiSmmCore/PiSmmCore.h, x64, UINTN = 8):

  SMI_ENTRY   { UINTN Sig='smie'; LIST_ENTRY AllEntries; EFI_GUID HandlerType; LIST_ENTRY SmiHandlers; }
  SMI_HANDLER { UINTN Sig='smih'; LIST_ENTRY Link; Handler; CallerAddr; SMI_ENTRY *SmiEntry;
                Context; ContextSize; ToRemove }
  SMST        EFI_SMM_SYSTEM_TABLE2, Hdr.Signature = "SMST" (NumberOfCpus @+128, CpuSaveState @+144)

Root handlers (SmiHandlerRegister with HandlerType == NULL) live on the core's
root SMI_ENTRY whose HandlerType is all-zero. Images: PE32+ 'MZ' (and TE 'VZ')
at 4 KiB alignment, named from the CodeView RSDS/NB10 PDB path; every handler
and caller address is mapped to driver+offset. Release OVMF builds strip the
debug directory, so images then show as image@<base>; use a DEBUG OVMF or the
EDK2 build's map files for names. Per-CPU SMBASE is derived from
SMST.CpuSaveState[i] - SMRAM_SAVE_STATE_MAP_OFFSET (0xFC00).

This is a read-only offline analysis; it never talks to the guest.
"""

import argparse
import json
import os
import struct
import sys
import uuid
from typing import Dict, List, Optional

# Small built-in GUID name DB (only GUIDs checked against EDK2 MdePkg/MdeModulePkg .dec);
# extend with --guid-db (EDK2 Build/.../FV/Guid.xref, "GUID name" per line).
GUIDS = {
    "00000000-0000-0000-0000-000000000000": "(root handler)",
    "2a571201-4966-47f6-8b86-f31e41f32f10": "gEfiEventLegacyBootGuid",
    "27abf055-b1b8-4c26-8048-748f37baa2df": "gEfiEventExitBootServicesGuid",
    "7ce88fb3-4bd7-4679-87a8-a8d8dee50d2b": "gEfiEventReadyToBootGuid",
    "60ff8964-e906-41d0-afed-f241e974e08e": "gEfiDxeSmmReadyToLockProtocolGuid",
    "18a3c6dc-5eea-48c8-a1c1-b53389f98999": "gEfiSmmSwDispatch2ProtocolGuid",
    "456d2859-a84b-4e47-a2ee-3276d886997d": "gEfiSmmSxDispatch2ProtocolGuid",
    "ed32d533-99e6-4209-9cc0-2d72cdd998a7": "gEfiSmmVariableProtocolGuid",
    "f4ccbfb7-f6e0-47fd-9dd4-10a8f150c191": "gEfiSmmBase2ProtocolGuid",
    "3868fc3b-7e45-43a7-906c-4ba47de1754d": "gEfiSmmFaultTolerantWriteProtocolGuid",
    "2a3cfebd-27e8-4d0a-8b79-d688c2a3e1c0": "gEfiSmmLockBoxCommunicationGuid",
    "da1b0d11-d1a7-46c4-9dc9-f3714875c6eb": "gVarCheckPolicyLibMmiHandlerGuid",
    "96f5296d-05f7-4f3c-8467-e456890e0cb5": "gEdkiiEndOfS3ResumeGuid",
    "8f9d4825-797d-48fc-8471-845025792ef6": "gEdkiiS3SmmInitDoneGuid",
}

SMIE = b"smie\0\0\0\0"
SMIH = b"smih\0\0\0\0"


def guid_str(b: bytes) -> str:
    return str(uuid.UUID(bytes_le=bytes(b)))


class Dump:
    def __init__(self, data: bytes, base: int):
        self.d, self.base = data, base

    def has(self, pa: int, n: int = 8) -> bool:
        return self.base <= pa and pa + n <= self.base + len(self.d)

    def q(self, pa: int) -> int:
        o = pa - self.base
        return struct.unpack_from("<Q", self.d, o)[0]

    def raw(self, pa: int, n: int) -> bytes:
        o = pa - self.base
        return self.d[o : o + n]


def find_images(dm: Dump) -> List[Dict]:
    imgs = []
    d = dm.d
    for off in range(0, len(d) - 0x200, 0x1000):
        if d[off : off + 2] == b"MZ":
            lf = struct.unpack_from("<I", d, off + 0x3C)[0]
            if lf > 0x1000 or off + lf + 0x108 > len(d) or d[off + lf : off + lf + 4] != b"PE\0\0":
                continue
            magic = struct.unpack_from("<H", d, off + lf + 24)[0]
            if magic != 0x20B:
                continue
            opt = off + lf + 24
            size_img = struct.unpack_from("<I", d, opt + 56)[0]
            entry = struct.unpack_from("<I", d, opt + 16)[0]
            ndd = struct.unpack_from("<I", d, opt + 108)[0]
            dbg_rva = dbg_sz = 0
            if ndd > 6:
                dbg_rva, dbg_sz = struct.unpack_from("<II", d, opt + 112 + 6 * 8)
            imgs.append(
                {
                    "base": dm.base + off,
                    "size": size_img,
                    "entry": dm.base + off + entry,
                    "kind": "PE32+",
                    "name": pdb_name(d, off, dbg_rva, dbg_sz) or "image@%#x" % (dm.base + off),
                }
            )
        elif d[off : off + 2] == b"VZ":  # TE image (rare in SMRAM)
            imgs.append(
                {"base": dm.base + off, "size": 0, "entry": 0, "kind": "TE", "name": "te@%#x" % (dm.base + off)}
            )
    return imgs


def pdb_name(d: bytes, img: int, rva: int, size: int) -> Optional[str]:
    if not rva or not size or img + rva + 28 > len(d):
        return None
    for i in range(size // 28):
        e = img + rva + i * 28
        typ = struct.unpack_from("<I", d, e + 12)[0]
        raw_rva = struct.unpack_from("<I", d, e + 20)[0]
        if typ != 2:  # IMAGE_DEBUG_TYPE_CODEVIEW
            continue
        cv = img + raw_rva
        sig = d[cv : cv + 4]
        start = cv + (24 if sig == b"RSDS" else 16 if sig == b"NB10" else -1)
        if start < cv:
            continue
        end = d.find(b"\0", start, start + 512)
        path = d[start:end].decode("latin-1", "replace")
        return os.path.splitext(path.replace("\\", "/").split("/")[-1])[0]
    return None


def owner(imgs: List[Dict], pa: int) -> str:
    for im in imgs:
        if im["size"] and im["base"] <= pa < im["base"] + im["size"]:
            return "%s+%#x" % (im["name"], pa - im["base"])
    return "%#x (no image)" % pa


def parse(dm: Dump, guid_db: Dict[str, str]) -> Dict:
    imgs = find_images(dm)
    entries, handlers = {}, []
    d = dm.d
    for off in range(0, len(d) - 64, 8):
        sig = d[off : off + 8]
        if sig == SMIE:
            pa = dm.base + off
            flink = dm.q(pa + 8)
            g = guid_str(d[off + 24 : off + 40])
            if dm.has(flink) or flink == 0:  # cheap sanity check
                entries[pa] = {"addr": pa, "guid": g, "name": guid_db.get(g, ""), "handlers": []}
        elif sig == SMIH:
            pa = dm.base + off
            h, caller, entry = dm.q(pa + 24), dm.q(pa + 32), dm.q(pa + 40)
            if dm.has(h, 1):
                handlers.append({"addr": pa, "handler": h, "caller": caller, "smi_entry": entry})
    for h in handlers:
        h["handler_owner"] = owner(imgs, h["handler"])
        h["caller_owner"] = owner(imgs, h["caller"]) if h["caller"] else "-"
        e = entries.get(h["smi_entry"])
        if e:
            e["handlers"].append(h)
        h["type"] = e["guid"] if e else ("00000000-0000-0000-0000-000000000000" if h["smi_entry"] == 0 else "?")
    smst = []
    off = d.find(b"SMST\0\0\0\0")
    while off >= 0:
        pa = dm.base + off
        ncpu, savep = dm.q(pa + 128), dm.q(pa + 144)
        cpus = []
        if 0 < ncpu <= 1024 and dm.has(savep, 8 * ncpu):
            for i in range(ncpu):
                ss = dm.q(savep + 8 * i)
                cpus.append({"cpu": i, "save_state": ss, "smbase": ss - 0xFC00 if ss else None})
        smst.append({"addr": pa, "number_of_cpus": ncpu, "cpus": cpus})
        off = d.find(b"SMST\0\0\0\0", off + 8)
    return {
        "base": dm.base,
        "size": len(d),
        "images": imgs,
        "smi_entries": list(entries.values()),
        "handlers": handlers,
        "smst": smst,
    }


DEC_RX = None


def load_dec_dir(root: str) -> Dict[str, str]:
    """Harvest 'gName = { 0x..., 0x.., 0x.., { 8 bytes } }' from every EDK2 .dec under root."""
    import re

    rx = re.compile(
        r"^\s*(g\w+)\s*=\s*\{\s*0x([0-9a-fA-F]+)\s*,\s*0x([0-9a-fA-F]+)\s*,\s*0x([0-9a-fA-F]+)\s*,\s*\{([^}]*)\}", re.M
    )
    out = {}
    for dp, _, fs in os.walk(root):
        for fn in fs:
            if not fn.endswith(".dec"):
                continue
            with open(os.path.join(dp, fn), encoding="latin-1") as f:
                text = f.read()
            for m in rx.finditer(text):
                b = [int(x, 16) for x in m.group(5).replace("0x", "").replace("0X", "").split(",") if x.strip()]
                if len(b) != 8:
                    continue
                g = "%08x-%04x-%04x-%02x%02x-%s" % (
                    int(m.group(2), 16),
                    int(m.group(3), 16),
                    int(m.group(4), 16),
                    b[0],
                    b[1],
                    "".join("%02x" % x for x in b[2:]),
                )
                out[g] = m.group(1)
    return out


def load_guid_db(path: Optional[str], dec_dir: Optional[str] = None) -> Dict[str, str]:
    db = dict(GUIDS)
    if dec_dir:
        db.update(load_dec_dir(dec_dir))
    if path:
        with open(path, encoding="latin-1") as f:
            for line in f:
                p = line.split()
                if len(p) >= 2 and len(p[0]) == 36:
                    db[p[0].lower()] = p[1]
    return db


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="list SMI handlers/drivers in an SMRAM dump")
    ap.add_argument("dump")
    ap.add_argument("--base", type=lambda s: int(s, 0), required=True, help="physical address of the first byte")
    ap.add_argument("--guid-db", help="EDK2 Guid.xref or 'GUID name' file")
    ap.add_argument("--edk2", help="EDK2 tree: harvest GUID names from every .dec")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--gdb", metavar="FILE", help="write a gdb script with hbreaks on every handler")
    a = ap.parse_args(argv)
    db = load_guid_db(a.guid_db, a.edk2)
    with open(a.dump, "rb") as f:
        r = parse(Dump(f.read(), a.base), db)
    if a.json:
        json.dump(r, sys.stdout, indent=2, default=lambda x: hex(x) if isinstance(x, int) else str(x))
        print()
    else:
        print(
            "SMRAM %#x..%#x  images=%d  smi_entries=%d  handlers=%d"
            % (r["base"], r["base"] + r["size"], len(r["images"]), len(r["smi_entries"]), len(r["handlers"]))
        )
        for s in r["smst"]:
            print("SMST @ %#x  NumberOfCpus=%d" % (s["addr"], s["number_of_cpus"]))
            for c in s["cpus"]:
                print(
                    "  cpu%-3d SMBASE=%s entry=%s save-state(AMD64 map)=%s"
                    % (
                        c["cpu"],
                        hex(c["smbase"]) if c["smbase"] is not None else "?",
                        hex(c["smbase"] + 0x8000) if c["smbase"] is not None else "?",
                        hex(c["smbase"] + 0xFE00) if c["smbase"] is not None else "?",
                    )
                )
        print("\nImages:")
        for im in r["images"]:
            print("  %#014x %8x  %-5s %s" % (im["base"], im["size"], im["kind"], im["name"]))
        print("\nSMI handlers:")
        for h in r["handlers"]:
            print(
                "  %#014x  %-40s type %s %s  (registered from %s)"
                % (h["handler"], h["handler_owner"], h["type"], db.get(h["type"], ""), h["caller_owner"])
            )
    if a.gdb:
        with open(a.gdb, "w") as f:
            f.write("# generated by smm_parse.py - hardware breakpoints on SMI handlers\n")
            for s in r["smst"][:1]:
                for c in s["cpus"][:1]:
                    if c["smbase"] is not None:
                        f.write("hbreak *%#x\n" % (c["smbase"] + 0x8000))
            for h in r["handlers"][:4]:  # x86 has 4 debug registers
                f.write("hbreak *%#x\n" % h["handler"])
        print("wrote", a.gdb)
    return 0


if __name__ == "__main__":
    sys.exit(main())
