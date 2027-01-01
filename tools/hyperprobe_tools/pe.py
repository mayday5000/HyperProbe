# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
"""PE/COFF helpers: CodeView RSDS -> PDB identity -> Microsoft symbol server.

symsrv layout: <server>/<pdbname>/<GUID-as-%08X%04X%04X%02X..><age-hex>/<pdbname>
"""

from __future__ import annotations

import os
import struct
import uuid
from typing import Dict

MS_SYMSRV = "https://msdl.microsoft.com/download/symbols"


def pe_info(data: bytes) -> Dict:
    if data[:2] != b"MZ":
        raise ValueError("not a PE file")
    lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if data[lfanew : lfanew + 4] != b"PE\0\0":
        raise ValueError("bad PE signature")
    machine, nsec, timestamp = struct.unpack_from("<HHI", data, lfanew + 4)
    optsz = struct.unpack_from("<H", data, lfanew + 20)[0]
    opt = lfanew + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    pe32p = magic == 0x20B
    subsystem = struct.unpack_from("<H", data, opt + 68)[0]
    image_base = struct.unpack_from("<Q" if pe32p else "<I", data, opt + (24 if pe32p else 28))[0]
    size_image = struct.unpack_from("<I", data, opt + 56)[0]
    dd = opt + (112 if pe32p else 96)
    secs = []
    sec_tbl = opt + optsz
    for i in range(nsec):
        name = data[sec_tbl + i * 40 : sec_tbl + i * 40 + 8].rstrip(b"\0").decode("ascii", "replace")
        vsize, va, rsize, rptr = struct.unpack_from("<IIII", data, sec_tbl + i * 40 + 8)
        secs.append({"name": name, "va": va, "vsize": vsize, "raw": rptr, "rsize": rsize})

    def rva2off(rva):
        for s in secs:
            if s["va"] <= rva < s["va"] + max(s["vsize"], s["rsize"]):
                return rva - s["va"] + s["raw"]
        return rva

    info = {
        "machine": machine,
        "timestamp": timestamp,
        "pe32plus": pe32p,
        "subsystem": subsystem,
        "image_base": image_base,
        "size_of_image": size_image,
        "sections": secs,
    }
    dbg_rva, dbg_size = struct.unpack_from("<II", data, dd + 6 * 8)
    if dbg_rva:
        o = rva2off(dbg_rva)
        for i in range(dbg_size // 28):
            typ, sz, _rva, ptr = struct.unpack_from("<IIII", data, o + i * 28 + 12)
            if typ == 2 and data[ptr : ptr + 4] == b"RSDS":
                g = uuid.UUID(bytes_le=data[ptr + 4 : ptr + 20])
                age = struct.unpack_from("<I", data, ptr + 20)[0]
                path = data[ptr + 24 : data.index(b"\0", ptr + 24)].decode("utf-8", "replace")
                info.update(
                    pdb_guid=str(g), pdb_age=age, pdb_path=path, pdb_name=path.replace("\\", "/").split("/")[-1]
                )
                info["symsrv_key"] = symsrv_key(g, age)
                info["symsrv_url"] = "%s/%s/%s/%s" % (MS_SYMSRV, info["pdb_name"], info["symsrv_key"], info["pdb_name"])
    info["has_sbat"] = any(s["name"] == ".sbat" for s in secs)
    if info["has_sbat"]:
        s = next(s for s in secs if s["name"] == ".sbat")
        info["sbat"] = data[s["raw"] : s["raw"] + s["rsize"]].split(b"\0")[0].decode("utf-8", "replace")
    cert_off, cert_len = struct.unpack_from("<II", data, dd + 4 * 8)
    info["signed"] = bool(cert_off and cert_len)
    return info


def symsrv_key(g: uuid.UUID, age: int) -> str:
    return g.hex.upper() + ("%X" % age)


def fetch_pdb(info: Dict, cache_dir: str, server: str = MS_SYMSRV) -> str:
    """Download the PDB into a symsrv-layout cache (only when explicitly asked)."""
    import urllib.request

    dst = os.path.join(cache_dir, info["pdb_name"], info["symsrv_key"], info["pdb_name"])
    if os.path.exists(dst):
        return dst
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    url = "%s/%s/%s/%s" % (server, info["pdb_name"], info["symsrv_key"], info["pdb_name"])
    req = urllib.request.Request(url, headers={"User-Agent": "Microsoft-Symbol-Server/10.0.0.0"})
    with urllib.request.urlopen(req, timeout=60) as r, open(dst, "wb") as f:
        while True:
            b = r.read(1 << 20)
            if not b:
                break
            f.write(b)
    return dst
