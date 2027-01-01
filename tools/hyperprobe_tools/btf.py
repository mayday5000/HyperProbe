# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
"""Minimal Linux BTF reader (Documentation/bpf/btf.rst) - enough to compute
struct member offsets (including members inside anonymous structs/unions,
which matters for task_struct/cred on 6.x and with randstruct) and enum values.

Input: raw BTF (/sys/kernel/btf/vmlinux), or an ELF vmlinux with a .BTF section.
"""

from __future__ import annotations

import struct
from typing import Dict, List, Optional, Tuple

KIND = {
    1: "INT",
    2: "PTR",
    3: "ARRAY",
    4: "STRUCT",
    5: "UNION",
    6: "ENUM",
    7: "FWD",
    8: "TYPEDEF",
    9: "VOLATILE",
    10: "CONST",
    11: "RESTRICT",
    12: "FUNC",
    13: "FUNC_PROTO",
    14: "VAR",
    15: "DATASEC",
    16: "FLOAT",
    17: "DECL_TAG",
    18: "TYPE_TAG",
    19: "ENUM64",
}
BTF_MAGIC = 0xEB9F


def elf_section(data: bytes, name: str) -> Optional[bytes]:
    if data[:4] != b"\x7fELF" or data[4] != 2:
        return None
    end = "<" if data[5] == 1 else ">"
    (shoff,) = struct.unpack_from(end + "Q", data, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from(end + "HHH", data, 0x3A)

    def sh(i):
        return struct.unpack_from(end + "IIQQQQIIQQ", data, shoff + i * shentsize)

    stro = sh(shstrndx)[4]
    for i in range(shnum):
        nm, _t, _f, _a, off, size = sh(i)[:6]
        n = data[stro + nm : data.index(b"\0", stro + nm)].decode()
        if n == name:
            return data[off : off + size]
    return None


class Btf:
    def __init__(self, raw: bytes):
        (magic,) = struct.unpack_from("<H", raw, 0)
        self.e = "<" if magic == BTF_MAGIC else ">"
        if struct.unpack_from(self.e + "H", raw, 0)[0] != BTF_MAGIC:
            raise ValueError("not BTF")
        _m, _v, _f, hdr_len, type_off, type_len, str_off, str_len = struct.unpack_from(self.e + "HBBIIIII", raw, 0)
        self.strs = raw[hdr_len + str_off : hdr_len + str_off + str_len]
        self.types: List[Optional[Tuple]] = [None]  # id 0 = void
        self.by_name: Dict[Tuple[str, str], int] = {}
        self._parse(raw[hdr_len + type_off : hdr_len + type_off + type_len])

    @classmethod
    def from_file(cls, path: str) -> Btf:
        with open(path, "rb") as f:
            data = f.read()
        if data[:4] == b"\x7fELF":
            sec = elf_section(data, ".BTF")
            if sec is None:
                raise ValueError("%s has no .BTF section (kernel built without CONFIG_DEBUG_INFO_BTF)" % path)
            data = sec
        return cls(data)

    def s(self, off: int) -> str:
        return self.strs[off : self.strs.index(b"\0", off)].decode("utf-8", "replace")

    def _parse(self, t: bytes) -> None:
        e, o = self.e, 0
        while o < len(t):
            name_off, info, size_type = struct.unpack_from(e + "III", t, o)
            o += 12
            kind, vlen, kflag = (info >> 24) & 0x1F, info & 0xFFFF, info >> 31
            extra = None
            k = KIND.get(kind, "?")
            if k == "INT" or k == "VAR" or k == "DECL_TAG":
                extra = struct.unpack_from(e + "I", t, o)[0]
                o += 4
            elif k == "ARRAY":
                extra = struct.unpack_from(e + "III", t, o)
                o += 12
            elif k in ("STRUCT", "UNION"):
                mem = []
                for _ in range(vlen):
                    mn, mt, moff = struct.unpack_from(e + "III", t, o)
                    o += 12
                    bitoff = (moff & 0xFFFFFF) if kflag else moff
                    bitsz = (moff >> 24) if kflag else 0
                    mem.append((self.s(mn), mt, bitoff, bitsz))
                extra = mem
            elif k == "ENUM":
                extra = []
                for _ in range(vlen):
                    en, ev = struct.unpack_from(e + "Ii", t, o)
                    o += 8
                    extra.append((self.s(en), ev))
            elif k == "ENUM64":
                extra = []
                for _ in range(vlen):
                    en, lo, hi = struct.unpack_from(e + "III", t, o)
                    o += 12
                    extra.append((self.s(en), (hi << 32) | lo))
            elif k == "FUNC_PROTO":
                o += 8 * vlen
            elif k == "DATASEC":
                o += 12 * vlen
            name = self.s(name_off)
            self.types.append((k, name, size_type, extra))
            if name and (k, name) not in self.by_name:
                self.by_name[(k, name)] = len(self.types) - 1

    def resolve(self, tid: int) -> int:
        while tid and self.types[tid][0] in ("TYPEDEF", "VOLATILE", "CONST", "RESTRICT", "TYPE_TAG"):
            tid = self.types[tid][2]
        return tid

    def struct_id(self, name: str) -> Optional[int]:
        return self.by_name.get(("STRUCT", name)) or self.by_name.get(("UNION", name))

    def sizeof(self, tid: int) -> int:
        tid = self.resolve(tid)
        k, _n, st, extra = self.types[tid]
        if k in ("STRUCT", "UNION", "INT", "ENUM", "ENUM64", "FLOAT"):
            return st
        if k == "PTR":
            return 8
        if k == "ARRAY":
            return self.sizeof(extra[0]) * extra[2]
        return 0

    def member_offset(self, struct_name: str, path: str) -> Optional[int]:
        """Byte offset of 'a.b.c' inside struct_name, searching anonymous members."""
        tid = self.struct_id(struct_name)
        if tid is None:
            return None
        total = 0
        for part in path.split("."):
            hit = self._find(tid, part)
            if hit is None:
                return None
            off_bits, mtid = hit
            total += off_bits
            tid = self.resolve(mtid)
        return total // 8

    def _find(self, tid: int, name: str):
        k, _n, _s, members = self.types[self.resolve(tid)]
        if k not in ("STRUCT", "UNION"):
            return None
        for mn, mt, bitoff, _bs in members:
            if mn == name:
                return bitoff, mt
        for mn, mt, bitoff, _bs in members:  # anonymous struct/union
            if not mn:
                sub = self._find(mt, name)
                if sub is not None:
                    return bitoff + sub[0], sub[1]
        return None

    def enum_value(self, enum_name: str, member: str) -> Optional[int]:
        for kind in ("ENUM", "ENUM64"):
            tid = self.by_name.get((kind, enum_name))
            if tid:
                for n, v in self.types[tid][3]:
                    if n == member:
                        return v
        # anonymous enums: search all
        for t in self.types[1:]:
            if t and t[0] in ("ENUM", "ENUM64"):
                for n, v in t[3]:
                    if n == member:
                        return v
        return None
