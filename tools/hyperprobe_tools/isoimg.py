# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
"""ISO 9660 (ECMA-119) writer with an El Torito UEFI (platform 0xEF,
no-emulation) boot entry pointing at a FAT image, plus an "isohybrid"-style
MBR so the same file can be dd'ed to a USB stick. Optional pycdlib backend
adds Joliet + Rock Ridge names. Also a small reader used by osdetect/tests.

Names in the plain backend: ISO 9660 level 2 style (upper-case, <= 30 chars,
d-characters, ";1" version). Linux shows them lower-cased; UEFI firmware only
needs the El Torito FAT image, so this is sufficient for HyperProbe media.
"""

from __future__ import annotations

import os
import struct
import time
from typing import Dict, List, Optional, Tuple, Union

BLOCK = 2048
Source = Union[bytes, str]


def _both16(v):
    return struct.pack("<H", v) + struct.pack(">H", v)


def _both32(v):
    return struct.pack("<I", v) + struct.pack(">I", v)


def _dchars(s: str, n: int) -> str:
    ok = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"
    return "".join(c if c in ok else "_" for c in s.upper())[:n]


def _iso_name(name: str, is_dir: bool, used: set) -> str:
    if is_dir:
        base = _dchars(name, 31) or "_"
        cand, i = base, 1
        while cand in used:
            cand = base[:28] + "_%d" % i
            i += 1
        used.add(cand)
        return cand
    stem, dot, ext = name.rpartition(".")
    if not dot:
        stem, ext = name, ""
    stem, ext = _dchars(stem, 26) or "_", _dchars(ext, 4)
    cand, i = stem, 1
    while (cand + "." + ext) in used:
        cand = stem[:23] + "_%d" % i
        i += 1
    used.add(cand + "." + ext)
    return cand + "." + ext + ";1"


def _rec_date(t: float) -> bytes:
    g = time.gmtime(t)
    return bytes([g.tm_year - 1900, g.tm_mon, g.tm_mday, g.tm_hour, g.tm_min, g.tm_sec, 0])


def _vd_date(t: float) -> bytes:
    return time.strftime("%Y%m%d%H%M%S00", time.gmtime(t)).encode() + b"\0"


class _N:
    def __init__(self, name, is_dir, src=None):
        self.name, self.is_dir, self.src = name, is_dir, src
        self.kids: Dict[str, _N] = {}
        self.lba = 0
        self.size = 0
        self.parent = None
        self.iso = ""


class IsoBuilder:
    def __init__(self, volume_id: str = "HYPERPROBE"):
        self.root = _N("", True)
        self.volume_id = volume_id
        self.efi_image: Optional[str] = None  # ISO path of the El Torito FAT image

    def _dir(self, path: str) -> _N:
        n = self.root
        for p in [x for x in path.replace("\\", "/").split("/") if x]:
            n = n.kids.setdefault(p.upper(), _N(p, True))
        return n

    def add(self, path: str, src: Source) -> None:
        d, _, name = path.replace("\\", "/").rstrip("/").rpartition("/")
        size = len(src) if isinstance(src, (bytes, bytearray)) else os.path.getsize(src)
        if size >= 1 << 32:
            raise ValueError("%s: ISO 9660 single-extent files must be < 4 GiB (attach as a disk instead)" % path)
        node = _N(name, False, src)
        node.size = size
        self._dir(d).kids[name.upper()] = node

    def set_efi_boot_image(self, iso_path: str, fat_image: Source) -> None:
        self.add(iso_path, fat_image)
        self.efi_image = iso_path

    # ------------------------------------------------------------------ write
    def write(self, out_path: str, hybrid: bool = True, timestamp: Optional[float] = None) -> None:
        ts = time.time() if timestamp is None else timestamp
        dirs: List[_N] = []
        q = [self.root]
        while q:  # BFS order = path table order
            d = q.pop(0)
            dirs.append(d)
            used: set = set()
            for k in sorted(d.kids):
                c = d.kids[k]
                c.parent = d
                c.iso = _iso_name(c.name, c.is_dir, used)
            q.extend(sorted((c for c in d.kids.values() if c.is_dir), key=lambda c: c.iso))
        self.root.parent = self.root
        num = {id(d): i + 1 for i, d in enumerate(dirs)}

        def rec(node: _N, ident: bytes, lba: int, size: int, isdir: bool) -> bytes:
            r = bytearray(33 + len(ident) + (0 if len(ident) % 2 else 1))
            r[0] = len(r)
            r[2:10] = _both32(lba)
            r[10:18] = _both32(size)
            r[18:25] = _rec_date(ts)
            r[25] = 2 if isdir else 0
            r[28:32] = _both16(1)
            r[32] = len(ident)
            r[33 : 33 + len(ident)] = ident
            return bytes(r)

        def dir_size(d: _N) -> int:
            recs = [34, 34] + [len(rec(c, c.iso.encode(), 0, 0, c.is_dir)) for c in d.kids.values()]
            used, blocks = 0, 1
            for rec_len in recs:
                if used + rec_len > BLOCK:
                    blocks += 1
                    used = 0
                used += rec_len
            return blocks * BLOCK

        def pt(big: bool) -> bytes:
            out = bytearray()
            for d in dirs:
                ident = b"\0" if d is self.root else d.iso.encode()
                e = struct.pack("BB", len(ident), 0)
                e += struct.pack(">I" if big else "<I", d.lba)
                e += struct.pack(">H" if big else "<H", num[id(d.parent)])
                e += ident + (b"\0" if len(ident) % 2 else b"")
                out += e
            return bytes(out)

        # layout
        lba = 16 + 3  # PVD, BRVD/terminator
        has_boot = self.efi_image is not None
        cat_lba = lba if has_boot else 0
        lba += 1 if has_boot else 0
        for d in dirs:
            d.size = dir_size(d)
        pt_size = len(pt(False))
        pt_blocks = (pt_size + BLOCK - 1) // BLOCK
        lpt, mpt = lba, lba + pt_blocks
        lba += 2 * pt_blocks
        for d in dirs:
            d.lba = lba
            lba += d.size // BLOCK
        files: List[_N] = []
        for d in dirs:
            for c in sorted(d.kids.values(), key=lambda c: c.iso):
                if not c.is_dir:
                    c.lba = lba if c.size else 0
                    lba += (c.size + BLOCK - 1) // BLOCK
                    files.append(c)
        total = lba + 150  # small pad (some drives/readers like it)
        if hybrid:
            total = (total + 511) // 512 * 512  # 1 MiB multiple

        with open(out_path, "w+b") as f:
            f.truncate(total * BLOCK)
            # PVD
            pvd = bytearray(BLOCK)
            pvd[0:7] = b"\x01CD001\x01"
            pvd[8:40] = b" " * 32
            pvd[40:72] = _dchars(self.volume_id, 32).ljust(32).encode()
            pvd[80:88] = _both32(total)
            pvd[120:124] = _both16(1)
            pvd[124:128] = _both16(1)
            pvd[128:132] = _both16(BLOCK)
            pvd[132:140] = _both32(pt_size)
            struct.pack_into("<I", pvd, 140, lpt)
            struct.pack_into(">I", pvd, 148, mpt)
            pvd[156:190] = rec(self.root, b"\0", self.root.lba, self.root.size, True)
            for o, n in ((190, 128), (318, 128), (446, 128), (574, 128), (702, 37), (739, 37), (776, 37)):
                pvd[o : o + n] = b" " * n
            pvd[574 : 574 + 32] = b"HYPERPROBE_TOOLS".ljust(32)
            pvd[813:830] = _vd_date(ts)
            pvd[830:847] = _vd_date(ts)
            pvd[847:864] = b"0" * 16 + b"\0"
            pvd[864:881] = b"0" * 16 + b"\0"
            pvd[881] = 1
            f.seek(16 * BLOCK)
            f.write(pvd)
            nxt = 17
            if has_boot:
                br = bytearray(BLOCK)
                br[0:7] = b"\x00CD001\x01"
                br[7:39] = b"EL TORITO SPECIFICATION".ljust(32, b"\0")
                struct.pack_into("<I", br, 71, cat_lba)
                f.seek(17 * BLOCK)
                f.write(br)
                nxt = 18
            term = bytearray(BLOCK)
            term[0:7] = b"\xffCD001\x01"
            f.seek(nxt * BLOCK)
            f.write(term)
            # boot catalog
            img = None
            if has_boot:
                img = self._find(self.efi_image)
                val = bytearray(32)
                val[0], val[1] = 1, 0xEF
                val[4:28] = b"HyperProbe UEFI".ljust(24, b"\0")
                val[30], val[31] = 0x55, 0xAA
                s = sum(struct.unpack("<16H", bytes(val))) & 0xFFFF
                struct.pack_into("<H", val, 28, (-s) & 0xFFFF)
                ent = bytearray(32)
                ent[0] = 0x88  # bootable, no emulation
                struct.pack_into("<H", ent, 6, min((img.size + 511) // 512, 0xFFFF))
                struct.pack_into("<I", ent, 8, img.lba)
                f.seek(cat_lba * BLOCK)
                f.write(bytes(val + ent))
            # path tables
            f.seek(lpt * BLOCK)
            f.write(pt(False))
            f.seek(mpt * BLOCK)
            f.write(pt(True))
            # directories
            for d in dirs:
                recs = [rec(d, b"\0", d.lba, d.size, True), rec(d.parent, b"\1", d.parent.lba, d.parent.size, True)]
                for c in sorted(d.kids.values(), key=lambda c: c.iso):
                    recs.append(rec(c, c.iso.encode(), c.lba, c.size, c.is_dir))
                buf, cur = bytearray(), bytearray()
                for r in recs:
                    if len(cur) + len(r) > BLOCK:
                        buf += cur.ljust(BLOCK, b"\0")
                        cur = bytearray()
                    cur += r
                buf += cur.ljust(BLOCK, b"\0")
                f.seek(d.lba * BLOCK)
                f.write(bytes(buf).ljust(d.size, b"\0"))
            # files
            for c in files:
                if not c.size:
                    continue
                f.seek(c.lba * BLOCK)
                if isinstance(c.src, (bytes, bytearray)):
                    f.write(c.src)
                else:
                    with open(c.src, "rb") as s:
                        while True:
                            chunk = s.read(8 << 20)
                            if not chunk:
                                break
                            f.write(chunk)
            # hybrid MBR: one EFI partition (type 0xEF) covering the El Torito image
            if hybrid and img is not None:
                mbr = bytearray(512)
                struct.pack_into("<I", mbr, 440, 0x42530001)
                struct.pack_into(
                    "<B3sB3sII",
                    mbr,
                    446,
                    0,
                    b"\xfe\xff\xff",
                    0xEF,
                    b"\xfe\xff\xff",
                    img.lba * 4,
                    (img.size + 511) // 512,
                )
                mbr[510:512] = b"\x55\xaa"
                f.seek(0)
                f.write(mbr)

    def _find(self, path: str) -> _N:
        n = self.root
        for p in [x for x in path.replace("\\", "/").split("/") if x]:
            n = n.kids[p.upper()]
        return n


def build_with_pycdlib(
    out_path: str, files: Dict[str, Source], efi_image_path: str, volume_id: str = "HYPERPROBE"
) -> bool:
    """Joliet + Rock Ridge variant if pycdlib is installed. Returns False if unavailable."""
    try:
        import pycdlib  # type: ignore
    except ImportError:
        return False
    iso = pycdlib.PyCdlib()
    iso.new(interchange_level=3, joliet=3, rock_ridge="1.09", vol_ident=volume_id)
    made = set()
    for dest in sorted(files):
        parts = [p for p in dest.split("/") if p]
        for i in range(1, len(parts)):
            d = "/" + "/".join(parts[:i])
            if d not in made:
                iso.add_directory(
                    "/" + "/".join(_dchars(x, 31) for x in parts[:i]), rr_name=parts[i - 1], joliet_path=d
                )
                made.add(d)
        iso_path = "/" + "/".join([_dchars(x, 31) for x in parts[:-1]] + [_iso_name(parts[-1], False, set())])
        src = files[dest]
        if isinstance(src, (bytes, bytearray)):
            import io

            iso.add_fp(io.BytesIO(src), len(src), iso_path, rr_name=parts[-1], joliet_path=dest)
        else:
            iso.add_file(src, iso_path, rr_name=parts[-1], joliet_path=dest)
        if dest == efi_image_path:
            efi_iso_path = iso_path
    iso.add_eltorito(efi_iso_path, bootcatfile="/BOOT.CAT;1", efi=True, media_name="noemul", platform_id=0xEF)
    iso.write(out_path)
    iso.close()
    return True


# ------------------------------------------------------------------ reader
class IsoReader:
    def __init__(self, f):
        self.f = f
        f.seek(16 * BLOCK)
        pvd = f.read(BLOCK)
        if pvd[1:6] != b"CD001":
            raise ValueError("not an ISO 9660 image")
        self.volume_id = pvd[40:72].decode("ascii", "replace").strip()
        self.root = self._parse_rec(pvd[156:190])
        self.boot_catalog = None
        for i in range(17, 32):
            f.seek(i * BLOCK)
            vd = f.read(BLOCK)
            if vd[0] == 255:
                break
            if vd[0] == 0 and vd[7:30] == b"EL TORITO SPECIFICATION":
                self.boot_catalog = struct.unpack_from("<I", vd, 71)[0]

    @staticmethod
    def _parse_rec(r: bytes):
        lba = struct.unpack_from("<I", r, 2)[0]
        size = struct.unpack_from("<I", r, 10)[0]
        flags = r[25]
        name = r[33 : 33 + r[32]]
        return name, lba, size, bool(flags & 2), r

    def _rr_name(self, r: bytes, name_len: int) -> Optional[str]:
        o = 33 + name_len + (0 if name_len % 2 else 1)
        while o + 4 <= len(r):
            sig, ln = r[o : o + 2], r[o + 2]
            if ln == 0:
                break
            if sig == b"NM":
                return r[o + 5 : o + ln].decode("utf-8", "replace")
            o += ln
        return None

    def listdir(self, lba: int, size: int):
        self.f.seek(lba * BLOCK)
        data = self.f.read(size)
        o = 0
        while o < len(data):
            rec_len = data[o]
            if rec_len == 0:
                o = (o // BLOCK + 1) * BLOCK
                continue
            r = data[o : o + rec_len]
            name, elba, esize, isdir, _ = self._parse_rec(r)
            o += rec_len
            if name in (b"\0", b"\1"):
                continue
            rr = self._rr_name(r, len(name))
            n = rr or name.decode("ascii", "replace").split(";")[0].rstrip(".")
            yield n, isdir, elba, esize

    def walk(self, lba=None, size=None, prefix=""):
        if lba is None:
            _, lba, size, _, _ = self.root
        for n, isdir, elba, esize in self.listdir(lba, size):
            p = prefix + "/" + n
            yield p, isdir, elba, esize
            if isdir:
                yield from self.walk(elba, esize, p)

    def find(self, path: str):
        want = path.strip("/").upper()
        for p, isdir, lba, size in self.walk():
            if p.strip("/").upper() == want:
                return isdir, lba, size
        return None

    def read(self, path: str, limit: Optional[int] = None) -> bytes:
        hit = self.find(path)
        if not hit or hit[0]:
            raise FileNotFoundError(path)
        self.f.seek(hit[1] * BLOCK)
        return self.f.read(hit[2] if limit is None else min(limit, hit[2]))

    def efi_boot_image(self) -> Optional[Tuple[int, int]]:
        """(byte offset, size) of the El Torito EFI image, if any."""
        if self.boot_catalog is None:
            return None
        self.f.seek(self.boot_catalog * BLOCK)
        cat = self.f.read(BLOCK)
        o, platform = 32, cat[1]
        while o + 32 <= len(cat):
            e = cat[o : o + 32]
            if e[0] in (0x90, 0x91):  # section header
                platform = e[1]
                o += 32
                continue
            if e[0] == 0x88 and platform == 0xEF:
                cnt, lba = struct.unpack_from("<HI", e, 6)
                size = cnt * 512
                if cnt <= 1:  # "whole rest" convention
                    self.f.seek(lba * BLOCK)
                    bs = self.f.read(512)
                    tot = struct.unpack_from("<H", bs, 19)[0] or struct.unpack_from("<I", bs, 32)[0]
                    size = tot * 512
                return lba * BLOCK, size
            if e[0] == 0 and o > 32:
                break
            o += 32
        return None
