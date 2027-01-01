# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
"""FAT12/16/32 image writer + reader (Microsoft "FAT: General Overview of
On-Disk Format" v1.03), with VFAT long file names. Stdlib only.

Writer: lays out a tree of files contiguously, directories first. Large files
are streamed from disk (no full read into memory). Files >= 4 GiB cannot be
stored on FAT (the caller should attach such guest images as a separate disk).
"""

from __future__ import annotations

import io
import os
import struct
import time
from typing import Dict, List, Optional, Tuple, Union

SECTOR = 512
ATTR_RO, ATTR_HIDDEN, ATTR_SYS, ATTR_VOLID, ATTR_DIR, ATTR_ARCH, ATTR_LFN = 1, 2, 4, 8, 0x10, 0x20, 0x0F
_INVALID_SFN = set(b'"*+,./:;<=>?[\\]|')
FAT_MIN = {12: 1, 16: 4085, 32: 65525}
FAT_MAX = {12: 4084, 16: 65524, 32: 0x0FFFFFF5}

Source = Union[bytes, str]  # bytes payload or host file path


class Node:
    def __init__(self, name: str, is_dir: bool, src: Optional[Source] = None):
        self.name, self.is_dir, self.src = name, is_dir, src
        self.children: Dict[str, Node] = {}
        self.cluster = 0
        self.nclusters = 0
        self.entries: List[bytes] = []

    @property
    def size(self) -> int:
        if self.is_dir:
            return 0
        return len(self.src) if isinstance(self.src, (bytes, bytearray)) else os.path.getsize(self.src)


class FatTree:
    """Destination tree: add('/EFI/BOOT/BOOTX64.EFI', b'...' or '/host/file')."""

    def __init__(self):
        self.root = Node("", True)

    def mkdir(self, path: str) -> Node:
        n = self.root
        for part in [p for p in path.replace("\\", "/").split("/") if p]:
            key = part.upper()
            if key not in n.children:
                n.children[key] = Node(part, True)
            n = n.children[key]
            if not n.is_dir:
                raise ValueError("%s is a file" % part)
        return n

    def add(self, path: str, src: Source) -> None:
        path = path.replace("\\", "/")
        d, _, name = path.rstrip("/").rpartition("/")
        parent = self.mkdir(d)
        if not isinstance(src, (bytes, bytearray)) and os.path.getsize(src) >= 1 << 32:
            raise ValueError("%s: file >= 4 GiB cannot be stored on FAT; attach it as a separate disk" % src)
        parent.children[name.upper()] = Node(name, False, bytes(src) if isinstance(src, bytearray) else src)

    def add_dir(self, host_dir: str, dest: str = "/") -> None:
        for base, _dirs, files in os.walk(host_dir):
            rel = os.path.relpath(base, host_dir)
            ddir = dest.rstrip("/") + ("" if rel == "." else "/" + rel.replace(os.sep, "/"))
            self.mkdir(ddir)
            for f in files:
                self.add(ddir + "/" + f, os.path.join(base, f))

    def total_bytes(self) -> int:
        def walk(n):
            return n.size + sum(walk(c) for c in n.children.values())

        return walk(self.root)


# ------------------------------------------------------------------ names
def _sfn_ok(name: str) -> bool:
    if name in (".", ".."):
        return True
    base, dot, ext = name.partition(".")
    if "." in ext or not base or len(base) > 8 or len(ext) > 3 or name != name.upper():
        return False
    return all(0x20 < ord(c) < 0x7F and ord(c) not in _INVALID_SFN for c in base + ext)


def _sfn_bytes(name: str) -> bytes:
    if name == ".":
        return b".          "
    if name == "..":
        return b"..         "
    base, _, ext = name.partition(".")
    return base.encode("ascii").ljust(8) + ext.encode("ascii").ljust(3)


def _make_sfn(name: str, used: set) -> Tuple[bytes, bool]:
    """Return (11-byte short name, needs_lfn)."""
    if _sfn_ok(name):
        s = _sfn_bytes(name)
        if s not in used:
            used.add(s)
            return s, False

    def clean(s: str) -> str:
        return "".join(
            c if (0x20 < ord(c) < 0x7F and ord(c) not in _INVALID_SFN) else "_" for c in s.upper().replace(" ", "")
        )

    stem, dot, ext = name.lstrip(".").rpartition(".")
    if not dot:
        stem, ext = name.lstrip("."), ""
    stem, ext = clean(stem) or "_", clean(ext)[:3]
    for i in range(1, 1000000):
        tail = "~%d" % i
        s = (stem[: 8 - len(tail)] + tail).encode("ascii").ljust(8) + ext.encode("ascii").ljust(3)
        if s not in used:
            used.add(s)
            return s, True
    raise ValueError("cannot make short name for %s" % name)


def _lfn_checksum(sfn: bytes) -> int:
    s = 0
    for c in sfn:
        s = (((s & 1) << 7) + (s >> 1) + c) & 0xFF
    return s


def _lfn_entries(name: str, sfn: bytes) -> List[bytes]:
    u = name.encode("utf-16-le")
    chars = [u[i : i + 2] for i in range(0, len(u), 2)]
    if len(chars) > 255:
        raise ValueError("name too long: %s" % name)
    if len(chars) % 13:
        chars.append(b"\x00\x00")
    while len(chars) % 13:
        chars.append(b"\xff\xff")
    ck = _lfn_checksum(sfn)
    out = []
    n = len(chars) // 13
    for i in range(n):
        part = chars[i * 13 : (i + 1) * 13]
        ordv = (i + 1) | (0x40 if i == n - 1 else 0)
        e = struct.pack(
            "<B10sBBB12sH4s", ordv, b"".join(part[0:5]), ATTR_LFN, 0, ck, b"".join(part[5:11]), 0, b"".join(part[11:13])
        )
        out.append(e)
    return list(reversed(out))  # highest ordinal first on disk


def _dos_time(t: float) -> Tuple[int, int]:
    lt = time.localtime(t)
    date = ((max(lt.tm_year, 1980) - 1980) << 9) | (lt.tm_mon << 5) | lt.tm_mday
    tim = (lt.tm_hour << 11) | (lt.tm_min << 5) | (lt.tm_sec // 2)
    return date, tim


def _dirent(sfn: bytes, attr: int, cluster: int, size: int, ts: float) -> bytes:
    date, tim = _dos_time(ts)
    return struct.pack(
        "<11sBBBHHHHHHHI", sfn, attr, 0, 0, tim, date, date, (cluster >> 16) & 0xFFFF, tim, date, cluster & 0xFFFF, size
    )


# ----------------------------------------------------------------- writer
class FatGeometry:
    def __init__(self, total_sectors: int, fat_type: int, spc: int, reserved: int, root_entries: int, fat_sectors: int):
        self.total_sectors, self.fat_type, self.spc = total_sectors, fat_type, spc
        self.reserved, self.root_entries, self.fat_sectors = reserved, root_entries, fat_sectors
        self.nfats = 2
        self.root_sectors = (root_entries * 32 + SECTOR - 1) // SECTOR
        self.data_start = reserved + self.nfats * fat_sectors + self.root_sectors
        self.clusters = (total_sectors - self.data_start) // spc

    @property
    def cluster_bytes(self) -> int:
        return self.spc * SECTOR

    def cluster_offset(self, c: int) -> int:
        return (self.data_start + (c - 2) * self.spc) * SECTOR


def choose_geometry(size_bytes: int, fat_type: Optional[int] = None, root_entries: int = 512) -> FatGeometry:
    total = size_bytes // SECTOR
    if fat_type:
        prefs = [fat_type]
    else:
        prefs = [32, 16, 12] if size_bytes >= 64 << 20 else [16, 12]
    for ft in prefs:
        reserved = 32 if ft == 32 else 1
        rents = 0 if ft == 32 else root_entries
        for spc in (1, 2, 4, 8, 16, 32, 64, 128):
            if ft == 32 and size_bytes >= 512 << 20 and spc < 8:
                continue  # 4 KiB clusters for big ESPs
            fatsz = 1
            while True:
                g = FatGeometry(total, ft, spc, reserved, rents, fatsz)
                need = ((g.clusters + 2) * ft + 7) // 8
                need = (need + SECTOR - 1) // SECTOR
                if need <= fatsz:
                    break
                fatsz = need
            if FAT_MIN[ft] <= g.clusters <= FAT_MAX[ft]:
                return g
    raise ValueError("no FAT geometry fits %d bytes (type=%s)" % (size_bytes, fat_type))


def _assign(tree: FatTree, g: FatGeometry, ts: float) -> int:
    """Compute directory entries & clusters. Returns next free cluster."""
    _fix_parents(tree)
    nxt = 2
    order: List[Node] = []

    def plan_dir(d: Node, is_root: bool):
        used = set()
        ents = 0 if is_root else 2
        for c in d.children.values():
            sfn, lfn = _make_sfn(c.name, used)
            c.sfn, c.need_lfn = sfn, lfn
            ents += 1 + (len(_lfn_entries(c.name, sfn)) if lfn else 0)
        d.n_entries = ents + (1 if is_root else 0)  # volume label in root
        for c in d.children.values():
            if c.is_dir:
                plan_dir(c, False)

    plan_dir(tree.root, True)
    # directories (BFS) then files
    queue = [tree.root]
    while queue:
        d = queue.pop(0)
        if d is tree.root and g.fat_type != 32:
            if d.n_entries > g.root_entries:
                raise ValueError("too many root entries (%d > %d)" % (d.n_entries, g.root_entries))
        else:
            d.nclusters = max(1, (d.n_entries * 32 + g.cluster_bytes - 1) // g.cluster_bytes)
            d.cluster, nxt = nxt, nxt + d.nclusters
        order.append(d)
        queue.extend(c for c in sorted(d.children.values(), key=lambda n: n.name.upper()) if c.is_dir)
    for d in order:
        for c in sorted(d.children.values(), key=lambda n: n.name.upper()):
            if not c.is_dir:
                c.nclusters = (c.size + g.cluster_bytes - 1) // g.cluster_bytes
                if c.nclusters:
                    c.cluster, nxt = nxt, nxt + c.nclusters
    if nxt - 2 > g.clusters:
        raise ValueError("content (%d clusters) does not fit image (%d clusters)" % (nxt - 2, g.clusters))
    tree._dirs = order
    return nxt


def write_fat_image(
    path_or_file,
    tree: FatTree,
    size_bytes: int,
    label: str = "HYPERPROBE",
    fat_type: Optional[int] = None,
    hidden_sectors: int = 0,
    timestamp: Optional[float] = None,
    volume_id: int = 0x42530001,
    offset: int = 0,
) -> FatGeometry:
    """Write a FAT image of size_bytes at `offset` in path_or_file."""
    ts = time.time() if timestamp is None else timestamp
    g = choose_geometry(size_bytes, fat_type)
    nxt = _assign(tree, g, ts)
    own = isinstance(path_or_file, str)
    # Ownership: open (and close in `finally`) only when given a path.
    f = open(path_or_file, "r+b" if os.path.exists(path_or_file) else "w+b") if own else path_or_file  # noqa: SIM115
    try:
        if own and offset == 0:
            f.truncate(0)
        f.seek(offset + size_bytes - 1)
        f.write(b"\0")
        _write_boot(f, g, label, hidden_sectors, volume_id, nxt, offset)
        _write_fats(f, g, tree, offset)
        _write_dirs(f, g, tree, label, ts, offset)
        _write_files(f, g, tree, offset)
    finally:
        if own:
            f.close()
    return g


def _write_boot(f, g: FatGeometry, label: str, hidden: int, volid: int, nxt: int, base: int) -> None:
    bs = bytearray(SECTOR)
    lab = label.upper().encode("ascii", "replace")[:11].ljust(11)
    big = g.total_sectors > 0xFFFF
    struct.pack_into(
        "<3s8sHBHBHHBHHHII",
        bs,
        0,
        b"\xeb\x58\x90" if g.fat_type == 32 else b"\xeb\x3c\x90",
        b"HYPPROBE",
        SECTOR,
        g.spc,
        g.reserved,
        g.nfats,
        g.root_entries,
        0 if big else g.total_sectors,
        0xF8,
        0 if g.fat_type == 32 else g.fat_sectors,
        63,
        255,
        hidden,
        g.total_sectors if big else 0,
    )
    if g.fat_type == 32:
        struct.pack_into(
            "<IHHIHH12sBBBI11s8s", bs, 36, g.fat_sectors, 0, 0, 2, 1, 6, b"", 0x80, 0, 0x29, volid, lab, b"FAT32   "
        )
    else:
        struct.pack_into(
            "<BBBI11s8s", bs, 36, 0x80, 0, 0x29, volid, lab, b"FAT16   " if g.fat_type == 16 else b"FAT12   "
        )
    # Non-bootable stub: print a message if someone BIOS-boots it.
    stub_off = 90 if g.fat_type == 32 else 62
    msg = b"HyperProbe ESP - UEFI boot only.\r\n\0"
    code = (
        bytes([0x0E, 0x1F, 0xBE])
        + struct.pack("<H", 0x7C00 + stub_off + 19)
        + bytes(
            [
                0xAC,
                0x22,
                0xC0,
                0x74,
                0x0B,
                0x56,
                0xB4,
                0x0E,
                0xBB,
                0x07,
                0x00,
                0xCD,
                0x10,
                0x5E,
                0xEB,
                0xF0,
                0xF4,
                0xEB,
                0xFD,
            ]
        )
    )
    bs[stub_off : stub_off + len(code)] = code
    bs[stub_off + len(code) : stub_off + len(code) + len(msg)] = msg
    bs[510:512] = b"\x55\xaa"
    f.seek(base)
    f.write(bs)
    if g.fat_type == 32:
        fsi = bytearray(SECTOR)
        struct.pack_into("<I", fsi, 0, 0x41615252)
        struct.pack_into("<III", fsi, 484, 0x61417272, g.clusters - (nxt - 2), nxt)
        struct.pack_into("<I", fsi, 508, 0xAA550000)
        f.seek(base + SECTOR)
        f.write(fsi)
        f.seek(base + 6 * SECTOR)
        f.write(bs)
        f.seek(base + 7 * SECTOR)
        f.write(fsi)


def _write_fats(f, g: FatGeometry, tree: FatTree, base: int) -> None:
    n = g.clusters + 2
    eoc = {12: 0xFFF, 16: 0xFFFF, 32: 0x0FFFFFFF}[g.fat_type]
    fat = [0] * n
    fat[0] = {12: 0xFF8, 16: 0xFFF8, 32: 0x0FFFFFF8}[g.fat_type]
    fat[1] = eoc

    def chain(start, count):
        for i in range(count):
            fat[start + i] = start + i + 1 if i < count - 1 else eoc

    def walk(nd: Node):
        if nd.nclusters:
            chain(nd.cluster, nd.nclusters)
        for c in nd.children.values():
            walk(c)

    walk(tree.root)
    if g.fat_type == 32:
        raw = struct.pack("<%dI" % n, *fat)
    elif g.fat_type == 16:
        raw = struct.pack("<%dH" % n, *fat)
    else:
        b = bytearray((n * 3 + 1) // 2)
        for i, v in enumerate(fat):
            o = i * 3 // 2
            if i & 1:
                b[o] = (b[o] & 0x0F) | ((v << 4) & 0xF0)
                b[o + 1] = (v >> 4) & 0xFF
            else:
                b[o] = v & 0xFF
                b[o + 1] = (b[o + 1] & 0xF0) | ((v >> 8) & 0x0F)
        raw = bytes(b)
    raw = raw.ljust(g.fat_sectors * SECTOR, b"\0")
    for i in range(g.nfats):
        f.seek(base + (g.reserved + i * g.fat_sectors) * SECTOR)
        f.write(raw)


def _write_dirs(f, g: FatGeometry, tree: FatTree, label: str, ts: float, base: int) -> None:
    for d in tree._dirs:
        is_root = d is tree.root
        ents: List[bytes] = []
        if is_root:
            lab = label.upper().encode("ascii", "replace")[:11].ljust(11)
            ents.append(_dirent(lab, ATTR_VOLID, 0, 0, ts))
        else:
            ents.append(_dirent(_sfn_bytes("."), ATTR_DIR, d.cluster, 0, ts))
            # '..' of a first-level directory is cluster 0 (even on FAT32), per spec.
            ents.append(_dirent(_sfn_bytes(".."), ATTR_DIR, 0 if d.parent is tree.root else d.parent.cluster, 0, ts))
        for c in sorted(d.children.values(), key=lambda n: n.name.upper()):
            if c.need_lfn:
                ents.extend(_lfn_entries(c.name, c.sfn))
            ents.append(_dirent(c.sfn, ATTR_DIR if c.is_dir else ATTR_ARCH, c.cluster, 0 if c.is_dir else c.size, ts))
        raw = b"".join(ents)
        if is_root and g.fat_type != 32:
            f.seek(base + (g.reserved + g.nfats * g.fat_sectors) * SECTOR)
            f.write(raw.ljust(g.root_sectors * SECTOR, b"\0"))
        else:
            f.seek(base + g.cluster_offset(d.cluster))
            f.write(raw.ljust(d.nclusters * g.cluster_bytes, b"\0"))


def _write_files(f, g: FatGeometry, tree: FatTree, base: int) -> None:
    def walk(nd: Node):
        for c in nd.children.values():
            if c.is_dir:
                walk(c)
            elif c.nclusters:
                f.seek(base + g.cluster_offset(c.cluster))
                if isinstance(c.src, (bytes, bytearray)):
                    f.write(c.src)
                else:
                    with open(c.src, "rb") as s:
                        while True:
                            chunk = s.read(8 << 20)
                            if not chunk:
                                break
                            f.write(chunk)

    walk(tree.root)


def _fix_parents(tree: FatTree):
    def walk(d):
        for c in d.children.values():
            c.parent = d
            if c.is_dir:
                walk(c)

    walk(tree.root)


# ----------------------------------------------------------------- reader
class FatReader:
    """Minimal read-only FAT12/16/32 reader (used by tests and `hyperprobe ls`)."""

    def __init__(self, f, offset: int = 0):
        self.f, self.base = f, offset
        f.seek(offset)
        bs = f.read(SECTOR)
        if bs[510:512] != b"\x55\xaa":
            raise ValueError("no FAT boot signature")
        (
            self.bps,
            self.spc,
            self.reserved,
            self.nfats,
            self.root_entries,
            tot16,
            _media,
            fatsz16,
            _spt,
            _heads,
            _hidden,
            tot32,
        ) = struct.unpack_from("<HBHBHHBHHHII", bs, 11)
        self.total = tot16 or tot32
        self.fatsz = fatsz16 or struct.unpack_from("<I", bs, 36)[0]
        self.root_secs = (self.root_entries * 32 + self.bps - 1) // self.bps
        self.data = self.reserved + self.nfats * self.fatsz + self.root_secs
        clusters = (self.total - self.data) // self.spc
        self.type = 12 if clusters < 4085 else 16 if clusters < 65525 else 32
        self.root_cluster = struct.unpack_from("<I", bs, 44)[0] if self.type == 32 else 0
        self.label = (bs[71:82] if self.type == 32 else bs[43:54]).decode("ascii", "replace").strip()
        f.seek(offset + self.reserved * self.bps)
        self.fat = f.read(self.fatsz * self.bps)

    def _next(self, c: int) -> int:
        if self.type == 32:
            return struct.unpack_from("<I", self.fat, c * 4)[0] & 0x0FFFFFFF
        if self.type == 16:
            return struct.unpack_from("<H", self.fat, c * 2)[0]
        v = struct.unpack_from("<H", self.fat, c * 3 // 2)[0]
        return (v >> 4) if c & 1 else (v & 0xFFF)

    def _eoc(self, c: int) -> bool:
        return c >= {12: 0xFF8, 16: 0xFFF8, 32: 0x0FFFFFF8}[self.type] or c < 2

    def _read_chain(self, c: int, size: Optional[int] = None) -> bytes:
        out = io.BytesIO()
        cb = self.spc * self.bps
        while not self._eoc(c):
            self.f.seek(self.base + (self.data + (c - 2) * self.spc) * self.bps)
            out.write(self.f.read(cb))
            c = self._next(c)
            if size is not None and out.tell() >= size:
                break
        b = out.getvalue()
        return b[:size] if size is not None else b

    def _dir_raw(self, cluster: int) -> bytes:
        if cluster == 0 and self.type != 32:
            self.f.seek(self.base + (self.reserved + self.nfats * self.fatsz) * self.bps)
            return self.f.read(self.root_secs * self.bps)
        return self._read_chain(cluster or self.root_cluster)

    def listdir(self, cluster: int = 0):
        raw, lfn = self._dir_raw(cluster), []
        for o in range(0, len(raw), 32):
            e = raw[o : o + 32]
            if e[0] == 0:
                break
            if e[0] == 0xE5:
                lfn = []
                continue
            if e[11] == ATTR_LFN:
                lfn.insert(0, (e[1:11] + e[14:26] + e[28:32]))
                continue
            if e[11] & ATTR_VOLID:
                lfn = []
                continue
            if lfn:
                name = b"".join(lfn).decode("utf-16-le", "replace").split("\x00")[0]
            else:
                base, ext = e[0:8].decode("ascii").rstrip(), e[8:11].decode("ascii").rstrip()
                name = base + ("." + ext if ext else "")
            lfn = []
            if name in (".", ".."):
                continue
            cl = (struct.unpack_from("<H", e, 20)[0] << 16) | struct.unpack_from("<H", e, 26)[0]
            yield name, bool(e[11] & ATTR_DIR), cl, struct.unpack_from("<I", e, 28)[0]

    def lookup(self, path: str):
        cl, entry = 0, None
        for part in [p for p in path.replace("\\", "/").split("/") if p]:
            for name, isdir, c, size in self.listdir(cl):
                if name.upper() == part.upper():
                    entry, cl = (name, isdir, c, size), c
                    break
            else:
                raise FileNotFoundError(path)
        return entry

    def read(self, path: str) -> bytes:
        name, isdir, cl, size = self.lookup(path)
        if isdir:
            raise IsADirectoryError(path)
        return self._read_chain(cl, size) if size else b""

    def walk(self, cluster: int = 0, prefix: str = ""):
        for name, isdir, cl, size in self.listdir(cluster):
            p = prefix + "/" + name
            yield p, isdir, size
            if isdir:
                yield from self.walk(cl, p)
