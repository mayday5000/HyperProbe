# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
"""GPT disk image around a FAT ESP (UEFI 2.10 ch. 5). Stdlib only."""

from __future__ import annotations

import struct
import uuid
import zlib
from typing import List, Optional, Tuple

from . import fatimg

ESP_TYPE = uuid.UUID("C12A7328-F81F-11D2-BA4B-00A0C93EC93B")
LINUX_DATA_TYPE = uuid.UUID("0FC63DAF-8483-4772-8E79-3D69D8477DE4")
BASIC_DATA_TYPE = uuid.UUID("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7")
SECTOR = 512
ALIGN = 2048  # 1 MiB


def _hdr(
    cur: int, backup: int, first: int, last: int, disk_guid: uuid.UUID, entries_lba: int, entries_crc: int
) -> bytes:
    h = bytearray(92)
    struct.pack_into(
        "<8sIIIIQQQQ16sQIII",
        h,
        0,
        b"EFI PART",
        0x00010000,
        92,
        0,
        0,
        cur,
        backup,
        first,
        last,
        disk_guid.bytes_le,
        entries_lba,
        128,
        128,
        entries_crc,
    )
    struct.pack_into("<I", h, 16, zlib.crc32(bytes(h)) & 0xFFFFFFFF)
    return bytes(h).ljust(SECTOR, b"\0")


def write_gpt_disk(
    path: str, partitions: List[Tuple[uuid.UUID, int, str, Optional[str]]], disk_guid: Optional[uuid.UUID] = None
) -> List[int]:
    """partitions: (type_guid, size_bytes, name, None). Returns start offsets (bytes)
    so callers can fill the partitions (e.g. fatimg.write_fat_image(..., offset=...))."""
    disk_guid = disk_guid or uuid.uuid4()
    starts, lba = [], ALIGN
    for _t, size, _n, _ in partitions:
        starts.append(lba)
        lba += (size + SECTOR * ALIGN - 1) // (SECTOR * ALIGN) * ALIGN
    total = lba + 33 + 1  # backup entries + header
    last_usable = total - 34
    entries = bytearray(128 * 128)
    for i, (t, size, name, _) in enumerate(partitions):
        end = starts[i] + (size + SECTOR - 1) // SECTOR - 1
        struct.pack_into(
            "<16s16sQQQ72s",
            entries,
            i * 128,
            t.bytes_le,
            uuid.uuid4().bytes_le,
            starts[i],
            end,
            0,
            name.encode("utf-16-le")[:72],
        )
    ecrc = zlib.crc32(bytes(entries)) & 0xFFFFFFFF
    with open(path, "w+b") as f:
        f.truncate(total * SECTOR)
        mbr = bytearray(SECTOR)  # protective MBR
        struct.pack_into(
            "<B3sB3sII", mbr, 446, 0, b"\x00\x02\x00", 0xEE, b"\xff\xff\xff", 1, min(total - 1, 0xFFFFFFFF)
        )
        mbr[510:512] = b"\x55\xaa"
        f.seek(0)
        f.write(mbr)
        f.seek(SECTOR)
        f.write(_hdr(1, total - 1, 34, last_usable, disk_guid, 2, ecrc))
        f.seek(2 * SECTOR)
        f.write(entries)
        f.seek((total - 33) * SECTOR)
        f.write(entries)
        f.seek((total - 1) * SECTOR)
        f.write(_hdr(total - 1, 1, 34, last_usable, disk_guid, total - 33, ecrc))
    return [s * SECTOR for s in starts]


def write_esp_disk(path: str, tree: fatimg.FatTree, esp_bytes: int, label: str = "HYPERPROBE") -> None:
    """GPT disk with a single ESP filled from `tree`."""
    (off,) = write_gpt_disk(path, [(ESP_TYPE, esp_bytes, "EFI System Partition", None)])
    with open(path, "r+b") as f:
        fatimg.write_fat_image(f, tree, esp_bytes, label=label, hidden_sectors=off // SECTOR, offset=off)


def find_esp(f) -> Optional[Tuple[int, int]]:
    """Return (offset, size) of the first ESP in a GPT image, or None."""
    f.seek(SECTOR)
    h = f.read(92)
    if h[:8] != b"EFI PART":
        return None
    elba, n, esz = struct.unpack_from("<QII", h, 72)
    f.seek(elba * SECTOR)
    raw = f.read(n * esz)
    for i in range(n):
        e = raw[i * esz : (i + 1) * esz]
        if uuid.UUID(bytes_le=e[:16]) == ESP_TYPE:
            first, last = struct.unpack_from("<QQ", e, 32)
            return first * SECTOR, (last - first + 1) * SECTOR
    return None
