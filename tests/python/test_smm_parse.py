# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
"""Tests for tools/smm_parse.py on a synthetic SMRAM image.

Layouts follow EDK2 MdeModulePkg/Core/PiSmmCore (SMI_ENTRY 'smie', SMI_HANDLER
'smih') and EFI_SMM_SYSTEM_TABLE2 ("SMST": NumberOfCpus @+128, CpuSaveState @+144).
"""

import struct
import uuid

import smm_parse

BASE = 0x7F000000
VAR_GUID = "ed32d533-99e6-4209-9cc0-2d72cdd998a7"  # gEfiSmmVariableProtocolGuid


def _put(buf: bytearray, pa: int, data: bytes) -> None:
    buf[pa - BASE : pa - BASE + len(data)] = data


def _q(v: int) -> bytes:
    return struct.pack("<Q", v)


def make_smram() -> bytes:
    d = bytearray(0x20000)
    entry, handler, smst, save = BASE + 0x1000, BASE + 0x2000, BASE + 0x3000, BASE + 0x3800
    # SMI_ENTRY: Signature, AllEntries{F,B}, HandlerType GUID, SmiHandlers{F,B}
    _put(d, entry, smm_parse.SMIE + _q(entry) + _q(entry) + uuid.UUID(VAR_GUID).bytes_le + _q(handler) + _q(handler))
    # SMI_HANDLER: Signature, Link{F,B}, Handler, CallerAddr, SmiEntry
    _put(d, handler, smm_parse.SMIH + _q(entry) + _q(entry) + _q(BASE + 0x5000) + _q(BASE + 0x5100) + _q(entry))
    # SMST with two CPUs; save-state pointers are SMBASE + 0xFC00
    _put(d, smst, b"SMST\0\0\0\0")
    _put(d, smst + 128, _q(2))
    _put(d, smst + 144, _q(save))
    _put(d, save, _q(BASE + 0x10000 + 0xFC00) + _q(BASE + 0x12000 + 0xFC00))
    return bytes(d)


def test_parse_entries_handlers_and_smbase():
    r = smm_parse.parse(smm_parse.Dump(make_smram(), BASE), dict(smm_parse.GUIDS))
    assert len(r["smi_entries"]) == 1
    entry = r["smi_entries"][0]
    assert entry["guid"] == VAR_GUID
    assert entry["name"] == "gEfiSmmVariableProtocolGuid"
    assert len(entry["handlers"]) == 1
    assert entry["handlers"][0]["handler"] == BASE + 0x5000
    cpus = r["smst"][0]["cpus"]
    assert [c["smbase"] for c in cpus] == [BASE + 0x10000, BASE + 0x12000]


def test_all_ff_dump_has_nothing():
    r = smm_parse.parse(smm_parse.Dump(b"\xff" * 0x4000, BASE), {})
    assert r["smi_entries"] == [] and r["handlers"] == [] and r["smst"] == []
