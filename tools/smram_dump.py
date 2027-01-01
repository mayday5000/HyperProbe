#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
"""smram_dump.py - Ring -2 helper for the QEMU backend (docs/SMM.md).

  smm-flags   per-vCPU SMM=0/1 (+ CPL, RIP) via QMP human-monitor-command
              ('cpu N' then 'info registers'); SMBASE from the save state of a
              dump when available.
  locate      find TSEG / SMRAM ranges from 'info mtree -f' (tseg-blackhole,
              smram-low, smram-region) - no guest cooperation needed.
  dump        extract SMRAM to a file with one of:
                --method file      guest RAM backed by memory-backend-file
                                   (-object memory-backend-file,id=ram,
                                   mem-path=/dev/shm/hp-guestram,share=on,size=..
                                   -machine q35,smm=on,memory-backend=ram).
                                   Works at any time, even with D_LCK set:
                                   TSEG is ordinary RAM in the backing file.
                --method gdb       emit a gdb script; run it while a vCPU is
                                   *inside SMM* (debug reads then use the SMM
                                   address space: MemTxAttrs.secure).
                --method pmemsave  QMP pmemsave. Reads the non-SMM address space:
                                   a closed/locked TSEG reads as 0xFF. Only
                                   useful before D_LCK (open SMRAM) - this tool
                                   detects an all-0xFF result and says so.
  trigger     write a SW SMI number to port 0xB2 from the guest side is not
              possible from QMP; prints the guest command (outb) and the gdb
              alternative ('set $pc' tricks are NOT used).

Verified against QEMU master (2026-12): q35 'tseg-blackhole' returns 0xffffffff
(hw/pci-host/q35.c blackhole_read), pmemsave -> physical_memory_read ->
address_space_memory (MEMTXATTRS_UNSPECIFIED), gdb/monitor debug reads ->
x86_cpu_translate_for_debug sets attrs = cpu_get_mem_attrs(env) (secure = SMM)
and cpu_memory_rw_debug picks the AS via cpu_asidx_from_attrs, HMP
'info registers' prints "SMM=%d" (target/i386/cpu-dump.c), save state at
SMBASE+0xFE00 with SMBASE at +0xFF00 and revision 0x00020064 at +0xFEFC
(target/i386/tcg/system/smm_helper.c, 64-bit layout).
"""

import argparse
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hyperprobe_tools.qmp import Qmp  # noqa: E402

RANGE_RX = re.compile(r"^\s*([0-9a-f]+)-([0-9a-f]+) \(prio [-\d]+, [^)]+\): (\S+)", re.M)


def smm_flags(q: Qmp):
    out = []
    for c in q.cpus():
        idx = c["cpu-index"]
        q.hmp("cpu %d" % idx)
        regs = q.hmp("info registers")
        m = re.search(r"CPL=(\d).*?SMM=(\d)", regs)
        rip = re.search(r"RIP=([0-9a-f]+)", regs) or re.search(r"EIP=([0-9a-f]+)", regs)
        out.append(
            {
                "cpu": idx,
                "smm": int(m.group(2)) if m else None,
                "cpl": int(m.group(1)) if m else None,
                "rip": int(rip.group(1), 16) if rip else None,
            }
        )
    q.hmp("cpu 0")
    return out


def locate(q: Qmp):
    """Return {'tseg': (base, size) | None, 'smram-low': ..., 'flat': raw} from the flat memory tree."""
    txt = q.hmp("info mtree -f")
    found = {}
    for a, b, name in RANGE_RX.findall(txt):
        lo, hi = int(a, 16), int(b, 16)
        for key in ("tseg-blackhole", "smram-low", "smram-region", "tseg-window"):
            if name.startswith(key) and key not in found:
                found[key] = (lo, hi - lo + 1)
    return found


def dump_file(mem_path: str, base: int, size: int, out: str, below_4g: int) -> None:
    if base >= below_4g:
        raise SystemExit("TSEG above the below-4G split is not handled (q35 TSEG is always below 4G)")
    with open(mem_path, "rb") as f:
        f.seek(base)
        data = f.read(size)
    with open(out, "wb") as f:
        f.write(data)
    print("[smram] %s: %#x bytes from %s @ %#x" % (out, len(data), mem_path, base))


def gdb_script(base: int, size: int, out: str) -> str:
    return (
        "# run while a vCPU is in SMM (e.g. after 'hbreak *SMBASE+0x8000' fired)\n"
        "set pagination off\n"
        "dump binary memory %s %#x %#x\n" % (out, base, base + size)
    )


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--qmp", default="127.0.0.1:4444", help="host:port (hyperprobe qemu --qmp 4444) or unix:/path")
    sub = ap.add_subparsers(dest="op", required=True)
    sub.add_parser("smm-flags")
    sub.add_parser("locate")
    d = sub.add_parser("dump")
    d.add_argument("--method", choices=("file", "gdb", "pmemsave"), default="file")
    d.add_argument("--mem-path", default="/dev/shm/hp-guestram")
    d.add_argument("--below-4g", type=lambda s: int(s, 0), default=0x80000000)
    d.add_argument("--base", type=lambda s: int(s, 0))
    d.add_argument("--size", type=lambda s: int(s, 0))
    d.add_argument("-o", "--out", default="smram.bin")
    t = sub.add_parser("trigger")
    t.add_argument("smi", type=lambda s: int(s, 0), nargs="?", default=0x00)
    a = ap.parse_args(argv)

    if a.op == "trigger":
        print("guest (ring 0):  outb(0x%02x, 0xB2)" % a.smi)
        print("Linux guest   :  printf '\\x%02x' | sudo dd of=/dev/port bs=1 seek=178 count=1" % a.smi)
        print("HyperProbe UI   : SMM tab -> 't' (phase 3: VMM injects OUT 0xB2 on the paused vCPU)")
        return 0
    q = Qmp(a.qmp)
    try:
        if a.op == "smm-flags":
            for c in smm_flags(q):
                print(
                    "cpu%-3d SMM=%s CPL=%s RIP=%s"
                    % (c["cpu"], c["smm"], c["cpl"], hex(c["rip"]) if c["rip"] is not None else "?")
                )
            return 0
        rng = locate(q)
        if a.op == "locate":
            for k, (b, s) in rng.items():
                print("%-15s %#014x size %#x (%d MiB)" % (k, b, s, s >> 20))
            if "tseg-blackhole" not in rng:
                print("no tseg-blackhole in the flat view: TSEG not yet enabled (ESMRAMC.T_EN=0) or smm=off")
            return 0
        base, size = a.base, a.size
        if base is None or size is None:
            if "tseg-blackhole" not in rng:
                raise SystemExit("TSEG not found; pass --base/--size")
            base, size = rng["tseg-blackhole"]
        if a.method == "file":
            dump_file(a.mem_path, base, size, a.out, a.below_4g)
        elif a.method == "gdb":
            path = a.out + ".gdb"
            with open(path, "w") as f:
                f.write(gdb_script(base, size, a.out))
            print("[smram] wrote %s; in gdb (target remote :1234): source %s" % (path, path))
        else:
            q.cmd("pmemsave", val=base, size=size, filename=os.path.abspath(a.out))
            with open(a.out, "rb") as f:
                data = f.read()
            if data and data.count(0xFF) == len(data):
                print(
                    "[smram] WARNING: all 0xFF - pmemsave reads the non-SMM address space and TSEG is closed/locked;"
                    " use --method file or --method gdb"
                )
            else:
                print("[smram] %s: %#x bytes (SMRAM was open)" % (a.out, len(data)))
    finally:
        q.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
