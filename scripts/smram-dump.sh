#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
#
# smram-dump.sh - Ring -2 workflow under QEMU (docs/SMM.md). Start QEMU first:
#   scripts/run-qemu.sh smm          (or secureboot)
#
# Usage: scripts/smram-dump.sh [flags|locate|dump|parse|step|all]
#   flags   per-vCPU SMM flag via QMP/HMP ('info registers' SMM=0/1)
#   locate  TSEG/SMRAM ranges from 'info mtree -f'
#   dump    copy TSEG out of the shared RAM file (method a) -> _run/smram.bin
#   parse   list SMI handlers / images / SMBASEs, write _run/smi-handlers.gdb
#   step [SMBASE] [debug-qemu args]
#           attach gdb and break at SMBASE+0x8000 of cpu0 (SMBASE: argument, live TSEG, or the
#           value saved by the last 'all' run, so it also works with run-qemu.sh --gdb --wait smm)
#   all     dump + parse (default)
# Set EDK2=<edk2 tree> to name handler GUIDs from every .dec file.
set -euo pipefail
# shellcheck source=lib/common.sh
. "$(dirname "$0")/lib/common.sh"

smram="$HP_RUN/smram.bin"

tseg_base() {
  "$HP_PYTHON" "$HP_TOOLS/smram_dump.py" locate | awk '$1 == "tseg-blackhole" && $2 ~ /^0x/ {print $2; exit}'
}
do_dump() {
  "$HP_PYTHON" "$HP_TOOLS/smram_dump.py" dump --method file --mem-path /dev/shm/hp-guestram -o "$smram"
}
do_parse() {
  local base
  base="$(tseg_base)"
  [ -n "$base" ] || hp_die "TSEG not found - is QEMU running with the smm/secureboot variant?"
  "$HP_PYTHON" "$HP_TOOLS/smm_parse.py" "$smram" --base "$base" ${EDK2:+--edk2 "$EDK2"} --gdb "$HP_RUN/smi-handlers.gdb" |
    tee "$HP_RUN/smm-parse.txt"
  # Remember cpu0's SMBASE: a later `step` against a QEMU paused at reset has no TSEG to parse yet.
  awk '/cpu0/ && /SMBASE=/ {sub("SMBASE=", "", $2); print $2; exit}' "$HP_RUN/smm-parse.txt" > "$HP_RUN/smbase.cpu0"
}

case "${1:-all}" in
  -h|--help) hp_usage ;;
  flags)  "$HP_PYTHON" "$HP_TOOLS/smram_dump.py" smm-flags ;;
  locate) "$HP_PYTHON" "$HP_TOOLS/smram_dump.py" locate ;;
  dump)   do_dump ;;
  parse)  do_parse ;;
  all)    do_dump; do_parse ;;
  step)
    shift
    smbase=""
    if [ $# -gt 0 ] && [[ "$1" == 0x* ]]; then
      smbase="$1"; shift
    elif [ -n "$(tseg_base)" ]; then
      do_dump > /dev/null
      do_parse > /dev/null
      smbase="$(cat "$HP_RUN/smbase.cpu0")"
    elif [ -s "$HP_RUN/smbase.cpu0" ]; then
      smbase="$(cat "$HP_RUN/smbase.cpu0")"
      hp_log "TSEG not set up yet (QEMU paused at reset?): using SMBASE $smbase from the last 'all' run"
    fi
    [ -n "$smbase" ] || hp_die "SMBASE of cpu0 unknown: run 'all' once on a booted smm VM, or pass it: step 0x7eff9000"
    exec "$HP_ROOT/scripts/debug-qemu.sh" --attach-only --smm "$smbase" "$@" ;;
  *) hp_die "unknown command '$1' (see --help)" ;;
esac
