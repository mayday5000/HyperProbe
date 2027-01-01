#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
#
# debug-qemu.sh - start QEMU paused with a gdbstub and attach gdb with HyperProbe's helpers.
#
# Usage: scripts/debug-qemu.sh [--attach-only] [--port N] [--smm SMBASE] [svm|vmx|smm|secureboot]
#   --attach-only  QEMU is already running with --gdb; just attach
#   --port N       gdbstub port (default 1234; VMware's debugStub uses 8864)
#   --smm SMBASE   source tools/gdb/smm-step.gdb and break at SMBASE+0x8000 (SMI entry)
#   --ex CMD       extra gdb command (repeatable), e.g. --ex 'info registers rip'
#   --batch        run gdb non-interactively (gdb -batch): execute the --ex commands, detach, exit
# gdb init: tools/gdb/hyperprobe.gdb provides `hp-load <image base>` (the base is printed on the
# serial console as "image base ..."); symbols come from the EDK2 DEBUG build (HyperProbe.debug).
set -euo pipefail
# shellcheck source=lib/common.sh
. "$(dirname "$0")/lib/common.sh"

attach_only=0 port=1234 smbase="" variant=svm batch=0
extra_ex=()
while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) hp_usage; exit 0 ;;
    --attach-only) attach_only=1 ;;
    --port) port="$2"; shift ;;
    --smm) smbase="$2"; shift ;;
    --ex) extra_ex+=(-ex "$2"); shift ;;
    --batch) batch=1 ;;
    svm|vmx|smm|secureboot) variant="$1" ;;
    *) hp_die "unknown option '$1' (see --help)" ;;
  esac
  shift
done

gdb_bin="$(command -v gdb-multiarch || command -v gdb || true)"
[ -n "$gdb_bin" ] || hp_die "gdb not installed (apt install gdb)"

if [ $attach_only = 0 ]; then
  # Own session/process group, so the EXIT trap stops run-qemu.sh, the Python launcher and QEMU together.
  setsid "$HP_ROOT/scripts/run-qemu.sh" --gdb --wait "$variant" > "$HP_RUN/qemu-debug.log" 2>&1 < /dev/null &
  qemu_pid=$!
  trap 'kill -- "-$qemu_pid" 2>/dev/null || kill "$qemu_pid" 2>/dev/null || true' EXIT
  sleep 2
fi

gdb_args=(-q -ex "set pagination off" -ex "target remote :$port" -x "$HP_TOOLS/gdb/hyperprobe.gdb")
if [ -n "$smbase" ]; then
  gdb_args+=(-x "$HP_TOOLS/gdb/smm-step.gdb" -ex "hp-smm-entry $smbase")
fi
gdb_args+=(${extra_ex[@]+"${extra_ex[@]}"})
if [ $batch = 1 ]; then gdb_args=(-batch "${gdb_args[@]}" -ex detach); fi
"$gdb_bin" "${gdb_args[@]}"
