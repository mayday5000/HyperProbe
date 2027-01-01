#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
#
# run-petalinux-qemu.sh - boot a PetaLinux project on AMD's QEMU fork, or on the real board
# over JTAG, with the console/gdb wiring HyperProbe's companion tooling expects.
#
# Usage: scripts/run-petalinux-qemu.sh [options] PROJECT_DIR
#   --kernel        boot image.ub / Image directly (default)
#   --u-boot        boot through BOOT.BIN -> U-Boot -> boot.scr -> image.ub
#   --prebuilt N    use the BSP's pre-built images (petalinux-boot --prebuilt N)
#   --gdb PORT      expose the QEMU gdbstub on PORT (default 9000; attach gdb-multiarch to it)
#   --jtag HOST:P   boot the real board through hw_server (xsdb) instead of QEMU (e.g. Ultra96)
#   --dry-run       print the petalinux-boot command only
# Requirements (not bundled): the PetaLinux tools installed from AMD (account required) and
# sourced (`source <petalinux>/settings.sh`), a project created from the board BSP
# (`petalinux-create -t project -s <board>.bsp`) and built (`petalinux-build`). The tools bring
# qemu-xilinx (ZynqMP machine with the PMU/MicroBlaze co-simulation). Host OS: one of the
# Ubuntu/RHEL releases listed for your PetaLinux version in UG1144 "Installation Requirements".
# Note: AMD has superseded PetaLinux with the Yocto-based Embedded Development Framework (EDF,
# from Vivado 2025.1); see docs/EMBEDDED.md.
set -euo pipefail
# shellcheck source=lib/common.sh
. "$(dirname "$0")/lib/common.sh"

boot=--kernel prebuilt="" gdb_port=9000 jtag="" dry=0 project=""
while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) hp_usage; exit 0 ;;
    --kernel) boot=--kernel ;;
    --u-boot) boot=--u-boot ;;
    --prebuilt) prebuilt="$2"; shift ;;
    --gdb) gdb_port="$2"; shift ;;
    --jtag) jtag="$2"; shift ;;
    --dry-run) dry=1 ;;
    -*) hp_die "unknown option '$1' (see --help)" ;;
    *) project="$1" ;;
  esac
  shift
done
[ -n "$project" ] || { hp_usage; exit 2; }
[ -d "$project/project-spec" ] || hp_die "$project is not a PetaLinux project (no project-spec/)"
if [ $dry = 0 ]; then
  hp_need petalinux-boot "install PetaLinux from AMD and source its settings.sh"
fi

# Newer PetaLinux releases use sub-commands (`petalinux-boot qemu ...`), older ones use flags
# (`petalinux-boot --qemu ...`). Pick the form the installed tool understands.
style=flags
if command -v petalinux-boot >/dev/null 2>&1 && petalinux-boot --help 2>&1 | grep -Eq '^[[:space:]]+qemu[[:space:]]'; then
  style=subcmd
fi

cmd=(petalinux-boot)
if [ -n "$jtag" ]; then
  if [ $style = subcmd ]; then cmd+=(jtag); else cmd+=(--jtag); fi
  cmd+=("$boot" --hw_server-url "$jtag")
else
  if [ $style = subcmd ]; then cmd+=(qemu); else cmd+=(--qemu); fi
  cmd+=("$boot" --qemu-args "-gdb tcp::${gdb_port}")
fi
if [ -n "$prebuilt" ]; then cmd+=(--prebuilt "$prebuilt"); fi

hp_log "project: $project ($style syntax)"
hp_log "\$ ${cmd[*]}"
[ $dry = 1 ] && exit 0
cd "$project"
exec "${cmd[@]}"
