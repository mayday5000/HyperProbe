#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
#
# mkiso.sh - build a hybrid ISO (El Torito UEFI boot image + ISO 9660) with HyperProbe.
#
# Usage: scripts/mkiso.sh [-o OUT] [--guest FILE]... [-- extra iso args]
#   -o OUT        output ISO (default _out/hyperprobe.iso)
#   --guest FILE  copy a guest image to \images\ (repeatable)
# Write to USB with: sudo dd if=_out/hyperprobe.iso of=/dev/sdX bs=4M conv=fsync
# Boot in VMware/VirtualBox/QEMU as a CD. ISO writer: tools/hyperprobe_tools/isoimg.py.
set -euo pipefail
# shellcheck source=lib/common.sh
. "$(dirname "$0")/lib/common.sh"

out="$HP_OUT/hyperprobe.iso"
args=()
while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) hp_usage; exit 0 ;;
    -o) out="$2"; shift ;;
    --guest) args+=(--guest "$(realpath "$2")"); shift ;;
    --) shift; args+=("$@"); break ;;
    *) hp_die "unknown option '$1' (see --help)" ;;
  esac
  shift
done
mkdir -p "$(dirname "$out")"
out="$(realpath -m "$out")"
hp_py iso --efi "$(hp_efi)" --config "$HP_ROOT/config/hyperprobe.toml" ${args[@]+"${args[@]}"} --out "$out"
