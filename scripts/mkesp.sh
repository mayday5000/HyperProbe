#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
#
# mkesp.sh - build a GPT disk image with a FAT32 ESP holding HyperProbe.
#
# Usage: scripts/mkesp.sh [-o OUT] [--selftest] [--guest FILE]... [--keys DIR] [-- extra esp args]
#   -o OUT        output image (default _run/esp.img)
#   --config FILE hyperprobe.toml to install (default config/hyperprobe.toml)
#   --selftest    set [debug] selftest = true in the ESP's config copy (CI)
#   --guest FILE  copy a guest .iso/.efi/kernel to \images\ (repeatable)
#   --keys DIR    copy Secure Boot .auth/.esl/.cer files to \EFI\HyperProbe\keys\
# Layout: \EFI\BOOT\BOOTX64.EFI (HyperProbe), \EFI\HyperProbe\{HyperProbe.efi,hyperprobe.toml}.
# The FAT/GPT writer is pure Python (tools/hyperprobe_tools/fatimg.py, gpt.py): no root, no mtools.
set -euo pipefail
# shellcheck source=lib/common.sh
. "$(dirname "$0")/lib/common.sh"

out="$HP_RUN/esp.img" config="$HP_ROOT/config/hyperprobe.toml"
args=()
while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) hp_usage; exit 0 ;;
    -o) out="$2"; shift ;;
    --config) config="$(realpath "$2")"; shift ;;
    --selftest) args+=(--selftest) ;;
    --selftest-vmm) args+=(--selftest-vmm) ;;
    --guest) args+=(--guest "$(realpath "$2")"); shift ;;
    --keys) args+=(--keys "$(realpath "$2")"); shift ;;
    --) shift; args+=("$@"); break ;;
    *) hp_die "unknown option '$1' (see --help)" ;;
  esac
  shift
done
mkdir -p "$(dirname "$out")"
out="$(realpath -m "$out")"
hp_py esp --efi "$(hp_efi)" --config "$config" ${args[@]+"${args[@]}"} --out "$out"
