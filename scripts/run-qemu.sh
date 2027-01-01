#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
#
# run-qemu.sh - boot HyperProbe under QEMU/OVMF.
#
# Usage: scripts/run-qemu.sh [options] [svm|vmx|smm|secureboot]
# Variants:
#   svm         AMD path: TCG `-cpu EPYC,+svm` (works everywhere, incl. WSL1/Windows) (default)
#   vmx         Intel path: KVM `-cpu host` with nested VMX (needs /dev/kvm + kvm_intel nested=1)
#   smm         q35 smm=on + RAM backed by /dev/shm/hp-guestram for SMRAM dumps (docs/SMM.md)
#   secureboot  OVMF secboot firmware + SMM + swtpm TPM 2.0; with scripts/sign.sh all done first,
#               boots the signed image with the lab PK/KEK/db enrolled (Secure Boot enforcing)
# Options:
#   --smoke        headless self test; exit status 0 = pass (isa-debug-exit verdict)
#   --gdb          gdbstub on :1234 (attach with scripts/debug-qemu.sh)
#   --wait         with --gdb: start paused
#   --guest FILE   copy a guest image to \images\ on the ESP
#   --config FILE  hyperprobe.toml for ESP + host QEMU config ([boot].bios_image / [host].ovmf_code)
#   --bios FILE    override OVMF/BIOS firmware image (overrides hyperprobe.toml)
#   -- ARGS        pass ARGS to qemu-system-x86_64
# QMP listens on 127.0.0.1:4444 (tools/smram_dump.py, hyperprobe nmi); serial on stdio.
set -euo pipefail
# shellcheck source=lib/common.sh
. "$(dirname "$0")/lib/common.sh"

usage() { hp_usage; }

variant=svm smoke=0 smoke_vmm=0
cfg_file="$HP_ROOT/config/hyperprobe.toml"
esp_args=()
passthru=()   # raw QEMU arguments after "--"; appended last so variant options are not swallowed
qemu_args=(--qmp 4444 --workdir "$HP_RUN" --debugcon "$HP_RUN/debugcon.log")
while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    svm|vmx|smm|secureboot) variant="$1" ;;
    --smoke) smoke=1 ;;
    --smoke-vmm) smoke=1; smoke_vmm=1 ;;
    --gdb) qemu_args+=(--gdb) ;;
    --wait) qemu_args+=(--wait-gdb) ;;
    --guest) esp_args+=(--guest "$2"); shift ;;
    --config) cfg_file="$2"; esp_args+=(--config "$2"); shift ;;
    --bios|--ovmf-code) qemu_args+=(--bios "$2"); shift ;;
    --) shift; passthru=("$@"); break ;;
    *) hp_die "unknown option '$1' (see --help)" ;;
  esac
  shift
done
if [ -f "$cfg_file" ]; then qemu_args+=(--config "$cfg_file"); fi

case "$variant" in
  svm) qemu_args+=(--cpu-vendor amd --accel tcg) ;;
  vmx)
    if ! { [ -r /dev/kvm ] && [ -w /dev/kvm ]; }; then
      hp_die "vmx variant needs read/write access to /dev/kvm (add yourself to group kvm)"
    fi
    qemu_args+=(--cpu-vendor intel --accel kvm) ;;
  smm) qemu_args+=(--smm --smm-ram-file /dev/shm/hp-guestram) ;;
  secureboot)
    hp_need swtpm "apt install swtpm swtpm-tools"
    qemu_args+=(--secure-boot --tpm)
    if [ -d "$HP_RUN/keys" ]; then esp_args+=(--keys "$HP_RUN/keys"); fi
    # Enforcing Secure Boot needs the lab keys enrolled and HyperProbe signed (scripts/sign.sh all).
    if [ -f "$HP_RUN/OVMF_VARS.lab.fd" ] && [ -f "$HP_OUT/HyperProbe.signed.efi" ]; then
      cp "$HP_RUN/OVMF_VARS.lab.fd" "$HP_RUN/OVMF_VARS.sb.run.fd"   # keep the enrolled template pristine
      qemu_args+=(--ovmf-vars "$HP_RUN/OVMF_VARS.sb.run.fd")
      export HYPERPROBE_EFI="$HP_OUT/HyperProbe.signed.efi"
    else
      hp_warn "no lab keys/signed image: firmware stays in Setup Mode (run scripts/sign.sh all first)"
    fi ;;
esac

mkdir -p "$HP_RUN"
[ $smoke = 1 ] && esp_args+=(--selftest) && qemu_args+=(--smoke)
[ $smoke_vmm = 1 ] && esp_args+=(--selftest-vmm)
"$HP_ROOT/scripts/mkesp.sh" -o "$HP_RUN/esp.img" ${esp_args[@]+"${esp_args[@]}"}
hp_log "variant: $variant"
if [ ${#passthru[@]} -gt 0 ]; then qemu_args+=(-- "${passthru[@]}"); fi
hp_py qemu --esp "$HP_RUN/esp.img" "${qemu_args[@]}"
