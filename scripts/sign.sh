#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
#
# sign.sh - Secure Boot lab workflow: generate keys, sign HyperProbe, build enrolled OVMF VARS.
#
# Usage: scripts/sign.sh [keys|sign|vars|all] [--ms]
#   keys   generate PK/KEK/db test keys + ESL/.auth in _run/keys (never use these in production)
#   sign   Authenticode-sign HyperProbe.efi with db.key -> _out/HyperProbe.signed.efi
#   vars   OVMF_VARS with the lab keys enrolled -> _run/OVMF_VARS.lab.fd
#          --ms also enrolls the Microsoft KEK/db so shim/Windows still boot
#   all    keys + sign + vars (default)
# Signing uses sbsign or osslsigncode when present (tools/hyperprobe_tools/sbkeys.py).
set -euo pipefail
# shellcheck source=lib/common.sh
. "$(dirname "$0")/lib/common.sh"

keys="$HP_RUN/keys"
cmd="${1:-all}"
ms=()
[ "${2:-}" = "--ms" ] && ms=(--ms)

do_keys() { mkdir -p "$keys"; hp_py keys gen "$keys"; hp_py keys auth "$keys"; }
do_sign() {
  [ -f "$keys/db.key" ] || hp_die "no lab keys - run '$0 keys' first"
  hp_py sign --key "$keys/db.key" --cert "$keys/db.crt" --out "$HP_OUT/HyperProbe.signed.efi" "$(hp_efi)"
}
do_vars() { hp_py vars --keys "$keys" ${ms[@]+"${ms[@]}"} --out "$HP_RUN/OVMF_VARS.lab.fd"; }

case "$cmd" in
  -h|--help) hp_usage ;;
  keys) do_keys ;;
  sign) do_sign ;;
  vars) do_vars ;;
  all)  do_keys; do_sign; do_vars ;;
  *) hp_die "unknown command '$cmd' (see --help)" ;;
esac
