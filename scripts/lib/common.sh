#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
#
# common.sh - shared helpers for scripts/*.sh (sourced, never executed).
#
# Provides:
#   HP_ROOT, HP_TOOLS, HP_OUT, HP_RUN   repository paths
#   hp_log / hp_warn / hp_die            consistent, coloured messages on stderr
#   hp_need CMD [hint]                   fail early with an install hint
#   hp_py ARGS...                        run the Python host tooling (tools/hyperprobe_tools)
#   hp_efi                               path of the newest HyperProbe.efi (standalone or EDK2)
#   hp_usage                             print the calling script's usage header

# shellcheck disable=SC2034  # variables are used by the sourcing scripts
HP_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
HP_TOOLS="$HP_ROOT/tools"
HP_OUT="$HP_ROOT/_out"
HP_RUN="$HP_ROOT/_run"
HP_PYTHON="${PYTHON:-python3}"

# hp_usage - print the calling script's header comment (from line 5 to the first non-comment
# line, i.e. after the shebang/SPDX/Author lines) without the leading "# ".
hp_usage() {
  awk 'NR < 5 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"
}

hp_log()  { printf '\033[36m[hyperprobe]\033[0m %s\n' "$*" >&2; }
hp_warn() { printf '\033[33m[hyperprobe] warning:\033[0m %s\n' "$*" >&2; }
hp_die()  { printf '\033[31m[hyperprobe] error:\033[0m %s\n' "$*" >&2; exit 1; }

# hp_need CMD [HINT] - abort with HINT when CMD is not on PATH.
hp_need() {
  command -v "$1" >/dev/null 2>&1 || hp_die "'$1' not found${2:+ ($2)}"
}

# hp_py ARGS... - run `python3 -m hyperprobe_tools ARGS...` from tools/.
hp_py() {
  (cd "$HP_TOOLS" && "$HP_PYTHON" -m hyperprobe_tools "$@")
}

# hp_efi - print the HyperProbe.efi to use: $HYPERPROBE_EFI, else _out/, else EDK2 DEBUG build.
hp_efi() {
  local c
  for c in "${HYPERPROBE_EFI:-}" "$HP_OUT/HyperProbe.efi" \
           "${WORKSPACE:-$HP_ROOT/_edk2ws}/Build/HyperProbePkg/DEBUG_GCC5/X64/HyperProbe.efi"; do
    if [ -n "$c" ] && [ -f "$c" ]; then printf '%s\n' "$c"; return 0; fi
  done
  hp_die "HyperProbe.efi not found - run 'make' (or scripts/build.sh edk2) first"
}
