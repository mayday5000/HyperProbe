#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
#
# debug-vmware.sh - attach gdb to a VMware VM's debug stub (Workstation/Player).
#
# Usage: scripts/debug-vmware.sh [HOST]
#   HOST  machine running VMware (default 127.0.0.1; from WSL2 use the Windows host IP)
# The .vmx needs: debugStub.listen.guest64 = "TRUE" (port 8864) and, for remote attach,
# debugStub.listen.guest64.remote = "TRUE". `hyperprobe vmx` generates these lines.
set -euo pipefail
# shellcheck source=lib/common.sh
. "$(dirname "$0")/lib/common.sh"

case "${1:-}" in -h|--help) hp_usage; exit 0 ;; esac
host="${1:-127.0.0.1}"
gdb_bin="$(command -v gdb-multiarch || command -v gdb || true)"
[ -n "$gdb_bin" ] || hp_die "gdb not installed (apt install gdb)"
exec "$gdb_bin" -q -ex "set pagination off" -ex "target remote $host:8864" -x "$HP_TOOLS/gdb/hyperprobe.gdb"
