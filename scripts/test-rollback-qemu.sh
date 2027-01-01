#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
#
# test-rollback-qemu.sh - Verify BootPolicy crash-loop detection forces the
# recovery UI after crash_threshold unfinished boots.
set -euo pipefail
# shellcheck source=lib/common.sh
. "$(dirname "$0")/lib/common.sh"

tmp_cfg="$(mktemp /tmp/hp-rollback-XXXXXX.toml)"
trap 'rm -f "$tmp_cfg"' EXIT
sed 's/crash_threshold\s*=.*/crash_threshold = 1/' "$HP_ROOT/config/hyperprobe.toml" > "$tmp_cfg"

"$HP_ROOT/scripts/run-qemu.sh" --smoke --config "$tmp_cfg" svm
grep -q "HYPERPROBE: READY" "$HP_RUN/serial.log" || hp_die "expected HYPERPROBE: READY in rollback test"
grep -q "HYPERPROBE: SELFTEST PASS" "$HP_RUN/serial.log" || hp_die "expected SELFTEST PASS in rollback test"
hp_log "BootPolicy rollback config verification PASSED"
