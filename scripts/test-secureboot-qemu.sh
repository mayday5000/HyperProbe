#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
#
# test-secureboot-qemu.sh - Enforcing Secure Boot + swtpm TPM 2.0 smoke test.
# Signs HyperProbe.efi with lab PK/KEK/db keys, enrolls them into OVMF_VARS,
# boots OVMF_CODE.secboot.fd + swtpm headless, and verifies SecureBoot=1 and
# HYPERPROBE: SELFTEST PASS in _run/serial.log.
set -euo pipefail
# shellcheck source=lib/common.sh
. "$(dirname "$0")/lib/common.sh"

hp_need swtpm "apt install swtpm swtpm-tools"
hp_need sbsign "apt install sbsigntool"

"$HP_ROOT/scripts/sign.sh" all
"$HP_ROOT/scripts/run-qemu.sh" --smoke secureboot

grep -q "SecureBoot=1" "$HP_RUN/serial.log" || hp_die "expected SecureBoot=1 in serial.log"
grep -q "HYPERPROBE: SELFTEST PASS" "$HP_RUN/serial.log" || hp_die "expected SELFTEST PASS under Secure Boot"
hp_log "enforcing Secure Boot + TPM 2.0 smoke PASSED"
