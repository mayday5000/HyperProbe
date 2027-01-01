# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
"""OVMF variable store preparation.

Preferred: virt-firmware (`pip install virt-firmware`, Red Hat's
virt-fw-vars) to enroll PK/KEK/db into a copy of OVMF_VARS and enable Secure
Boot non-interactively. Fallbacks: distro pre-enrolled stores (OVMF_VARS.ms.fd
with Microsoft keys, OVMF_VARS.snakeoil.fd), or manual enrollment through the
OVMF setup UI (Device Manager > Secure Boot Configuration > Custom mode) using
the .auth/.esl/.cer files that `hyperprobe esp --keys` copies onto the ESP.
"""

from __future__ import annotations

import os
import shutil
from typing import List, Optional

from .sbkeys import HYPERPROBE_OWNER
from .util import die, first_existing, log, run, which

OVMF_SEARCH = {
    "code": [
        "/usr/share/OVMF/OVMF_CODE_4M.fd",
        "/usr/share/OVMF/OVMF_CODE.fd",
        "/usr/share/edk2/ovmf/OVMF_CODE.fd",
        "/usr/share/qemu/OVMF.fd",
        r"C:\Program Files\qemu\share\edk2-x86_64-code.fd",
    ],
    "code-secboot": [
        "/usr/share/OVMF/OVMF_CODE_4M.secboot.fd",
        "/usr/share/OVMF/OVMF_CODE.secboot.fd",
        "/usr/share/edk2/ovmf/OVMF_CODE.secboot.fd",
        r"C:\Program Files\qemu\share\edk2-x86_64-secure-code.fd",
    ],
    "vars": [
        "/usr/share/OVMF/OVMF_VARS_4M.fd",
        "/usr/share/OVMF/OVMF_VARS.fd",
        "/usr/share/edk2/ovmf/OVMF_VARS.fd",
        r"C:\Program Files\qemu\share\edk2-i386-vars.fd",
    ],
    "vars-ms": [
        "/usr/share/OVMF/OVMF_VARS_4M.ms.fd",
        "/usr/share/OVMF/OVMF_VARS.ms.fd",
        "/usr/share/edk2/ovmf/OVMF_VARS.secboot.fd",
    ],
}


def find_ovmf(kind: str) -> Optional[str]:
    return first_existing(OVMF_SEARCH[kind])


def make_vars(
    out: str,
    template: Optional[str] = None,
    key_dir: Optional[str] = None,
    ms_keys: bool = False,
    extra_db: List[str] = (),
) -> str:
    """Create a writable VARS file. With key_dir: enroll lab PK/KEK/db and turn SB on."""
    template = template or find_ovmf("vars-ms" if ms_keys and not key_dir else "vars")
    if not template:
        die("no OVMF VARS template found; install ovmf (apt install ovmf) or pass --template")
    if not key_dir:
        shutil.copyfile(template, out)
        log("copied %s -> %s" % (template, out))
        return out
    tool = which("virt-fw-vars")
    if not tool:
        die("virt-fw-vars not found: `pip install virt-firmware` (or use --ms-keys / enroll via OVMF setup UI)")
    g = str(HYPERPROBE_OWNER)
    cmd = [tool, "--input", template, "--output", out]
    if ms_keys:
        # Microsoft KEK 2011+2023 and db (Windows PCA 2011, UEFI CA 2011/2023, Option ROM CA 2023)
        # next to the lab keys, so shim-signed distros and Windows still boot.
        cmd += ["--enroll-microsoft", "--microsoft-kek", "all", "--microsoft-db", "all"]
    cmd += [
        "--set-pk",
        g,
        os.path.join(key_dir, "PK.crt"),
        "--add-kek",
        g,
        os.path.join(key_dir, "KEK.crt"),
        "--add-db",
        g,
        os.path.join(key_dir, "db.crt"),
    ]
    for c in extra_db:
        cmd += ["--add-db", g, c]
    mok = os.path.join(key_dir, "MOK.crt")
    if os.path.exists(mok):
        cmd += ["--add-mok", g, mok]  # MokList for shim (lab MOK)
    cmd += ["--secure-boot"]
    run(cmd)
    return out
