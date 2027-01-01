# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
"""hyperprobe_tools - host-side build/run tooling for HyperProbe.

Pure Python 3.8+ (stdlib only). Optional accelerators/backends are used when
present: pycdlib (ISO with Joliet/Rock Ridge), virt-firmware (OVMF variable
store enrollment), sbsigntools/osslsigncode (Authenticode signing), openssl
(key generation / PKCS#7 for .auth files), qemu-system-*, swtpm.

Everything here was written from public specifications (UEFI 2.10, ECMA-119,
El Torito 1.0, Microsoft FAT32 spec, Linux BTF docs, PE/COFF); see
THIRD_PARTY_NOTICES.md for the projects whose *ideas* we followed.
"""

__version__ = "0.1.0.dev0"
