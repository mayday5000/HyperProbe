# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
"""VMware Workstation/Player .vmx generator for HyperProbe (nested VT-x/AMD-V).

The VM boots our hybrid ISO (CD) and/or a raw GPT ESP image wrapped in a
monolithicFlat .vmdk descriptor (no conversion, the raw file stays usable by
QEMU). The VMware gdb stub (debugStub.*) gives a second, hypervisor-independent
debugger: `target remote :8864` from gdb on the host.
"""

from __future__ import annotations

import os
from typing import Dict, Optional


def vmdk_descriptor(raw_image: str) -> str:
    sectors = os.path.getsize(raw_image) // 512
    cyl = max(1, sectors // (255 * 63))
    return "\n".join(
        [
            "# Disk DescriptorFile",
            "version=1",
            "CID=fffffffe",
            "parentCID=ffffffff",
            'createType="monolithicFlat"',
            "",
            "# Extent description",
            'RW %d FLAT "%s" 0' % (sectors, os.path.basename(raw_image)),
            "",
            "# The Disk Data Base",
            "#DDB",
            'ddb.adapterType = "lsilogic"',
            'ddb.geometry.cylinders = "%d"' % cyl,
            'ddb.geometry.heads = "255"',
            'ddb.geometry.sectors = "63"',
            'ddb.virtualHWVersion = "19"',
            "",
        ]
    )


def write_vm(
    out_dir: str,
    name: str = "HyperProbe",
    iso: Optional[str] = None,
    esp_raw: Optional[str] = None,
    memory_mb: int = 4096,
    cpus: int = 2,
    secure_boot: bool = False,
    guest_os: str = "other5xlinux-64",
    debug_stub_port: int = 8864,
    serial: str = "file",
    hide_hv_bit: bool = False,
    restrict_backdoor: bool = False,
    hw_version: int = 19,
    extra: Optional[Dict[str, str]] = None,
) -> str:
    os.makedirs(out_dir, exist_ok=True)
    v: Dict[str, str] = {
        ".encoding": "UTF-8",
        "config.version": "8",
        "virtualHW.version": str(hw_version),
        "displayName": name,
        "guestOS": guest_os,
        "firmware": "efi",
        "uefi.secureBoot.enabled": "TRUE" if secure_boot else "FALSE",
        "memsize": str(memory_mb),
        "numvcpus": str(cpus),
        "cpuid.coresPerSocket": str(cpus),
        # nested virtualization: required so HyperProbe sees VMX/SVM inside the VM
        "vhv.enable": "TRUE",
        "vpmc.enable": "FALSE",
        # VMware gdb stub (debug the VM - i.e. HyperProbe + guest - from the host)
        "debugStub.listen.guest64": "TRUE",
        "debugStub.port.guest64": str(debug_stub_port),
        "debugStub.hideBreakpoints": "TRUE",
        "pciBridge0.present": "TRUE",
        "pciBridge4.present": "TRUE",
        "pciBridge4.virtualDev": "pcieRootPort",
        "pciBridge4.functions": "8",
        "usb.present": "TRUE",
        "ehci.present": "TRUE",
        "usb_xhci.present": "TRUE",
        "tools.syncTime": "FALSE",
        "bios.bootDelay": "2000",
    }
    if hide_hv_bit:
        v["hypervisor.cpuid.v0"] = "FALSE"  # guest sees no "VMwareVMware" leaf / HV bit
    if restrict_backdoor:
        v["monitor_control.restrict_backdoor"] = "TRUE"  # outer VMware ignores port 0x5658 from CPL3
    if iso:
        v.update(
            {
                "sata0.present": "TRUE",
                "sata0:0.present": "TRUE",
                "sata0:0.deviceType": "cdrom-image",
                "sata0:0.fileName": os.path.abspath(iso),
                "sata0:0.startConnected": "TRUE",
            }
        )
    if esp_raw:
        desc = os.path.join(out_dir, name + "-esp.vmdk")
        with open(desc, "w") as f:
            f.write(vmdk_descriptor(esp_raw))
        rel = os.path.join(out_dir, os.path.basename(esp_raw))
        if os.path.abspath(esp_raw) != os.path.abspath(rel):
            import shutil

            shutil.copyfile(esp_raw, rel)
        v.update(
            {
                "scsi0.present": "TRUE",
                "scsi0.virtualDev": "lsisas1068",
                "scsi0:0.present": "TRUE",
                "scsi0:0.fileName": os.path.basename(desc),
            }
        )
    if serial == "file":
        v.update(
            {
                "serial0.present": "TRUE",
                "serial0.fileType": "file",
                "serial0.fileName": "serial.log",
                "serial0.yieldOnMsrRead": "TRUE",
            }
        )
    elif serial.startswith("pipe:"):
        v.update(
            {
                "serial0.present": "TRUE",
                "serial0.fileType": "pipe",
                "serial0.fileName": serial[5:],
                "serial0.pipe.endPoint": "server",
                "serial0.tryNoRxLoss": "TRUE",
            }
        )
    v.update(extra or {})
    path = os.path.join(out_dir, name + ".vmx")
    with open(path, "w", newline="\r\n") as f:
        for k, val in v.items():
            f.write('%s = "%s"\n' % (k, val))
    return path
