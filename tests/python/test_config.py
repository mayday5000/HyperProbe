# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
"""Tests for hyperprobe.toml validation (tools/hyperprobe_tools/config.py).

The same grammar is implemented by the firmware (Core/Config.c,
HyperProbeCxxLib/Debug/BreakPolicy.cpp); these tests pin the host side.
"""

import os

from hyperprobe_tools import config

SAMPLE = os.path.join(os.path.dirname(__file__), "..", "..", "config", "hyperprobe.toml")


def _validate(text: str):
    return config.validate(config.loads(text))


def test_sample_config_is_valid():
    errors, _warnings = config.validate(config.load(SAMPLE))
    assert errors == []


def test_break_rules_accept_documented_forms():
    errors, _ = _validate(
        '[break]\nring3 = "process:\\"systemd\\""\nring0 = "symbol:\\"start_kernel\\""\n'
        'ring_1 = "exit:\\"cpuid,msr,ept-violation\\""\nring_2 = "smi:0xB2"\nring_3 = "me-psp-access"\n'
    )
    assert errors == []


def test_break_rules_reject_unknown_values_and_keys():
    errors, _ = _validate('[break]\nring0 = "sometimes"\nring9 = "off"\n')
    assert any("ring0" in e for e in errors)
    assert any("ring9" in e for e in errors)


def test_platform_section():
    assert _validate('[platform]\nsmu = "auto"\nsmu_writes = false\n')[0] == []
    errors, _ = _validate('[platform]\nsmu = "maybe"\n')
    assert errors
    _, warnings = _validate("[platform]\nsmu_writes = true\n")
    assert any("smu_writes" in w for w in warnings)


def test_ui_mode_values():
    assert _validate('[ui]\nmode = "always"\n')[0] == []
    assert _validate('[ui]\nmode = "sometimes"\n')[0]


def test_vtl_and_session_break_rules():
    assert _validate('[vmm]\nvsm_mode = "auto"\nnested_virt = true\nevmcs_mode = "disable"\n[break]\nvtl = "vtl:1"\nsession = "session:0"\n')[0] == []
    assert _validate('[vmm]\nvsm_mode = "l1"\nnested_vmx = false\nevmcs_mode = "parse"\n[break]\nvtl = "vtl:0"\nsession = "session:4"\n')[0] == []
    assert _validate('[break]\nvtl = "vtl:any"\nsession = "session:any"\n')[0] == []
    assert _validate('[vmm]\nvsm_mode = "invalid"\n')[0]
    assert _validate('[vmm]\nevmcs_mode = "bogus"\n')[0]
    assert _validate('[vmm]\nnested_virt = "yes"\n')[0]
    assert _validate('[break]\nvtl = "vtl:2"\n')[0]
    assert _validate('[break]\nsession = "session:abc"\n')[0]


def test_boot_target_arch_and_attached_uefi_file():
    errs, warns = _validate('[boot]\ntarget_arch = "x86_64"\ntarget_file = \'fs1:\\EFI\\BOOT\\BOOTX64.EFI\'\n')
    assert errs == []
    assert warns == []
    errs2, _ = _validate('[boot]\ntarget_arch = "aarch64"\ntarget_file = \'fs0:\\images\\kernel.efi\'\n')
    assert errs2 == []
    errs3, _ = _validate('[boot]\ntarget_arch = "sparc99"\n')
    assert any("target_arch" in e for e in errs3)
    errs4, _ = _validate('[target.bad]\nkind = "efi"\narch = "mips99"\npath = \'\\a.efi\'\n')
    assert any("arch" in e for e in errs4)


def test_boot_bios_image_and_host_ovmf_validation():
    errs, _ = _validate('[boot]\nbios_image = \'fs1:\\FIRMWARE\\OVMF.fd\'\n[host]\novmf_code = "/usr/share/OVMF/OVMF_CODE.fd"\novmf_vars = "/usr/share/OVMF/OVMF_VARS.fd"\n')
    assert errs == []
    errs_bad, _ = _validate('[boot]\nbios_image = 123\n[host]\novmf_code = true\n')
    assert any("bios_image" in e for e in errs_bad)
    assert any("ovmf_code" in e for e in errs_bad)
