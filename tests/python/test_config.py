# SPDX-License-Identifier: MIT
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
