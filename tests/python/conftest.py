# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
"""pytest configuration: make tools/ importable (hyperprobe_tools, smm_parse, smram_dump)."""

import os
import sys

TOOLS = os.path.join(os.path.dirname(__file__), "..", "..", "tools")
sys.path.insert(0, os.path.abspath(TOOLS))
