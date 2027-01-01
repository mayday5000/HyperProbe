# hyperprobe.gdb - symbols for HyperProbe.efi (EDK2 DEBUG build: HyperProbe.debug is an ELF with DWARF).
# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
#   (gdb) hp-load 0x1e2b9000          # base from the serial log line "image base ..."
# The standalone Makefile build is stripped; use ./scripts/build.sh edk2 DEBUG for source-level gdb.
set architecture i386:x86-64
define hp-load
  # EDK2 GCC5 links at 0 with .text at 0x240 (header size); add-symbol-file -o applies the load bias.
  add-symbol-file _edk2ws/Build/HyperProbePkg/DEBUG_GCC5/X64/HyperProbePkg/Application/HyperProbe/HyperProbe/DEBUG/HyperProbe.debug -o $arg0
end
document hp-load
Load HyperProbe.debug at the runtime image base printed by HyperProbe ("image base").
end
