@echo -off
# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
# UEFI shell auto-start: find the volume holding HyperProbe and run it.
# Press any key during the shell's 5 s countdown to stay in the shell instead.
for %i in 0 1 2 3 4 5 6 7 8 9
  if exist fs%i:\EFI\HyperProbe\HyperProbe.efi then
    fs%i:
    cd \EFI\HyperProbe
    HyperProbe.efi
    goto END
  endif
endfor
echo "HyperProbe.efi not found on fs0..fs9"
:END
