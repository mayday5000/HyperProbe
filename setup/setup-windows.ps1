# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
<#
.SYNOPSIS
    Check (default) or install (-Install) the Windows side of the HyperProbe lab.

.DESCRIPTION
    Report-only by default: CPU virtualization flags, Secure Boot state, Hyper-V/VBS status
    (must be OFF for VMware nested VT-x/AMD-V), WSL distributions, and the host tools
    (Python 3.8+, QEMU for Windows, VMware, VS Code, git).

    -Install uses winget to add Python, QEMU and VS Code (small, user-level packages).
    It never changes Hyper-V/VBS/HVCI: that alters the Windows security posture, so the
    report only prints the steps. The C/C++/NASM toolchain lives in WSL: run
    `wsl bash ./setup/setup-linux.sh` there.

    Based on the Windows lab notes of the Intel/UEFI hypervisor course (ideas only):
    VMware nested VT-x needs Hyper-V/VBS fully off, WSL builds the EFI image, VMware gdb stub on :8864.

.PARAMETER Install
    Install the small winget packages listed above.

.EXAMPLE
    .\setup\setup-windows.ps1
#>
[CmdletBinding()]
param([switch]$Install)
Set-StrictMode -Version Latest

# Coloured status helpers.
function Ok([string]$m)   { Write-Host "  OK   $m" -ForegroundColor Green }
function Miss([string]$m) { Write-Host "  MISS $m" -ForegroundColor Yellow }
function Warn([string]$m) { Write-Host "  WARN $m" -ForegroundColor Magenta }
Write-Host "== CPU / firmware"
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
"  $($cpu.Name)  VirtualizationFirmwareEnabled=$($cpu.VirtualizationFirmwareEnabled)  SLAT=$($cpu.SecondLevelAddressTranslationExtensions)"
try { $sb = Confirm-SecureBootUEFI; "  Secure Boot: $sb" } catch { "  Secure Boot: unknown (run elevated)" }
Write-Host "== Hyper-V / VBS (must be OFF for VMware nested VT-x/AMD-V)"
$dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction SilentlyContinue
if ($dg) { "  VBS status=$($dg.VirtualizationBasedSecurityStatus) (0=off) services running=$($dg.SecurityServicesRunning -join ',')" }
# bcdedit needs an elevated prompt; without it the line is simply missing.
$hl = (bcdedit /enum '{current}' 2>$null | Select-String hypervisorlaunchtype)
if ($hl) { "  $hl".Trim() } else { "  hypervisorlaunchtype: (needs elevation or not set)" }
if ($dg -and $dg.VirtualizationBasedSecurityStatus -ne 0) {
  Warn "VBS/HVCI is on -> VMware runs on top of Hyper-V (no nested VT-x for HyperProbe). To disable:"
  "        Core isolation > Memory integrity OFF; Windows features: Hyper-V, Virtual Machine Platform,"
  "        Windows Hypervisor Platform, Application Guard OFF; 'bcdedit /set hypervisorlaunchtype off';"
  "        HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard EnableVirtualizationBasedSecurity=0 (+Scenarios). Reboot."
  "        Note: WSL2 needs Virtual Machine Platform; WSL1 does not (the course uses WSL1)."
} else { Ok "no VBS reported" }
Write-Host "== WSL (WSL1 or WSL2; WSL2 needs Virtual Machine Platform, which conflicts with nested VT-x)"
$d = (wsl -l -v 2>$null) -replace "`0",""
if ($d) { $d | ForEach-Object { "  $_" } } else { Miss "WSL not installed" }
Write-Host "== tools"
foreach ($t in @(@("python","Python 3.8+ (tools/)"), @("py","Python launcher"), @("qemu-system-x86_64","QEMU for Windows"), @("code","VS Code"), @("git","git"))) {
  $c = Get-Command $t[0] -ErrorAction SilentlyContinue
  if ($c) { Ok "$($t[1]): $($c.Source)" }
  elseif ($t[0] -eq "qemu-system-x86_64" -and (Test-Path "C:\Program Files\qemu\qemu-system-x86_64.exe")) { Ok "$($t[1]): not on PATH, default install used by run-qemu.ps1" }
  else { Miss $t[1] } }
foreach ($p in @("C:\Program Files\qemu\qemu-system-x86_64.exe", "C:\Program Files (x86)\VMware\VMware Workstation\vmware.exe", "C:\Program Files (x86)\VMware\VMware Player\vmplayer.exe")) {
  if (Test-Path $p) { Ok $p } }
if (Test-Path "C:\Program Files\qemu\qemu-system-x86_64.exe") {
  $qv = & "C:\Program Files\qemu\qemu-system-x86_64.exe" --version | Select-Object -First 1
  "  $qv"
  if ($qv -match 'version (\d+)\.' -and [int]$Matches[1] -lt 8) {
    Miss "QEMU $($Matches[1]).x is old; the scripts are tested with QEMU 10 (current build: https://qemu.weilnetz.de/w64/)"
  }
}
if ($Install) {
  Write-Host "== installing (winget, user scope where possible)"
  winget install -e --id Python.Python.3.12 --accept-package-agreements --accept-source-agreements
  winget install -e --id SoftwareFreedomConservancy.QEMU --accept-package-agreements --accept-source-agreements
  winget install -e --id Microsoft.VisualStudioCode --accept-package-agreements --accept-source-agreements
  "  WSL build deps: wsl -d Ubuntu -- bash ./setup/setup-linux.sh --install"
} else { "`nreport only. -Install adds Python/QEMU/VS Code via winget; Linux deps: wsl bash ./setup/setup-linux.sh --install" }
