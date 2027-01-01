# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
<#
.SYNOPSIS
    Boot HyperProbe under QEMU for Windows (TCG) - PowerShell twin of scripts/run-qemu.sh.

.DESCRIPTION
    Builds _out\HyperProbe.efi through WSL (scripts/build.sh) when it is missing, builds the ESP
    with the pure-Python tooling (Windows Python 3.8+, tools\hyperprobe_tools), then starts
    qemu-system-x86_64.exe.

    Variants (same names as run-qemu.sh):
      svm         AMD path, TCG `-cpu EPYC,+svm` (default; works on any host)
      vmx         Intel VT-x path. QEMU on Windows (TCG/WHPX) cannot expose VMX to a guest,
                  so this variant stops and points at VMware nested VT-x (`hyperprobe vmx`).
      smm         q35 smm=on + guest RAM in _run\guestram.bin (Ring -2 lab, docs/SMM.md)
      secureboot  OVMF secboot firmware + SMM (swtpm is not available on Windows: no TPM)

.PARAMETER Variant
    svm | vmx | smm | secureboot.
.PARAMETER Smoke
    Headless self-test run: [debug] selftest = true, isa-debug-exit; exit code 0 on PASS.
.PARAMETER Gdb
    Enable the QEMU gdbstub on :1234.
.PARAMETER Wait
    With -Gdb: freeze the CPU until gdb continues (-S).
.PARAMETER Guest
    Extra file to place on the ESP (e.g. a kernel or ISO to chain-load).
.PARAMETER Config
    Path to hyperprobe.toml (default: config\hyperprobe.toml). Controls ESP config and [boot].bios_image / [host].ovmf_code.
.PARAMETER Bios
    Override OVMF/BIOS firmware .fd image passed to QEMU (overrides hyperprobe.toml).

.EXAMPLE
    .\scripts\run-qemu.ps1 -Smoke
.EXAMPLE
    .\scripts\run-qemu.ps1 smm -Gdb -Wait -Bios C:\ovmf\OVMF_CODE.fd
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)][ValidateSet("svm", "vmx", "smm", "secureboot")][string]$Variant = "svm",
    [switch]$Smoke,
    [switch]$Gdb,
    [switch]$Wait,
    [string]$Guest = "",
    [string]$Config = "",
    [string]$Bios = ""
)
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
$Run = Join-Path $Root "_run"
New-Item -ItemType Directory -Force $Run | Out-Null
$Efi = Join-Path $Root "_out\HyperProbe.efi"

if ($Variant -eq "vmx") {
    Write-Error ("QEMU on Windows cannot expose VT-x to a guest (TCG has no VMX, WHPX has no nesting). " +
        "Use VMware nested VT-x: py -m hyperprobe_tools vmx --help (docs/SETUP.md), or run-qemu.sh vmx on Linux/KVM.")
}

# Build through WSL when the EFI image is missing (the toolchain lives there, docs/SETUP.md).
if (-not (Test-Path $Efi)) {
    $wslRoot = (wsl wslpath -a ($Root -replace '\\', '/')).Trim()
    wsl bash -lc "cd '$wslRoot' && ./scripts/build.sh make"
    if ($LASTEXITCODE -ne 0) { throw "WSL build failed ($LASTEXITCODE)" }
}

# Prefer the py launcher; fall back to python on PATH.
$py = if (Get-Command py -ErrorAction SilentlyContinue) { "py" } else { "python" }

Push-Location (Join-Path $Root "tools")
try {
    $cfgPath = if ($Config) { $Config } else { Join-Path $Root "config\hyperprobe.toml" }
    $esp = Join-Path $Run "esp.img"
    $espArgs = @("-m", "hyperprobe_tools", "esp", "--efi", $Efi,
        "--config", $cfgPath, "--out", $esp)
    if ($Smoke) { $espArgs += "--selftest" }
    if ($Guest) { $espArgs += @("--guest", $Guest) }
    & $py @espArgs
    if ($LASTEXITCODE -ne 0) { throw "ESP build failed ($LASTEXITCODE)" }

    $q = @("-m", "hyperprobe_tools", "qemu", "--esp", $esp, "--config", $cfgPath,
           "--workdir", $Run, "--accel", "tcg", "--cpu-vendor", "amd")
    if ($Bios)  { $q += @("--bios", $Bios) }
    switch ($Variant) {
        "smm"        { $q += @("--smm", "--smm-ram-file", (Join-Path $Run "guestram.bin"), "--qmp", "4444") }
        "secureboot" { $q += @("--secure-boot", "--qmp", "4444") }
        default      { $q += @("--qmp", "4444") }
    }
    if ($Gdb)   { $q += "--gdb" }
    if ($Wait)  { $q += "--wait-gdb" }
    if ($Smoke) { $q += "--smoke" }
    & $py @q
    exit $LASTEXITCODE
}
finally {
    Pop-Location
}
