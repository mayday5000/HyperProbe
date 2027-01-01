# SPDX-License-Identifier: GPL-3.0-only
#
# deploy_windows.ps1 - Idempotent environment preparation for HyperProbe.
#
# Detects tools that are already present and installs only what is missing
# via winget. Safe to re-run.

$ErrorActionPreference = "Stop"

function Write-Log {
    param([string]$Message)
    Write-Host "[deploy] $Message"
}

function Test-Command {
    param([string]$Name)
    return [bool](Get-Command $Name -ErrorAction SilentlyContinue)
}

function Install-IfMissing {
    param([string]$Command, [string]$WingetId, [string]$Label)
    if (Test-Command $Command) {
        Write-Log "$Label already present"
        return
    }
    Write-Log "$Label not found."
    if (Test-Command winget) {
        Write-Log "Installing $WingetId via winget..."
        winget install --id $WingetId -e --accept-source-agreements --accept-package-agreements
    } else {
        Write-Log "winget not available. Install $Label manually."
    }
}

Write-Log "HyperProbe environment preparation (Windows)"

if (Test-Command wsl) {
    Write-Log "WSL detected. Preferred path:"
    Write-Log "  wsl bash deploy_linux.sh"
}

Install-IfMissing -Command nasm -WingetId "NASM.NASM" -Label "NASM"
Install-IfMissing -Command python -WingetId "Python.Python.3.12" -Label "Python"

if (-not (Test-Command cl) -and -not (Test-Command g++)) {
    Write-Log "No C++ compiler found."
    if (Test-Command winget) {
        Write-Log "Installing Visual Studio Build Tools..."
        winget install --id Microsoft.VisualStudio.2022.BuildTools -e --accept-source-agreements --accept-package-agreements
    } else {
        Write-Log "Install Visual Studio Build Tools or use WSL."
    }
} else {
    Write-Log "C++ compiler detected"
}

if (-not (Test-Command qemu-system-x86_64)) {
    Write-Log "qemu-system-x86_64 not found. Install QEMU, or use the WSL path above for labs."
} else {
    Write-Log "QEMU already present"
}

Write-Log "Environment check complete."
Write-Log "For the standalone Makefile, use WSL2 and run deploy_linux.sh."
exit 0
