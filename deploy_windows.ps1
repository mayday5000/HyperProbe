# SPDX-License-Identifier: MIT
# Author: Damian Andres Ulanowicz
#
# deploy_windows.ps1 - Idempotent environment preparation for HyperProbe on Windows.
#
# Prepares a build environment using either:
#   * Visual Studio Build Tools + NASM (recommended), or
#   * WSL2 with the Linux toolchain (preferred for the standalone Makefile).
#
# This script checks for the presence of the required tools and installs
# them via winget when missing. Safe to re-run.

$ErrorActionPreference = "Stop"

function Write-Log {
    param([string]$Message)
    Write-Host "[deploy] $Message"
}

function Test-Command {
    param([string]$Name)
    return [bool](Get-Command $Name -ErrorAction SilentlyContinue)
}

Write-Log "HyperProbe environment preparation (Windows)"

# Prefer WSL if available.
if (Test-Command wsl) {
    Write-Log "WSL detected. The Linux deploy script can be used inside WSL:"
    Write-Log "  wsl bash deploy_linux.sh"
}

# Check for NASM.
if (-not (Test-Command nasm)) {
    Write-Log "NASM not found. Installing via winget..."
    if (Test-Command winget) {
        winget install --id NASM.NASM -e --accept-source-agreements --accept-package-agreements
    } else {
        Write-Log "winget not available. Please install NASM manually from https://www.nasm.us/"
    }
} else {
    Write-Log "NASM already present"
}

# Check for a C++ compiler (cl.exe or g++).
if (-not (Test-Command cl) -and -not (Test-Command g++)) {
    Write-Log "No C++ compiler found."
    Write-Log "Recommended: install Visual Studio Build Tools or use WSL."
    if (Test-Command winget) {
        Write-Log "Attempting to install Microsoft.VisualStudio.2022.BuildTools..."
        winget install --id Microsoft.VisualStudio.2022.BuildTools -e --accept-source-agreements --accept-package-agreements
    }
} else {
    Write-Log "C++ compiler detected"
}

# Python for the host tools.
if (-not (Test-Command python) -and -not (Test-Command python3)) {
    Write-Log "Python not found. Installing..."
    if (Test-Command winget) {
        winget install --id Python.Python.3.12 -e --accept-source-agreements --accept-package-agreements
    }
} else {
    Write-Log "Python already present"
}

Write-Log "Environment check complete."
Write-Log "For the fastest path, use WSL2 and run deploy_linux.sh inside the distribution."
exit 0
