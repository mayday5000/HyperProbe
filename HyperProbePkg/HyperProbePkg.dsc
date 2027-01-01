## @file
#  HyperProbePkg platform description.
#    build -p HyperProbePkg/HyperProbePkg.dsc -a X64 -t GCC5 -b DEBUG      (Linux/WSL)
#    build -p HyperProbePkg\HyperProbePkg.dsc -a X64 -t VS2022 -b DEBUG    (Windows)
#  SPDX-License-Identifier: GPL-3.0-only
#  Author: Damian Andres Ulanowicz
##
[Defines]
  PLATFORM_NAME                  = HyperProbePkg
  PLATFORM_GUID                  = 9E2D7B41-3A6C-4F0E-8B19-7C4D2E5A6F10
  PLATFORM_VERSION               = 0.1
  DSC_SPECIFICATION              = 0x00010005
  OUTPUT_DIRECTORY               = Build/HyperProbePkg
  SUPPORTED_ARCHITECTURES        = X64
  BUILD_TARGETS                  = DEBUG|RELEASE|NOOPT
  SKUID_IDENTIFIER               = DEFAULT

!include MdePkg/MdeLibs.dsc.inc

[LibraryClasses]
  UefiApplicationEntryPoint|MdePkg/Library/UefiApplicationEntryPoint/UefiApplicationEntryPoint.inf
  UefiBootServicesTableLib|MdePkg/Library/UefiBootServicesTableLib/UefiBootServicesTableLib.inf
  UefiRuntimeServicesTableLib|MdePkg/Library/UefiRuntimeServicesTableLib/UefiRuntimeServicesTableLib.inf
  UefiLib|MdePkg/Library/UefiLib/UefiLib.inf
  BaseLib|MdePkg/Library/BaseLib/BaseLib.inf
  BaseMemoryLib|MdePkg/Library/BaseMemoryLib/BaseMemoryLib.inf
  MemoryAllocationLib|MdePkg/Library/UefiMemoryAllocationLib/UefiMemoryAllocationLib.inf
  PrintLib|MdePkg/Library/BasePrintLib/BasePrintLib.inf
  PcdLib|MdePkg/Library/BasePcdLibNull/BasePcdLibNull.inf
  DebugLib|MdePkg/Library/BaseDebugLibNull/BaseDebugLibNull.inf
  IoLib|MdePkg/Library/BaseIoLibIntrinsic/BaseIoLibIntrinsic.inf
  DevicePathLib|MdePkg/Library/UefiDevicePathLib/UefiDevicePathLib.inf
  HyperProbeCxxLib|HyperProbePkg/Library/HyperProbeCxxLib/HyperProbeCxxLib.inf

[Components]
  HyperProbePkg/Library/HyperProbeCxxLib/HyperProbeCxxLib.inf
  HyperProbePkg/Application/HyperProbe/HyperProbe.inf

[BuildOptions]
  GCC:*_*_X64_CC_FLAGS = -Wno-unused-function
