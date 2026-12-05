/** @file
  VmwareBackdoor.c - Optional VMware "backdoor" (I/O port 0x5658) and CPUID
  hypervisor-leaf emulation, so guests/tools that probe for VMware (open-vm-
  tools' vmware-checkvm, installers, some malware/anti-VM checks you may want
  to study) see a consistent VMware-like platform. Command numbers follow the
  publicly documented backdoor protocol (open-vm-tools backdoor_def.h); this
  is a clean-room re-implementation of the handful we answer.

  Protocol: EAX = 'VMXh' magic, ECX[15:0] = command, EDX[15:0] = 0x5658,
  EBX = parameter; guest executes IN EAX, DX. VMware permits this from CPL3,
  so read-only queries are allowed from user mode when enabled; HyperProbe's
  own extension command is CPL0-only.

  Conflict note: advertising "VMwareVMware" in CPUID 0x40000000 is mutually
  exclusive with exposing Hyper-V enlightenments ("Microsoft Hv") needed by
  Windows 11 VBS/HVCI; the config chooses one identity (see DESIGN.md).

  SPDX-License-Identifier: MIT
  Author: Damian Andres Ulanowicz
**/
#include <HyperProbe/Vmm.h>

#define BDOOR_CMD_GETMHZ        1
#define BDOOR_CMD_GETVERSION    10
#define BDOOR_CMD_GETHWVERSION  17
#define BDOOR_CMD_GETUUID       19
#define BDOOR_CMD_GET_VCPU_INFO 68
#define BDOOR_CMD_HYPERPROBE    0x4253 /* 'BS' - private extension */
#define VMX_TYPE_WORKSTATION    4

STATIC UINT32 mTscMhz = 2000; /* calibrated in phase 2 */

BOOLEAN HpVmwareBackdoorHandle (HP_GPRS *G, UINT8 Cpl, BOOLEAN AllowUser)
{
  UINT32 cmd = (UINT32)G->Rcx & 0xFFFF;
  if ((UINT32)G->Rax != VMWARE_BDOOR_MAGIC || ((UINT32)G->Rdx & 0xFFFF) != VMWARE_BDOOR_PORT) return FALSE;
  if (Cpl == 3 && !AllowUser) return FALSE;
  switch (cmd) {
    case BDOOR_CMD_GETVERSION:
      G->Rax = 6;
      G->Rbx = VMWARE_BDOOR_MAGIC;
      G->Rcx = VMX_TYPE_WORKSTATION;
      return TRUE;
    case BDOOR_CMD_GETMHZ:
      G->Rax = mTscMhz;
      G->Rbx = 0;
      return TRUE;
    case BDOOR_CMD_GETHWVERSION: G->Rax = 19; return TRUE; /* virtual hardware version */
    case BDOOR_CMD_GETUUID:
      G->Rax = 0x42534256;
      G->Rbx = 0x4D4D0001;
      G->Rcx = 0;
      G->Rdx = 0;
      return TRUE;                                         /* 'BSVM' */
    case BDOOR_CMD_GET_VCPU_INFO: G->Rax = 0; return TRUE; /* no special vCPU features */
    case BDOOR_CMD_HYPERPROBE:
      if (Cpl != 0) return FALSE; /* never from user mode     */
      G->Rax = 0x42530001;
      G->Rbx = VMWARE_BDOOR_MAGIC;
      return TRUE;
    default: return FALSE; /* caller returns ~0 to IN  */
  }
}

BOOLEAN HpVmwareCpuidLeaf (UINT32 Leaf, UINT32 *A, UINT32 *B, UINT32 *C, UINT32 *D)
{
  if (Leaf == 0x40000000) { /* "VMwareVMware"           */
    *A = 0x40000010;
    *B = 0x61774D56;
    *C = 0x4D566572;
    *D = 0x65726177;
    return TRUE;
  }
  if (Leaf == 0x40000010) { /* timing info leaf         */
    *A = mTscMhz * 1000;
    *B = 1000000;
    *C = 0;
    *D = 0;
    return TRUE;
  }
  return FALSE;
}
