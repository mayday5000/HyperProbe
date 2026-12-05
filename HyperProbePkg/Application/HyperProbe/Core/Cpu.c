/** @file
  Cpu.c - Processor capability probing for both virtualization backends.
  SPDX-License-Identifier: MIT
  Author: Damian Andres Ulanowicz
**/
#include <HyperProbe/HyperProbe.h>

STATIC VOID Sig (CHAR8 *Out, UINT32 B, UINT32 C, UINT32 D)
{
  HpMemCopy (Out, &B, 4);
  HpMemCopy (Out + 4, &C, 4);
  HpMemCopy (Out + 8, &D, 4);
  Out[12] = 0;
}

VOID HpCpuProbe (OUT HP_CPU_INFO *I)
{
  UINT32 a, b, c, d, maxStd, maxExt, i;
  HpMemSet (I, 0, sizeof (*I));

  HpCpuid (0, 0, &maxStd, &b, &c, &d);
  Sig (I->VendorStr, b, d, c); /* EBX,EDX,ECX order */
  if (HpMemCmp (I->VendorStr, "GenuineIntel", 12) == 0)
    I->Vendor = HpCpuIntel;
  else if (HpMemCmp (I->VendorStr, "AuthenticAMD", 12) == 0 || HpMemCmp (I->VendorStr, "HygonGenuine", 12) == 0)
    I->Vendor = HpCpuAmd;

  HpCpuid (1, 0, &a, &b, &c, &d);
  I->Stepping = a & 0xF;
  I->Model = ((a >> 4) & 0xF) | (((a >> 16) & 0xF) << 4);
  I->Family = ((a >> 8) & 0xF) + (((a >> 8) & 0xF) == 0xF ? ((a >> 20) & 0xFF) : 0);
  I->VmxSupported = (c & HP_BIT (5)) != 0;
  I->HypervisorPresent = (c & HP_BIT (31)) != 0;

  if (I->HypervisorPresent) {
    HpCpuid (0x40000000, 0, &a, &b, &c, &d);
    Sig (I->HypervisorVendor, b, c, d); /* EBX,ECX,EDX order */
  }
  if (maxStd >= 7) {
    HpCpuid (7, 0, &a, &b, &c, &d);
    I->Smep = (b & HP_BIT (7)) != 0;
    I->Smap = (b & HP_BIT (20)) != 0;
    I->Pku = (c & HP_BIT (3)) != 0;
    I->Cet = (c & HP_BIT (7)) != 0;
    I->La57 = (c & HP_BIT (16)) != 0;
  }

  HpCpuid (0x80000000, 0, &maxExt, &b, &c, &d);
  if (maxExt >= 0x80000001) {
    HpCpuid (0x80000001, 0, &a, &b, &c, &d);
    I->SvmSupported = (I->Vendor == HpCpuAmd) && (c & HP_BIT (2)) != 0;
    I->Nx = (d & HP_BIT (20)) != 0;
  }
  if (maxExt >= 0x80000004) {
    UINT32 *p = (UINT32 *)I->Brand;
    for (i = 0; i < 3; i++) {
      HpCpuid (0x80000002 + i, 0, &p[i * 4], &p[i * 4 + 1], &p[i * 4 + 2], &p[i * 4 + 3]);
    }
    I->Brand[48] = 0;
  }
  if (maxExt >= 0x80000008) {
    HpCpuid (0x80000008, 0, &a, &b, &c, &d);
    I->PhysAddrBits = a & 0xFF;
    I->LinAddrBits = (a >> 8) & 0xFF;
  }

  /* Intel VT-x details. IA32_FEATURE_CONTROL: bit0 lock, bit2 VMX outside SMX. */
  if (I->Vendor == HpCpuIntel && I->VmxSupported) {
    UINT64 fc = HpRdmsr (MSR_IA32_FEATURE_CONTROL);
    I->VmxLockedOff = (fc & HP_BIT (0)) && !(fc & HP_BIT (2));
    /* Secondary controls allowed-1 settings live in the high dword. */
    if ((HpRdmsr (0x482) >> 32) & HP_BIT (31)) { /* IA32_VMX_PROCBASED_CTLS */
      UINT64 c2 = HpRdmsr (MSR_IA32_VMX_PROCBASED_CTLS2) >> 32;
      I->VmxEpt = (c2 & HP_BIT (1)) != 0;
      I->VmxVpid = (c2 & HP_BIT (5)) != 0;
      I->VmxUnrestricted = (c2 & HP_BIT (7)) != 0;
    }
  }
  /* AMD SVM details. VM_CR.SVMDIS = bit 4; CPUID 8000000Ah:EDX feature bits. */
  if (I->SvmSupported) {
    I->SvmDisabledByBios = (HpRdmsr (MSR_AMD_VM_CR) & HP_BIT (4)) != 0;
    if (maxExt >= 0x8000000A) {
      HpCpuid (0x8000000A, 0, &a, &b, &c, &d);
      I->SvmNpt = (d & HP_BIT (0)) != 0;
      I->SvmNrips = (d & HP_BIT (3)) != 0;
      I->SvmDecodeAssists = (d & HP_BIT (7)) != 0;
      I->SvmAvic = (d & HP_BIT (13)) != 0;
      I->SvmVgif = (d & HP_BIT (16)) != 0;
    }
  }
}

STATIC CONST CHAR8 *YN (BOOLEAN B)
{
  return B ? "yes" : "no";
}

VOID HpCpuPrint (IN CONST HP_CPU_INFO *I)
{
  HpPrint ("CPU      : %s  [%s] family %u model 0x%x stepping %u\n", I->Brand, I->VendorStr, I->Family, I->Model,
           I->Stepping);
  HpPrint ("Address  : phys %u bits, linear %u bits, LA57 %s, NX %s\n", I->PhysAddrBits, I->LinAddrBits, YN (I->La57),
           YN (I->Nx));
  HpPrint ("Security : SMEP %s  SMAP %s  PKU %s  CET-SS %s\n", YN (I->Smep), YN (I->Smap), YN (I->Pku), YN (I->Cet));
  if (I->HypervisorPresent) HpPrint ("Nested   : running under a hypervisor \"%s\"\n", I->HypervisorVendor);
  if (I->Vendor == HpCpuIntel)
    HpPrint ("VT-x     : %s%s  EPT %s  VPID %s  unrestricted %s\n", YN (I->VmxSupported),
             I->VmxLockedOff ? " (LOCKED OFF by firmware)" : "", YN (I->VmxEpt), YN (I->VmxVpid),
             YN (I->VmxUnrestricted));
  if (I->Vendor == HpCpuAmd)
    HpPrint ("AMD-V    : %s%s  NPT %s  NRIPS %s  DecodeAssists %s  vGIF %s  AVIC %s\n", YN (I->SvmSupported),
             I->SvmDisabledByBios ? " (DISABLED by firmware)" : "", YN (I->SvmNpt), YN (I->SvmNrips),
             YN (I->SvmDecodeAssists), YN (I->SvmVgif), YN (I->SvmAvic));
}
