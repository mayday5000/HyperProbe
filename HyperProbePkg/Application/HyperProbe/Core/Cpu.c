/** @file
  Cpu.c - Processor capability probing for both virtualization backends.

  Reads CPUID and a small set of architectural MSRs to fill HP_CPU_INFO.
  Spec: Intel SDM Vol. 2A (CPUID), Vol. 3C (VMX capability MSRs);

        AMD APM Vol. 2 (CPUID), Vol. 3 (SVM).

  SPDX-License-Identifier: MIT
  Author: Damian Andres Ulanowicz
**/
#include <HyperProbe/HyperProbe.h>

/* -------------------------------------------------------------------------- */
/* CPUID leaf and bit constants                                               */
/* -------------------------------------------------------------------------- */

#define HP_CPUID_VENDOR               0x00000000u
#define HP_CPUID_FEATURES             0x00000001u
#define HP_CPUID_STRUCTURED           0x00000007u
#define HP_CPUID_HYPERVISOR           0x40000000u
#define HP_CPUID_EXT_MAX              0x80000000u
#define HP_CPUID_EXT_FEATURES         0x80000001u
#define HP_CPUID_BRAND_BASE           0x80000002u
#define HP_CPUID_ADDR_BITS            0x80000008u
#define HP_CPUID_SVM_FEATURES         0x8000000Au

#define HP_CPUID_VMX_BIT              5u    /* CPUID.1:ECX[5] */
#define HP_CPUID_HYPERVISOR_BIT       31u   /* CPUID.1:ECX[31] */
#define HP_CPUID_SVM_BIT              2u    /* CPUID.80000001h:ECX[2] */
#define HP_CPUID_NX_BIT               20u   /* CPUID.80000001h:EDX[20] */

#define HP_STEPPING_MASK              0xFu
#define HP_MODEL_LOW_SHIFT            4u
#define HP_MODEL_HIGH_SHIFT           16u
#define HP_FAMILY_SHIFT               8u
#define HP_FAMILY_EXT_SHIFT           20u
#define HP_FAMILY_EXT_THRESHOLD       0xFu

#define HP_BRAND_REGS                 3u
#define HP_BRAND_CHARS                48u
#define HP_VENDOR_CHARS               12u

/* -------------------------------------------------------------------------- */
/* Vendor string                                                              */
/* -------------------------------------------------------------------------- */
STATIC VOID CpuSignature(CHAR8 *out, UINT32 b, UINT32 c, UINT32 d)
{
    HpMemCopy(out, &b, 4);
    HpMemCopy(out + 4, &c, 4);
    HpMemCopy(out + 8, &d, 4);
    out[12] = '\0';
}

/* -------------------------------------------------------------------------- */
/* Probe                                                                      */
/* -------------------------------------------------------------------------- */
/**
 * @brief Probe the CPU vendor, features, and virtualization support.
 *
 * @param info
 */
VOID HpCpuProbe(OUT HP_CPU_INFO *info)
{
    UINT32 a;
    UINT32 b;
    UINT32 c;
    UINT32 d;
    UINT32 maxStandard;
    UINT32 maxExtended;
    UINTN i;

    HpMemSet(info, 0, sizeof(*info));

    /* Vendor string is EBX, EDX, ECX (not the usual EBX, ECX, EDX). */
    HpCpuid(HP_CPUID_VENDOR, 0, &maxStandard, &b, &c, &d);
    CpuSignature(info->VendorStr, b, d, c);

    if (HpMemCmp(info->VendorStr, "GenuineIntel", HP_VENDOR_CHARS) == 0) {
        info->Vendor = HpCpuIntel;
    } else if (HpMemCmp(info->VendorStr, "AuthenticAMD", HP_VENDOR_CHARS) == 0 ||
               HpMemCmp(info->VendorStr, "HygonGenuine", HP_VENDOR_CHARS) == 0) {
        info->Vendor = HpCpuAmd;
    }

    /* Family / model / stepping and basic feature bits. */
    HpCpuid(HP_CPUID_FEATURES, 0, &a, &b, &c, &d);
    info->Stepping = a & HP_STEPPING_MASK;
    info->Model = ((a >> HP_MODEL_LOW_SHIFT) & 0xF) |
                  (((a >> HP_MODEL_HIGH_SHIFT) & 0xF) << 4);
    info->Family = ((a >> HP_FAMILY_SHIFT) & 0xF);

    if (((a >> HP_FAMILY_SHIFT) & 0xF) == HP_FAMILY_EXT_THRESHOLD) {
        info->Family += (a >> HP_FAMILY_EXT_SHIFT) & 0xFF;
    }

    info->VmxSupported = ((c & HP_BIT(HP_CPUID_VMX_BIT)) != 0);
    info->HypervisorPresent = ((c & HP_BIT(HP_CPUID_HYPERVISOR_BIT)) != 0);

    if (info->HypervisorPresent) {
        HpCpuid(HP_CPUID_HYPERVISOR, 0, &a, &b, &c, &d);
        CpuSignature(info->HypervisorVendor, b, c, d);
    }

    /* Structured extended features (SMEP, SMAP, PKU, CET, LA57). */
    if (maxStandard >= HP_CPUID_STRUCTURED) {
        HpCpuid(HP_CPUID_STRUCTURED, 0, &a, &b, &c, &d);
        info->Smep = ((b & HP_BIT(7)) != 0);
        info->Smap = ((b & HP_BIT(20)) != 0);
        info->Pku  = ((c & HP_BIT(3)) != 0);
        info->Cet  = ((c & HP_BIT(7)) != 0);
        info->La57 = ((c & HP_BIT(16)) != 0);
    }

    /* Extended leaves: NX, SVM, brand string, address widths. */
    HpCpuid(HP_CPUID_EXT_MAX, 0, &maxExtended, &b, &c, &d);

    if (maxExtended >= HP_CPUID_EXT_FEATURES) {
        HpCpuid(HP_CPUID_EXT_FEATURES, 0, &a, &b, &c, &d);
        info->SvmSupported = (info->Vendor == HpCpuAmd) &&
                             ((c & HP_BIT(HP_CPUID_SVM_BIT)) != 0);
        info->Nx = ((d & HP_BIT(HP_CPUID_NX_BIT)) != 0);
    }

    if (maxExtended >= HP_CPUID_BRAND_BASE + 2) {
        UINT32 *brand = (UINT32 *)info->Brand;

        for (i = 0; i < HP_BRAND_REGS; i++) {
            HpCpuid(HP_CPUID_BRAND_BASE + (UINT32)i, 0,
                    &brand[i * 4], &brand[i * 4 + 1],
                    &brand[i * 4 + 2], &brand[i * 4 + 3]);
        }

        info->Brand[HP_BRAND_CHARS] = '\0';
    }

    if (maxExtended >= HP_CPUID_ADDR_BITS) {
        HpCpuid(HP_CPUID_ADDR_BITS, 0, &a, &b, &c, &d);
        info->PhysAddrBits = a & 0xFF;
        info->LinAddrBits = (a >> 8) & 0xFF;
    }

    /* Intel VT-x: FEATURE_CONTROL lock and secondary processor controls. */
    if (info->Vendor == HpCpuIntel && info->VmxSupported) {
        UINT64 featureControl = HpRdmsr(MSR_IA32_FEATURE_CONTROL);

        /* Locked and VMX-outside-SMX clear → firmware has disabled VMX. */
        info->VmxLockedOff = ((featureControl & HP_BIT(0)) != 0) &&
                             ((featureControl & HP_BIT(2)) == 0);

        /* Secondary controls are available when bit 31 of the allowed-1 set is set. */
        if (((HpRdmsr(MSR_IA32_VMX_BASIC + 2) >> 32) & HP_BIT(31)) != 0) {
            UINT64 secondary = HpRdmsr(MSR_IA32_VMX_PROCBASED_CTLS2) >> 32;

            info->VmxEpt = ((secondary & HP_BIT(1)) != 0);
            info->VmxVpid = ((secondary & HP_BIT(5)) != 0);
            info->VmxUnrestricted = ((secondary & HP_BIT(7)) != 0);
        }
    }

    /* AMD SVM: VM_CR.SVMDIS and CPUID.8000000Ah feature bits. */
    if (info->SvmSupported) {
        info->SvmDisabledByBios = ((HpRdmsr(MSR_AMD_VM_CR) & HP_BIT(4)) != 0);

        if (maxExtended >= HP_CPUID_SVM_FEATURES) {
            HpCpuid(HP_CPUID_SVM_FEATURES, 0, &a, &b, &c, &d);
            info->SvmNpt = ((d & HP_BIT(0)) != 0);
            info->SvmNrips = ((d & HP_BIT(3)) != 0);
            info->SvmDecodeAssists = ((d & HP_BIT(7)) != 0);
            info->SvmAvic = ((d & HP_BIT(13)) != 0);
            info->SvmVgif = ((d & HP_BIT(16)) != 0);
        }
    }
}

/* -------------------------------------------------------------------------- */
/* Printer                                                                    */
/* -------------------------------------------------------------------------- */
STATIC CONST CHAR8 *YesNo(BOOLEAN value)
{
    return value ? "yes" : "no";
}

/**
 * @brief Print the probe results.
 *
 * @param info  Probe results from HpCpuProbe.
 */
VOID HpCpuPrint(IN CONST HP_CPU_INFO *info)
{
    HpPrint("CPU      : %s  [%s] family %u model 0x%x stepping %u\n",
            info->Brand, info->VendorStr, info->Family, info->Model, info->Stepping);
    HpPrint("Address  : phys %u bits, linear %u bits, LA57 %s, NX %s\n",
            info->PhysAddrBits, info->LinAddrBits,
            YesNo(info->La57), YesNo(info->Nx));
    HpPrint("Security : SMEP %s  SMAP %s  PKU %s  CET-SS %s\n",
            YesNo(info->Smep), YesNo(info->Smap),
            YesNo(info->Pku), YesNo(info->Cet));

    if (info->HypervisorPresent) {
        HpPrint("Nested   : running under a hypervisor \"%s\"\n", info->HypervisorVendor);
    }

    if (info->Vendor == HpCpuIntel) {
        HpPrint("VT-x     : %s%s  EPT %s  VPID %s  unrestricted %s\n",
                YesNo(info->VmxSupported),
                info->VmxLockedOff ? " (LOCKED OFF by firmware)" : "",
                YesNo(info->VmxEpt),
                YesNo(info->VmxVpid),
                YesNo(info->VmxUnrestricted));
    }

    if (info->Vendor == HpCpuAmd) {
        HpPrint("AMD-V    : %s%s  NPT %s  NRIPS %s  DecodeAssists %s  vGIF %s  AVIC %s\n",
                YesNo(info->SvmSupported),
                info->SvmDisabledByBios ? " (DISABLED by firmware)" : "",
                YesNo(info->SvmNpt),
                YesNo(info->SvmNrips),
                YesNo(info->SvmDecodeAssists),
                YesNo(info->SvmVgif),
                YesNo(info->SvmAvic));
    }
}
