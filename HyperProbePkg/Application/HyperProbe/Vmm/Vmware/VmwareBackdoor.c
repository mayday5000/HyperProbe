/** @file
  VmwareBackdoor.c - Optional VMware backdoor (I/O port) and CPUID
  hypervisor-leaf emulation.

  Guests and tools that probe for VMware see a consistent VMware-like
  platform. Command numbers follow the publicly documented backdoor
  protocol; this is a clean-room re-implementation of the handful we answer.

  Protocol: EAX = magic, ECX[15:0] = command, EDX[15:0] = backdoor port,
  EBX = parameter; guest executes IN EAX, DX. Read-only queries are allowed
  from user mode when enabled; HyperProbe's own extension is CPL0-only.

  Spec: open-vm-tools backdoor_def.h (command numbers); Intel SDM Vol. 2A
  CPUID leaf 0x40000000 (hypervisor vendor).

  SPDX-License-Identifier: MIT
  Author: Damian Andres Ulanowicz
**/
#include <HyperProbe/Vmm.h>

/* -------------------------------------------------------------------------- */
/* Protocol constants                                                         */
/* -------------------------------------------------------------------------- */
#define HP_BDOOR_LOW16_MASK           0xFFFFu

/** @brief Guest CPL values. */
#define HP_CPL_KERNEL                 0u
#define HP_CPL_USER                   3u

/** @brief Backdoor commands (open-vm-tools numbering). */
#define BDOOR_CMD_GETMHZ              1u
#define BDOOR_CMD_GETVERSION          10u
#define BDOOR_CMD_GETHWVERSION        17u
#define BDOOR_CMD_GETUUID             19u
#define BDOOR_CMD_GET_VCPU_INFO       68u
#define BDOOR_CMD_HYPERPROBE          0x4253u   /* 'BS' — private extension */
#define VMX_TYPE_WORKSTATION          4u

/** @brief Protocol version returned in EAX by GETVERSION. */
#define BDOOR_PROTOCOL_VERSION        6u

/** @brief Virtual hardware version returned by GETHWVERSION. */
#define BDOOR_HW_VERSION              19u

/** @brief No special vCPU features. */
#define BDOOR_VCPU_FEATURES_NONE      0u

/** @brief Synthetic UUID halves returned by GETUUID ('BSVM' / marker). */
#define BDOOR_UUID_EAX                0x42534256u   /* 'BSVM' */
#define BDOOR_UUID_EBX                0x4D4D0001u

/** @brief HyperProbe private-command signature. */
#define BDOOR_HYPERPROBE_SIGNATURE    0x42530001u

/* -------------------------------------------------------------------------- */
/* CPUID hypervisor-leaf constants                                            */
/* -------------------------------------------------------------------------- */
#define HP_CPUID_HV_VENDOR            0x40000000u

/** @brief Highest hypervisor leaf we implement (also the timing leaf). */
#define HP_CPUID_HV_TIMING            0x40000010u

/** @brief "VMwareVMware" packed little-endian into EBX, ECX, EDX. */
#define HP_VMWARE_VENDOR_EBX          0x61774D56u   /* 'VMwa' */
#define HP_VMWARE_VENDOR_ECX          0x4D566572u   /* 'reVM' */
#define HP_VMWARE_VENDOR_EDX          0x65726177u   /* 'ware' */
#define HP_KHZ_PER_MHZ                1000u
#define HP_APIC_BUS_KHZ               1000000u

/** @brief Fallback TSC frequency until phase-2 calibration. */
#define HP_TSC_MHZ_DEFAULT            2000u

/* -------------------------------------------------------------------------- */
/* State                                                                      */
/* -------------------------------------------------------------------------- */

STATIC UINT32 mTscMhz = HP_TSC_MHZ_DEFAULT;

/* -------------------------------------------------------------------------- */
/* Backdoor handler                                                           */
/* -------------------------------------------------------------------------- */
BOOLEAN HpVmwareBackdoorHandle(HP_GPRS *guest, UINT8 cpl, BOOLEAN allowUser)
{
    UINT32 command = (UINT32)guest->Rcx & HP_BDOOR_LOW16_MASK;
    UINT32 magic = (UINT32)guest->Rax;
    UINT32 port = (UINT32)guest->Rdx & HP_BDOOR_LOW16_MASK;

    /* Not our port or not the magic value — let the real IN proceed. */
    if (magic != VMWARE_BDOOR_MAGIC || port != VMWARE_BDOOR_PORT) {
        return FALSE;
    }

    /* User-mode access is opt-in. */
    if (cpl == HP_CPL_USER && !allowUser) {
        return FALSE;
    }

    switch (command) {
    case BDOOR_CMD_GETVERSION:
        guest->Rax = BDOOR_PROTOCOL_VERSION;
        guest->Rbx = VMWARE_BDOOR_MAGIC;
        guest->Rcx = VMX_TYPE_WORKSTATION;
        return TRUE;

    case BDOOR_CMD_GETMHZ:
        guest->Rax = mTscMhz;
        guest->Rbx = 0;
        return TRUE;

    case BDOOR_CMD_GETHWVERSION:
        guest->Rax = BDOOR_HW_VERSION;
        return TRUE;

    case BDOOR_CMD_GETUUID:
        guest->Rax = BDOOR_UUID_EAX;
        guest->Rbx = BDOOR_UUID_EBX;
        guest->Rcx = 0;
        guest->Rdx = 0;
        return TRUE;

    case BDOOR_CMD_GET_VCPU_INFO:
        guest->Rax = BDOOR_VCPU_FEATURES_NONE;
        return TRUE;

    case BDOOR_CMD_HYPERPROBE:
        /* Private extension is kernel-only. */
        if (cpl != HP_CPL_KERNEL) {
            return FALSE;
        }
        guest->Rax = BDOOR_HYPERPROBE_SIGNATURE;
        guest->Rbx = VMWARE_BDOOR_MAGIC;
        return TRUE;

    default:
        /* Unhandled command: caller returns all-ones to the IN. */
        return FALSE;
    }
}

/* -------------------------------------------------------------------------- */
/* CPUID leaf emulation                                                       */
/* -------------------------------------------------------------------------- */
/**
 * @brief Vmware cpuid leaf.
 *
 * @param leaf
 * @param eax
 * @param ebx
 * @param ecx
 * @param (leaf
 * @return
 */
BOOLEAN HpVmwareCpuidLeaf(UINT32 leaf,
                          UINT32 *eax,
                          UINT32 *ebx,
                          UINT32 *ecx,
                          UINT32 *edx)
{
    if (leaf == HP_CPUID_HV_VENDOR) {
        *eax = HP_CPUID_HV_TIMING;          /* highest leaf we implement */
        *ebx = HP_VMWARE_VENDOR_EBX;        /* "VMwa" */
        *ecx = HP_VMWARE_VENDOR_ECX;        /* "reVM" */
        *edx = HP_VMWARE_VENDOR_EDX;        /* "ware" */
        return TRUE;
    }

    if (leaf == HP_CPUID_HV_TIMING) {
        *eax = mTscMhz * HP_KHZ_PER_MHZ;    /* TSC frequency in kHz */
        *ebx = HP_APIC_BUS_KHZ;             /* nominal bus frequency in kHz */
        *ecx = 0;
        *edx = 0;
        return TRUE;
    }

    return FALSE;
}
