/** @file
  HpCpu.h - CPU intrinsics (CPUID, MSR, CR, port I/O) for GCC/Clang and MSVC.

  SPDX-License-Identifier: GPL-3.0-only
  Author: Damian Andres Ulanowicz
**/
#ifndef HP_CPU_H_
#define HP_CPU_H_
#include "HpBase.h"

#if defined(_MSC_VER)
/* MSVC (EDK2 VS2019 toolchain): use EDK2 BaseLib/IoLib equivalents. */
#include <Library/IoLib.h>
static __inline VOID HpCpuid (UINT32 L, UINT32 S, UINT32 *A, UINT32 *B, UINT32 *C, UINT32 *D)
{
  AsmCpuidEx (L, S, A, B, C, D);
}

static __inline UINT64 HpRdmsr (UINT32 M)
{
  return AsmReadMsr64 (M);
}

static __inline UINT64 HpReadCr0 (VOID)
{
  return AsmReadCr0 ();
}

static __inline UINT64 HpReadCr2 (VOID)
{
  return AsmReadCr2 ();
}

static __inline UINT64 HpReadCr3 (VOID)
{
  return AsmReadCr3 ();
}

static __inline UINT64 HpReadCr4 (VOID)
{
  return AsmReadCr4 ();
}

static __inline VOID HpOut8 (UINT16 P, UINT8 V)
{
  IoWrite8 (P, V);
}

static __inline UINT8 HpIn8 (UINT16 P)
{
  return IoRead8 (P);
}

static __inline VOID HpOut16 (UINT16 P, UINT16 V)
{
  IoWrite16 (P, V);
}

static __inline UINT16 HpIn16 (UINT16 P)
{
  return IoRead16 (P);
}

static __inline VOID HpOut32 (UINT16 P, UINT32 V)
{
  IoWrite32 (P, V);
}

static __inline UINT32 HpIn32 (UINT16 P)
{
  return IoRead32 (P);
}

static __inline VOID HpPause (VOID)
{
  CpuPause ();
}
#else
static inline VOID HpCpuid (UINT32 L, UINT32 S, UINT32 *A, UINT32 *B, UINT32 *C, UINT32 *D)
{
  UINT32 a, b, c, d;

  __asm__ __volatile__ ("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(L), "c"(S));

  if (A) {
    *A = a;
  }

  if (B) {
    *B = b;
  }

  if (C) {
    *C = c;
  }

  if (D) {
    *D = d;
  }
}

static inline UINT64 HpRdmsr (UINT32 M)
{
  UINT32 lo, hi;

  __asm__ __volatile__ ("rdmsr" : "=a"(lo), "=d"(hi) : "c"(M));
  return ((UINT64)hi << 32) | lo;
}
/** Read CR0 (SDM Vol. 3A 2.5). Context: CPL0. @return CR0. **/
static inline UINT64 HpReadCr0 (VOID)
{
  UINT64 v;

  __asm__ __volatile__ ("mov %%cr0, %0" : "=r"(v));
  return v;
}

/** Read CR2 (SDM Vol. 3A 2.5). Context: CPL0. @return CR2. **/
static inline UINT64 HpReadCr2 (VOID)
{
  UINT64 v;

  __asm__ __volatile__ ("mov %%cr2, %0" : "=r"(v));
  return v;
}

/** Read CR3 (SDM Vol. 3A 2.5). Context: CPL0. @return CR3. **/
static inline UINT64 HpReadCr3 (VOID)
{
  UINT64 v;

  __asm__ __volatile__ ("mov %%cr3, %0" : "=r"(v));
  return v;
}

/** Read CR4 (SDM Vol. 3A 2.5). Context: CPL0. @return CR4. **/
static inline UINT64 HpReadCr4 (VOID)
{
  UINT64 v;

  __asm__ __volatile__ ("mov %%cr4, %0" : "=r"(v));
  return v;
}

static inline VOID HpOut8 (UINT16 P, UINT8 V)
{
  __asm__ __volatile__ ("outb %0, %1" : : "a"(V), "Nd"(P));
}

static inline UINT8 HpIn8 (UINT16 P)
{
  UINT8 v;

  __asm__ __volatile__ ("inb %1, %0" : "=a"(v) : "Nd"(P));
  return v;
}

static inline VOID HpOut16 (UINT16 P, UINT16 V)
{
  __asm__ __volatile__ ("outw %0, %1" : : "a"(V), "Nd"(P));
}

static inline UINT16 HpIn16 (UINT16 P)
{
  UINT16 v;

  __asm__ __volatile__ ("inw %1, %0" : "=a"(v) : "Nd"(P));
  return v;
}

static inline VOID HpOut32 (UINT16 P, UINT32 V)
{
  __asm__ __volatile__ ("outl %0, %1" : : "a"(V), "Nd"(P));
}

static inline UINT32 HpIn32 (UINT16 P)
{
  UINT32 v;

  __asm__ __volatile__ ("inl %1, %0" : "=a"(v) : "Nd"(P));
  return v;
}

static inline VOID HpPause (VOID)
{
  __asm__ __volatile__ ("pause");
}
#endif

/* Architectural MSRs. Plain addresses are an enum; bit masks stay macros. */
enum {
  MSR_IA32_TSC = 0x00000010,
  MSR_IA32_APIC_BASE = 0x0000001B,
  MSR_IA32_SMI_COUNT = 0x00000034,
  MSR_IA32_FEATURE_CONTROL = 0x0000003A,
  MSR_IA32_MTRRCAP = 0x000000FE,
  MSR_IA32_BOOT_GUARD_SACM = 0x0000013A,
  MSR_IA32_SYSENTER_CS = 0x00000174,
  MSR_IA32_SYSENTER_ESP = 0x00000175,
  MSR_IA32_SYSENTER_EIP = 0x00000176,
  MSR_IA32_SMRR_PHYSBASE = 0x000001F2,
  MSR_IA32_SMRR_PHYSMASK = 0x000001F3,
  MSR_IA32_PAT = 0x00000277,
  MSR_IA32_MTRR_DEF_TYPE = 0x000002FF,
  MSR_IA32_VMX_BASIC = 0x00000480,
  MSR_IA32_VMX_PROCBASED_CTLS2 = 0x0000048B,
  MSR_IA32_VMX_EPT_VPID_CAP = 0x0000048C,
  MSR_IA32_VMX_FIRST = 0x00000480,
  MSR_IA32_VMX_LAST = 0x00000491,
  MSR_IA32_EFER = 0xC0000080,
  MSR_IA32_STAR = 0xC0000081,
  MSR_IA32_LSTAR = 0xC0000082,
  MSR_IA32_FMASK = 0xC0000084,
  MSR_IA32_FS_BASE = 0xC0000100,
  MSR_IA32_GS_BASE = 0xC0000101,
  MSR_IA32_KERNEL_GS_BASE = 0xC0000102,
  MSR_AMD_VM_CR = 0xC0010114,
  MSR_AMD_VM_HSAVE_PA = 0xC0010117
};

/* Control-register and EFER bit masks. These use HP_BIT so they stay macros. */

#define CR0_WP    HP_BIT (16)
#define CR0_PG    HP_BIT (31)
#define CR4_PAE   HP_BIT (5)
#define CR4_VMXE  HP_BIT (13)
#define CR4_SMEP  HP_BIT (20)
#define CR4_SMAP  HP_BIT (21)
#define CR4_PKE   HP_BIT (22)
#define CR4_CET   HP_BIT (23)
#define CR4_LA57  HP_BIT (12)
#define CR4_UMIP  HP_BIT (11)
#define EFER_LME  HP_BIT (8)
#define EFER_NXE  HP_BIT (11)
#define EFER_SVME HP_BIT (12)

typedef enum { HpCpuUnknown = 0, HpCpuIntel, HpCpuAmd } HP_CPU_VENDOR;

typedef struct {
  HP_CPU_VENDOR Vendor;
  CHAR8 VendorStr[13];
  CHAR8 Brand[49];
  UINT32 Family, Model, Stepping;

  BOOLEAN HypervisorPresent;  /* CPUID.1:ECX[31] - running nested?      */
  CHAR8 HypervisorVendor[13]; /* CPUID.40000000h signature               */
  /* Intel VT-x */
  BOOLEAN VmxSupported, VmxLockedOff, VmxEpt, VmxEpt1G, VmxUnrestricted, VmxVpid;
  /* AMD SVM */
  BOOLEAN SvmSupported, SvmDisabledByBios, SvmNpt, SvmNrips, SvmDecodeAssists, SvmVgif, SvmAvic;
  /* Misc */
  BOOLEAN La57, Smep, Smap, Cet, Pku, Nx;
  UINT32 PhysAddrBits, LinAddrBits;
} HP_CPU_INFO;

/** Fault-safe MSR and memory accessors (implemented in HostCpu.cpp via __hp_extable). */
BOOLEAN HpSafeRdmsr (UINT32 Index, UINT64 *OutVal);
BOOLEAN HpSafeWrmsr (UINT32 Index, UINT64 Val);
BOOLEAN HpSafeCopy (VOID *Dst, CONST VOID *Src, UINTN Len);

/**
  Probe vendor, family/model, VMX/SVM support and lock bits, paging features (CPUID, IA32_FEATURE_CONTROL, VM_CR).

  @param Info       receives the result
  Context: UEFI app, BSP.
**/
VOID HpCpuProbe (OUT HP_CPU_INFO *Info);

/**
  Print the CPU summary.

  @param Info       probed info
  Context: UEFI app, boot services available.
**/
VOID HpCpuPrint (IN CONST HP_CPU_INFO *Info);

#endif /* HP_CPU_H_ */
