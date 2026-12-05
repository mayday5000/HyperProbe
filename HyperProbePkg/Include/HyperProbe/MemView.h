/** @file
  MemView.h - Memory inspection: hexdump, x86-64 page-table walker and region
  map. Works on any address space through a HP_MEM_ACCESSOR so the same code
  serves the UEFI host (phase 1) and the guest via EPT/NPT (phase 2+).

  SPDX-License-Identifier: MIT
  Author: Damian Andres Ulanowicz
**/
#ifndef HP_MEMVIEW_H_
#define HP_MEMVIEW_H_
#include "HyperProbe.h"

typedef struct _BS_MEM_ACCESSOR HP_MEM_ACCESSOR;
struct _BS_MEM_ACCESSOR {
  /* Read guest-physical memory. Returns FALSE if not backed / not allowed. */
  BOOLEAN (*ReadPhys) (HP_MEM_ACCESSOR *Self, UINT64 Pa, VOID *Buf, UINTN Len);
  VOID *Ctx;
};

#define HP_PTE_P         HP_BIT (0)
#define HP_PTE_RW        HP_BIT (1)
#define HP_PTE_US        HP_BIT (2)
#define HP_PTE_PWT       HP_BIT (3)
#define HP_PTE_PCD       HP_BIT (4)
#define HP_PTE_A         HP_BIT (5)
#define HP_PTE_D         HP_BIT (6)
#define HP_PTE_PS        HP_BIT (7)
#define HP_PTE_G         HP_BIT (8)
#define HP_PTE_NX        HP_BIT (63)
#define HP_PTE_ADDR_MASK 0x000FFFFFFFFFF000ULL

typedef struct {
  BOOLEAN Present;
  UINT64 Va, Pa;
  UINT64 PageSize; /* 4K / 2M / 1G                                 */
  BOOLEAN Writable, User, Executable, Global;
  UINT8 Levels;     /* 4 or 5                                       */
  UINT64 Entry[5];  /* raw entries PML5..PTE (unused = 0)            */
  UINT8 FaultLevel; /* level at which walk stopped (if !Present)     */
} HP_WALK;

typedef struct {
  BOOLEAN La57; /* CR4.LA57                                      */
  BOOLEAN Nxe;  /* EFER.NXE                                      */
  BOOLEAN Wp;   /* CR0.WP (affects supervisor writes)            */
} HP_PAGING_MODE;

/**
  Hex/ASCII dump of physical memory.

  @param M          memory accessor (host or guest-physical)
  @param Pa         start address
  @param Len        bytes
  @param DisplayBase address printed for the first byte
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
VOID HpHexDump (HP_MEM_ACCESSOR *M, UINT64 Pa, UINTN Len, UINT64 DisplayBase);

/**
  Walk 4- or 5-level x86-64 paging for one VA (SDM Vol. 3A ch. 4.5).

  @param M          memory accessor
  @param Cr3        CR3 value (PCID bits ignored)
  @param Mode       paging mode bits
  @param Va         virtual address
  @param W          receives each level's entry and the result
  @return TRUE if the address is mapped
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
BOOLEAN HpPageWalk (HP_MEM_ACCESSOR *M, UINT64 Cr3, CONST HP_PAGING_MODE *Mode, UINT64 Va, OUT HP_WALK *W);

/**
  Print a page walk result.

  @param W          walk
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
VOID HpPageWalkPrint (CONST HP_WALK *W);
/* Coalesced view of the address space: [start,end) + perms, one line each. */
/**
  Print the coalesced mappings of an address space (memory visualisation).

  @param M          memory accessor
  @param Cr3        CR3 value
  @param Mode       paging mode
  @param ...see     MemView.c for the range/limit parameters
  Context: any (UEFI app or VMX root/SVM host); no firmware calls.
**/
VOID HpPageMapDump (HP_MEM_ACCESSOR *M, UINT64 Cr3, CONST HP_PAGING_MODE *Mode, UINT64 VaStart, UINT64 VaEnd,
                    BOOLEAN KernelHalfOnly);
/* UEFI memory map (host, pre-ExitBootServices). */
/**
  Print the UEFI memory map with type names.
  Context: UEFI app, boot services available.
**/
VOID HpUefiMemMapDump (VOID);

extern HP_MEM_ACCESSOR gHpHostIdentityAccessor; /* UEFI identity mapping */

#endif /* HP_MEMVIEW_H_ */
