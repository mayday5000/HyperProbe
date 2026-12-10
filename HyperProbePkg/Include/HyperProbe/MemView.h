/** @file
  MemView.h - Memory inspection: hex dump, x86-64 page-table walker and
  region map.

  All access goes through HP_MEM_ACCESSOR so the same code serves the UEFI
  host (identity-mapped, phase 1) and guest memory via EPT/NPT (phase 2+).

  Spec: Intel SDM Vol. 3A, Chapter 4.5 (4-level and 5-level paging).

  SPDX-License-Identifier: MIT
  Author: Damian Andres Ulanowicz
**/
#ifndef HP_MEMVIEW_H_
#define HP_MEMVIEW_H_
#include "HyperProbe.h"

/* -------------------------------------------------------------------------- */
/* x86-64 paging geometry                                                     */
/* -------------------------------------------------------------------------- */

/** @brief Shift for a 4 KiB page (offset bits). */
#define HP_PAGE_SHIFT                 12u

/** @brief Bits used to index one page-table level (512 entries). */
#define HP_PTE_INDEX_BITS             9u

/** @brief Mask for a page-table index. */
#define HP_PTE_INDEX_MASK             ((1u << HP_PTE_INDEX_BITS) - 1u) /* 0x1FF */

/** @brief Size of one page-table entry in bytes. */
#define HP_PTE_ENTRY_SIZE             8u

/** @brief Number of entries in one page-table page. */
#define HP_PTE_ENTRIES_PER_TABLE      (1u << HP_PTE_INDEX_BITS) /* 512 */

/** @brief 4-level paging. */
#define HP_PAGING_LEVELS_4            4u

/** @brief 5-level paging (LA57). */
#define HP_PAGING_LEVELS_5            5u

/** @brief Fallback physical-address width when CPUID did not report one. */
#define HP_PHYS_ADDR_BITS_DEFAULT     36u

/** @brief Canonical-address bit counts. */
#define HP_CANONICAL_BITS_LA48        48u
#define HP_CANONICAL_BITS_LA57        57u

/** @brief Start of the kernel half for 48-bit and 57-bit canonical addresses. */
#define HP_KERNEL_HALF_LA48           0xFFFF800000000000ULL
#define HP_KERNEL_HALF_LA57           0xFF00000000000000ULL

/* -------------------------------------------------------------------------- */
/* Page-table entry bits (Intel SDM Vol. 3A, Figure 4-11)                     */
/* -------------------------------------------------------------------------- */

#define HP_PTE_P                      HP_BIT(0)   /* Present */
#define HP_PTE_RW                     HP_BIT(1)   /* Read/Write */
#define HP_PTE_US                     HP_BIT(2)   /* User/Supervisor */
#define HP_PTE_PWT                    HP_BIT(3)   /* Page Write-Through */
#define HP_PTE_PCD                    HP_BIT(4)   /* Page Cache Disable */
#define HP_PTE_A                      HP_BIT(5)   /* Accessed */
#define HP_PTE_D                      HP_BIT(6)   /* Dirty */
#define HP_PTE_PS                     HP_BIT(7)   /* Page Size (large page) */
#define HP_PTE_G                      HP_BIT(8)   /* Global */
#define HP_PTE_NX                     HP_BIT(63)  /* No-Execute (requires EFER.NXE) */
#define HP_PTE_ADDR_MASK              0x000FFFFFFFFFF000ULL

/* -------------------------------------------------------------------------- */
/* Hex dump and map dump limits                                               */
/* -------------------------------------------------------------------------- */

#define HP_HEXDUMP_BYTES_PER_ROW      16u
#define HP_HEXDUMP_LINE_CAPACITY      100u
#define HP_ASCII_PRINTABLE_MIN        0x20u
#define HP_ASCII_PRINTABLE_MAX        0x7Fu
#define HP_MAP_DUMP_MAX_LINES         400u

/* -------------------------------------------------------------------------- */
/* Types                                                                      */
/* -------------------------------------------------------------------------- */

typedef struct _BS_MEM_ACCESSOR HP_MEM_ACCESSOR;

/**
 * @brief Callback used to read physical memory.
 *
 * The same walker is used for host identity-mapped memory and for guest
 * memory translated through EPT/NPT. A FALSE return means the address is
 * not backed or not allowed.
 */
struct _BS_MEM_ACCESSOR {
    BOOLEAN (*ReadPhys)(HP_MEM_ACCESSOR *Self, UINT64 Pa, VOID *Buf, UINTN Len);
    VOID    *Ctx;
};

/**
 * @brief Result of a single virtual-to-physical walk.
 */
typedef struct {
    BOOLEAN Present;
    UINT64  Va;
    UINT64  Pa;

    UINT64  PageSize;       /* 4 KiB, 2 MiB or 1 GiB */
    BOOLEAN Writable;
    BOOLEAN User;
    BOOLEAN Executable;
    BOOLEAN Global;

    UINT8   Levels;         /* 4 or 5 */
    UINT64  Entry[5];       /* raw entries, PML5..PTE; unused = 0 */
    UINT8   FaultLevel;     /* level at which the walk stopped (if !Present) */
} HP_WALK;

/**
 * @brief Paging-mode bits that affect the walk.
 */
typedef struct {
    BOOLEAN La57;   /* CR4.LA57 — 5-level paging */
    BOOLEAN Nxe;    /* EFER.NXE — NX bit is honoured */
    BOOLEAN Wp;     /* CR0.WP  — supervisor writes restricted */
} HP_PAGING_MODE;

/* -------------------------------------------------------------------------- */
/* Prototypes                                                                 */
/* -------------------------------------------------------------------------- */

/**
 * @brief Hex/ASCII dump of physical memory.
 *
 * @param M            Memory accessor (host or guest-physical).
 * @param Pa           Start physical address.
 * @param Len          Number of bytes.
 * @param DisplayBase  Address printed for the first byte.
 */
VOID HpHexDump(HP_MEM_ACCESSOR *M, UINT64 Pa, UINTN Len, UINT64 DisplayBase);

/**
 * @brief Walk 4- or 5-level x86-64 paging for one virtual address.
 *
 * Spec: Intel SDM Vol. 3A, §4.5.
 *
 * @param M     Memory accessor.
 * @param Cr3   CR3 value (PCID bits are ignored).
 * @param Mode  Paging-mode bits.
 * @param Va    Virtual address.
 * @param W     Receives each level's entry and the translation result.
 * @return TRUE if the address is mapped, FALSE otherwise.
 */
BOOLEAN HpPageWalk(HP_MEM_ACCESSOR *M,
                   UINT64 Cr3,
                   CONST HP_PAGING_MODE *Mode,
                   UINT64 Va,
                   OUT HP_WALK *W);

/**
 * @brief Print a page-walk result.
 *
 * @param W  Walk result produced by HpPageWalk.
 */
VOID HpPageWalkPrint(CONST HP_WALK *W);

/**
 * @brief Print a coalesced view of the address space.
 *
 * Consecutive pages with identical permissions are merged into a single line.
 *
 * @param M               Memory accessor.
 * @param Cr3             CR3 value.
 * @param Mode            Paging-mode bits.
 * @param VaStart         Start of the VA range to dump.
 * @param VaEnd           End of the VA range (exclusive).
 * @param KernelHalfOnly  If TRUE, restrict the dump to the kernel half.
 */
VOID HpPageMapDump(HP_MEM_ACCESSOR *M,
                   UINT64 Cr3,
                   CONST HP_PAGING_MODE *Mode,
                   UINT64 VaStart,
                   UINT64 VaEnd,
                   BOOLEAN KernelHalfOnly);

/**
 * @brief Print the UEFI memory map with type names.
 *
 * Context: UEFI application, Boot Services still available.
 */
VOID HpUefiMemMapDump(VOID);

/** @brief Host accessor that assumes identity mapping (VA == PA). */
extern HP_MEM_ACCESSOR gHpHostIdentityAccessor;

#endif /* HP_MEMVIEW_H_ */
