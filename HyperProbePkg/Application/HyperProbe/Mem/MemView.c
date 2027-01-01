/** @file
  MemView.c - Hex dump, x86-64 4/5-level page walker and coalesced region map.

  All access goes through HP_MEM_ACCESSOR::ReadPhys so the same code renders
  UEFI host memory (identity-mapped, phase 1) and guest memory through the
  EPT/NPT translation (phase 2+). The walker never trusts guest tables:
  every entry is fetched with ReadPhys and bounds-checked.

  Spec: Intel SDM Vol. 3A, Chapter 4.5.

  SPDX-License-Identifier: GPL-3.0-only
  Author: Damian Andres Ulanowicz
**/
#include <HyperProbe/MemView.h>
#include <HyperProbe/Vmm.h>

/* -------------------------------------------------------------------------- */
/* Small helpers                                                              */
/* -------------------------------------------------------------------------- */
STATIC UINT32 PageLevelShift(UINT8 level)
{
    return HP_PAGE_SHIFT + HP_PTE_INDEX_BITS * (level - 1u);
}

/**
 * @brief Extract the page-table index for a level from a virtual address.
 *
 * @param va     Virtual address.
 * @param level  Page-table level.
 * @return Index in the range [0, 511].
 */
STATIC UINT64 PageTableIndex(UINT64 va, UINT8 level)
{
    UINT32 shift = PageLevelShift(level);

    return (va >> shift) & HP_PTE_INDEX_MASK;
}

/**
 * @brief Physical address of a page-table entry.
 *
 * @param tablePa  Physical address of the table (already masked).
 * @param index    Entry index.
 * @return Physical address of the 8-byte entry.
 */
STATIC UINT64 PageTableEntryAddress(UINT64 tablePa, UINT64 index)
{
    return tablePa + index * HP_PTE_ENTRY_SIZE;
}

/**
 * @brief True when a byte is printable ASCII.
 *
 * @param byte  Value to test.
 * @return TRUE if the byte is in the printable range.
 */
STATIC BOOLEAN IsPrintableAscii(UINT8 byte)
{
    return (byte >= HP_ASCII_PRINTABLE_MIN) && (byte < HP_ASCII_PRINTABLE_MAX);
}

/**
 * @brief Sign-extend a virtual address to canonical form.
 *
 * @param va    Address (may have garbage in the high bits).
 * @param la57  TRUE for 57-bit canonical addresses, FALSE for 48-bit.
 * @return Canonical address.
 */
STATIC UINT64 CanonicalAddress(UINT64 va, BOOLEAN la57)
{
    UINT32 bits = la57 ? HP_CANONICAL_BITS_LA57 : HP_CANONICAL_BITS_LA48;
    UINT64 signBit = 1ULL << (bits - 1u);

    if ((va & signBit) != 0) {
        /* Negative: set all bits above the canonical width. */
        return va | ~((1ULL << bits) - 1u);
    }

    return va;
}

/* -------------------------------------------------------------------------- */
/* Host identity accessor                                                     */
/* -------------------------------------------------------------------------- */
/**
 * @brief Read physical memory under the UEFI identity mapping.
 */
STATIC BOOLEAN HostRead(HP_MEM_ACCESSOR *Self, UINT64 Pa, VOID *Buf, UINTN Len)
{
    UINT64 limit;
    UINT64 end;

    (VOID)Self;

    /* Physical-address limit: CPUID value or a safe default. */
    if (gBs.Cpu.PhysAddrBits != 0) {
        limit = 1ULL << gBs.Cpu.PhysAddrBits;
    } else {
        limit = 1ULL << HP_PHYS_ADDR_BITS_DEFAULT;
    }

    /* Reject wrap-around and out-of-range accesses. */
    end = Pa + Len;

    if (end < Pa || end > limit) {
        return FALSE;
    }

    /* Fault-safe copy via __hp_extable (returns FALSE on unmapped hole instead of #PF). */
    return HpSafeCopy(Buf, (CONST VOID *)(UINTN)Pa, Len);
}

HP_MEM_ACCESSOR gHpHostIdentityAccessor = { HostRead, NULL };

STATIC BOOLEAN GuestRead(HP_MEM_ACCESSOR *Self, UINT64 Gpa, VOID *Buf, UINTN Len)
{
    UINT8 *dst = (UINT8 *)Buf;
    UINTN  off = 0;

    (VOID)Self;
    if (!Buf) return FALSE;
    while (off < Len) {
        UINT64 cur = Gpa + off;
        UINT64 hpa = 0;
        UINTN  chunk = 4096u - (UINTN)(cur & 0xFFFu);
        if (chunk > Len - off) chunk = Len - off;
        if (!HpSlatTranslateGpa(cur, &hpa)) return FALSE;
        if (!HpSafeCopy(dst + off, (CONST VOID *)(UINTN)hpa, chunk)) return FALSE;
        off += chunk;
    }
    return TRUE;
}

VOID HpGuestMemAccessorInit(OUT HP_MEM_ACCESSOR *Out)
{
    if (!Out) return;
    Out->ReadPhys = GuestRead;
    Out->Ctx      = NULL;
}

/* -------------------------------------------------------------------------- */
/* Hex dump                                                                   */
/* -------------------------------------------------------------------------- */
/**
 * @brief Append a hex byte or blank padding to a dump line buffer.
 *
 * @param line       Output buffer.
 * @param capacity   Size of line buffer in bytes.
 * @param pos        Current write offset (updated in place).
 * @param present    TRUE if value is valid, FALSE to emit blank padding.
 * @param value      Byte value to format when present is TRUE.
 * @param separator  Trailing separator string (e.g. " ").
 */
STATIC VOID HexAppendByte(CHAR8 *line,
                            UINTN capacity,
                            UINTN *pos,
                            BOOLEAN present,
                            UINT8 value,
                            CONST CHAR8 *separator)
{
    if (present) {
        *pos += HpSPrint(line + *pos, capacity - *pos, "%02x%s", value, separator);
    } else {
        *pos += HpSPrint(line + *pos, capacity - *pos, "   ");
    }
}

/**
 * @brief Dump a physical range as hex and ASCII.
 */
VOID HpHexDump(HP_MEM_ACCESSOR *M, UINT64 Pa, UINTN Len, UINT64 Base)
{
    UINT8 row[HP_HEXDUMP_BYTES_PER_ROW];
    CHAR8 line[HP_HEXDUMP_LINE_CAPACITY];
    UINTN offset;

    for (offset = 0; offset < Len; offset += HP_HEXDUMP_BYTES_PER_ROW) {
        UINTN remaining = Len - offset;

        UINTN count = (remaining < HP_HEXDUMP_BYTES_PER_ROW)
                          ? remaining
                          : HP_HEXDUMP_BYTES_PER_ROW;
        UINTN pos;
        UINTN i;

        if (!M->ReadPhys(M, Pa + offset, row, count)) {
            HpPrint("%016lx: <unreadable>\n", Base + offset);
            continue;
        }

        /* Address prefix. */
        pos = HpSPrint(line, sizeof(line), "%016lx: ", Base + offset);

        /* Hex bytes. A dash separates the two groups of eight. */
        for (i = 0; i < HP_HEXDUMP_BYTES_PER_ROW; i++) {
            CONST CHAR8 *sep = (i == 7) ? "-" : " ";
            BOOLEAN present = (i < count);

            HexAppendByte(line, sizeof(line), &pos, present, row[i], sep);
        }

        pos += HpSPrint(line + pos, sizeof(line) - pos, " ");

        /* ASCII column. */
        for (i = 0; i < count && pos + 1 < sizeof(line); i++) {
            line[pos++] = IsPrintableAscii(row[i]) ? (CHAR8)row[i] : '.';
        }

        line[pos] = '\0';

        HpPrint("%s\n", line);
    }
}

/* -------------------------------------------------------------------------- */
/* Single-address page walk                                                   */
/* -------------------------------------------------------------------------- */
/**
 * @brief Fold one page-table entry into the running permission bits.
 */
STATIC VOID AccumulatePermissions(UINT64 entry,
                                    CONST HP_PAGING_MODE *mode,
                                    BOOLEAN *rw,
                                    BOOLEAN *user,
                                    BOOLEAN *nx)
{
    *rw   = *rw   && ((entry & HP_PTE_RW) != 0);
    *user = *user && ((entry & HP_PTE_US) != 0);
    *nx   = *nx   || (mode->Nxe && ((entry & HP_PTE_NX) != 0));
}

/**
 * @brief True when this entry terminates the walk (leaf or large page).
 *
 * @param level  Current level (1 = PTE).
 * @param entry  Raw entry.
 * @return TRUE if the entry describes a final translation.
 */
STATIC BOOLEAN IsLeafEntry(UINT8 level, UINT64 entry)
{
    if (level == 1) {
        return TRUE;
    }

    /* PS bit is meaningful on PDE (level 2) and PDPTE (level 3). */
    if ((level == 2 || level == 3) && ((entry & HP_PTE_PS) != 0)) {
        return TRUE;
    }

    return FALSE;
}

/**
 * @brief Walk the page tables for one virtual address.
 */
BOOLEAN HpPageWalk(HP_MEM_ACCESSOR *M,
                   UINT64 Cr3,
                   CONST HP_PAGING_MODE *Mode,
                   UINT64 Va,
                   OUT HP_WALK *W)
{
    UINT8  levels;
    UINT8  level;
    UINT64 table;
    UINT64 entry = 0;
    BOOLEAN rw = TRUE;
    BOOLEAN user = TRUE;
    BOOLEAN nx = FALSE;

    /* How many levels does this paging mode use? */
    levels = Mode->La57 ? HP_PAGING_LEVELS_5 : HP_PAGING_LEVELS_4;

    /* CR3 holds the root table; ignore PCID and other low bits. */
    table = Cr3 & HP_PTE_ADDR_MASK;

    HpMemSet(W, 0, sizeof(*W));
    W->Va = Va;
    W->Levels = levels;

    /* Walk from the root down to the PTE. */
    for (level = levels; level >= 1; level--) {
        UINT32 shift = PageLevelShift(level);
        UINT64 index = PageTableIndex(Va, level);
        UINT64 entryPa = PageTableEntryAddress(table, index);

        if (!M->ReadPhys(M, entryPa, &entry, HP_PTE_ENTRY_SIZE)) {
            W->FaultLevel = level;

            return FALSE;
        }

        W->Entry[levels - level] = entry;

        if ((entry & HP_PTE_P) == 0) {
            W->FaultLevel = level;

            return FALSE;
        }

        AccumulatePermissions(entry, Mode, &rw, &user, &nx);

        if (IsLeafEntry(level, entry)) {
            UINT64 pageSize = 1ULL << shift;

            W->Present = TRUE;
            W->PageSize = pageSize;
            /* Base of the large/small page, plus the offset inside it. */
            W->Pa = (entry & HP_PTE_ADDR_MASK & ~(pageSize - 1u)) |
                    (Va & (pageSize - 1u));
            W->Writable = rw;
            W->User = user;
            W->Executable = !nx;
            W->Global = ((entry & HP_PTE_G) != 0);

            return TRUE;
        }

        /* Not a leaf: the entry points at the next-level table. */
        table = entry & HP_PTE_ADDR_MASK;
    }

    return FALSE;
}

/* -------------------------------------------------------------------------- */
/* Page-walk printer                                                          */
/* -------------------------------------------------------------------------- */

/**
 * @brief Print a page-walk result.
 */
VOID HpPageWalkPrint(CONST HP_WALK *W)
{
    STATIC CONST CHAR8 *LevelNames[] = {
        "PML5E", "PML4E", "PDPTE", "PDE  ", "PTE  "
    };
    UINTN first = (W->Levels == HP_PAGING_LEVELS_5) ? 0u : 1u;
    UINTN i;

    for (i = 0; i < W->Levels; i++) {
        UINT64 entry = W->Entry[i];

        /* Stop once we hit a run of empty entries after a real one. */
        if (entry == 0 && i > 0 && W->Entry[i - 1] == 0) {
            break;
        }

        HpPrint("  %s %016lx  %s%s%s%s%s%s\n",
                LevelNames[first + i],
                entry,
                (entry & HP_PTE_P)  ? "P "  : "- ",
                (entry & HP_PTE_RW) ? "W "  : "R ",
                (entry & HP_PTE_US) ? "U "  : "S ",
                (entry & HP_PTE_PS) ? "PS " : "",
                (entry & HP_PTE_G)  ? "G "  : "",
                (entry & HP_PTE_NX) ? "NX"  : "");
    }

    if (W->Present) {
        CONST CHAR8 *sizeName = "4K";

        if (W->PageSize == (1ULL << 30)) {
            sizeName = "1G";
        } else if (W->PageSize == (1ULL << 21)) {
            sizeName = "2M";
        }

        HpPrint("  VA %016lx -> PA %016lx  page %s  %s%s%s%s\n",
                W->Va,
                W->Pa,
                sizeName,
                W->Writable   ? "RW" : "RO",
                W->Executable ? " X" : " NX",
                W->User       ? " user" : " supervisor",
                W->Global     ? " global" : "");
    } else {
        HpPrint("  VA %016lx not present (walk stopped at level %u)\n",
                W->Va,
                W->FaultLevel);
    }
}

/* -------------------------------------------------------------------------- */
/* Coalesced address-space map                                                */
/* -------------------------------------------------------------------------- */
typedef struct {
    BOOLEAN Open;
    UINT64  Start;
    UINT64  End;
    UINT64  PaStart;
    BOOLEAN Writable;
    BOOLEAN User;
    BOOLEAN Executable;
    UINTN   Lines;
} HP_MAP_RUN;

/**
 * @brief Emit the current run (if any) and close it.
 *
 * Output is truncated after HP_MAP_DUMP_MAX_LINES lines.
 *
 * @param run  Run state.
 */
STATIC VOID MapRunFlush(HP_MAP_RUN *run)
{
    if (!run->Open) {
        return;
    }

    if (run->Lines < HP_MAP_DUMP_MAX_LINES) {
        UINT64 kib = (run->End - run->Start) >> 10;

        HpPrint("  %016lx-%016lx %8lu KiB  %s%s%s  pa %016lx\n",
                run->Start,
                run->End,
                kib,
                run->Writable   ? "RW" : "R-",
                run->Executable ? "X"  : "-",
                run->User       ? " U" : " S",
                run->PaStart);
    } else if (run->Lines == HP_MAP_DUMP_MAX_LINES) {
        HpPrint("  ... (truncated)\n");
    }

    run->Lines++;
    run->Open = FALSE;
}

/**
 * @brief Extend the current run or start a new one.
 *
 * @param run        Run state.
 * @param va         Virtual address of this page.
 * @param size       Page size in bytes.
 * @param pa         Physical address of this page.
 * @param writable   Writable permission.
 * @param user       User permission.
 * @param executable Executable permission.
 */
STATIC VOID MapRunEmit(HP_MAP_RUN *run,
                         UINT64 va,
                         UINT64 size,
                         UINT64 pa,
                         BOOLEAN writable,
                         BOOLEAN user,
                         BOOLEAN executable)
{
    /* Same permissions and contiguous VA → just extend. */
    if (run->Open &&
        run->End == va &&
        run->Writable == writable &&
        run->User == user &&
        run->Executable == executable) {
        run->End += size;
        return;
    }

    MapRunFlush(run);

    run->Open = TRUE;
    run->Start = va;
    run->End = va + size;
    run->PaStart = pa;
    run->Writable = writable;
    run->User = user;
    run->Executable = executable;
}

/**
 * @brief Recursively walk one page-table page and emit coalesced runs.
 *
 * @param M       Memory accessor.
 * @param Mode    Paging-mode bits.
 * @param table   Physical address of the current table.
 * @param level   Current level (root = 4 or 5, leaf = 1).
 * @param vaBase  Virtual-address base accumulated so far.
 * @param writable   Inherited writable permission.
 * @param user       Inherited user permission.
 * @param executable Inherited executable permission.
 * @param rangeLo   Low end of the VA window of interest.
 * @param rangeHi   High end of the VA window of interest.
 * @param run     Coalescing state.
 */
STATIC VOID WalkTable(HP_MEM_ACCESSOR *M,
                        CONST HP_PAGING_MODE *Mode,
                        UINT64 table,
                        UINT8 level,
                        UINT64 vaBase,
                        BOOLEAN writable,
                        BOOLEAN user,
                        BOOLEAN executable,
                        UINT64 rangeLo,
                        UINT64 rangeHi,
                        HP_MAP_RUN *run)
{
    UINT32 shift = PageLevelShift(level);
    UINT64 pageSize = 1ULL << shift;
    UINT64 index;

    for (index = 0; index < HP_PTE_ENTRIES_PER_TABLE; index++) {
        UINT64 entry;
        UINT64 va = CanonicalAddress(vaBase | (index << shift), Mode->La57);
        UINT64 entryPa;

        /* Skip entries that fall completely outside the requested window. */
        if (va + pageSize - 1u < rangeLo || va > rangeHi) {
            continue;
        }

        entryPa = PageTableEntryAddress(table, index);

        if (!M->ReadPhys(M, entryPa, &entry, HP_PTE_ENTRY_SIZE) ||
            (entry & HP_PTE_P) == 0) {
            MapRunFlush(run);
            continue;
        }

        {
            BOOLEAN w = writable && ((entry & HP_PTE_RW) != 0);
            BOOLEAN u = user && ((entry & HP_PTE_US) != 0);
            BOOLEAN x = executable && !(Mode->Nxe && ((entry & HP_PTE_NX) != 0));

            if (IsLeafEntry(level, entry)) {
                UINT64 pa = entry & HP_PTE_ADDR_MASK & ~(pageSize - 1u);

                MapRunEmit(run, va, pageSize, pa, w, u, x);
            } else {
                UINT64 nextTable = entry & HP_PTE_ADDR_MASK;
                UINT64 nextBase = vaBase | (index << shift);

                WalkTable(M, Mode, nextTable, (UINT8)(level - 1u),
                            nextBase, w, u, x, rangeLo, rangeHi, run);
            }
        }
    }
}

/**
 * @brief Dump the guest page map over a VA window.
 */
VOID HpPageMapDump(HP_MEM_ACCESSOR *M,
                   UINT64 Cr3,
                   CONST HP_PAGING_MODE *Mode,
                   UINT64 VaStart,
                   UINT64 VaEnd,
                   BOOLEAN KernelHalfOnly)
{
    HP_MAP_RUN run;
    UINT8 rootLevel;
    UINT64 rootTable;

    HpMemSet(&run, 0, sizeof(run));

    if (KernelHalfOnly) {
        VaStart = Mode->La57 ? HP_KERNEL_HALF_LA57 : HP_KERNEL_HALF_LA48;
        VaEnd = ~0ULL;
    }

    rootLevel = Mode->La57 ? HP_PAGING_LEVELS_5 : HP_PAGING_LEVELS_4;
    rootTable = Cr3 & HP_PTE_ADDR_MASK;

    HpPrint("  VA range                            size       perm   backing\n");

    WalkTable(M, Mode, rootTable, rootLevel, 0,
                TRUE, TRUE, TRUE,
                VaStart, VaEnd, &run);

    MapRunFlush(&run);
}

/* -------------------------------------------------------------------------- */
/* UEFI memory-map dump                                                       */
/* -------------------------------------------------------------------------- */

/**
 * @brief Dump the UEFI memory map.
 */
VOID HpUefiMemMapDump(VOID)
{
    STATIC CONST CHAR8 *TypeNames[] = {
        "Reserved", "LoaderCode", "LoaderData", "BSCode",
        "BSData", "RTCode", "RTData", "Conventional",
        "Unusable", "ACPIReclaim", "ACPINVS", "MMIO",
        "MMIOPort", "PalCode", "Persistent", "Unaccepted"
    };

    UINTN size = 0;
    UINTN mapKey;
    UINTN descSize;
    UINT32 descVersion;
    UINT8 *buffer = NULL;
    UINT8 *cursor;
    EFI_STATUS status;

    /* First call: query the required buffer size. */
    status = gHpBS->GetMemoryMap(&size, NULL, &mapKey, &descSize, &descVersion);

    if (status != EFI_BUFFER_TOO_SMALL) {
        return;
    }

    /* Extra room in case the map grows between the two calls. */
    size += 4u * descSize;
    buffer = (UINT8 *)HpAlloc(size);

    if (buffer == NULL) {
        return;
    }

    status = gHpBS->GetMemoryMap(&size,
                                 (EFI_MEMORY_DESCRIPTOR *)buffer,
                                 &mapKey,
                                 &descSize,
                                 &descVersion);

    if (EFI_ERROR(status)) {
        HpFree(buffer);
        return;
    }

    HpPrint("  Type          PhysStart          Pages      Attr\n");

    for (cursor = buffer; cursor < buffer + size; cursor += descSize) {
        EFI_MEMORY_DESCRIPTOR *desc = (EFI_MEMORY_DESCRIPTOR *)cursor;
        CONST CHAR8 *name = "?";

        if (desc->Type < HP_ARRAY_SIZE(TypeNames)) {
            name = TypeNames[desc->Type];
        }

        HpPrint("  %-12s  %016lx  %9lu  %016lx\n",
                name,
                desc->PhysicalStart,
                desc->NumberOfPages,
                desc->Attribute);
    }

    HpFree(buffer);
}
