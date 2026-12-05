/** @file
  MemView.c - Hexdump, x86-64 4/5-level page walker and coalesced region map.

  Everything goes through HP_MEM_ACCESSOR::ReadPhys so the same code renders
  UEFI host memory (identity mapped, phase 1) and guest memory through the
  EPT/NPT translation (phase 2+). The VMM never trusts guest tables: every
  entry is fetched with ReadPhys and bounds-checked.

  SPDX-License-Identifier: MIT
  Author: Damian Andres Ulanowicz
**/
#include <HyperProbe/MemView.h>

STATIC BOOLEAN HostRead (HP_MEM_ACCESSOR *Self, UINT64 Pa, VOID *Buf, UINTN Len)
{
  UINT64 limit = gBs.Cpu.PhysAddrBits ? (1ULL << gBs.Cpu.PhysAddrBits) : (1ULL << 36);
  (VOID) Self;
  if (Pa + Len < Pa || Pa + Len > limit) return FALSE;
  HpMemCopy (Buf, (VOID *)(UINTN)Pa, Len); /* UEFI: VA == PA */
  return TRUE;
}
HP_MEM_ACCESSOR gHpHostIdentityAccessor = {HostRead, NULL};

VOID HpHexDump (HP_MEM_ACCESSOR *M, UINT64 Pa, UINTN Len, UINT64 Base)
{
  UINT8 row[16];
  UINTN off, i;
  CHAR8 line[100];
  for (off = 0; off < Len; off += 16) {
    UINTN n = (Len - off < 16) ? Len - off : 16, p;
    if (!M->ReadPhys (M, Pa + off, row, n)) {
      HpPrint ("%016lx: <unreadable>\n", Base + off);
      continue;
    }
    p = HpSPrint (line, sizeof (line), "%016lx: ", Base + off);
    for (i = 0; i < 16; i++)
      p += (i < n) ? HpSPrint (line + p, sizeof (line) - p, "%02x%s", row[i], i == 7 ? "-" : " ")
                   : HpSPrint (line + p, sizeof (line) - p, "   ");
    p += HpSPrint (line + p, sizeof (line) - p, " ");
    for (i = 0; i < n && p + 1 < sizeof (line); i++)
      line[p++] = (row[i] >= 0x20 && row[i] < 0x7F) ? (CHAR8)row[i] : '.';
    line[p] = 0;
    HpPrint ("%s\n", line);
  }
}

BOOLEAN HpPageWalk (HP_MEM_ACCESSOR *M, UINT64 Cr3, CONST HP_PAGING_MODE *Mode, UINT64 Va, OUT HP_WALK *W)
{
  UINT8 levels = Mode->La57 ? 5 : 4, lvl;
  UINT64 table = Cr3 & HP_PTE_ADDR_MASK, e = 0;
  BOOLEAN rw = TRUE, us = TRUE, nx = FALSE;
  HpMemSet (W, 0, sizeof (*W));
  W->Va = Va;
  W->Levels = levels;
  for (lvl = levels; lvl >= 1; lvl--) {
    UINT32 shift = 12 + 9 * (lvl - 1);
    UINT64 idx = (Va >> shift) & 0x1FF;
    if (!M->ReadPhys (M, table + idx * 8, &e, 8)) {
      W->FaultLevel = lvl;
      return FALSE;
    }
    W->Entry[levels - lvl] = e;
    if (!(e & HP_PTE_P)) {
      W->FaultLevel = lvl;
      return FALSE;
    }
    rw = rw && (e & HP_PTE_RW);
    us = us && (e & HP_PTE_US);
    nx = nx || (Mode->Nxe && (e & HP_PTE_NX));
    if (lvl == 1 || ((lvl == 2 || lvl == 3) && (e & HP_PTE_PS))) {
      UINT64 size = 1ULL << shift;
      W->Present = TRUE;
      W->PageSize = size;
      W->Pa = (e & HP_PTE_ADDR_MASK & ~(size - 1)) | (Va & (size - 1));
      W->Writable = rw;
      W->User = us;
      W->Executable = !nx;
      W->Global = (e & HP_PTE_G) != 0;
      return TRUE;
    }
    table = e & HP_PTE_ADDR_MASK;
  }
  return FALSE;
}

VOID HpPageWalkPrint (CONST HP_WALK *W)
{
  STATIC CONST CHAR8 *Names[] = {"PML5E", "PML4E", "PDPTE", "PDE  ", "PTE  "};
  UINTN first = (W->Levels == 5) ? 0 : 1, i;
  for (i = 0; i < W->Levels; i++) {
    UINT64 e = W->Entry[i];
    if (!e && i > 0 && !W->Entry[i - 1]) break;
    HpPrint ("  %s %016lx  %s%s%s%s%s%s\n", Names[first + i], e, (e & HP_PTE_P) ? "P " : "- ",
             (e & HP_PTE_RW) ? "W " : "R ", (e & HP_PTE_US) ? "U " : "S ", (e & HP_PTE_PS) ? "PS " : "",
             (e & HP_PTE_G) ? "G " : "", (e & HP_PTE_NX) ? "NX" : "");
  }
  if (W->Present)
    HpPrint ("  VA %016lx -> PA %016lx  page %s  %s%s%s%s\n", W->Va, W->Pa,
             W->PageSize == (1ULL << 30)   ? "1G"
             : W->PageSize == (1ULL << 21) ? "2M"
                                           : "4K",
             W->Writable ? "RW" : "RO", W->Executable ? " X" : " NX", W->User ? " user" : " supervisor",
             W->Global ? " global" : "");
  else
    HpPrint ("  VA %016lx not present (walk stopped at level %u)\n", W->Va, W->FaultLevel);
}

/* ---- coalesced map ------------------------------------------------------- */
typedef struct {
  BOOLEAN Open;
  UINT64 Start, End, PaStart;
  BOOLEAN W, U, X;
  UINT64 Pages4k;
  UINTN Lines;
} RUN;

STATIC VOID Flush (RUN *R)
{
  if (!R->Open) return;
  if (R->Lines < 400)
    HpPrint ("  %016lx-%016lx %8lu KiB  %s%s%s  pa %016lx\n", R->Start, R->End, (R->End - R->Start) >> 10,
             R->W ? "RW" : "R-", R->X ? "X" : "-", R->U ? " U" : " S", R->PaStart);
  else if (R->Lines == 400)
    HpPrint ("  ... (truncated)\n");
  R->Lines++;
  R->Open = FALSE;
}
STATIC VOID Emit (RUN *R, UINT64 Va, UINT64 Size, UINT64 Pa, BOOLEAN W, BOOLEAN U, BOOLEAN X)
{
  if (R->Open && R->End == Va && R->W == W && R->U == U && R->X == X) {
    R->End += Size;
    return;
  }
  Flush (R);
  R->Open = TRUE;
  R->Start = Va;
  R->End = Va + Size;
  R->PaStart = Pa;
  R->W = W;
  R->U = U;
  R->X = X;
}
STATIC UINT64 Canon (UINT64 Va, BOOLEAN La57)
{
  UINT32 bits = La57 ? 57 : 48;
  return (Va & (1ULL << (bits - 1))) ? (Va | ~((1ULL << bits) - 1)) : Va;
}

STATIC VOID WalkTable (HP_MEM_ACCESSOR *M, CONST HP_PAGING_MODE *Mode, UINT64 Table, UINT8 Lvl, UINT64 VaBase,
                       BOOLEAN W, BOOLEAN U, BOOLEAN X, UINT64 Lo, UINT64 Hi, RUN *R)
{
  UINT32 shift = 12 + 9 * (Lvl - 1);
  UINT64 i, size = 1ULL << shift;
  for (i = 0; i < 512; i++) {
    UINT64 e, va = Canon (VaBase | (i << shift), Mode->La57);
    if (va + size - 1 < Lo || va > Hi) continue;
    if (!M->ReadPhys (M, Table + i * 8, &e, 8) || !(e & HP_PTE_P)) {
      Flush (R);
      continue;
    }
    {
      BOOLEAN w = W && (e & HP_PTE_RW), u = U && (e & HP_PTE_US), x = X && !(Mode->Nxe && (e & HP_PTE_NX));
      if (Lvl == 1 || ((Lvl == 2 || Lvl == 3) && (e & HP_PTE_PS)))
        Emit (R, va, size, e & HP_PTE_ADDR_MASK & ~(size - 1), w, u, x);
      else
        WalkTable (M, Mode, e & HP_PTE_ADDR_MASK, (UINT8)(Lvl - 1), VaBase | (i << shift), w, u, x, Lo, Hi, R);
    }
  }
}

VOID HpPageMapDump (HP_MEM_ACCESSOR *M, UINT64 Cr3, CONST HP_PAGING_MODE *Mode, UINT64 VaStart, UINT64 VaEnd,
                    BOOLEAN KernelHalfOnly)
{
  RUN r;
  HpMemSet (&r, 0, sizeof (r));
  if (KernelHalfOnly) {
    VaStart = Mode->La57 ? 0xFF00000000000000ULL : 0xFFFF800000000000ULL;
    VaEnd = ~0ULL;
  }
  HpPrint ("  VA range                            size       perm   backing\n");
  WalkTable (M, Mode, Cr3 & HP_PTE_ADDR_MASK, Mode->La57 ? 5 : 4, 0, TRUE, TRUE, TRUE, VaStart, VaEnd, &r);
  Flush (&r);
}

VOID HpUefiMemMapDump (VOID)
{
  STATIC CONST CHAR8 *T[] = {"Reserved", "LoaderCode",   "LoaderData", "BSCode",      "BSData",  "RTCode",
                             "RTData",   "Conventional", "Unusable",   "ACPIReclaim", "ACPINVS", "MMIO",
                             "MMIOPort", "PalCode",      "Persistent", "Unaccepted"};
  UINTN sz = 0, key, dsz;
  UINT32 ver;
  UINT8 *buf = NULL, *p;
  EFI_STATUS st;
  st = gHpBS->GetMemoryMap (&sz, NULL, &key, &dsz, &ver);
  if (st != EFI_BUFFER_TOO_SMALL) return;
  sz += 4 * dsz;
  buf = (UINT8 *)HpAlloc (sz);
  if (!buf || EFI_ERROR (gHpBS->GetMemoryMap (&sz, (EFI_MEMORY_DESCRIPTOR *)buf, &key, &dsz, &ver))) {
    HpFree (buf);
    return;
  }
  HpPrint ("  Type          PhysStart          Pages      Attr\n");
  for (p = buf; p < buf + sz; p += dsz) {
    EFI_MEMORY_DESCRIPTOR *d = (EFI_MEMORY_DESCRIPTOR *)p;
    HpPrint ("  %-12s  %016lx  %9lu  %016lx\n", d->Type < HP_ARRAY_SIZE (T) ? T[d->Type] : "?", d->PhysicalStart,
             d->NumberOfPages, d->Attribute);
  }
  HpFree (buf);
}
