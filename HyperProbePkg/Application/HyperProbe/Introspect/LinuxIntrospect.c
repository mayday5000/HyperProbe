/** @file
  LinuxIntrospect.c - Linux kernel introspection over a HP_MEM_ACCESSOR.

  Works on whatever address space the accessor exposes: in phase 1 that is
  the host identity map (useful for testing the walkers against memory
  dumps); from phase 2 it is the guest via EPT/NPT, with the guest CR3
  captured at break-in.

  Profile format (versioned JSON, produced by tools/hyperprobe_tools/profile.py
  from vmlinux BTF or pahole; see tools/profiles/):
    { "format": "hyperprobe-profile", "version": 1, "os": "linux",
      "release": "6.8.0-49-generic",
      "symbols": { "entry_SYSCALL_64": "0xffffffff82000080", ... },
      "offsets": { "task_struct.tasks": 2376, ... } }
  The parser here is deliberately tiny: it scans every "key": value pair
  regardless of nesting and maps known keys.

  SPDX-License-Identifier: MIT
  Author: Damian Andres Ulanowicz
**/
#include <HyperProbe/LinuxIntrospect.h>
#include <HyperProbe/HpCpu.h>

typedef struct {
  CONST CHAR8 *Key;
  UINTN Off;
  UINT8 Size;
} PROF_KEY;
#define PS(k, f) {k, __builtin_offsetof (HP_LINUX_PROFILE, f), 8}
#define PO(k, f) {k, __builtin_offsetof (HP_LINUX_PROFILE, f), 4}

STATIC CONST PROF_KEY mKeys[] = {
    PS ("entry_SYSCALL_64", SymEntrySyscall64),
    PS ("init_task", SymInitTask),
    PS ("sys_call_table", SymSysCallTable),
    PS ("modules", SymModules),
    PS ("selinux_state", SymSelinuxState),
    PS ("kernel_locked_down", SymKernelLockdown),
    PS ("security_hook_heads", SymSecurityHookHeads),
    PS ("linux_banner", SymLinuxBanner),
    PS ("kprobe_table", SymKprobeTable),
    PO ("task_struct.tasks", TaskTasks),
    PO ("task_struct.pid", TaskPid),
    PO ("task_struct.tgid", TaskTgid),
    PO ("task_struct.comm", TaskComm),
    PO ("task_struct.cred", TaskCred),
    PO ("task_struct.real_cred", TaskRealCred),
    PO ("task_struct.mm", TaskMm),
    PO ("task_struct.seccomp", TaskSeccomp),
    PO ("cred.uid", CredUid),
    PO ("cred.euid", CredEuid),
    PO ("cred.cap_effective", CredCapEff),
    PO ("cred.cap_permitted", CredCapPrm),
    PO ("cred.security", CredSecurity),
    PO ("module.list", ModuleList),
    PO ("module.name", ModuleName),
    PO ("module.core_base", ModuleCoreBase),
    PO ("module.core_size", ModuleCoreSize),
    PO ("mm_struct.pgd", MmPgd),
};

EFI_STATUS HpLxLoadProfile (HP_LINUX_CTX *L, CONST CHAR8 *J, UINTN Len)
{
  UINTN i = 0, hits = 0;
  HpMemSet (&L->Prof, 0, sizeof (L->Prof));
  while (i < Len) {
    CHAR8 key[64], val[64];
    UINTN k = 0, v = 0, j;
    if (J[i] != '"') {
      i++;
      continue;
    }
    for (i++; i < Len && J[i] != '"' && k < sizeof (key) - 1; i++) key[k++] = J[i];
    key[k] = 0;
    i++;
    for (j = i; j < Len && (J[j] == ' ' || J[j] == '\t' || J[j] == '\r' || J[j] == '\n'); j++);
    if (j >= Len || J[j] != ':') continue; /* not a key */
    for (j++; j < Len && (J[j] == ' ' || J[j] == '\t' || J[j] == '\r' || J[j] == '\n'); j++);
    if (j < Len && J[j] == '"') {
      for (j++; j < Len && J[j] != '"' && v < sizeof (val) - 1; j++) val[v++] = J[j];
      if (j < Len) j++;
    } else
      for (; j < Len && J[j] != ',' && J[j] != '}' && J[j] != ' ' && J[j] != '\n' && v < sizeof (val) - 1; j++)
        val[v++] = J[j];
    val[v] = 0;
    if (!HpStrCmpA (key, "release")) {
      HpStrCpyA (L->Prof.Release, sizeof (L->Prof.Release), val);
    } else if (!HpStrCmpA (key, "version")) {
      UINT64 ver;
      if (HpParseU64 (val, &ver) && ver != 1) return EFI_INCOMPATIBLE_VERSION;
    } else {
      UINTN n;
      UINT64 num;
      for (n = 0; n < HP_ARRAY_SIZE (mKeys); n++) {
        if (HpStrCmpA (key, mKeys[n].Key) || !HpParseU64 (val, &num)) continue;
        if (mKeys[n].Size == 8)
          *(UINT64 *)((UINT8 *)&L->Prof + mKeys[n].Off) = num;
        else
          *(UINT32 *)((UINT8 *)&L->Prof + mKeys[n].Off) = (UINT32)num;
        hits++;
      }
    }
    i = j;
  }
  L->ProfileLoaded = hits > 0;
  HP_INFO ("linux profile '%s': %u fields\n", L->Prof.Release, (UINT32)hits);
  return hits ? EFI_SUCCESS : EFI_NOT_FOUND;
}

/* KASLR: LSTAR holds the randomised entry_SYSCALL_64 (or the PTI trampoline *
 * entry_SYSCALL_64_trampoline on some kernels - checked by 2 MiB alignment). */
EFI_STATUS HpLxComputeSlide (HP_LINUX_CTX *L, UINT64 Lstar)
{
  if (!L->Prof.SymEntrySyscall64) return EFI_NOT_READY;
  L->KaslrSlide = (INT64)(Lstar - L->Prof.SymEntrySyscall64);
  L->SlideKnown = (L->KaslrSlide & 0x1FFFFF) == 0; /* KASLR granularity 2 MiB */
  HP_INFO ("KASLR slide %lx (%s)\n", (UINT64)L->KaslrSlide,
           L->SlideKnown ? "aligned" : "UNALIGNED - PTI trampoline/FineIBT?");
  return L->SlideKnown ? EFI_SUCCESS : EFI_COMPROMISED_DATA;
}

STATIC UINT64 Sym (HP_LINUX_CTX *L, UINT64 A)
{
  return A ? A + (UINT64)L->KaslrSlide : 0;
}

BOOLEAN HpLxReadVirt (HP_LINUX_CTX *L, UINT64 Va, VOID *Buf, UINTN Len)
{
  UINT8 *out = (UINT8 *)Buf;
  while (Len) {
    HP_WALK w;
    UINTN chunk = 0x1000 - (UINTN)(Va & 0xFFF);
    if (chunk > Len) chunk = Len;
    if (!HpPageWalk (L->Mem, L->Cr3, &L->Mode, Va, &w) || !w.Present) return FALSE;
    if (!L->Mem->ReadPhys (L->Mem, w.Pa, out, chunk)) return FALSE;
    out += chunk;
    Va += chunk;
    Len -= chunk;
  }
  return TRUE;
}
STATIC UINT64 Rd64 (HP_LINUX_CTX *L, UINT64 Va)
{
  UINT64 v = 0;
  HpLxReadVirt (L, Va, &v, 8);
  return v;
}
STATIC UINT32 Rd32 (HP_LINUX_CTX *L, UINT64 Va)
{
  UINT32 v = 0;
  HpLxReadVirt (L, Va, &v, 4);
  return v;
}

VOID HpLxCheckControlRegs (CONST HP_GUEST_STATE *S)
{
  HpPrint ("CR0 %016lx  WP=%u PG=%u\n", S->Cr0, (UINT32)((S->Cr0 >> 16) & 1), (UINT32)((S->Cr0 >> 31) & 1));
  HpPrint ("CR4 %016lx  SMEP=%u SMAP=%u UMIP=%u PKE=%u CET=%u LA57=%u\n", S->Cr4, (UINT32)((S->Cr4 >> 20) & 1),
           (UINT32)((S->Cr4 >> 21) & 1), (UINT32)((S->Cr4 >> 11) & 1), (UINT32)((S->Cr4 >> 22) & 1),
           (UINT32)((S->Cr4 >> 23) & 1), (UINT32)((S->Cr4 >> 12) & 1));
  HpPrint ("EFER %lx NXE=%u  LSTAR %016lx  IDTR %016lx/%x  GDTR %016lx/%x\n", S->Efer, (UINT32)((S->Efer >> 11) & 1),
           S->Lstar, S->IdtrBase, S->IdtrLimit, S->GdtrBase, S->GdtrLimit);
  if (S->Cr0 & HP_BIT (31)) {
    if (!(S->Cr0 & HP_BIT (16))) HpPrint ("  !! CR0.WP clear: kernel can write read-only pages (rootkit pattern)\n");
    if (!(S->Cr4 & HP_BIT (20))) HpPrint ("  !! SMEP off\n");
    if (!(S->Cr4 & HP_BIT (21))) HpPrint ("  !! SMAP off\n");
  }
}

EFI_STATUS HpLxListTasks (HP_LINUX_CTX *L, UINTN Max)
{
  UINT64 head, cur;
  UINTN n = 0;
  if (!L->ProfileLoaded || !L->SlideKnown || !L->Prof.SymInitTask) return EFI_NOT_READY;
  head = Sym (L, L->Prof.SymInitTask) + L->Prof.TaskTasks;
  cur = head;
  HpPrint ("  PID   TGID  task_struct       cred              comm\n");
  do {
    UINT64 task = cur - L->Prof.TaskTasks;
    CHAR8 comm[17];
    HpMemSet (comm, 0, sizeof (comm));
    HpLxReadVirt (L, task + L->Prof.TaskComm, comm, 16);
    HpPrint ("  %-5u %-5u %016lx  %016lx  %s\n", Rd32 (L, task + L->Prof.TaskPid), Rd32 (L, task + L->Prof.TaskTgid),
             task, Rd64 (L, task + L->Prof.TaskCred), comm);
    cur = Rd64 (L, cur); /* list_head.next */
  } while (cur && cur != head && ++n < Max);
  return EFI_SUCCESS;
}

EFI_STATUS HpLxShowCred (HP_LINUX_CTX *L, UINT32 Pid)
{
  UINT64 head, cur;
  UINTN n = 0;
  if (!L->ProfileLoaded || !L->SlideKnown) return EFI_NOT_READY;
  head = cur = Sym (L, L->Prof.SymInitTask) + L->Prof.TaskTasks;
  do {
    UINT64 task = cur - L->Prof.TaskTasks;
    if (Rd32 (L, task + L->Prof.TaskPid) == Pid) {
      UINT64 c = Rd64 (L, task + L->Prof.TaskCred), rc = Rd64 (L, task + L->Prof.TaskRealCred);
      HpPrint ("pid %u cred %lx real_cred %lx%s\n", Pid, c, rc, c != rc ? "  (override active)" : "");
      HpPrint ("  uid %u euid %u  cap_eff %016lx cap_prm %016lx  security %lx\n", Rd32 (L, c + L->Prof.CredUid),
               Rd32 (L, c + L->Prof.CredEuid), Rd64 (L, c + L->Prof.CredCapEff), Rd64 (L, c + L->Prof.CredCapPrm),
               Rd64 (L, c + L->Prof.CredSecurity));
      return EFI_SUCCESS;
    }
    cur = Rd64 (L, cur);
  } while (cur && cur != head && ++n < 32768);
  return EFI_NOT_FOUND;
}

EFI_STATUS HpLxListModules (HP_LINUX_CTX *L)
{
  UINT64 head, cur;
  UINTN n = 0;
  if (!L->ProfileLoaded || !L->SlideKnown || !L->Prof.SymModules) return EFI_NOT_READY;
  head = Sym (L, L->Prof.SymModules);
  cur = Rd64 (L, head);
  while (cur && cur != head && n++ < 1024) {
    UINT64 mod = cur - L->Prof.ModuleList;
    CHAR8 name[57];
    HpMemSet (name, 0, sizeof (name));
    HpLxReadVirt (L, mod + L->Prof.ModuleName, name, 56);
    HpPrint ("  %016lx  %-24s base %016lx size %x\n", mod, name, Rd64 (L, mod + L->Prof.ModuleCoreBase),
             Rd32 (L, mod + L->Prof.ModuleCoreSize));
    cur = Rd64 (L, cur);
  }
  return EFI_SUCCESS;
}

/* Every sys_call_table slot must point inside core kernel text. We approximate *
 * the text range as [entry_SYSCALL_64 - 32 MiB, + 32 MiB) unless the profile   *
 * grows _stext/_etext (TODO).                                                   */
EFI_STATUS HpLxCheckSyscallTable (HP_LINUX_CTX *L, UINTN Count)
{
  UINT64 tbl, lo, hi;
  UINTN i, bad = 0;
  if (!L->ProfileLoaded || !L->SlideKnown || !L->Prof.SymSysCallTable) return EFI_NOT_READY;
  tbl = Sym (L, L->Prof.SymSysCallTable);
  lo = Sym (L, L->Prof.SymEntrySyscall64) - 0x2000000;
  hi = lo + 0x4000000;
  for (i = 0; i < Count; i++) {
    UINT64 e = Rd64 (L, tbl + i * 8);
    if (e < lo || e >= hi) {
      HpPrint ("  !! syscall %u -> %016lx (outside kernel text)\n", (UINT32)i, e);
      bad++;
    }
  }
  HpPrint ("sys_call_table %lx: %u/%u entries suspicious\n", tbl, (UINT32)bad, (UINT32)Count);
  return EFI_SUCCESS;
}

EFI_STATUS HpLxShowLsmState (HP_LINUX_CTX *L)
{
  if (!L->ProfileLoaded || !L->SlideKnown) return EFI_NOT_READY;
  if (L->Prof.SymKernelLockdown) {
    STATIC CONST CHAR8 *Lvl[] = {"none", "integrity", "confidentiality"};
    UINT32 v = Rd32 (L, Sym (L, L->Prof.SymKernelLockdown));
    /* enum lockdown_reason: <= LOCKDOWN_INTEGRITY_MAX -> integrity, etc. Profile *
     * should carry the boundaries; we print the raw value plus a guess.          */
    HpPrint ("lockdown: raw %u (%s)\n", v, v == 0 ? Lvl[0] : (v < 20 ? Lvl[1] : Lvl[2]));
  }
  if (L->Prof.SymSelinuxState)
    HpPrint ("selinux_state.enforcing: %u\n", (UINT32)(Rd64 (L, Sym (L, L->Prof.SymSelinuxState)) & 0xFF));
  if (L->Prof.SymSecurityHookHeads)
    HpPrint ("security_hook_heads @ %lx (6.x: static-call LSM slots - see DESIGN)\n",
             Sym (L, L->Prof.SymSecurityHookHeads));
  return EFI_SUCCESS;
}
