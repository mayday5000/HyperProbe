/** @file
  LinuxIntrospect.c - Linux kernel introspection over a memory accessor.

  Reads the guest (or a host dump) through HP_MEM_ACCESSOR. In phase 1 the
  accessor is the UEFI identity map; from phase 2 it is the guest via
  EPT/NPT, with the guest CR3 captured at break-in.

  Profile format (versioned JSON, produced by tools/hyperprobe_tools):
    { "format": "hyperprobe-profile", "version": 1, "os": "linux",
      "release": "6.8.0-49-generic",
      "symbols": { "entry_SYSCALL_64": "0xffffffff82000080", ... },
      "offsets": { "task_struct.tasks": 2376, ... } }
  The parser scans every "key": value pair and maps known keys.

  SPDX-License-Identifier: GPL-3.0-only
  Author: Damian Andres Ulanowicz
**/
#include <HyperProbe/LinuxIntrospect.h>
#include <HyperProbe/HpCpu.h>

/* -------------------------------------------------------------------------- */
/* Constants                                                                  */
/* -------------------------------------------------------------------------- */

/* File-local constants. Anonymous enum so they are typed and not macros. */
enum {
    kProfileVersion       = 1,          /* profile format this parser accepts */
    kKeyChars             = 64,         /* JSON key buffer */
    kValChars             = 64,         /* JSON value buffer */
    kPageSize             = 0x1000,     /* virtual-memory reader page */
    kPageOffsetMask       = 0xFFF,
    kKaslrAlign           = 0x200000,   /* slide must be a multiple of 2 MiB */
    kTextWindowBelow      = 0x2000000,  /* 32 MiB below entry_SYSCALL_64 */
    kTextWindowSpan       = 0x4000000,  /* 64 MiB total text window */
    kPtrSize              = 8,
    kU32Size              = 4,
    kMaxModules           = 1024,
    kMaxTasks             = 32768,
    kTaskCommLen          = 16,         /* TASK_COMM_LEN */
    kModuleNameLen        = 56,         /* MODULE_NAME_LEN */
    kLockdownNone         = 0,
    kLockdownIntegrityMax = 20,
    kSelinuxEnforcingMask = 0xFF
};

/* -------------------------------------------------------------------------- */
/* Profile key table                                                          */
/* -------------------------------------------------------------------------- */

typedef struct {
    CONST CHAR8 *Key;
    UINTN        Offset;
    UINT8        Size;
} ProfileKey;

#define kSym(key, field) { key, __builtin_offsetof(HP_LINUX_PROFILE, field), kPtrSize }
#define kOff(key, field) { key, __builtin_offsetof(HP_LINUX_PROFILE, field), kU32Size }

STATIC CONST ProfileKey kProfileKeys[] = {
    kSym("entry_SYSCALL_64", SymEntrySyscall64),
    kSym("init_task", SymInitTask),
    kSym("sys_call_table", SymSysCallTable),
    kSym("modules", SymModules),
    kSym("selinux_state", SymSelinuxState),
    kSym("kernel_locked_down", SymKernelLockdown),
    kSym("security_hook_heads", SymSecurityHookHeads),
    kSym("linux_banner", SymLinuxBanner),
    kSym("kprobe_table", SymKprobeTable),
    kOff("task_struct.tasks", TaskTasks),
    kOff("task_struct.pid", TaskPid),
    kOff("task_struct.tgid", TaskTgid),
    kOff("task_struct.comm", TaskComm),
    kOff("task_struct.cred", TaskCred),
    kOff("task_struct.real_cred", TaskRealCred),
    kOff("task_struct.mm", TaskMm),
    kOff("task_struct.seccomp", TaskSeccomp),
    kOff("cred.uid", CredUid),
    kOff("cred.euid", CredEuid),
    kOff("cred.cap_effective", CredCapEff),
    kOff("cred.cap_permitted", CredCapPrm),
    kOff("cred.security", CredSecurity),
    kOff("module.list", ModuleList),
    kOff("module.name", ModuleName),
    kOff("module.core_base", ModuleCoreBase),
    kOff("module.core_size", ModuleCoreSize),
    kOff("mm_struct.pgd", MmPgd),
};

/* -------------------------------------------------------------------------- */
/* Small readers                                                              */
/* -------------------------------------------------------------------------- */
/**
 * @brief Apply the current KASLR slide to a static kernel symbol address.
 *
 * @param linuxCtx  Linux introspection context holding KaslrSlide.
 * @param symbol    Unslid symbol virtual address (0 returns 0).
 * @return Slid virtual address, or 0 if symbol is 0.
 */
STATIC UINT64 LinuxSymbol(HP_LINUX_CTX *linuxCtx, UINT64 symbol)
{
    if (symbol == 0) {
        return 0;
    }
    return symbol + (UINT64)linuxCtx->KaslrSlide;
}

/**
 * @brief Read a 64-bit value from guest virtual memory.
 *
 * @param linuxCtx  Introspection context.
 * @param va        Virtual address.
 * @return Value, or 0 if the read failed.
 */
STATIC UINT64 LinuxRead64(HP_LINUX_CTX *linuxCtx, UINT64 va)
{
    UINT64 value = 0;

    HpLxReadVirt(linuxCtx, va, &value, kPtrSize);
    return value;
}

/**
 * @brief Read a 32-bit value from guest virtual memory.
 *
 * @param linuxCtx  Introspection context.
 * @param va        Virtual address.
 * @return Value, or 0 if the read failed.
 */
STATIC UINT32 LinuxRead32(HP_LINUX_CTX *linuxCtx, UINT64 va)
{
    UINT32 value = 0;

    HpLxReadVirt(linuxCtx, va, &value, kU32Size);
    return value;
}

/**
 * @brief True when the character is JSON whitespace.
 *
 * @param ch  Character to test.
 * @return TRUE for space, tab, CR, LF.
 */
STATIC BOOLEAN IsJsonSpace(CHAR8 ch)
{
    return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n';
}

/* -------------------------------------------------------------------------- */
/* Profile loader                                                             */
/* -------------------------------------------------------------------------- */
/**
 * @brief Lx load profile.
 */
EFI_STATUS HpLxLoadProfile(HP_LINUX_CTX *linuxCtx, CONST CHAR8 *json, UINTN length)
{
    UINTN index = 0;
    UINTN hits = 0;

    HpMemSet(&linuxCtx->Prof, 0, sizeof(linuxCtx->Prof));

    while (index < length) {
        CHAR8 key[kKeyChars];
        CHAR8 value[kValChars];
        UINTN keyLen = 0;
        UINTN valueLen = 0;
        UINTN cursor;

        /* Look for the opening quote of a key. */
        if (json[index] != '"') {
            index++;
            continue;
        }

        /* Copy the key up to the closing quote. */
        for (index++; index < length && json[index] != '"' && keyLen < sizeof(key) - 1; index++) {
            key[keyLen++] = json[index];
        }
        key[keyLen] = '\0';
        index++;

        /* Expect ':' after optional whitespace. */
        for (cursor = index; cursor < length && IsJsonSpace(json[cursor]); cursor++) {
        }
        if (cursor >= length || json[cursor] != ':') {
            continue;
        }

        /* Skip whitespace after the colon. */
        for (cursor++; cursor < length && IsJsonSpace(json[cursor]); cursor++) {
        }

        /* Value is either a quoted string or a bare token. */
        if (cursor < length && json[cursor] == '"') {
            for (cursor++; cursor < length && json[cursor] != '"' && valueLen < sizeof(value) - 1; cursor++) {
                value[valueLen++] = json[cursor];
            }
            if (cursor < length) {
                cursor++;
            }
        } else {
            for (; cursor < length &&
                   json[cursor] != ',' && json[cursor] != '}' &&
                   json[cursor] != ' ' && json[cursor] != '\n' &&
                   valueLen < sizeof(value) - 1;
                 cursor++) {
                value[valueLen++] = json[cursor];
            }
        }
        value[valueLen] = '\0';

        if (HpStrCmpA(key, "release") == 0) {
            HpStrCpyA(linuxCtx->Prof.Release, sizeof(linuxCtx->Prof.Release), value);
        } else if (HpStrCmpA(key, "version") == 0) {
            UINT64 version = 0;

            if (HpParseU64(value, &version) && version != kProfileVersion) {
                return EFI_INCOMPATIBLE_VERSION;
            }
        } else {
            UINTN keyIndex;
            UINT64 number = 0;

            for (keyIndex = 0; keyIndex < HP_ARRAY_SIZE(kProfileKeys); keyIndex++) {
                if (HpStrCmpA(key, kProfileKeys[keyIndex].Key) != 0) {
                    continue;
                }
                if (!HpParseU64(value, &number)) {
                    continue;
                }

                /* Store into the profile at the recorded offset. */
                if (kProfileKeys[keyIndex].Size == kPtrSize) {
                    *(UINT64 *)((UINT8 *)&linuxCtx->Prof + kProfileKeys[keyIndex].Offset) = number;
                } else {
                    *(UINT32 *)((UINT8 *)&linuxCtx->Prof + kProfileKeys[keyIndex].Offset) = (UINT32)number;
                }
                hits++;
            }
        }

        index = cursor;
    }

    linuxCtx->ProfileLoaded = (hits > 0);
    HP_INFO("linux profile '%s': %u fields\n", linuxCtx->Prof.Release, (UINT32)hits);
    return hits ? EFI_SUCCESS : EFI_NOT_FOUND;
}

/* -------------------------------------------------------------------------- */
/* KASLR slide                                                                */
/* -------------------------------------------------------------------------- */
/**
 * @brief Compute the Linux KASLR slide from the observed IA32_LSTAR value.
 *
 * @param linuxCtx  Linux introspection context with profile symbols loaded.
 * @param lstar     Guest IA32_LSTAR virtual address (entry_SYSCALL_64).
 * @return EFI_SUCCESS once computed, or EFI_NOT_READY if entry_SYSCALL_64 is missing.
 */
EFI_STATUS HpLxComputeSlide(HP_LINUX_CTX *linuxCtx, UINT64 lstar)
{
    if (linuxCtx->Prof.SymEntrySyscall64 == 0) {
        return EFI_NOT_READY;
    }

    linuxCtx->KaslrSlide = (INT64)(lstar - linuxCtx->Prof.SymEntrySyscall64);
    linuxCtx->SlideKnown = ((linuxCtx->KaslrSlide & (kKaslrAlign - 1)) == 0);

    HP_INFO("KASLR slide %lx (%s)\n",
            (UINT64)linuxCtx->KaslrSlide,
            linuxCtx->SlideKnown ? "aligned" : "UNALIGNED - PTI trampoline/FineIBT?");

    return linuxCtx->SlideKnown ? EFI_SUCCESS : EFI_COMPROMISED_DATA;
}

/* -------------------------------------------------------------------------- */
/* Virtual memory                                                             */
/* -------------------------------------------------------------------------- */
/**
 * @brief Lx read virt.
 */
BOOLEAN HpLxReadVirt(HP_LINUX_CTX *linuxCtx, UINT64 va, VOID *buffer, UINTN length)
{
    UINT8 *out = (UINT8 *)buffer;

    while (length > 0) {
        HP_WALK walk;
        UINTN pageOffset = (UINTN)(va & kPageOffsetMask);
        UINTN chunk = kPageSize - pageOffset;

        if (chunk > length) {
            chunk = length;
        }

        if (!HpPageWalk(linuxCtx->Mem, linuxCtx->Cr3, &linuxCtx->Mode, va, &walk) ||
            !walk.Present) {
            return FALSE;
        }
        if (!linuxCtx->Mem->ReadPhys(linuxCtx->Mem, walk.Pa, out, chunk)) {
            return FALSE;
        }

        out += chunk;
        va += chunk;
        length -= chunk;
    }

    return TRUE;
}

/* -------------------------------------------------------------------------- */
/* Control-register audit                                                     */
/* -------------------------------------------------------------------------- */
/**
 * @brief Lx check control regs.
 */
VOID HpLxCheckControlRegs(CONST HP_GUEST_STATE *state)
{
    HpPrint("CR0 %016lx  WP=%u PG=%u\n",
            state->Cr0,
            (UINT32)((state->Cr0 & CR0_WP) != 0),
            (UINT32)((state->Cr0 & CR0_PG) != 0));
    HpPrint("CR4 %016lx  SMEP=%u SMAP=%u UMIP=%u PKE=%u CET=%u LA57=%u\n",
            state->Cr4,
            (UINT32)((state->Cr4 & CR4_SMEP) != 0),
            (UINT32)((state->Cr4 & CR4_SMAP) != 0),
            (UINT32)((state->Cr4 & CR4_UMIP) != 0),
            (UINT32)((state->Cr4 & CR4_PKE) != 0),
            (UINT32)((state->Cr4 & CR4_CET) != 0),
            (UINT32)((state->Cr4 & CR4_LA57) != 0));
    HpPrint("EFER %lx NXE=%u  LSTAR %016lx  IDTR %016lx/%x  GDTR %016lx/%x\n",
            state->Efer,
            (UINT32)((state->Efer & EFER_NXE) != 0),
            state->Lstar,
            state->IdtrBase, state->IdtrLimit,
            state->GdtrBase, state->GdtrLimit);

    /* Only meaningful once paging is on. */
    if ((state->Cr0 & CR0_PG) != 0) {
        if ((state->Cr0 & CR0_WP) == 0) {
            HpPrint("  !! CR0.WP clear: kernel can write read-only pages (rootkit pattern)\n");
        }
        if ((state->Cr4 & CR4_SMEP) == 0) {
            HpPrint("  !! SMEP off\n");
        }
        if ((state->Cr4 & CR4_SMAP) == 0) {
            HpPrint("  !! SMAP off\n");
        }
    }
}

/* -------------------------------------------------------------------------- */
/* Task list                                                                  */
/* -------------------------------------------------------------------------- */
/**
 * @brief Lx list tasks.
 */
EFI_STATUS HpLxListTasks(HP_LINUX_CTX *linuxCtx, UINTN max)
{
    UINT64 listHead;
    UINT64 cursor;
    UINTN printed = 0;

    if (!linuxCtx->ProfileLoaded || !linuxCtx->SlideKnown || linuxCtx->Prof.SymInitTask == 0) {
        return EFI_NOT_READY;
    }

    /* init_task.tasks is the circular list head. */
    listHead = LinuxSymbol(linuxCtx, linuxCtx->Prof.SymInitTask) + linuxCtx->Prof.TaskTasks;
    cursor = listHead;

    HpPrint("  PID   TGID  task_struct       cred              comm\n");

    do {
        UINT64 task = cursor - linuxCtx->Prof.TaskTasks;
        CHAR8 comm[kTaskCommLen + 1];

        HpMemSet(comm, 0, sizeof(comm));
        HpLxReadVirt(linuxCtx, task + linuxCtx->Prof.TaskComm, comm, kTaskCommLen);

        HpPrint("  %-5u %-5u %016lx  %016lx  %s\n",
                LinuxRead32(linuxCtx, task + linuxCtx->Prof.TaskPid),
                LinuxRead32(linuxCtx, task + linuxCtx->Prof.TaskTgid),
                task,
                LinuxRead64(linuxCtx, task + linuxCtx->Prof.TaskCred),
                comm);

        cursor = LinuxRead64(linuxCtx, cursor);   /* list_head.next */
    } while (cursor != 0 && cursor != listHead && ++printed < max);

    return EFI_SUCCESS;
}

/* -------------------------------------------------------------------------- */
/* Credentials                                                                */
/* -------------------------------------------------------------------------- */
/**
 * @brief Lx show cred.
 */
EFI_STATUS HpLxShowCred(HP_LINUX_CTX *linuxCtx, UINT32 pid)
{
    UINT64 listHead;
    UINT64 cursor;
    UINTN visited = 0;

    if (!linuxCtx->ProfileLoaded || !linuxCtx->SlideKnown) {
        return EFI_NOT_READY;
    }

    listHead = LinuxSymbol(linuxCtx, linuxCtx->Prof.SymInitTask) + linuxCtx->Prof.TaskTasks;
    cursor = listHead;

    do {
        UINT64 task = cursor - linuxCtx->Prof.TaskTasks;

        if (LinuxRead32(linuxCtx, task + linuxCtx->Prof.TaskPid) == pid) {
            UINT64 cred = LinuxRead64(linuxCtx, task + linuxCtx->Prof.TaskCred);
            UINT64 realCred = LinuxRead64(linuxCtx, task + linuxCtx->Prof.TaskRealCred);

            HpPrint("pid %u cred %lx real_cred %lx%s\n",
                    pid, cred, realCred,
                    (cred != realCred) ? "  (override active)" : "");
            HpPrint("  uid %u euid %u  cap_eff %016lx cap_prm %016lx  security %lx\n",
                    LinuxRead32(linuxCtx, cred + linuxCtx->Prof.CredUid),
                    LinuxRead32(linuxCtx, cred + linuxCtx->Prof.CredEuid),
                    LinuxRead64(linuxCtx, cred + linuxCtx->Prof.CredCapEff),
                    LinuxRead64(linuxCtx, cred + linuxCtx->Prof.CredCapPrm),
                    LinuxRead64(linuxCtx, cred + linuxCtx->Prof.CredSecurity));
            return EFI_SUCCESS;
        }

        cursor = LinuxRead64(linuxCtx, cursor);
    } while (cursor != 0 && cursor != listHead && ++visited < kMaxTasks);

    return EFI_NOT_FOUND;
}

/* -------------------------------------------------------------------------- */
/* Modules                                                                    */
/* -------------------------------------------------------------------------- */
/**
 * @brief Lx list modules.
 */
EFI_STATUS HpLxListModules(HP_LINUX_CTX *linuxCtx)
{
    UINT64 listHead;
    UINT64 cursor;
    UINTN count = 0;

    if (!linuxCtx->ProfileLoaded || !linuxCtx->SlideKnown || linuxCtx->Prof.SymModules == 0) {
        return EFI_NOT_READY;
    }

    listHead = LinuxSymbol(linuxCtx, linuxCtx->Prof.SymModules);
    cursor = LinuxRead64(linuxCtx, listHead);

    while (cursor != 0 && cursor != listHead && count++ < kMaxModules) {
        UINT64 module = cursor - linuxCtx->Prof.ModuleList;
        CHAR8 name[kModuleNameLen + 1];

        HpMemSet(name, 0, sizeof(name));
        HpLxReadVirt(linuxCtx, module + linuxCtx->Prof.ModuleName, name, kModuleNameLen);

        HpPrint("  %016lx  %-24s base %016lx size %x\n",
                module,
                name,
                LinuxRead64(linuxCtx, module + linuxCtx->Prof.ModuleCoreBase),
                LinuxRead32(linuxCtx, module + linuxCtx->Prof.ModuleCoreSize));

        cursor = LinuxRead64(linuxCtx, cursor);
    }

    return EFI_SUCCESS;
}

/* -------------------------------------------------------------------------- */
/* Syscall table                                                              */
/* -------------------------------------------------------------------------- */
/**
 * @brief Lx check syscall table.
 */
EFI_STATUS HpLxCheckSyscallTable(HP_LINUX_CTX *linuxCtx, UINTN count)
{
    UINT64 table;
    UINT64 windowLo;
    UINT64 windowHi;
    UINTN index;
    UINTN suspicious = 0;

    if (!linuxCtx->ProfileLoaded || !linuxCtx->SlideKnown || linuxCtx->Prof.SymSysCallTable == 0) {
        return EFI_NOT_READY;
    }

    table = LinuxSymbol(linuxCtx, linuxCtx->Prof.SymSysCallTable);
    windowLo = LinuxSymbol(linuxCtx, linuxCtx->Prof.SymEntrySyscall64) - kTextWindowBelow;
    windowHi = windowLo + kTextWindowSpan;

    for (index = 0; index < count; index++) {
        UINT64 entry = LinuxRead64(linuxCtx, table + index * kPtrSize);

        if (entry < windowLo || entry >= windowHi) {
            HpPrint("  !! syscall %u -> %016lx (outside kernel text)\n", (UINT32)index, entry);
            suspicious++;
        }
    }

    HpPrint("sys_call_table %lx: %u/%u entries suspicious\n",
            table, (UINT32)suspicious, (UINT32)count);
    return EFI_SUCCESS;
}

/* -------------------------------------------------------------------------- */
/* LSM / lockdown                                                             */
/* -------------------------------------------------------------------------- */
/**
 * @brief Inspect and print Linux LSM / kernel_lockdown state.
 *
 * @param linuxCtx  Linux introspection context with profile and KASLR slide ready.
 * @return EFI_SUCCESS on inspection, or EFI_NOT_READY if profile/slide unavailable.
 */
EFI_STATUS HpLxShowLsmState(HP_LINUX_CTX *linuxCtx)
{
    if (!linuxCtx->ProfileLoaded || !linuxCtx->SlideKnown) {
        return EFI_NOT_READY;
    }

    if (linuxCtx->Prof.SymKernelLockdown != 0) {
        STATIC CONST CHAR8 *kLevels[] = { "none", "integrity", "confidentiality" };
        UINT32 raw = LinuxRead32(linuxCtx, LinuxSymbol(linuxCtx, linuxCtx->Prof.SymKernelLockdown));
        CONST CHAR8 *label;

        if (raw == kLockdownNone) {
            label = kLevels[0];
        } else if (raw < kLockdownIntegrityMax) {
            label = kLevels[1];
        } else {
            label = kLevels[2];
        }
        HpPrint("lockdown: raw %u (%s)\n", raw, label);
    }

    if (linuxCtx->Prof.SymSelinuxState != 0) {
        UINT64 state = LinuxRead64(linuxCtx, LinuxSymbol(linuxCtx, linuxCtx->Prof.SymSelinuxState));

        HpPrint("selinux_state.enforcing: %u\n", (UINT32)(state & kSelinuxEnforcingMask));
    }

    if (linuxCtx->Prof.SymSecurityHookHeads != 0) {
        HpPrint("security_hook_heads @ %lx (6.x: static-call LSM slots)\n",
                LinuxSymbol(linuxCtx, linuxCtx->Prof.SymSecurityHookHeads));
    }

    return EFI_SUCCESS;
}
