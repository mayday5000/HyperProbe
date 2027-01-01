# HyperProbe — design

HyperProbe is a thin, type‑1, UEFI‑launched ("blue‑pill / late‑launch") hypervisor whose only job is to
**watch a guest boot and let you stop it and look inside**: firmware → shim/GRUB/systemd‑boot →
Linux (or Windows) early kernel → user space, with Secure Boot, TPM, SMM and platform state visible
from one zensmu‑style UI. It is a debugger, not a product hypervisor: one guest, identity‑mapped,
pass‑through devices, minimal exits.

> Status (0.1.23-dev, 2026-12-26): the UEFI application, lossless config (`target_arch`, `target_file`,
> `bios_image`, `[host]`/`[introspect]`/`[secureboot]`/`[platform]`/`[assist]`), bounds-checked boot
> policy, 10-tab zensmu UI (all four backends + MVI `UiFacade` popups + attached multi-volume UEFI FS
> browser), Secure Boot & BCD `regf` audit, EPT/NPT memory viewer, OS detection, SMM/CSME/AMD-SMU
> probes, `[break]` rule engine (rings 3..−3 + VTL/Session), the C++23 core library (`kstd`, live
> VT-x/EPT & SVM/NPT backends with SMP, >4 GiB SLAT & 4 KiB host-private cloaking,
> `VtlSessionTracker`, Dual-Vendor L0 `NestedVirt`, freestanding `GdbStub`, static `__hp_extable`
> safe RDMSR/copy, PE parser, self test), NASM trampolines, and Python host tooling all build with
> both the standalone Makefile and EDK2 (`-Werror`) and pass 29 ASan/UBSan host suites, pytest, 7
> hygiene gates, plus live QEMU/OVMF `--smoke` and `--smoke-vmm` tests. See [`ROADMAP.md`](ROADMAP.md)
> and [`CODING.md`](CODING.md).

Contents
1. Goals, non‑goals, execution contexts
2. Architecture
3. Boot flow
4. VMM core (VT‑x / SVM abstraction, EPT/NPT, exits, MP)
5. Debugger, break‑in hotkey, configurable break‑in (`[break]`)
6. Introspection, guest OS detection and profiles
7. Memory viewer
8. Secure Boot debugging
9. SMM (Ring −2) and CSME/PSP (Ring −3) — summary of `SMM.md`
10. Platform telemetry (AMD SMU)
11. User interface — summary of `UI.md`
12. Config format (`hyperprobe.toml`)
13. QEMU support and full introspection under QEMU
14. VMware compatibility
15. Build tooling (Python)
16. Embedded targets — summary of `EMBEDDED.md`
17. Ideas borrowed from llm.asm
18. Ideas from the Intel/UEFI course (and hvclass)
19. Ideas from ryzen_smu
20. Ideas from starred projects
21. Language decision: C + NASM + freestanding C++23 (Rust rejected)
22. Safety rules
23. Licensing

---

## 1. Goals, non‑goals, execution contexts

**Goals**
- Boot a real or virtual machine into HyperProbe from the UEFI shell or a boot entry, pick a target
  (ISO, EFI loader, EFI‑stub kernel, Windows Boot Manager) from a config file or the UI, start it
  as a guest under VT‑x+EPT or SVM+NPT, and break in at any time with a hotkey or automatically
  (`[break]`, per privilege ring).
- Inspect the Linux kernel's security state (cred/task_struct, LSM, lockdown, KASLR, IDT/GDT,
  LSTAR/syscall table, CR0.WP/CR4.SMEP/SMAP, modules, kprobes, page tables) and Windows 10/11
  equivalents, with offsets from BTF/PDB profiles rather than hard‑coded tables.
- Make the Secure Boot chain (PK/KEK/db/dbx/MOK/SBAT/shim/GRUB, TPM event log) debuggable.
- Show what lives *above* us honestly: SMM (Ring −2) and CSME/PSP (Ring −3).
- Develop and CI everything under QEMU/OVMF and VMware nested virtualization.

**Non‑goals**: multiple guests, device emulation beyond what a pass‑through debugger needs,
production isolation (no IOMMU in phase 1–4; DMA from the guest can reach host memory — see §22).

**Execution contexts** (shown as the Ring pill in the UI header):

| Context | Who runs | Boot services | UI backend |
|---|---|---|---|
| `UEFI app (Ring 0)` | HyperProbe.efi launched from the shell/boot entry, before VMLAUNCH/VMRUN | yes | Firmware GOP, or EFI Shell console (ConOut) |
| `VMX root (Ring −1)` / `SVM host (Ring −1)` | resident hypervisor after launch; entered only on VM exits | **no** (the guest owns firmware after ExitBootServices) | Raw framebuffer (saved GOP FB), Serial mirror |
| guest CPL 3/0 | the target | guest's own | — (badge shows guest CPL, mode, paging at break‑in) |
| `Ring −2 (SMM)` | firmware SMM — *above us*; only *observed* (live under QEMU) | — | badge only |
| `Ring −3` | Intel CSME / AMD PSP — status panel only | — | badge only |

After the guest launches, HyperProbe is **no longer a UEFI application**: its image was copied to
runtime memory (EfiRuntimeServicesData) and runs as a resident host with its own CR3, GDT, IDT and
stack, entered only through VM exits. It never calls boot services again.

## 2. Architecture

Three layers, each only calling downwards (details and rules: [`CODING.md`](CODING.md)):

```
NASM  (Application/HyperProbe/Arch/X64)   VMXON/VMLAUNCH/VMRESUME, VMRUN/VMLOAD/VMSAVE/CLGI/STGI,
                                         VM-exit trampolines, GDT/IDT/TSS, exception stubs, AP trampoline
C     (Application/HyperProbe/*)          UEFI glue: entry, config, files, boot policy, UI, Secure Boot,
                                         memory viewer, introspection, platform probes, debug console
C++23 (Library/HyperProbeCxxLib, kstd)    VMM core (CRTP backends, exit dispatch, VMCS builder),
                                         break rules, stage machine, parsers, runtime (new/delete, __cxa)
```

```
HyperProbePkg/
  Include/HyperProbe/   C headers shared by all layers (HpAsm.h = asm ABI, Vmm.h, Ui.h, Platform.h, ...)
  Include/kstd/        freestanding C++ library (span, expected, optional, unique_ptr, containers, sync)
  Application/HyperProbe/
    Arch/X64/    NASM: CpuAsm, VmxAsm, SvmAsm, ExceptionStubs, ApTrampoline
    Core/        entry, config (TOML subset), CPU probe, files/volumes, log sinks, GUIDs, libc
    Boot/        boot policy (auto vs UI), target launch (LoadImage/StartImage, RAM-disk ISO)
    Ui/          zensmu UI: renderer (cell grid + diff), backends (GOP/ConOut/raw FB/serial),
                 header, screens/tabs, theme + Terminus 8x16 font
    Vmm/Vmware/  VMware backdoor (C)
    Debug/       hp> console, break-in sources
    Introspect/  OS detection, Linux/Windows introspection, Platform (SMM/CSME)
    Platform/Amd SMN, SMU mailboxes, PM table
    Mem/         page-table walker, VA map, hexdump, UEFI memory map
    SecureBoot/  SB/MOK/SBAT/TPM audit
  Library/HyperProbeCxxLib/
    Runtime/     CxxRuntime (operator new/delete, __cxa stubs, kstd::panic), C bridge
    Vmm/         Backend (concept + CRTP base), VmxBackend, SvmBackend, VmxDefs/SvmDefs,
                 VmcsBuilder, ExitDispatch, ArchGuards, VmmCore (C API), HostCpu
    Debug/       BreakPolicy ([break] parser)
    Parsers/     PeImage (bounds-checked PE/COFF, visitor), C API
    Core/        StageMachine, SelfTest
tools/           Python host tooling (hyperprobe_tools), smram_dump.py, smm_parse.py, gdb/, ui/
scripts/ setup/  bash + PowerShell wrappers; tests/host (doctest), tests/python (pytest)
```

Key interfaces: `vmm::ArchBackend` concept + `vmm::BackendBase<D>` (Backend.hpp), C API
`HpVmmSelectBackend/HpVmmStart` (Vmm.h), `HP_UI_BACKEND` (Ui.h), `HP_CONFIG` (HyperProbe.h),
`HP_BREAK_RULE` / `HP_PLATFORM_STATUS` / `HP_RUNTIME_CTX` (Platform.h), `HP_AMD_SMU` (AmdSmu.h),
asm entry points (HpAsm.h, MS x64 ABI).

## 3. Boot flow

1. **Entry** (`UefiMain`): disable watchdog, logging (ConOut + debugcon + memory ring), banner,
   parse shell args (`-c cfg`, `--boot name`, `--tui`, `--console`, `--no-vmm`, `--cpu`, `--sb`),
   print `image base` (for gdb symbol loading).
2. **Probe**: CPUID/MSR capabilities (VMX/EPT/UG/VPID, SVM/NPT/NRIPS/vGIF/AVIC, nested hypervisor
   vendor), Secure Boot audit, SMM/CSME/AMD SMU platform probe.
3. **Config**: `hyperprobe.toml` next to the image, on the boot volume, or via `-c`. Validated the
   same way by `tools` (shared grammar).
4. **Boot policy** (`HpBootPolicyEvaluate`): auto‑boot only when everything is green — otherwise
   open the UI with the reason in the header: `[ui].mode=always`, menu key held, crash loop
   (NV counter `HyperProbeBootCount` ≥ `crash_threshold`), no usable VT‑x+EPT/SVM+NPT, no/missing/
   invalid target, unsigned EFI loader while Secure Boot is on. On the happy path: machboot‑style
   countdown splash ("Starting x86‑iso in 5 … Enter/F8/Esc/m: menu").
5. **UI** (pre‑boot context, §11) → selected volume/path/target + staged VMM/break options.
6. **`[break] ring_1 = vmm-launch`**: stop here, before the first VMLAUNCH/VMRUN.
7. **VMM init** (phase 2): allocate host area in runtime memory; copy/relocate HyperProbe into it
   (a DXE runtime driver would be relocated by SetVirtualAddressMap — we avoid that, course §3);
   build host CR3 (identity, NX), GDT/TSS, IDT (with #GP/#PF fixup for safe RDMSR), stacks; build
   EPT/NPT identity map; start every CPU through `EFI_MP_SERVICES_PROTOCOL.StartupAllAPs`.
8. **Virtualize in place** (SimpleVisor‑style): each CPU captures its own state and VMLAUNCHes/
   VMRUNs into *itself*; execution continues in the UEFI app — now as a guest.
9. **Launch target**: ISO → `EFI_RAM_DISK_PROTOCOL` virtual CD (El Torito → `\EFI\BOOT\BOOTX64.EFI`,
   or `loader=`), EFI → `LoadImage/StartImage` (Secure Boot verified by firmware), kernel →
   EFI‑stub with `initrd=`/cmdline via LoadOptions. Boot counter incremented before, cleared by the
   guest‑side success hook (hypercall `HP_HC_MARK_EVENT`) or by the VMM when the `ring3`
   first‑user‑process milestone is reached.
10. **Guest ExitBootServices** → HyperProbe becomes a resident host; UI switches to raw‑FB/serial
    backends; break‑in sources switch from UEFI key notify to PS/2/serial/NMI.

If a boot returns, HyperProbe reopens the UI with "boot failed: …" and never re‑tries the same
default automatically (no boot loops).

## 4. VMM core

### 4.1 Abstraction
The core never touches VMCS/VMCB fields. Each backend is a C++ class checked at compile time by
the `vmm::ArchBackend` concept (Backend.hpp) and derives from the CRTP base `BackendBase<Derived>`
for shared helpers, so the exit path has no virtual calls:
`probe`, `enable`, `launch`, `read_state`/`write_state`, `advance_rip`, `inject`, intercept setup,
`single_step`, `flush_tlb`, and `normalise` (native exit code → `vmm::Exit`, mirroring
`HP_EXIT_REASON`). `Dispatcher<Backend>` owns a `consteval` handler table indexed by `vmm::Exit`
(CPUID, hypercall, I/O, MSR, CR, exception, NMI, NPF/EPT violation, XSETBV, INIT/SIPI, HLT,
preemption timer, MTF, triple fault, VMX instructions). `ExitObserver`s (break rules, UI telemetry)
are notified per exit; `VmcsBuilder` batches VMWRITEs with control adjustment from the
capability MSRs (SDM Vol. 3D App. A). The asm trampolines in `Arch/X64` save the guest GPRs in
`HP_GPRS` order and call `HpVmxExitHandler` / `HpSvmExitHandler` (MS x64 ABI).

### 4.2 VT‑x backend (`HyperProbeCxxLib/Vmm/VmxBackend.*`, `Arch/X64/VmxAsm.nasm`)
Requirements: VMX + EPT + unrestricted guest (UEFI real‑mode AP trampolines, course §5). Order
(course §2–§6): IA32_FEATURE_CONTROL check → CR0/CR4 fixed bits → VMXON region (revision ID) →
VMCLEAR/VMPTRLD → guest fields from the live CPU → host fields (own GDT/IDT/CR3/stack) → controls
adjusted by IA32_VMX_TRUE_* capability MSRs → secondary controls (EPT, VPID, UG, RDTSCP, INVPCID,
XSAVES) → **MSR bitmap all‑clear** except what we watch (EFER, LSTAR, FEATURE_CONTROL, VMX MSRs)
→ CR0/CR4 guest/host masks + read shadows (hide CR4.VMXE) → XSETBV handling → VMLAUNCH.
Exits kept minimal (memhv/gbhv lesson: no needless CPUID exits — CPUID *is* unconditional on
VT‑x, so it is handled on a fast path).

### 4.3 SVM backend (`HyperProbeCxxLib/Vmm/SvmBackend.*`, `Arch/X64/SvmAsm.nasm`)
Requirements: SVM + NPT (+ NRIPS strongly preferred; without it the RIP advance needs a decoder —
logged as a warning today). VM_HSAVE_PA, VMCB per vCPU, ASIDs, intercepts via MSRPM/IOPM, VMLOAD/
VMSAVE for the hidden state, GIF/vGIF discipline. Readable reference: llm.asm `04-ring1-kernel-
surgeon` (MIT).

### 4.4 EPT / NPT
- Identity map of all physical memory, **2 MiB pages by default**; 1 GiB pages only when the CPU
  supports them **and** we are not nested under VMware (VMware lacks 1 GiB EPT — SimpleVisor note);
  split to 4 KiB on demand for traps.
- Memory types from MTRRs (fixed + variable, precedence rules, course §4); EPT memory type per
  2 MiB/4 KiB leaf; UC for MMIO.
- INVEPT/INVVPID after edits (course §4 "invalidation", VPID per vCPU); cross‑CPU edits under an
  NMI‑based rendezvous (hyper‑reV).
- Hide host pages: remap HyperProbe's own runtime pages to a dummy page in the guest view.
- **Stealth breakpoints = two SLAT roots** (hyper‑reV design, ideas only): the normal root marks
  the hooked page non‑executable; the fault switches the core to a "hook root" where only the
  shadow page is executable; the next fault on any other page switches back; neighbour pages are
  mapped so instructions straddling a page boundary work; single‑step (MTF on Intel, RFLAGS.TF +
  #DB intercept on AMD) to re‑arm. **Mandatory on AMD** (NPT has no execute‑only pages), used on
  Intel as well for uniformity and lower detectability. This is the mechanism behind
  `ring0 = symbol:"…"`, `start_kernel`, kernel‑entry and memory watchpoints.
- **Memory watch** (NovaHypervisor "protect r/w/x" inverse use of EPT): `watch <gpa|gva> r|w|x`
  from the UI/console; read/write watches drop R/W on the 4 KiB leaf and log + optional break.

### 4.5 MP, INIT/SIPI
APs are virtualized from `EFI_MP_SERVICES` before guest EBS. Later INIT/SIPI from the guest's
kernel are intercepted (course §5: INIT → wait‑for‑SIPI activity state, SIPI → real‑mode entry at
vector×0x1000 under unrestricted guest; SVM: INIT intercept + emulate).

### 4.6 Hypercall ABI
`RAX = 0x42530000 | fn` via VMCALL/VMMCALL. **Every hypercall is rejected unless guest CPL==0**
and the function is in the capability mask granted by config (llm.asm review lesson: no ring‑3
VMMCALL). Functions: PING, BREAK, LOG (GVA,len, bounded copy with page‑walk checks), MARK_EVENT
(boot milestones). VMware backdoor is a separate, opt‑in surface (§14).

### 4.7 VTL 0 / VTL 1, Windows Session Tracking & Dual-Vendor L0 Nested Hyper-V
- **VTL 0 / VTL 1 tracking (`VtlSessionTracker.hpp`)**: intercepts Microsoft Hypervisor TLFS
  hypercalls `HvCallEnterVtl (0x0011)` (including fast `RCX[16]=1` target VTL in `RDX[3:0]`) and
  `HvCallReturnFromVtl (0x0012)` in both Nested L0 (`vsm_mode = "l0"`/`"auto"`) and Bare-Metal L1
  (`vsm_mode = "l1"`) modes, plus detects asynchronous interrupt-driven VTL 1 → VTL 0 preemptions.
- **Dual-Vendor L0 Nested Hyper-V (`NestedVirt.hpp`, `VmmPolicy.hpp`)**: when `nested_virt = true`,
  L0 HyperProbe shadows Intel `VMCS12` / `HvEnlightenedVmcs` (`eVMCS`, `evmcs_mode = disable|parse`,
  exits `19..27`) for `hvix64.exe` and AMD `VMCB12` / `VMCB02` / `eVMCB12` (GPA-in-`RAX` on `VMRUN
  0x80`, Clean Bits 4/5/2 invalidation) for `hvax64.exe`, reflecting L2 `VMCALL`/`VMMCALL` back to
  L1 without advancing L2 `RIP`, and preserving L1 `IA32_FEATURE_CONTROL`/`IA32_VMX_*`/`EFER.SVME`
  visibility even when `hide_hypervisor = true`.
- **Windows Session Manager correlation (`WinIntrospect.c`, `VtlSessionTracker.hpp`)**: resolves
  `SessionId` zero-PDB via `KPCR (GS_BASE) -> CurrentThread -> ApcState.Process -> EPROCESS.Session
  -> _MM_SESSION_SPACE.SessionId` (`HpNtResolveCurrentSession`), caches `CR3 & ~0xFFFULL -> SessionId`
  in an O(1) 256-slot open-addressing hash map guarded by `kstd::SpinLock`, drives the top-bar
  `Ring # | [VTL 0/1] [Sess #]` pills, and enforces `[break] vtl` / `session` rules.

## 5. Debugger, break‑in, configurable break‑in

**Break‑in sources**: pre‑boot — UEFI `RegisterKeyNotify` (default ctrl+alt+F12); after EBS —
PS/2 0x60/0x64 interception (snoop, never swallow other keys), serial escape (`^]^]` on COM1),
NMI (`hyperprobe nmi` → QMP `inject-nmi`, or a physical NMI button), hypercall BREAK, VMX‑preemption
/ SVM timer polling of the serial line. **Pausing**: the breaking vCPU sends NMI IPIs; the others
park in the host until resume. Then the runtime UI opens (§11). A GDB remote stub for the *guest*
(COM2 or debugcon) is phase 3.

**Host logger at Ring −1** (NovaHypervisor pattern): lock‑free, allocation‑free COM2/debugcon writer
+ memory ring; never calls firmware.

**`[break]` — automatic stop per ring** (`HyperProbeCxxLib/Debug/BreakPolicy.cpp`, `HP_BREAK_RULE`):

| key | values | mechanism |
|---|---|---|
| `ring3` | `off` \| `first-user-process` \| `process:"name"` | first CPL0→CPL3 transition: MOV‑CR3 exit (or EPT A‑bit sampling) + SYSRET/IRET detection via #DB/MTF; `process:` matches `task_struct.comm` / `EPROCESS.ImageFileName` on CR3 switch. WinVisor's LSTAR‑trampoline idea is the fallback for syscall‑granular stops |
| `ring0` | `off` \| `kernel-entry` \| `start_kernel` \| `symbol:"name"` \| `first-exception` | `kernel-entry`: EPT/NPT execute trap on the EFI‑stub entry / `startup_64` (from PE entry / boot_params); `start_kernel`/`symbol:` via System.map/kallsyms + KASLR slide → dual‑root stealth breakpoint; `first-exception`: exception bitmap for the first CPL0 #PF/#GP/#UD after EBS. Silverseal's hook points (GRUB boot‑image, zstd decompressor return, `late_initcall` table) are offered as named presets |
| `ring_1` | `off` \| `vmm-launch` \| `exit:"cpuid,msr,ept-violation"` | stop before first VMLAUNCH/VMRUN (all vCPUs; implemented today, pre‑boot UI), or when the dispatcher sees a listed exit reason |
| `ring_2` | `off` \| `sw-smi` \| `smi:0xNN` \| `smm-entry` | HW: trap the guest's OUT to the **SMI command port** (from ACPI FADT `SMI_CMD`, default 0xB2 — Platbox lesson) *before* forwarding; `smi:` filters the value. `smm-entry`: QEMU backend only (HMP SMM flag poll or TCG plugin) |
| `ring_3` | `off` \| `me-psp-access` | EPT/NPT trap on the guest's MMIO to the HECI/MEI BAR or the AMD PSP mailbox, plus PCI config (0xCF8/0xCFC and ECAM) intercept. CSME/PSP themselves are never paused |

The keys use the existing TOML subset; negative rings are spelled `ring_1/ring_2/ring_3`. The UI
Breakpoints tab shows every rule and its mechanism; the Settings tab edits them (dry‑run → apply);
the Boot tab stages a per‑target `ring0` override. Validation is shared with
`tools/hyperprobe_tools/config.py::validate_break` (exit names, SMI number, symbol syntax).

## 6. Introspection, guest OS detection, profiles

**Boot stage detection** (header stage strip): Firmware/Shell → VMM init → Virt ON → Guest FW →
Bootloader → Early kernel → Kernel → Break‑in, derived from vCPU state (paging mode, CR3 changes,
LSTAR written, EBS observed, CPL3 seen) and from what was launched.

**OS family detection** (`Introspect/OsDetect.c`, host twin `tools/.../osdetect.py`): from boot
media (ISO volume id, `\EFI\BOOT` loaders, `vmlinuz`/`bzImage` "HdrS", `bootmgfw.efi`, WIM) and at
runtime from memory: Linux banner `Linux version …`, kallsyms, BTF (`.BTF` magic), KASLR slide from
LSTAR vs `entry_SYSCALL_64`; Windows ntoskrnl located via IDT/LSTAR → PE header walk‑back,
`KUSER_SHARED_DATA` (0xFFFFF78000000000) NtBuildNumber, PDB GUID/age from the RSDS record.

**Linux**: task list, cred (uid/euid/caps), LSM hooks (`security_hook_heads`), lockdown level,
module list, kprobes, syscall table integrity, IDT/GDT, CR0.WP/SMEP/SMAP, page tables — offsets from
a **versioned profile** (`profiles/linux-<release>.json`, generated by `hyperprobe profile linux`
from BTF or pahole; schema version field, kernel release, build id, struct offsets, symbol RVAs).
6.x notes: `task_struct` randomization (RANDSTRUCT) makes BTF mandatory; `init_task` +
`tasks` list; `cred` RCU; lockdown via `kernel_locked_down`.

**Windows 10/11** (phase 4): EPROCESS list, tokens, drivers, callbacks; PDB‑driven profile
(`hyperprobe pe --download` from a symbol server cache). Respect PatchGuard/KPP (read‑only
introspection; never patch), VBS/HVCI/Secure Kernel (when Hyper‑V is the L1 hypervisor we can't be
— HyperProbe requires being the only hypervisor; documented), TPM 2.0 / Measured Boot interplay.

Profiles format: JSON (`"schema": 1`) — TOML was considered, JSON wins for nested struct maps and
tool support; both firmware (tiny JSON reader) and host share it.

## 7. Memory viewer
`x` hexdump, `v2p` VA→PA walk with permissions per level (4/5‑level, PAE, 2 MiB/1 GiB), `ptmap`
coalesced VA map (U/S, R/W, NX, global, backing type), UEFI memory map, region view (kernel text/
rodata/data, modules, vmalloc, direct map). UI Memory tab: memory map + safe hexdump (only RAM‑backed
ranges are read — no MMIO side effects). Planned: mmiotic‑style **latency‑coloured physical map**
(colour by access cycles to spot MMIO/UC/SMRAM holes), watchpoints (§4.4).

## 8. Secure Boot debugging
Audit at start (`[secureboot].audit`): SecureBoot/SetupMode/AuditMode/DeployedMode, PK/KEK/db/dbx
counts + certificate subjects, MokList/MokListX/SBAT, shim lock protocol, TCG2 presence and final
events. Planned: TCG2 event‑log parse (PCR 0/4/7/11 like UefiSecureVault‑Suite's
AuditMeasuredBootLog), trap SetVariable on SB variables (`watch_vars`), magicsword‑io/bootloaders
hash blocklist next to dbx, explain *why* a loader was rejected (unsigned / dbx hash / SBAT
generation). Lab keys/vars: `hyperprobe keys gen|auth`, `hyperprobe vars --enroll …`, signing via
sbsign/osslsigncode. Remember: a hypervisor in the chain must itself be signed/enrolled and
changes PCR measurements (hyper‑reV §7.4/7.5).

## 9. SMM (Ring −2) and CSME/PSP (Ring −3)
Full text: `SMM.md`. Summary: SMM is above the hypervisor. On real hardware we **observe and
audit** only — SMI command port trap, SMI counters (Intel MSR_SMI_COUNT 0x34; AMD SVM SMI
intercept / TSC gaps), time‑in‑SMM and "missing from SMM" rendezvous detection, CHIPSEC/Platbox‑
style lock audit (SMRR, TSEG, D_LCK, SMM_Code_Chk_En, BIOS_CNTL, SPI PRx, AMD SMMLOCK/TSEG), WSMT.
Under **QEMU** (q35, smm=on) we get **full introspection**: per‑vCPU SMM flag, SMRAM dump,
SMI handler list (EDK2 PiSmmCore `smie`/`smih`, SMST), driver+offset mapping, gdb stepping into
SMM with the AMD64 save‑state map — *verified on this box against OVMF* (see SMM.md §5).
Ring −3: CSME/PSP presence, HECI PCI, FWSTS decode, manufacturing mode, Boot Guard / PSB summary;
"not present" under QEMU.

## 10. Platform telemetry (AMD SMU)
`Platform/Amd/{AmdSmn.c,AmdSmu.c}`, `AmdSmu.h`. Ideas from brauliobo/ryzen_smu (GPL‑2.0, read
only, re‑implemented):
- **SMN access** through the root complex (00:00.0) index/data pair — 0xC4/0xC8 (ryzen_smu);
  0x60/0x64 (Linux amd_nb) and 0xB8/0xBC also exist. HyperProbe saves/restores the index register.
- **Codename** from CPUID family/model (`(f>>8&0xF)+(f>>20&0xFF)`, `(f>>12&0xF0)|(f>>4&0xF)`):
  **Strix Point = family 1Ah model 24h** (the user's Ryzen AI / Radeon 890M — first priority),
  Krackan/Gorgon = 60h, Strix Halo = 70h, Granite Ridge/Fire Range = 44h/47h, Shimada Peak = 08h;
  Zen2–Zen4 parts in the table too.
- **Mailboxes** per codename: RSMU cmd/rsp/args (Strix Point 0x3B10A20/0x3B10A80/0x3B10A88), MP1
  (Strix Point 0x3B10928/0x3B10978/0x3B10998), HSMP where published.
- **PM table**: version (RSMU 0x06), DRAM base (0x66, args 1,1 → lo/hi), transfer (0x65, arg 3);
  size by version (Strix/Krackan 0x5D0008/9/B, 0x650005/7/8 → 0xD54 bytes); unknown version → not
  read. Field maps (clocks, temps, power, voltages) live in `profiles/pmtable/<version>.json`.
- **Mailbox safety**: one owner (pre‑boot single thread; Ring −1 only while the guest is paused or
  from a host‑only sampler), **bounded polls** (HP_SMU_POLL_MAX), never retry a busy mailbox
  (guest's command in flight → skip sample), `0xFD` (CmdRejectedPrereq) → retry later, **read‑only
  allowlist** (GetSmuVersion 0x02, PM version/base/transfer); write‑type messages exist only
  behind the UI's dry‑run/apply modal **and** `[platform].smu_writes = true`. SMU access is
  disabled when nested in a VM (emulated root complex) or for unknown codenames.
- **Telemetry strip**: Overview "Platform telemetry (AMD SMU)" panel pre‑boot and at break‑in;
  header pills can show package power/temperature once the field map is known.
- **Ring −3 via SMN**: PSP status/mailbox registers read over SMN for the CSME/PSP panel (phase 4).
- **Guest SMU tracing** (`[platform].trap_smn`, phase 3): intercept guest PCI config I/O
  (0xCF8/0xCFC) and ECAM (EPT/NPT trap on the MMCONFIG page of 00:00.0) → decode index writes to
  0x60/0xB8/0xC4 and data accesses → `HpAmdSmnTrapRecord` ring buffer → UI shows *what the OS asks
  the SMU* (message IDs, args, responses). Strict Ring −1 rules: bounded, never blocks the guest,
  pass‑through first, record second.

## 11. User interface
Full text: `UI.md` (mockups, palette, keys). One immediate‑mode renderer (cell grid, back/front
buffer diff) and four backends behind `HP_UI_BACKEND`: **Firmware GOP** (Terminus 8×16 glyph
blitter, pre‑boot), **EFI Shell console** (ConOut 16‑colour), **Raw framebuffer** (saved GOP FB,
runtime, PS/2 input, save/restore guest pixels; handles i915/amdgpu/simpledrm mode changes by
re‑capturing or falling back to serial), **Serial mirror** (ANSI 24‑bit/256/16 + UTF‑8, also the
input path). Identical look everywhere. zensmu palette sampled from zensmu's source (MIT).
Header pills: Ring context, UI backend, BS yes/no, SB on/off/setup, VT‑x+EPT/SVM+NPT, vCPU n/m,
exits/s, guest OS; row 2: tabs + R‑2/R‑3 badges; row 3: stage strip + guest CPL/mode at break‑in.
Tabs: 1 Overview · 2 Boot (Interactive‑SMU‑Controls‑style picker) · 3 CPU · 4 Kernel · 5 Memory ·
6 SMM/Platform · 7 Breakpoints · 8 Settings (Live|Staged, dry‑run, undo, rollback) · 9 Log.
Verified in QEMU/OVMF (screenshots in `docs/ui-reference/`). Optional later: host ratatui client over
serial/QMP; e1000 HTTP UI (llm.asm) — off by default.

## 12. Config format
TOML subset parsed identically by firmware (`Core/Config.c`) and host (`tools/.../config.py`):
sections, dotted `[target.<name>]`, strings (basic and `'literal'` — use literal for backslash
paths), integers (dec/hex), booleans, string arrays, `#` comments. Unknown keys are warnings.

| section | keys |
|---|---|
| `[boot]` | `default`, `target_arch`, `target_file`, `timeout`, `tui` |
| `[vmm]` | `backend` auto\|svm\|vmx\|off, `all_cpus`, `hide_hypervisor`, `vmware_backdoor`, `vmware_cpuid` |
| `[debug]` | `hotkey`, `serial_escape`, `serial_port`, `serial_baud`, `log_level`, `log_sinks`, `break_on_*` (legacy, superseded by `[break]`), `gdbstub` |
| `[introspect]` | `os`, `profile`, `symbol_cache` |
| `[secureboot]` | `audit`, `tcg_log`, `watch_vars` |
| `[assist]` | `enable`, `transport`, `model`, `endpoint` (host side) |
| `[ui]` | `mode` auto\|always\|never, `renderer` auto\|gop\|text, `serial_mirror`, `menu_key`, `crash_threshold`, `theme` |
| `[break]` | `ring3`, `ring0`, `ring_1`, `ring_2`, `ring_3` (§5) |
| `[platform]` | `smu` auto\|off, `smu_writes` (false), `trap_smn` (false) |
| `[target.<n>]` | `kind` iso\|efi\|kernel\|wic\|fit\|uboot\|dtb\|qemu\|remote\|sim, `arch`, `path`, `loader`, `kernel`, `initrd`, `dtb`, `symbols`, `cmdline`, `transport`, + host‑only keys for embedded kinds |
| `[host]` | runner/paths for the host tooling |

Sample: `config/hyperprobe.toml`. Validate: `python3 -m hyperprobe_tools config config/hyperprobe.toml`.

## 13. QEMU support and full introspection under QEMU
Workflow (llm.asm + hvclass + UefiSecureVault‑Suite): q35, OVMF 4M (plain or `secboot` with
`-global driver=cfi.pflash01,property=secure,value=on`, SMM required), VARS copied per run
(optionally enrolled lab keys or MS keys), ESP image or hybrid ISO built in pure Python, serial on
stdio, debugcon to file, gdbstub (`-s`/`-gdb`), QMP (`--qmp 4444`), swtpm (`--tpm`), nested:
`-cpu host` under KVM (Intel VMX nested is available on this box), `-cpu EPYC,+svm` under TCG
(Windows/WSL1 — SVM path only; TCG has no VMX), VMware for VT‑x on Windows.
`scripts/run-qemu.sh|.ps1`, `hyperprobe qemu --smoke` (CI: pass on `HYPERPROBE: READY`),
`isa-debug-exit` for exit codes (planned), pytest harness (UefiSecureVault‑Suite style).

**QEMU backend = first‑class introspection target** (phase 3b): HyperProbe's UI can be driven by a
host companion that talks gdbstub + QMP/HMP to QEMU:
- per‑vCPU **SMM flag** (`cpu N` + `info registers` → `SMM=0/1`, CPL, RIP); the header Ring badge
  shows **`Ring −2 (SMM)` live** when any vCPU is in SMM;
- **SMRAM dump** (memory‑backend‑file, gdb in SMM, or pre‑D_LCK pmemsave), SMI handler
  enumeration, SmmCommunicate buffer inspection, gdb **step into SMM**, optional TCG plugin to trace
  SMM entry/RSM and count time in SMM;
- lemu‑style **automation socket** (MCP/JSON over a unix socket: screenshot, keys, serial,
  snapshot, `hp` commands) so agents/CI can drive HyperProbe runs.

## 14. VMware compatibility
- Nested VT‑x on Windows needs Hyper‑V/VBS fully off (course setup; `setup/setup-windows.ps1`
  reports it). `vhv.enable = "TRUE"`, `debugStub.listen.guest64 = "TRUE"` (gdb :8864),
  `serial0` to a pipe/file, `firmware = "efi"`, `uefi.secureBoot.enabled` as needed — all generated
  by `hyperprobe vmx`. `vmx.buildType = "debug"` + `vmware.log` for VMX failures.
- EPT: cap at 2 MiB pages when nested under VMware.
- Guest‑visible VMware interfaces kept working when HyperProbe runs *inside* a VMware VM: backdoor
  port 0x5658 / 0x5659 with magic `VMXh` is passed through; optionally emulated
  (`vmware_backdoor`) for guests expecting it on bare metal; `vmware_cpuid` reports
  "VMwareVMware" at 0x40000000 (conflicts with Hyper‑V enlightenments — warned).

## 15. Build tooling (Python)
`tools/hyperprobe_tools` (stdlib only; Python ≥ 3.8; optional pycdlib/cryptography/pefile):
FAT12/16/32 writer/reader, GPT, ISO 9660 + El Torito (hybrid ESP), config validation (shared
grammar incl. `[break]`), Secure Boot keys (PK/KEK/db, ESL/.auth), signing, Authenticode hash,
OVMF VARS creation/enrolment (`--enroll-microsoft`), VMware `.vmx`, QEMU launcher (version‑aware
chardev syntax, `--smm-ram-file`), companion QEMU for ARM/RISC‑V, NMI injection, BTF→profile,
PE/PDB identity, media OS detection. Plus `tools/smram_dump.py`, `tools/smm_parse.py`,
`tools/gdb/*.gdb`, `tools/ui/ttf2font.py`. Attribution in `THIRD_PARTY_NOTICES.md`.

## 16. Embedded targets
Full text: `EMBEDDED.md`. Target/transport abstraction: native x86 (HyperProbe.efi), QEMU ARM/RISC‑V
companions over gdb‑remote, remote boards over UART+JTAG (Zynq/PetaLinux), simulators (LiteX/
Verilator). Debugger features reused: earlycon capture, DT viewer, U‑Boot panel, symbol loading,
trust‑chain view, BSP profiles. UefiSecureVault‑Suite (user's repo) is the reusable SB/TPM test rig.

## 17. Ideas borrowed from llm.asm (robang74/llm.asm, MIT, © alesha‑pro)
- `04-ring1-kernel-surgeon` as a compact SVM reference: VMCB setup, NPT isolation, LAPIC SMP
  bring‑up, efifb HUD after the guest owns the display, single‑level KVM verification.
- **Pluggable fault analyser / local‑LLM assistant hook** (`[assist]`): the VMM only ships a
  bounded, structured fault record (exit, regs, bytes at RIP, symbolized stack) over serial or a
  hypercall‑visible ring; the model runs on the **host** (ollama/llama.cpp), never inside Ring −1.
- QEMU flags (`-cpu EPYC,+svm`), GOP split‑pane HUD repaint budget (< 2 ms), e1000 HTTP UI idea.
- **Weaknesses to avoid**: no IOMMU (DMA can overwrite the VMM) → planned AMD‑Vi/VT‑d; weak static
  patch validator → HyperProbe never patches the guest; VMMCALL without CPL check → our ABI checks
  CPL==0 + capability mask; interrupts held for long in the host → bounded host work, UI only while
  all vCPUs are parked.

## 18. Ideas from the Intel/UEFI course (Tanda & Dang, 2021) and hvclass
Ideas only, no code copied (course material is the user's licensed copy; hvclass read‑only).
- The step order of §4.2 (VMXON → VMCLEAR/VMPTRLD → guest/host/control fields → CPUID →
  XSETBV → enable RDTSCP/INVPCID/XSAVES → MSR bitmaps → own host paging/IDT/GDT → EPT simple →
  tracing → EPT+MTRR → invalidation → VPID → MP (MP call, INIT, SIPI, unrestricted guest) →
  Hyper‑V interface → FS base → CR4/CR0 shadowing → guest/host EFER) becomes our phase‑2 checklist.
- **Do not be a runtime driver**: SetVirtualAddressMap relocation would break us; copy into runtime
  memory and run with our own CR3.
- Platform matrix (VMware: VT ✔, MP ✔, serial ✔, gdb stub ✔; QEMU+KVM: VT ✔, debugger ✔; QEMU on
  Windows: no VT) → VMware for VT‑x on the Skylake desktop, QEMU TCG for SVM, KVM nested on Linux.
- Debug toolchain matrix (gcc→dwarf→gdb; VMware gdb stub; `vmware.log`, `vmx.buildType=debug`),
  `CpuDeadLoop` + `set var Index=1` attach pattern, symbol loading at the image base (our
  `image base` log line + `tools/gdb/hyperprobe.gdb hp-load`), `startup.nsh` automation.
- hvclass: EDK2 package layout, UEFI shell app + DXE driver split, serial debug, VMware `.vmx`
  knobs, ISO‑based deployment — reproduced with our own Makefile/EDK2/Python tooling.

## 19. Ideas from ryzen_smu (brauliobo/ryzen_smu, GPL‑2.0 — ideas and hardware facts only)
See §10. Additionally: separate mutexes for SMN and SMU (SMN usable alone), counted waits instead
of open‑ended spins (their own fix for a wrapping counter), `smu_timeout_attempts` as a tunable,
codename table kept data‑driven, PM table version→size map refusing unknown versions, clang
build fixes as a reminder to keep `-Werror` clean on both gcc and clang.

## 20. Ideas from starred projects (survey of 167 repos; per‑repo table in the survey)
| idea | source (licence) | where in HyperProbe |
|---|---|---|
| dual‑SLAT‑root stealth breakpoints, shadow page + single‑step, neighbour‑page mapping, NMI sync, page hiding | noahware/hyper‑reV (GPL‑3, ideas) | §4.4, `[break] ring0` |
| r/w/x memory‑protect as watchpoints; COM2 VMX‑root logger | Idov31/NovaHypervisor (GPL‑3, pattern) | §4.4, §5 |
| clean file split vmm/vmcs/vmx/exit/ept + OS shim; ia32‑doc bitfield headers | Gbps/gbhv (CC‑BY‑4.0), wbenny/ia32‑doc (MIT) | phase 2: adopt ia32‑doc headers (MIT) instead of hand masks |
| virtualize‑in‑place; VMware has no 1 GiB EPT → 2 MiB cap | ionescu007/SimpleVisor (no licence: read only) | §3 step 8, §4.4 |
| pre‑boot shell vocabulary (cpuid, msr, peek/poke, memmap, lspci, efivar, uefi), qemu/qemu‑gdb make targets | usbarmory/go‑boot (BSD‑3) | hp> console (`lspci`, `memmap`, `msr`, `x` exist; `efivar`, `uefi` planned), `scripts/run-qemu.sh --gdb` |
| `EFI_MP_SERVICES` for per‑CPU VMX/SVM | edk2 / SimpleVisor lesson | §4.5 |
| GOP HUD after EBS; optional e1000 web UI | alesha‑pro/llm.asm (MIT) | §11 raw‑FB backend; web UI optional, off |
| UEFI‑variable post‑mortem log (no serial machines) | FFRI/ShadeBIOS VarPrintPkg (Apache‑2) | log sink `nvvar` (phase 2): last N KB of the ring into `HyperProbeLog` var on fatal error |
| Linux early‑boot hook points | Idov31/Silverseal (GPL‑3, ideas) | `[break] ring0` presets |
| latency‑coloured physical memory map | xoreaxeaxeax/mmiotic (MIT) | §7 |
| hypercall ABI with CPL/capability checks | llm.asm review | §4.6 |
| audit register list; SMI port from FADT, not hard‑coded 0xB2 | shubham0d/Platbox (no licence: reimplement from specs/CHIPSEC) | SMM.md §3, `[break] ring_2` |
| real SMRAM images as parser test corpus | IOActive/uefi_research (no licence: local use only) | `tests/smm/` (not redistributed) |
| SMM rendezvous / time‑in‑SMM / missing‑from‑SMM detection | xoreaxeaxeax/smiiiiiiiiiiiiiiii (MIT) | SMM.md §3 |
| boot countdown UX "Starting X in 3… Enter/F8/Esc/m" | machdyne/machboot | §3 step 4 |
| separate FS drivers for >4 GiB install.wim (NTFS/exFAT) | pbatard/uefi‑ntfs via DOGSHITD fork (GPL‑3: ship as separate .efi, never link) | Boot tab loads `\EFI\HyperProbe\drivers\*.efi` (phase 2) |
| MCP/automation control socket | tenox7/lemu (GPL‑2, design only) | §13 |
| isa‑debug‑exit + pytest, keys/.auth, OVMF+swtpm+SMM scripts | mayday5000/UefiSecureVault‑Suite (MIT, user's own) | §13, `tests/`, SETUP.md |
| F5‑to‑QEMU on Windows | ionescu007/VisualUefi (MIT?) | SETUP.md (optional Windows MSVC path) |
| SVM in place on AMD; NPT hiding (first 512 GiB caveat) | memhv (MIT), SimpleSvm (MIT) | §4.3 |
| unprivileged LSTAR trampoline for ring‑3 stops | Teach2Breach/WinVisor (MIT) | `[break] ring3` fallback |
| Rust `no_std` VMM evidence | ferrule‑os (0BSD), Hypervisor‑101‑in‑Rust (MIT) | §21 |
Licence flags respected: GPL ideas only; SimpleVisor/Platbox/IOActive unlicensed → read only;
`ionescu007/hdk` MSR‑LA non‑commercial → use the TLFS PDF + own headers; `robang74/uchaosys`
CC BY‑NC‑ND → no derivatives; BlackLotus mirrors and similar → threat model only, never built or run.

## 21. Language decision: C + NASM + freestanding C++23 (decided; Rust rejected)
Decided by the user on 2026‑12‑05:
- **NASM + C** for the lowest layer: entry stubs, VM‑exit/entry trampolines, VMX/SVM instruction
  wrappers, GDT/IDT/TSS, exception/NMI stubs, AP trampoline, port/MSR/CR intrinsics, and all EDK2/
  UEFI glue (protocols, file I/O, GOP, variables).
- **Freestanding C++23** (C++20 fallback) above it: VMM core abstractions, debugger, parsers
  (BTF, PDB, ELF/PE, SMRAM), config parser and, over time, the TUI renderer/widgets. Subset:
  `-ffreestanding -fno-exceptions -fno-rtti -fno-threadsafe-statics`, no hosted standard library,
  in‑house `kstd`, no global constructors (checked by `make check-ctors`).
- **Rust `no_std`** was evaluated (safety in parsers, Hypervisor‑101‑in‑Rust shows VMX+SVM+UEFI)
  and **rejected**: a second toolchain (rustup + `x86_64-unknown-uefi`), indirect EDK2/SMM struct
  access through bindings, and weaker alignment with the course/hvclass material. Modern C++
  with `span`/`expected`, bounds‑checked readers and host ASan/UBSan tests covers most of the
  parser‑safety benefit inside the existing GCC/EDK2 toolchain.

## 22. Safety rules
- Read‑only by default everywhere (MSRs via safe list, SMU allowlist, introspection never patches).
- Bounded work in Ring −1; never block a vCPU on a device; UI only with all vCPUs parked.
- Hypercalls: CPL0 + capability mask. VMware backdoor emulation opt‑in.
- No IOMMU yet: a malicious/buggy guest device can DMA over the VMM. Documented; phase 5 adds
  AMD‑Vi/VT‑d page tables for the host area.
- Secure Boot: HyperProbe must be signed with an enrolled key to run with SB on; it never disables
  SB or writes SB variables itself (keys are enrolled by the host tooling into OVMF VARS or by the
  user in firmware setup).

## 23. Licensing
Project licence: **GNU General Public License v3.0** (© 2026 Damian Andres Ulanowicz, [`LICENSE`](../LICENSE)). Embedded
third‑party: Terminus font glyphs (OFL‑1.1, `docs/licenses/`), doctest for host tests (MIT,
`tests/host/third_party/`). GPL/unlicensed projects were read for ideas only and no code was
copied. All references and their licences: [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md).
