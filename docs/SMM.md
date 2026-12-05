# SMM (Ring −2) and CSME/PSP (Ring −3) in HyperProbe

SMM runs **above** the hypervisor: an SMI saves the CPU state into SMRAM and runs firmware code that
VMX root / SVM host cannot see or stop (unless an STM is in place). HyperProbe is honest about this:

| level | where | what you get |
|---|---|---|
| 1 — external observation | real hardware (and VMware) | SMI command‑port trap, SMI counters, time‑in‑SMM, lock audit, WSMT |
| 2 — full introspection | **QEMU** q35 `smm=on` (TCG or KVM) | per‑vCPU SMM flag, SMRAM dump, SMI handler list, driver+offset, step through handlers |
| 3 — STM (stretch) | Intel dual‑monitor treatment | SMM itself as a guest of an SMI Transfer Monitor; research only, not planned before phase 6 |

Ring −3 (Intel CSME / AMD PSP) is a status panel only; under QEMU it shows "not present".

---

## 1. Level 1 on real hardware

**SMI command port.** The OS triggers software SMIs by writing the ACPI FADT `SMI_CMD` port
(conventionally 0xB2, data port 0xB3). HyperProbe reads FADT `SMI_CMD` from the ACPI tables
(Platbox lesson: don't hard‑code 0xB2) and sets an I/O intercept on it. On the guest's `OUT`:
log value/data/RIP/CR3/process → optional break (`[break] ring_2 = sw-smi` or `smi:0xNN`) → then
replay the OUT from the host so the SMI really happens. (On SVM the replay must happen with GIF=1;
SMIs while GIF=0 are held pending.)

**SMI counters / time in SMM.** Intel `MSR_SMI_COUNT` (0x34) delta per sample; AMD has no public
counter → SVM SMI intercept is *not* used (it would break platforms) — instead TSC gaps across a
fixed‑cost loop on a parked vCPU. "Missing from SMM" detection (smiiiiiiiiiiiiiiii idea): trigger a
SW SMI and check which cores' APIC‑ID rendezvous was observed.

**Lock audit** (CHIPSEC/Platbox list, re‑implemented from specs): Intel — SMRR base/mask valid
bit, TSEGMB/BGSM lock, SMRAMC D_LCK, `MSR_SMM_FEATURE_CONTROL.SMM_Code_Chk_En` & lock,
BIOS_CNTL BLE/SMM_BWP, SPI PR0–PR4 + FLOCKDN, GEN_PMCON lock, TCO lock; AMD — HWCR.SMMLOCK
(bit 0), SMM_ADDR/SMM_MASK (C001_0112/0113, read only when not nested), SPI ROM protect.
ACPI **WSMT** flags (FIXED_COMM_BUFFERS, COMM_BUFFER_NESTED_PTR_PROTECTION,
SYSTEM_RESOURCE_PROTECTION). Results go to the SMM/Platform tab and the R‑2 badge colour.

**Status today (phase 1):** SMI count (Intel), SMRR, AMD SMMLOCK/TSEG, HECI/PSP discovery, HFSTS,
WSMT detection are implemented in `Introspect/Platform.c`; FADT port lookup and the port trap
arrive with the VMM (phase 2/3).

## 2. Ring −3: CSME / PSP panel
Intel: HECI/MEI at 00:16.0 (BDF from PCI scan), HFSTS1–6 (config 0x40/0x48/0x60/0x64/0x68/0x6C):
working state, operation mode, manufacturing mode, FW update in progress, Boot Guard profile
(from HFSTS6 / BTG MSR 0x13A when readable). AMD: PSP found by PCI class 0x1080 scan; status via
SMN (phase 4, ideas from ryzen_smu); PSB fuse state if exposed. `[break] ring_3 = me-psp-access`
traps the *guest's* accesses to these BARs (EPT/NPT) and to PCI config space — the
co‑processor itself is never stopped.

## 3. Level 2: QEMU full introspection

### 3.1 Facts verified against QEMU source (master, sparse clone, 2026‑12‑05)
| fact | source | confidence |
|---|---|---|
| Normal (non‑SMM) accesses to TSEG on q35 hit `tseg-blackhole`, reads return `0xffffffff` | `hw/pci-host/q35.c` `blackhole_read` / `tseg_blackhole_ops`; MCH builds `smram`, `smram-low`, `tseg-window`, `tseg-blackhole` regions | high |
| HMP/QMP `pmemsave` reads physical memory through `address_space_memory` with `MEMTXATTRS_UNSPECIFIED` → **non‑SMM view → TSEG reads 0xFF** | `system/physmem.c` / `monitor/hmp-cmds-target.c` `qmp_pmemsave` → `cpu_physical_memory_read` | high — **confirmed on this box** (dump all 0xFF) |
| gdbstub/`x`/`xp` debug accesses translate with `x86_cpu_get_phys_page_attrs_debug`/`x86_cpu_translate_for_debug`, which set `attrs = cpu_get_mem_attrs(env)` → `.secure = (hflags & HF_SMM_MASK)`; `cpu_memory_rw_debug` picks the address space via `cpu_asidx_from_attrs` → `x86_asidx_from_attrs` → **SMM address space when the vCPU is in SMM** | `target/i386/helper.c`, `target/i386/cpu.h`, `system/physmem.c` | high (code path read; gdb reads inside SMM observed on QEMU 10.0.13, see §3.5) |
| `info registers` prints `SMM=%d` per CPU (`cpu N` selects the CPU) | `target/i386/cpu-dump.c` | high — confirmed (`SMM=0`) |
| SMM save state at `SMBASE + 0x8000 + 0x7E00` = **SMBASE+0xFE00**, AMD64 layout: revision `0x00020064` @+0xFC, SMBASE @+0x100, EFER @+0xD0, CR4 @+0x148, CR3 @+0x150, CR0 @+0x158, RFLAGS @+0x170, RIP @+0x178, RAX @+0x1F8 … | `target/i386/tcg/system/smm_helper.c` `do_smm_enter` (x86_64 branch) | high |
| SMI handler entry = **SMBASE+0x8000**; RSM is `0F AA` | same file, Intel/AMD manuals | high |
| TSEG size from `ESMRAMC.TSEG_SZ` (1/2/8 MiB) or `mch.extended-tseg-mbytes` (OVMF uses 16 MiB → "tseg‑blackhole size 16 MiB") | `hw/pci-host/q35.c` | high — confirmed (0x1f000000, 16 MiB) |
| HMP does **not** print SMBASE | `cpu-dump.c` | high → we derive it from EDK2's SMST: `CpuSaveState[i] − 0xFC00` (`SMRAM_SAVE_STATE_MAP_OFFSET`) and confirm with `SMBASE+0x8000` |

### 3.2 Per‑CPU SMM flag
`tools/smram_dump.py smm-flags` (QMP `human-monitor-command`: `cpu N` + `info registers`, parse
`SMM=`, `CPL=`, `RIP=`), later a **TCG plugin** for exact SMI entry/RSM events + time‑in‑SMM.
The UI SMM tab shows one row per vCPU (SMM flag, SMBASE, RIP, last SMI cause = last value written
to the SMI port seen by the trap, count). Header badge turns to **`Ring −2 (SMM)`** live.

### 3.3 SMRAM dump — three methods
| method | how | pros / cons |
|---|---|---|
| **(a) shared RAM file** | start QEMU with `-object memory-backend-file,id=hpram,size=…,mem-path=/dev/shm/hp-guestram,share=on -machine q35,smm=on,memory-backend=hpram` (`hyperprobe qemu --smm-ram-file`); find TSEG with `info mtree -f` (`tseg-blackhole`/`smram-low` ranges) and slice the file at that GPA (below‑4G RAM is at file offset = GPA) | works anytime, even with D_LCK set, no guest cooperation — **verified on this box** |
| **(b) gdbstub while a vCPU is in SMM** | stop when `SMM=1` (hbreak SMBASE+0x8000, or trigger an SMI), then `dump binary memory smram.bin TSEG TSEG+size` — debug reads use the SMM address space (§3.1) | no special memory backend; needs gdb; per‑CPU view |
| **(c) before D_LCK** | break early (pre‑`SmmReadyToLock`) and use `pmemsave` while SMRAM is still open | only for early boot; after lock you get 0xFF |
`pmemsave` after lock returns 0xFF everywhere — `smram_dump.py dump --method pmemsave` detects
the all‑0xFF image and says so.

### 3.4 SMI handler list
`tools/smm_parse.py smram.bin --base TSEG`:
- signature scan: `smie` (SMI_ENTRY: Signature, AllEntries LIST_ENTRY, HandlerType GUID,
  SmiHandlers list), `smih` (SMI_HANDLER: Signature, Link, Handler, CallerAddr, SmiEntry,
  Context, ContextSize, ToRemove), `SMST` (gSmmCoreSmst: NumberOfCpus @+128, CpuSaveState @+144);
  root handlers = entries whose HandlerType is NULL GUID chain (`mRootSmiHandlerList`);
- PE32+/TE image scan inside SMRAM, CodeView RSDS/NB10 → PDB/driver names (release OVMF strips the
  debug directory → names fall back to `image@base` and to the handler GUID name);
- **handler → driver+offset** via the image ranges; `CallerAddr` identifies the registering driver;
- GUID names: built‑in table (each GUID verified from EDK2 `.dec`), `--guid-db file`, or
  `--edk2 <tree>` to harvest every `.dec`;
- `--json` for the UI, `--gdb` emits a breakpoint script (SMBASE+0x8000 per CPU + first handlers).
Verified on OVMF secboot, 2 vCPUs: 9 images, 9 SMI entries, 9 handlers (all GUID‑named:
SmmVariableProtocol, SmmFTW, VarCheckPolicy, LockBox, EndOfS3Resume, S3SmmInitDone, …), NumberOfCpus=2,
SMBASE 0x1eff9000 / 0x1effb000.

### 3.5 Stepping through SMI handlers
`tools/gdb/smm-step.gdb` (load after `target remote :1234`):
- `hp-smm-entry <SMBASE>` → `hbreak *(SMBASE+0x8000)` (hardware bp: SMRAM text may be re‑mapped);
- trigger an SMI: `smram_dump.py trigger --value 0x..` (QMP/HMP `o 0xb2 <val>` on port from FADT),
  or the UI action "Trigger SW SMI";
- `hp-smm-state` prints the AMD64 save‑state map at SMBASE+0xFE00 (RIP/RSP/CR0/CR3/CR4/EFER/
  RFLAGS/RAX… and the interrupted context);
- `stepi`/`x/10i $pc` (real mode → protected → long mode inside the handler entry stub);
- `hp-smm-until-rsm` single‑steps until `0F AA` (RSM) and stops before leaving SMM;
- `hp-smi-handlers` sets bps at the handler addresses from `smm_parse.py --gdb`.
Under KVM, gdb stepping into SMM works with `-accel kvm` too, but SMM entry is emulated in
userspace and timing differs; TCG is the reference.
**Verified on the box (QEMU 10.0.13 TCG, OVMF secboot build, gdb 16.3):**
`scripts/run-qemu.sh --gdb --wait smm`, then
`scripts/smram-dump.sh step --batch --ex continue --ex 'info registers rip cs'`. `step` uses the
SMBASE saved by the last `smram-dump.sh all` run, because TSEG does not exist yet while QEMU is
paused at reset. The equivalent is `scripts/debug-qemu.sh --attach-only --smm 0x7eff9000 ...`.
The hardware breakpoint at SMBASE+0x8000 (0x7f001000) hit on the first SMI after relocation, with
`rip = 0x8000` and `cs = 0xf900` (the selector is SMBASE>>4, truncated). Firmware SMIs such as
variable services were enough; no manual trigger was needed. Notes:
- At the entry stop the CPU is in real-mode-like SMM, and gdb ignores CS.base. Use
  `x/6i SMBASE+0x8000`, not `x/i $pc`. Reads of TSEG returned zeros at that exact stop.
- A later attach found the vCPU inside the 64-bit SMM core (rip 0x7ffdb104, inside TSEG). There,
  gdb reads of TSEG returned the SMI entry stub and the save state (revision 0x00020064, SMBASE
  0x7eff9000).
- `hp-smm-until-rsm` and `hp-smi-handlers` were not exercised.

### 3.6 UI (SMM / Platform tab, key 6)
Panels: Ring −2 status (level 1 audit or QEMU live), vCPU table, TSEG/SMRAM ranges, handler
list (GUID name, driver+offset, root/child), save‑state view, actions: `d` dump (method a/b/c),
`p` parse, `t` trigger SW SMI, `g` emit gdb script, `s` step (QEMU backend). Ring −3 panel at the
bottom. Mockup in `UI.md`.

## 4. Level 3: STM (stretch)
Intel STM (dual‑monitor treatment) would let HyperProbe see SMM as a guest. Requires firmware
support (MSEG, SMM_MONITOR_CTL) — not present on consumer platforms or OVMF by default. Kept as
research; no code planned.

## 5. Test corpus and references
- OVMF secboot dumps produced by `scripts/smm-lab.sh dump` (local, regenerated).
- IOActive/uefi_research SMRAM images (no licence → local test use only, never redistributed).
- EDK2 `MdeModulePkg/Core/PiSmmCore/{PiSmmCore.h,Smi.c}` for struct layouts (BSD‑2‑Clause‑Patent).
