<p align="center">
  <img src="assets/logo.png" alt="HyperProbe Core" width="380">
</p>

# HyperProbe Core

<p align="center">
  <img src="assets/v123_bios_selected.png" alt="HyperProbe BIOS File Picker with a BIOS image selected" width="720">
</p>

HyperProbe is a freestanding UEFI application and thin Type-1.5 hypervisor (Intel VT-x and AMD-V) for deep pre-boot inspection, Secure Boot and SMRAM analysis, and live Ring −1 hypervisor-assisted OS debugging. It starts in UEFI firmware before any operating system boots, audits the platform (CPU virtualization features, Secure Boot key stores, TPM 2.0, SMM/TSEG/CSME/PSP, AMD SMU), lets you browse attached UEFI filesystems and pick a boot target or BIOS image, and optionally virtualizes every enabled CPU in place before launching the bootloader or kernel.

Once virtualization is active, HyperProbe remains resident in `EfiRuntimeServicesData` memory across `ExitBootServices` so the bootloader and OS run as a guest while HyperProbe intercepts VM exits, tracks **Microsoft Hyper-V VTL 0/1** and **Windows Session Manager (`Session 0` / `Session #`)**, optionally exposes **dual-vendor L0 Nested Hyper-V**, serves a **freestanding GDB RSP guest stub**, and can drop cleanly into a live runtime break-in UI or `hp>` debug console.

---

### What "Type-1.5" Hypervisor Means

In standard virtualization taxonomy, hypervisors fall into two main categories:

- **Type-1 (Bare-Metal):** Runs directly on hardware before any OS (e.g., Hyper-V, ESXi, Xen). It owns all hardware and schedules multiple VMs.
- **Type-2 (Hosted):** Runs as a regular application inside an existing OS (e.g., VirtualBox, VMware Workstation).

A **Type-1.5 hypervisor** (often called a *blue-pill*, *in-place*, or *UEFI-launched* hypervisor) bridges the two:

1. **Starts like an application:** You launch it as a standard freestanding `.efi` binary from the UEFI shell or boot manager, rather than flashing it into SPI flash as firmware.
2. **Promotes itself to bare-metal:** Before calling `ExitBootServices`, it enables Intel VT-x (`VMXON`) or AMD-V (`EFER.SVME`), reserves persistent memory (`EfiRuntimeServicesData`), and captures the current CPU state as a guest VM.
3. **Subverts the OS:** It then launches the normal bootloader (`bootmgfw.efi` or `grubx64.efi`). The OS boots thinking it owns the bare metal, while actually running in VMX non-root / SVM guest mode underneath the hypervisor at Ring −1.

### What "Thin" Hypervisor Means

A **thin hypervisor** is a minimalist VMM designed to manage a single operating system (1-to-1) rather than multiplexing hardware across multiple VMs.

- **No Device Emulation:** Unlike QEMU or VMware, a thin hypervisor does not emulate virtual network cards, GPUs, or storage controllers. The OS talks directly to physical NVMe drives, PCIe devices, and USB controllers.
- **Selective Interception:** It configures the VMCS/VMCB exit bitmaps to ignore 99% of hardware activity. It only triggers a VM-exit on specific events of interest—such as `CPUID`, `VMCALL`/`VMMCALL`, `CR3` switches, or targeted MSR reads/writes—and lets everything else execute natively.
- **Small Trusted Computing Base (TCB):** Because it lacks a scheduler, virtual device models, or a management OS, its codebase is orders of magnitude smaller than a traditional hypervisor.
- **Stealth & Introspection:** Superior. Ideal for VMI (Virtual Machine Introspection), malware analysis, and Ring −1 debugging with minimal footprint to hide.

---

## Core Capabilities

### 1. Pre-Boot Inspection & Secure Boot Analysis
- **Full Secure Boot audit (`PK`, `KEK`, `db`, `dbx`, `dbt`, `MokListRT`, `SbatLevelRT`)**: bounds-checked `EFI_SIGNATURE_LIST` parsing, shim/SBAT detection, TPM 2.0 (`EFI_TCG2_PROTOCOL`) presence & event-log inspection, and `EFI_VARIABLE_AUTHENTICATION_2` (40-byte PKCS#7 header + authenticated-write attributes) enforcement in `HpSbUpdateVariable`.
- **Interactive Secure Boot & BCD Analyzers (`Tab 0`)**:
  - `E` **ESP Boot Binaries**: inspect, back up, or replace `bootmgfw.efi`, `bootx64.efi`, `BCD`, and `winload.efi`.
  - `K` **NVRAM Key Stores**: export `PK`/`KEK`/`db`/`dbx` to the UEFI filesystem or apply signed `.auth` updates.
  - `D` **db / dbx Signature Database Analyzer**: inspect entries, switch `db`/`dbx`, import keys, and apply updates.
  - `C` **BCD Registry Hive Analyzer**: parse and rebuild spec-compliant 8192-byte `regf`+`hbin` hives with XOR-127 header checksums and canonical BCD elements (`nointegritychecks` `0x16000048`, `testsigning` `0x16000049`, `recoveryenabled` `0x16000009`).
- **Platform & Firmware Probing (`Tab 6`)**:
  - **Ring −2 (SMM)**: Intel `SMRR` / AMD `SMM_ADDR` & `SMM_MASK` (TSEG) and `HWCR.SMMLOCK`, SMI count, `M` **SMRAM Analyzer** (Intel `save-state`/`smrr`/`smi`; AMD `save-state`/`tseg`/`smi`), and `m` **SMRAM Memory Panel** (read/write/export).
  - **Ring −3 (CSME / PSP)**: Intel CSME `FWSTS1` / manufacturing mode and AMD PSP/CCP presence detection.
  - **AMD SMU/SMN Telemetry**: bounded mailbox reads on bare-metal AMD codenames (with writes disabled by default behind `[platform] smu_writes = true`).

### 2. Thin Dual-Vendor Hypervisor (Intel VT-x & AMD-V)
- **Live In-Place Launch (`VmmCore.cpp`)**:
  - **Intel VT-x (`VmxBackend` + `VmcsBuilder` + `Ept`)**: `VMXON`, capability-MSR-adjusted `VMCS`, live GDT/TSS segment descriptor decoding (`SegmentDesc.hpp`), 2 MiB + dynamic >4 GiB EPT identity mapping, and clean `HP_HC_DEVIRT` devirtualization.
  - **AMD-V (`SvmBackend` + `Vmcb` + `Npt`)**: `EFER.SVME`, `VM_HSAVE_PA`, VMCB construction, NPT identity mapping, freestanding x86-64 instruction-length decoder (`InstrLen.hpp`) for TCG/older CPUs without `NRIPS`, and clean `HP_HC_DEVIRT`.
- **SMP Multi-vCPU Bring-Up**: virtualizes every enabled CPU (`Vcpu[64]`) via `EFI_MP_SERVICES_PROTOCOL.StartupAllAPs`, with persistent `EfiRuntimeServicesData` host pools, `ExitBootServices` transition hook, SMP-reentrant static `__hp_extable` safe RDMSR/WRMSR/memory copy (`HostCpu.cpp`), and structured Ring −1 crash telemetry.
- **4 KiB SLAT Host-Private Page Cloaking**: when `[vmm] hide_hypervisor = true`, clears `CPUID.1:ECX[31]`, hides `0x4000000x` hypervisor leaves, and splits 2 MiB EPT/NPT entries into 4 KiB pages to cloak HyperProbe's private runtime memory from guest reads.
- **Dual-Vendor L0 Nested Hyper-V (`NestedVirt.hpp`)**: optional `[vmm] nested_virt = true` + `[vmm] evmcs_mode = "disable"|"parse"` exposes Intel `VMCS12`/`HvEnlightenedVmcs` (`eVMCS`) or AMD `VMCB12`/`VMCB02`/`eVMCB12` shadowing so L1 `hvix64.exe`/`hvax64.exe` runs underneath HyperProbe with `VMCALL`/`VMMCALL` reflection.
- **Microsoft Hyper-V VTL 0/1 & Windows Session Manager Tracking (`VtlSessionTracker.hpp`)**:
  - Tracks `HvCallEnterVtl` (`0x0011`), `HvCallReturnFromVtl` (`0x0012`), fast `RDX[3:0]` target VTL, and implicit ISR preemption.
  - Tracks Windows Session Manager (`Session 0`, `Session 1`, `Session #`) via zero-PDB `KPCR -> EPROCESS.Session` walks (`WinIntrospect.c`) and an O(1) 256-slot PCID-masked `CR3` hash map, aggregated cleanly across all vCPUs under a `SpinLock`.
- **Opt-In VMware Emulation**: optional `vmware_backdoor` (port `0x5658`) and `vmware_cpuid` (`VMwareVMware` leaf).

### 3. Attached UEFI Filesystem Browser, Target Arch/File & BIOS Image Selection
- **Multi-Volume Attached UEFI Filesystem Browser (`f`)**:
  - `HpConnectAllControllers()` automatically binds UEFI block/FAT drivers at startup so **all attached disks, secondary ESPs, USB drives, and NVMe/VirtIO volumes** (`fs0:`, `fs1:`, …) appear immediately without dropping to the UEFI Shell.
  - Interactive `FsBrowser` (`Ui/UiFs.c` + `FsBrowser.hpp`, 128-entry cap, sliding viewport) sorts directories ahead of files, navigates with `Enter` / `[..]` / `Backspace`, loads `.toml` configs live, selects `.efi`/`.iso`/kernel targets for immediate boot, and picks `.fd`/`.rom`/`.bin` BIOS firmware images.
- **Target Architecture & Attached File Selection**:
  - Configurable via `[boot] target_arch` (`x86_64`, `aarch64`, `riscv64`, `riscv32`, `armv7`) and `[boot] target_file` (`'fsN:\path\to\file'`) in `hyperprobe.toml`, UEFI CLI (`--arch`, `--file`), `Tab 2 Boot` (`A:Arch`), `Tab 8 Settings`, and the `hp>` console (`arch`, `file`, `save`), with lossless persistence back to `hyperprobe.toml` via `s:Save` (auto-creating missing parent directories).
- **End-to-End BIOS Image Selection (UI ↔ `hyperprobe.toml` ↔ QEMU Launchers)**:
  - Configurable from the **UI** (`B` BIOS File Picker or `Tab 8 Settings → boot.bios_image`, with `Enter` to browse attached UEFI filesystems, `c` to reset to default OVMF, and `s` to save to `hyperprobe.toml`), from the **`hp>` console** (`bios [path|clear]`, `save`), from **`hyperprobe.toml`** (`[boot] bios_image = '...'` or `[host] ovmf_code` / `ovmf_vars`, kept strictly separate on save), and from **CLI** (`HyperProbe.efi --bios <path>`, `scripts/run-qemu.sh --config/--bios`, `scripts/run-qemu.ps1 -Config/-Bios`, `hyperprobe qemu --config/--bios`).
  - *Hardware reality*: running UEFI firmware cannot hot-swap its own executing flash ROM in place. Changing the BIOS path in the UI records and persists `[boot].bios_image` before guest launch; on the next launch, `hyperprobe_tools qemu` applies it automatically — including **automatically extracting a UEFI `fs0:\...` / `fs1:\...` `.fd` image directly out of the ESP/disk FAT image** when saved from the UI!

### 4. Breakpoints, Introspection & Debugging
- **Per-Ring, VTL & Session Break-In Policy (`[break]` / `Tab 7`)**: arm breaks for Ring `3` (`first-user-process`, `process:"name"`), Ring `0` (`kernel-entry`, `start_kernel`, `symbol:"name"`, `first-exception`), Ring `−1` (`vmm-launch`, `exit:"..."`), Ring `−2` (`sw-smi`, `smi:0xNN`, `smm-entry`), Ring `−3` (`me-psp-access`), `vtl` (`vtl:0|1|any`), and `session` (`session:0|1|<N>|any`).
- **Global Break-In**: UEFI key notify (`ctrl+alt+f12` pre-EBS) → PS/2 port `0x60` snoop (post-EBS), serial escape (`^]^]`), or QMP NMI (`hyperprobe nmi`).
- **Freestanding GDB RSP Guest Stub (`GdbStub.cpp`)**: optional `[debug] gdbstub = "com2"|"debugcon"` guest debugging over standard GDB Remote Serial Protocol.
- **Guest Introspection (`Introspect/`, `DebugConsole.c`, `NtInspector.hpp`)**: Linux BTF/KASLR/task-list inspection, Windows `KPCR`/`EPROCESS`/`PEB`/`Session` inspection (`n` popup), live `Tab 4 Kernel` status (`CR3`, `IA32_LSTAR`, `VTL 0/1`, `Session #`, profile), UEFI memory map + safe RAM hexdump (`Tab 5`), page-table walks, and `hp>` debug console (`c`: `arch`, `file`, `bios`, `save`, `ui 0..9/sb`, `vtl`, `bp-vtl`, `bp-session`, `lx-*`, `nt-*`).

---

## Architecture and Component Layout

```
+-----------------------------------------------------------------------+
|                         Guest OS / Bootloader                         |
|           (running under VT-x/EPT or AMD-V/NPT, VTL 0/1)              |
+-----------------------------------+-----------------------------------+
                                    | VM exits
+-----------------------------------v-----------------------------------+
|               HyperProbeCxxLib (Freestanding C++23)                   |
|  VMM: VmxBackend / SvmBackend / VmcsBuilder / SlatTables (2M & 4K)    |
|       VtlSessionTracker / NestedVirt (VMCS12,eVMCS,VMCB12) / HostCpu  |
|  Debug: BreakPolicy / GdbStub / KernelDebug                           |
|  UI & SB: MVI UiFacade / FsBrowser / BiosPicker / BcdAnalyzer (regf)  |
|  Core & Parsers: StageMachine / PeImage / kstd (0 .init_array ctors)  |
+-----------------------------------+-----------------------------------+
                                    | extern "C" bridge
+-----------------------------------v-----------------------------------+
|             HyperProbe UEFI Application (C11, UEFI Glue)              |
|  Core (Main, Config, FileUtil, Log)  |  Ui (Render, Header, Screens,  |
|  Boot (Target, Policy, BootCounter)  |      Backends, UiFs, Tui)      |
|  SecureBoot (Audit, Auth2, Keys)     |  Mem / Introspect / Platform   |
+-----------------------------------+-----------------------------------+
                                    | MS x64 ABI (HP_ASMCALL)
+-----------------------------------v-----------------------------------+
|                  NASM Assembly (Arch/X64/*.nasm)                      |
|  VMX/SVM trampolines, GDT/IDT/TSS, __hp_extable safe RDMSR/WRMSR/copy |
+-----------------------------------------------------------------------+
```

Layering rules (see [docs/CODING.md](docs/CODING.md)):
- **NASM → C → C++23** strict downward layering; zero dynamic global constructors/destructors enforced by `make check-ctors` (`0` `.init_array`/`.fini_array` sections).
- **C++23 freestanding subset**: `-ffreestanding -fno-exceptions -fno-rtti -fno-threadsafe-statics -nostdinc++ -mgeneral-regs-only -mno-red-zone -Wall -Wextra -Werror`.
- **Bounds-checked parsing**: untrusted UEFI variables, PE/COFF headers, `regf` BCD hives, and guest memory are parsed with overflow-checked `kstd::span` readers and covered by a 600-input ASan/UBSan fuzz corpus.

---

## User Interface

HyperProbe provides a 10-tab zensmu-style graphical & text UI driven by a single double-buffered immediate-mode renderer (`Ui/UiRender.c`) over pluggable **`HP_UI_BACKEND`** strategies (`Firmware GOP`, `EFI ConOut`, post-EBS `Raw Framebuffer`, and `DEC 2026` synchronized ANSI `Serial Mirror`), paired with the freestanding MVI **`UiFacade`** (`UiFacade.h`/`UiFacade.cpp`, one-shot consumed effect queue, 4-level modal stack) and classic text-mode fallback (`Tui.c`). Full details live in [docs/UI.md](docs/UI.md).

### 5-Row Persistent Header (`Ui/UiHeader.c`)
- **Row 0**: `[HyperProbe]` badge, CPU brand, and right-aligned pills (`Backend`, `BS:yes/no`, `SB:on/off/setup`, `SVM+NPT`/`VT-x+EPT`, `vCPU cur/total`, `exits/s`, guest OS).
- **Row 1**: 10-tab strip (`1:Over`, `2:Boot`, `3:CPU`, `4:Kern`, `5:Mem`, `6:SMM`, `7:Brk`, `8:Cfg`, `9:Log`, `0:SB`) + `R-2` (SMM) and `R-3` (CSME/PSP) badges.
- **Row 2**: `Ring -3|-2|-1|0|1|2|3` │ **`[VTL 0]` / `[VTL 1]`** │ **`[Sess #]`** │ **`[Stage]`** + guest mode or break reason.
- **Row 3**: Clamped breadcrumb (`Main > <Tab> [> <Popup>]`) + global action strip (`F5:Play F6:Stop F4:Disasm f:FS B:BIOS i:Info`).
- **Row 4**: Full-width divider rule.

### Tabs & Interactive Keymap

| Key | Scope | Action |
|---|---|---|
| `1`–`9`, `0`, `Tab` | Global | Switch tabs (`1` Overview, `2` Boot, `3` CPU, `4` Kernel, `5` Memory, `6` SMM/Platform, `7` Breakpoints, `8` Settings, `9` Log [soft-wrapped], `0` Secure Boot) |
| `f` | Global | **Attached UEFI Filesystem Browser** (`fs0:`, `fs1:`, dirs, `[..]`/`Bksp`, pick target/BIOS/config) |
| `B` | Global | **BIOS File Picker** (`Enter` browse UEFI FS `.fd/.rom/.bin`, `s` save to `hyperprobe.toml`, `c` default OVMF) |
| `F1` | Global | Word-wrapped scrollable **Help** overlay (`↑↓`/`PgUp`/`PgDn`) |
| `F4` | Global | **Disassembly & Watch** panel (`w` watch pane, `Enter` WinDbg/SMM commands) |
| `F5` / `F6` | Global | **Play** (resume guest / apply popup edits) / **Stop** (pause guest) |
| `F10` | Global | Embedded **UEFI Shell** panel under the persistent header (`help`, `clear`/`cls`, `ver`, `bios`, `arch`, `exit`) |
| `i` | Global | **System Information** (CPU brand, host + `target_arch`, SMP CPU count, RAM MiB, firmware + next BIOS) |
| `R` / `U` | Global | **Reboot** menu (`y` cold, `w` warm) / **Rollback** staged settings to startup snapshot |
| `M` / `m` / `n` | Global | **SMRAM Analyzer** / **SMRAM Memory Panel** / **Windows NT Struct Inspector** (`_EPROCESS`, `_KPCR`, `_PEB`) |
| `E` / `K` / `D` / `C` | Global / `0:SB` | **ESP Boot Binaries** / **NVRAM Key Stores** / **db/dbx Analyzer** / **BCD Hive Analyzer** |
| `A` / `d` / `e` / `b` | `2:Boot` | Cycle `target_arch` / dry-run validate / edit cmdline / stage per-target `ring0` break |
| `←→` / `a` / `s` / `c` / `u` | `8:Settings` | Step value / apply staged / **Save** to `hyperprobe.toml` / clear file or BIOS / undo row |
| `Enter` / `e` | `7:Breakpoints` | Toggle ring `3..−3`, `VTL 0/1`, `Session 0`, or `Session #` (`e` edits custom Session ID) |
| `c` / `Esc` | Global | Open `hp>` debug console / close popup or return to shell |

Every popup renders its own contextual bottom keycap footer matching only the keys active inside that popup.

---

## Building and Running

### Prerequisites & Setup

Standalone build (zero EDK2 required): GCC or Clang (C++20/23), NASM, GNU `ld` with `i386pep` support, Python 3.8+, Make. QEMU + OVMF are used for local testing and smoke runs.

```bash
# Debian / Ubuntu (idempotent: installs only missing packages)
./deploy_linux.sh

# Windows (detects WSL / NASM / compiler / Python)
.\deploy_windows.ps1
```

### Build, Verify, and Run

```bash
make build check check-hygiene   # build _out/HyperProbe.efi, verify PE32+ headers, 0 ctors & 7 hygiene gates
make test                        # 29 ASan/UBSan doctest suites + pytest host-tooling suites
make smoke                       # headless QEMU/OVMF boot + HpSelfTest via isa-debug-exit
make smoke-vmm                   # headless QEMU/OVMF live SVM launch + CPUID/VMMCALL/VTL + clean devirt
```

Run interactively under QEMU/OVMF (Linux/WSL or Windows PowerShell):

```bash
# Variants: svm (default TCG AMD-V), vmx (KVM nested Intel VT-x), smm (Ring -2 lab), secureboot (SMM+TPM2)
./scripts/run-qemu.sh svm
./scripts/run-qemu.sh --config config/hyperprobe.toml --bios /usr/share/OVMF/OVMF_CODE.fd svm
./scripts/run-qemu.sh --smoke-vmm svm

# Windows PowerShell twin:
.\scripts\run-qemu.ps1 -Variant svm -Config config\hyperprobe.toml -Bios C:\ovmf\OVMF_CODE.fd
```

Direct UEFI Shell CLI flags:

```text
fs0:\HyperProbe.efi [-c|--config <path>] [--boot <target>] [--arch <arch>]
                    [--file <fsN:\path>] [--bios <path.fd>] [--tui] [--console]
                    [--no-vmm] [--cpu] [--sb] [--selftest-vmm]
```

Host Python CLI (`python3 -m hyperprobe_tools` from `tools/`):
- `esp` / `iso` / `ls`: pure-Python GPT+FAT32 ESP & hybrid El Torito ISO builders/inspectors (no `sudo`, no `mtools`).
- `config`: validate `hyperprobe.toml` against the shared firmware/host grammar.
- `qemu --config <toml> --bios <fd>`: launch or smoke-test under QEMU/OVMF (auto-resolving `[boot].bios_image`, extracting `fsN:\...` BIOS images from `--esp`/`--disk`, and honoring `[host].ovmf_code`/`ovmf_vars`).
- `keys` / `sign` / `hash` / `vars`: Secure Boot lab key generation, PE signing, Authenticode hashing, and OVMF VARS enrollment.
- `vmx` / `companion` / `nmi` / `profile` / `pe` / `fetch-os` / `detect`: VMware `.vmx` generator, ARM64/RISC-V QEMU companions, QMP NMI break-in, Linux BTF/ISF profile builder, PE/PDB inspector, and guest image catalog.

---

## Configuration (`hyperprobe.toml`)

Search order on the ESP: `<dir of HyperProbe.efi>\hyperprobe.toml`, `\EFI\HyperProbe\hyperprobe.toml`, `\hyperprobe.toml`, or `-c <path>`. The same TOML subset is parsed by `Core/Config.c` (and written back by `HpConfigSave` via `s:Save`) and validated by `tools/hyperprobe_tools/config.py`.

```toml
[boot]
default     = "x86-iso"     # name of a [target.*] section (or omit when using target_file)
target_arch = "x86_64"      # x86_64 | aarch64 | riscv64 | riscv32 | armv7
target_file = ''            # optional attached UEFI FS file, e.g. 'fs1:\EFI\BOOT\BOOTX64.EFI'
bios_image  = ''            # optional BIOS/OVMF .fd image (host path or 'fs0:\...\OVMF.fd')
timeout     = 5
tui         = false

[vmm]
backend         = "auto"    # auto | svm | vmx | off
all_cpus        = true      # virtualise every CPU via EFI_MP_SERVICES_PROTOCOL
hide_hypervisor = false     # hide CPUID hypervisor bit/leaves + 4 KiB SLAT host-page cloaking
vmware_backdoor = false
vmware_cpuid    = false
vsm_mode        = "auto"    # auto | l0 | l1 | off
nested_virt     = false     # true: L0 nested VT-x (VMCS12/eVMCS) or AMD-V (VMCB12/eVMCB)
evmcs_mode      = "disable" # disable | parse

[ui]
mode            = "auto"    # auto | always | never
renderer        = "auto"    # auto | gop | text
serial_mirror   = false     # DEC 2026 ANSI mirror on COM1
menu_key        = "esc"
crash_threshold = 3
theme           = "zensmu"

[break]
ring3   = "off"             # off | first-user-process | process:"name"
ring0   = "kernel-entry"    # off | kernel-entry | start_kernel | symbol:"name" | first-exception
ring_1  = "off"             # off | vmm-launch | exit:"cpuid,msr,ept-violation"
ring_2  = "sw-smi"          # off | sw-smi | smi:0xNN | smm-entry (QEMU only)
ring_3  = "off"             # off | me-psp-access
vtl     = "off"             # off | vtl:0 | vtl:1 | vtl:any
session = "off"             # off | session:0 | session:1 | session:<N> | session:any

[debug]
hotkey       = "ctrl+alt+f12"
gdbstub      = "off"        # off | com2 | debugcon
selftest     = false
selftest_vmm = false

[host]
esp_size_mb = 512
ovmf_code   = "/usr/share/OVMF/OVMF_CODE_4M.secboot.fd"
ovmf_vars   = "/usr/share/OVMF/OVMF_VARS_4M.ms.fd"
```

---

## Testing & Verification Gates

Four automated verification layers guard every change:

1. **29 C++ Host Unit & Regression Suites (`make host-tests`, ASan + UBSan)**: covers `kstd`, PE/COFF (incl. `lfanew` overflow) & Secure Boot parsers, `regf`+`hbin` BCD hives, UI renderer/balanced DEC 2026/header/contextual footers, `UiFacade` MVI effects, multi-volume attached UEFI FS browser, 100% lossless `hyperprobe.toml` round-trip serialization (`[boot]`, `[vmm]`, `[ui]`, `[debug]`, `[introspect]`, `[secureboot]`, `[platform]`, `[assist]`, `[break]`, `[target.*]`, `[host]`), `BiosPicker` & `ShellPanel` regressions, 2 MiB + 4 KiB SLAT cloaking, GDT/TSS decoding, NRIPS-less instruction decoding, VTL 0/1 & Windows Session tracking, dual-vendor L0 Nested Hyper-V (`VMCS12`/`eVMCS`, `VMCB12`/`eVMCB`), GDB RSP stub, and dual-vendor CR/MSR policies.
2. **600-Input Parser Fuzz Corpus (`tests/host/test_fuzz_corpus.cpp`)**: feeds mutated/truncated inputs into PE, BCD `regf`, Secure Boot, and `[break]` parsers under ASan/UBSan.
3. **Python Host Tooling (`pytest tests/python`) & 7-Gate Hygiene Check (`make check-hygiene`)**: enforces clean Doxygen tags (strict `@param` identifiers), valid TOML configs across `config/`, 100% EDK2 `.inf` `[Sources]` sync, 100% SPDX headers, zero numeric `#define` constants in C/C++ implementations, offline Markdown link/anchor checks, and **UI font-glyph compatibility against `FontTerminus8x16.c`**.
4. **Live Headless QEMU/OVMF Smoke Tests (`make smoke` & `make smoke-vmm`)**: boots `HyperProbe.efi` under OVMF, executes `HpSelfTest`, launches the live AMD-V hypervisor, verifies CPUID `0x40000000` (`"HyperProbe  "`), `HP_HC_PING`, Hyper-V TLFS `0x0011`/`0x0012` VTL switching, and clean `HP_HC_DEVIRT` devirtualization, exiting via `isa-debug-exit`.

---

## Labs & Scripts

| Path | Purpose |
|---|---|
| `deploy_linux.sh` / `deploy_windows.ps1` | Idempotent host toolchain & QEMU/OVMF setup |
| `scripts/run-qemu.sh` / `scripts/run-qemu.ps1` | Boot HyperProbe under QEMU/OVMF (`svm`, `vmx`, `smm`, `secureboot`, `--config`, `--bios`, `--smoke`, `--smoke-vmm`) |
| `scripts/mkesp.sh` / `scripts/mkiso.sh` | Build GPT+FAT32 ESP or hybrid El Torito UEFI ISO |
| `scripts/sign.sh` / `scripts/debug-qemu.sh` | Secure Boot lab key enrollment + PE signing / GDB attach |
| `scripts/labs/smram-lab.sh` | Intel & AMD Ring −2 SMRAM analysis labs (`docs/SMM.md`) |
| `scripts/labs/secureboot-lab.sh` | Secure Boot `esp`, `nvram`, `db`, and `bcd` interactive labs |
| `scripts/labs/kernel-debug.sh` / `run-lab.sh` | Linux, Debian, EFI-stub, and Windows ISO kernel-debug labs |

---

## Directory Tree

```
HyperProbe/
├── HyperProbePkg/
│   ├── Application/HyperProbe/
│   │   ├── Arch/X64/          # NASM VMX/SVM trampolines, GDT/IDT/TSS, safe extable helpers
│   │   ├── Boot/              # Boot target resolution, policy engine, crash boot counter
│   │   ├── Core/              # Entry point, TOML config loader/saver, volume/file utils, logging
│   │   ├── Debug/             # Break-in hotkey controller and hp> debug console
│   │   ├── Introspect/        # Linux BTF/KASLR and zero-PDB Windows KPCR/Session introspection
│   │   ├── Mem/               # Page-table walker and safe RAM memory viewer
│   │   ├── Platform/Amd/      # AMD SMU/SMN bounded mailbox telemetry
│   │   ├── SecureBoot/        # Signature database audit and Auth2 variable updates
│   │   ├── Ui/                # Renderer, 5-row header, 10 tabs, multi-vol UiFs, GOP/ConOut/Serial, Tui
│   │   └── Vmm/               # VMware backdoor/CPUID emulation
│   ├── Include/
│   │   ├── HyperProbe/        # Public C headers (HyperProbe.h, Vmm.h, Ui.h, UiFacade.h, ...)
│   │   └── kstd/              # Freestanding C++23 core utilities (span, expected, sync, strong)
│   └── Library/HyperProbeCxxLib/
│       ├── Core/              # Stage machine and firmware self-test
│       ├── Debug/             # [break] policy parser, freestanding GDB RSP stub, kernel debug helpers
│       ├── Parsers/           # Bounds-checked PE/COFF reader
│       ├── Platform/          # AMD SMM/TSEG analyzer
│       ├── Runtime/           # Freestanding C++ runtime & Ring -1 crash telemetry
│       ├── SecureBoot/        # BCD regf+hbin, db/dbx, ESP boot binaries, NVRAM analyzers
│       ├── Ui/                # MVI UiFacade, FsBrowser, BiosPicker, Disasm, Shell, SMRAM & NT panels
│       └── Vmm/               # VT-x/SVM backends, VmcsBuilder, SlatTables, SegmentDesc,
│                              # InstrLen, VmmPolicy, VtlSessionTracker, NestedVirt, HostCpu
├── config/                    # hyperprobe.toml, examples/, labs/
├── scripts/                   # Build, QEMU/OVMF, ESP/ISO, Secure Boot, and lab launchers
├── setup/                     # Environment bootstrap helpers
├── tests/
│   ├── host/                  # 29 doctest unit, regression & 600-input fuzz suites (ASan/UBSan)
│   └── python/                # pytest host-tooling, config, QEMU BIOS & BCD regf suites
├── tools/                     # hyperprobe_tools package, check_hygiene.py, check_links.py, SMRAM tools
├── docs/                      # DESIGN.md, UI.md, CODING.md, SETUP.md, SMM.md, EMBEDDED.md, ROADMAP.md
├── CHANGELOG.md
├── Makefile
└── LICENSE
```

---

## Security Considerations & License

HyperProbe runs at maximum pre-boot privilege and is intended solely for research, firmware engineering, education, and authorized security analysis on systems you own or have permission to test:
- Untrusted inputs (UEFI variables, PE/COFF binaries, BCD hives, guest memory, TOML files) are parsed with explicit bounds and overflow checks.
- Nested virtualization, VMware backdoor emulation, and SMU writes are opt-in and off by default.
- HyperProbe does not bypass Secure Boot; on enforcing systems, `HyperProbe.efi` must be signed by a platform-trusted key.

**License**: GNU General Public License v3.0 — Copyright (c) 2026 Damian Andres Ulanowicz ([LICENSE](LICENSE)). Embedded Terminus 8×16 glyph bitmaps (`FontTerminus8x16.c`) are licensed under SIL Open Font License 1.1 ([OFL-1.1-Terminus.txt](docs/licenses/OFL-1.1-Terminus.txt)).
