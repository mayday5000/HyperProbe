# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
aims to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html) once it reaches 1.0.

## [Unreleased]

## [0.1.23-dev] - 2026-12-26 (v123 — Lossless Config Save, BootPolicy/Target Hardening, Final UI Polish & Console Parity)

### Added

- **100% Lossless `hyperprobe.toml` Persistence (`Core/Config.c`, `HyperProbe.h`, `Core/FileUtil.c`)**:
  - `HpConfigSerialize` now preserves every parsed section and key (`[debug]` `serial_baud`, `log_sinks`,
    `break_on_*`, `[introspect]`, `[secureboot]`, `[platform]`, `[assist]`, `[target.*]` `dtb`/`symbols`,
    and `[host]` `esp_size_mb`/`ovmf_code`/`ovmf_vars`), keeping `[boot].bios_image` strictly separate
    from `[host].ovmf_code`.
  - `HpConfigClearTargetFile` removes the synthesized `"attached"` target/default when `target_file` is cleared.
  - `HpWriteFile` automatically creates intermediate parent directories (`EnsureParentDirs`) so saving
    configs or exporting dumps works on bare FAT/USB media.
- **`hp>` Debug Console Full Parity (`Debug/DebugConsole.c`)**: added `arch`, `file`, `bios`, `save`,
  and `ui 0`/`sb`/`cfg`/`settings`/`log`/`mem`/`cpu`/`kern` commands.
- **Host ASan/UBSan Suite #29 (`tests/host/test_robustness_v123.cpp`)** & `pytest` FAT OEM ID check.

### Fixed

- **32-bit `lfanew` Integer-Overflow OOB Read (`Boot/BootPolicy.c`)**: replaced raw `lfanew + 176 <= n`
  check with overflow-safe `HpPeInspect()`, removed `#define HP_BOOTCOUNT_VAR`, and added `gHpRT`/`gHpST`
  NULL guards across `BootPolicy.c`, `SbUpdate.c`, `SbExport.c`, and `UiBackends.c`.
- **ISO RAM Disk Leak & Path Bounds (`Boot/BootTarget.c`)**: capped `DevicePathLength` to 4096 B,
  checked `loader != NULL`, and unregistered/freed the RAM disk on `LocateHandleBuffer`/`EFI_NOT_FOUND` failures.
- **Legacy `"BootScope"`/`"BOOTSCPE"` Branding Removed**: CPUID `0x40000000` now returns `"HyperProbe  "`
  (`VmmCore.cpp` + live `--smoke-vmm` check) and FAT BPB OEM ID is `b"HYPPROBE"` (`fatimg.py`).
- **Final 2 UI Clippings & DEC 2026 Balance**: upgraded `Tab 4 Kernel` (`UiScreens.c`) to an unclipped
  multi-line inspector, shortened/clamped `Disasm (F4)` Row 2 (`UiHeader.c`), added `F11`/`F12`/`}` to
  post-EBS `RawPollKey`, and balanced DEC 2026 markers in `SerInit`/`SerLeave` (`UiBackends.c`).

## [0.1.22-dev] - 2026-12-26 (v122 — End-to-End BIOS Selection, Full UI Glitch Elimination, Hygiene Gates & README Sync)

### Added

- **End-to-End BIOS Image Selection (UI ↔ `hyperprobe.toml` ↔ QEMU Launchers)**:
  - Firmware config (`Core/Config.c`, `HyperProbe.h`, `HyperProbeMain.c`): `[boot] bios_image`,
    `[host] ovmf_code`/`ovmf_vars`, CLI `--bios <path>`, and full `HpConfigSerialize`/`HpConfigSave`
    round-trip preserving both UEFI (`fsN:\...`) and Unix (`/usr/share/OVMF/...`) paths.
  - UI (`BiosSelect.hpp`, `UiFacade.cpp`, `UiScreens.c`): `BIOS File Picker (B)` and `Tab 8 Settings`
    (`boot.bios_image`) now browse attached UEFI filesystems (`.fd`/`.rom`/`.bin`), persist changes
    via `s:Save`, and reset to default OVMF via `c`; `Tab 2 Boot` and `System Info (i)` reflect the
    configured BIOS image.
  - Host tooling (`tools/hyperprobe_tools/config.py`, `cli.py`, `qemu.py`, `scripts/run-qemu.sh`,
    `scripts/run-qemu.ps1`): `--config <toml>` and `--bios <file>` pass through to QEMU; UEFI paths
    saved by the UI (`fsN:\...`) are automatically extracted from `--esp`/`--disk` FAT images.
- **2 New Permanent Gates in `tools/check_hygiene.py`** (7 gates total): strict `@param` identifier
  + stray `@brief HP ...` validation, and UI string-literal Unicode font coverage verification
  against `FontTerminus8x16.c`.
- **Host ASan/UBSan Suite #28 (`tests/host/test_bios_config_v122.cpp`)** & extended `pytest` BIOS
  config/QEMU extraction tests.

### Fixed

- **8 Live-Verified UI Glitches & UB Bug**:
  - Fixed stack-read UB fallthrough in `HpCmdBios` (`UiFacade.cpp`) that printed `Selected BIOS:`
    three times in a row.
  - Eliminated missing `U+2014` (`—`) glyph `?` corruption in `Tab 0 Secure Boot` and `UEFI Shell (F10)`
    (which also fixed 1-char `exit` → `exi` truncation) and implemented `clear`/`cls`/`bios`/`arch`
    in `ShellPanel`.
  - Fixed right-edge clipping in `Tab 0 Secure Boot`, `Tab 6 SMM/Platform`, `Tab 9 Log` (added
    word/column soft-wrapping), and `Help (F1)` (added word-wrapping + corrected `7:Breakpoints`).
  - Aligned column headers in `SMRAM Analyzer (M)`, `NT Kernel Structs (n)`, and `BCD Analyzer (C)`,
    and replaced the generic popup footer with per-popup contextual footers (`UiHeader.c`).
- **10 Remaining Malformed/Stray Doxygen Comments** fixed across `BreakIn.c`, `LinuxIntrospect.c`,
  `MemView.c`, `AmdSmu.c`, and `VmwareBackdoor.c`.
- **Full `README.md` & Docs Synchronization** matching 100% of existing and new features.

## [0.1.21-dev] - 2026-12-26 (v121 — Glitch-Free UI, Attached UEFI FS Browser & Target Arch/File Config)

### Added

- **Live Multi-Volume Attached UEFI Filesystem Browser (`UiFs.c`, `FsBrowser.hpp`, `UiFacade.cpp`)**:
  pressing `f` (or selecting `boot.target_file` in Settings / pickers in BIOS & Secure Boot) now
  enumerates all attached `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL` volumes (`fs0:`, `fs1:`, USB, secondary
  disks, ISO partitions), descends into any directory, ascends via `[..]` / `Backspace`, scrolls
  smoothly up to 128 entries per directory, and lets you load `.toml` configs, pick `.fd` BIOS
  images, or bind/boot `.efi`/`.iso`/kernel files directly (`fsN:\dir\file`).
- **Target Architecture & Attached UEFI File Config + Persistent Save (`Config.c`, `HyperProbeMain.c`, `config.py`)**:
  added `[boot] target_arch` (`x86_64`, `aarch64`, `riscv64`, `riscv32`, `armv7`), `[boot] target_file`
  (`'fsN:\path\to\file'`), CLI overrides `--arch` and `--file`, `HpConfigSerialize` / `HpConfigSave`
  (`s` key in Tab 8 Settings), `A` key arch cycling on Tab 2 Boot, and arch validation in
  `tools/hyperprobe_tools/config.py`.
- **Host ASan/UBSan Regression Suite (`tests/host/test_ui_fs_config_v121.cpp`, 27 suites total)** and
  live multi-disk (`fs0:` + `fs1:`) QEMU/OVMF visual verification.

### Fixed

- **14 UI & Logging Glitches Verified on Live QEMU GOP Pixels:**
  - Clamped `HpUiPanelBg` titles to `W - 4` so long titles never overwrite right panel borders (`┐`).
  - Fixed `TabBreakpoints` `Session 0` / `session:0` text collision and wired Ring 3..−3 `Enter`
    toggles directly back into `gBs.Config`.
  - Fixed `TabBoot` column math so `Name`, `Detected`, and `Staged` align and stay visible on 800×600
    (100-col) GOP and 80-col terminals.
  - Fixed `TabOverview` responsive stacking on narrow widths (zero mid-word truncation) and cached
    `HpVmmSelectBackend` to eliminate per-frame `[hp WARN] no NRIPS` spam.
  - Made overlay popups full-width with `HpColPopupBg` borders (eliminating col-1 `▸` bleed-through),
    clamped Row 3 breadcrumbs against top-bar shortcuts, fixed `Context Help` `R:Reboot` truncation,
    and removed the bottom-right black pixel notch on GOP framebuffers.
  - Queried real enabled CPU count via `EFI_MP_SERVICES_PROTOCOL` and real RAM size via
    `GetMemoryMap` (replacing hardcoded `512 MiB` / `cpus 1` in `i:Info` and header `vCPU` pill).
  - Protected `UiHeader` Row 0/1 from overlapping tabs on 80-col displays; added full ANSI/xterm CSI
    `F1`–`F12`, `Home`/`End`, `PgUp`/`PgDn` decoding in `SerPollKey` plus `HP_ATTR_UNDER` rendering
    and `Blit` framebuffer bounds checking.
  - Fixed `Log.c` so `ConOutWrite` guards `!gHpRt.BootServices || gHpUiActive` and `HpLogInit` keeps
    the serial UART initialized whenever `SerialPort != 0` (fixing `serial_mirror = true` and `^]^]`).
  - Wired real `HpWriteFile` / `HpSbUpdateVariable` handlers for NT/ESP/NVRAM export & replace,
    safe `HpSafeCopy` hexdump and map cleanup in `TabMemory`.

## [0.1.20-dev] - 2026-12-26 (v120 — Robustness, Cleanliness & Full Audit Hardening)

### Fixed

- **Dual-vendor VMX/SVM state write-back (`VmxBackend.cpp`, `SvmBackend.cpp`)**: `write_state()` now
  commits `GuestCr3`, `GuestGsBase`, and `GuestIa32Efer` (VMX) and `vm->state.cr3` / `gs.base` plus
  `vmcb_clean` bit 5 (`Crx`) invalidation & guest ASID TLB flush (SVM), fixing dropped state across
  L0 nested transitions, VTL switches, and `MSR_IA32_EFER` writes.
- **Dual-vendor CR3/CR4 access decoding (`VmmPolicy.hpp`, `VmmCore.cpp`)**: unified `decode_cr_access`
  supports both Intel VMX `ExitQualification` and AMD SVM `exit_code 0x00..0x1F` + `exit_info1`
  (APM Vol. 2 §15.10).
- **L0 Nested MSR policy (`VmmPolicy.hpp`, `VmmCore.cpp`, `VmxBackend.cpp`, `SvmBackend.cpp`)**:
  reconciled `nested_virt = true` with `hide_hypervisor = true` so L1 `hvix64.exe`/`hvax64.exe` can
  read `IA32_FEATURE_CONTROL` (lock + VMX outside SMX), `IA32_VMX_*` capability MSRs, and `EFER.SVME`
  while L1 `MSR_AMD_VM_HSAVE_PA` writes are shadowed per-vCPU without clobbering L0 host HSAVE.
- **SMP-reentrant `HpSafeRdmsr`/`HpSafeWrmsr`/`HpSafeCopy` (`HostCpu.cpp`)**: replaced non-reentrant
  global `g_saved_uefi_idtr` with stack-local RAII `ScopedSafeProbeIdt` and `SpinLock`-guarded
  one-time IDT setup (zero redundant `LIDT` in Ring -1).
- **SMP locking & multi-vCPU telemetry (`VmmCore.cpp`, `HyperProbeMain.c`)**: guarded shared
  `g_vtl_session` and break-in entry with `kstd::SpinLockGuard`, aggregated `InL2Guest` and
  `ReflectedHypercalls` across all active vCPUs, and published `gHpUiTelemetry.VmmActive` +
  backend-accurate `gHpRt.Ring` and `gHpRt.VcpuCount`.
- **Live 4 KiB SLAT host-page cloaking (`SlatTables.hpp`, `Libc.c`, `VmxBackend.cpp`, `SvmBackend.cpp`)**:
  tagged persistent runtime spans (`HostPrivate` vs guest-shared `HostGdtTss`) and wired
  `slat_cloak_host_pages` on BSP & AP launch when `hide_hypervisor = true`.
- **UEFI allocator & file safety (`Config.c`, `Tui.c`, `BootTarget.c`, `FileUtil.c`, `Libc.c`)**:
  fixed `HpFree` (`FreePool`) misuse on `HpReadFile` (`AllocatePages`) buffers in `Config.c` and
  `Tui.c`; freed ISO pages on `RamDisk->Register` failure; fixed `HpWriteFile` to truncate and flush
  pre-existing files; guarded `Libc.c` pool/page helpers against post-`ExitBootServices` calls.

### Changed

- Converted all 38 remaining numeric `#define` constants in `.c` files to typed `enum` / `static const`
  declarations (`BootPolicy.c`, `Cpu.c`, `DebugConsole.c`, `OsDetect.c`, `VmwareBackdoor.c`).
- Synchronized `HyperProbeCxxLib.inf` with all headers (`LinuxKernelDebug.hpp`, `SecureBootPolicy.hpp`,
  `WindowsKernelDebug.hpp`, `Disasm.hpp`, `VmmPolicy.hpp`), added missing SPDX header to
  `tests/python/test_bcd_registry.py`, and cleaned garbled Doxygen tags.
- Hardened `Makefile` with `PYTHONDONTWRITEBYTECODE=1`, strict `-Wshadow -Wnull-dereference -Wundef
  -Wimplicit-fallthrough` (plus GCC-only `-Wduplicated-cond -Wlogical-op`) under `-Werror`, and
  upgraded `make check-hygiene` (`tools/check_hygiene.py`) to gate Doxygen, TOML configs, EDK2 `.inf`
  sync, SPDX headers, zero numeric `#define`s, and Markdown links automatically.
- Synchronized `config/hyperprobe.toml`, `README.md`, `CHANGELOG.md`, `docs/UI.md`, `docs/DESIGN.md`,
  and `docs/ROADMAP.md` with current capabilities; added ASan/UBSan host regression suite
  `tests/host/test_robustness_v120.cpp` (26 host suites total).

## [0.1.19-dev] - 2026-12-26 (v119 — Dual-Vendor L0 Nested Hyper-V & Zero-PDB Session Resolution)

### Added

- Dual-vendor L0 Nested Hyper-V engine (`NestedVirt.hpp`, `VmmCore.cpp`):
  - Intel VT-x (`hvix64.exe`): `VMCS12` shadowing, `VMXON`/`VMXOFF`/`VMCLEAR`/`VMPTRLD`/`VMPTRST`/
    `VMREAD`/`VMWRITE`/`VMLAUNCH`/`VMRESUME` emulation, `HvEnlightenedVmcs` (`eVMCS`) page parser
    (`evmcs_mode = disable|parse`), shadow `EPT_POINTER`, and `VMCALL` reflection preserving L2 `RIP`.
  - AMD-V SVM (`hvax64.exe`): `VMCB12`/`eVMCB12` GPA-in-`RAX` extraction on `VMRUN (0x80)`, shadow
    `nCR3` + `ASID` tracking, `VMCB02` Clean Bits (4/5/2) invalidation, and `VMMCALL` reflection.
- Fast `HvCallEnterVtl` (`RDX[3:0]`) target-VTL decoding, `CR3`-load exiting, zero-PDB Windows
  `KPCR (GS_BASE) -> CurrentThread -> ApcState.Process -> EPROCESS.Session -> _MM_SESSION_SPACE.SessionId`
  (`HpNtResolveCurrentSession`), and O(1) 256-slot PCID-masked `CR3` hash map.
- Host test suite `tests/host/test_nested_virt.cpp`.

## [0.1.18-dev] - 2026-12-26 (v118 — VTL 0/1 & Windows Session Manager Tracking)

### Added

- VTL 0 / VTL 1 tracker (`VtlSessionTracker.hpp`) supporting Nested L0 and Bare-Metal L1 dual-VTL
  modes (`HvCallEnterVtl 0x0011`, `HvCallReturnFromVtl 0x0012`, implicit ISR preemption).
- Windows Session Manager (`Session 0` / `Session #`) tracking, top-bar `Ring # | [VTL 0/1] [Sess #]`
  header layout (`UiHeader.c`), VTL/Session breakpoints across Tab 7, console, config, and VMM, and
  `tests/host/test_vtl_session.cpp`.

## [0.1.17-dev] - 2026-12-26 (v117 — Live VMM Launch, SMP, >4 GiB SLAT, GDB Stub & Fuzz Corpus)

### Added

- Real-silicon & nested GDT segment decoding (`SegmentDesc.hpp`), fallback 64-bit `HostGdtTss`,
  `HpAsmSvmLaunchHere` in-place SVM blue-pill entry, NRIPS-less x86-64 instruction-length decoder
  (`InstrLen.hpp`), and clean `HP_HC_DEVIRT` devirtualization.
- Persistent `EfiRuntimeServicesData` allocations + `ExitBootServices` hook, dynamic >4 GiB SLAT
  (`SlatTables.hpp`), SMP `Vcpu[64]` + `EFI_MP_SERVICES_PROTOCOL`, static `__hp_extable` safe
  RDMSR/WRMSR/copy (`HostCpu.cpp`), structured crash telemetry, EPT/NPT `HpGuestMemAccessor`,
  freestanding GDB RSP stub (`GdbStub.cpp`), live QEMU `make smoke-vmm`, and 600-input fuzz corpus.

## [0.1.16-dev] - 2026-12-25 (v116 — Build Restoration, UI/BCD Hardening & Phase-2 VMM Wiring)

### Fixed & Added

- Restored standalone & EDK2 builds, wired `VmxBackend` & `SvmBackend` launch paths, MVI `UiFacade`
  popups, DEC 2026 batched serial rendering, spec-compliant 8192-byte `regf`+`hbin` `BcdAnalyzer`,
  and `EFI_VARIABLE_AUTHENTICATION_2` enforcement in `HpSbUpdateVariable`.

## [0.1.0-dev] - 2026-12-05

First public preview (phase 1: bootable skeleton).

### Added

- Initial UEFI application `HyperProbe.efi` (standalone Makefile + EDK2 `HyperProbePkg`), NASM/C/C++23
  layering with `kstd`, Secure Boot audit, memory viewer, zensmu UI, AMD SMU telemetry, Python host
  tooling (`hyperprobe_tools`), QEMU/OVMF smoke test, and documentation suite.

[Unreleased]: https://github.com/mayday5000/HyperProbe/compare/v0.1.21-dev...HEAD
[0.1.21-dev]: https://github.com/mayday5000/HyperProbe/releases/tag/v0.1.21-dev
[0.1.20-dev]: https://github.com/mayday5000/HyperProbe/releases/tag/v0.1.20-dev
[0.1.19-dev]: https://github.com/mayday5000/HyperProbe/releases/tag/v0.1.19-dev
[0.1.18-dev]: https://github.com/mayday5000/HyperProbe/releases/tag/v0.1.18-dev
[0.1.17-dev]: https://github.com/mayday5000/HyperProbe/releases/tag/v0.1.17-dev
[0.1.16-dev]: https://github.com/mayday5000/HyperProbe/releases/tag/v0.1.16-dev
[0.1.0-dev]: https://github.com/mayday5000/HyperProbe/releases/tag/v0.1.0-dev
