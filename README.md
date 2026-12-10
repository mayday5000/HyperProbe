<p align="center">
  <img src="assets/logo.png" alt="HyperProbe" width="380">
</p>

# HyperProbe

<p align="center">
  <img src="assets/boot-tab-qemu.png" alt="HyperProbe boot tab under QEMU" width="720">
</p>

HyperProbe is a UEFI application that performs deep inspection of the boot process, Secure Boot state, and CPU virtualization features, then optionally launches a thin hypervisor (VT-x or AMD-V) before transferring control to a selected boot target. It is designed for firmware engineers, security researchers, and anyone who needs to understand or intervene in the transition from firmware to operating system.

The tool starts in the pre-boot environment and does not require an installed operating system. Platform analysis (CPU probe, Secure Boot audit, target selection) runs while Boot Services are available. If virtualization is enabled, the thin hypervisor is installed before ExitBootServices and stays resident: the selected bootloader and operating system run as the guest, and HyperProbe continues to observe VM exits after the firmware has exited.

## Purpose and Core Functionality

HyperProbe answers three practical questions that arise when debugging a modern UEFI boot chain:

1. What is the current Secure Boot policy (PK, KEK, db, dbx, shim MOK, SBAT) and is a TPM 2.0 present?
2. Does this CPU support VT-x or AMD-V, and are the features enabled in the firmware?
3. Can I place a lightweight hypervisor underneath the bootloader so that I can later inspect guest memory, intercept events, or simply observe the transition?

The application follows the stage machine in `StageMachine.hpp`:

- FirmwareShell: banner, CPU probe, configuration load, Secure Boot audit, target selection.
- VmmInit / VirtOn: optional construction of the VMXON/VMCS or VMCB, EPT/NPT page tables, and the first VMLAUNCH/VMRUN.
- GuestFirmware / GuestBootloader / GuestEarlyKernel / GuestKernel: the selected target runs under the hypervisor. Stages may be skipped (an EFI-stub kernel can go VirtOn to GuestEarlyKernel).
- BreakIn: entered from any stage at or after VmmInit; leaving it returns to the stage it interrupted.

A text-mode user interface (TUI) and a richer graphical UI are both available. The TUI is always present; the graphical UI is used when a suitable GOP mode can be negotiated.

## Architecture and Component Layout

```
+---------------------------------------------------------------+
|                        Guest OS / Bootloader                  |
|                  (running under VT-x or AMD-V)                |
+-----------------------------+---------------------------------+
                              | VM exits
+-----------------------------v---------------------------------+
|                     HyperProbe VMM Core                       |
|  Exit dispatcher  |  CPUID/MSR/IO emulation  |  Event rings   |
|  Multi-CPU Barrier / Latch for virt on/off                   |
+-----------------------------+---------------------------------+
                              | UEFI protocols
+-----------------------------v---------------------------------+
|              HyperProbe UEFI Application                     |
|  Core (entry, args, stage machine)  |  Secure Boot audit     |
|  Boot policy & target resolution    |  UI / TUI              |
|  Platform (AMD SMU/SMN)             |  Debug console         |
+-----------------------------+---------------------------------+
                              |
+-----------------------------v---------------------------------+
|                   HyperProbeCxxLib (C++23)                    |
|  Bounds-checked PE parser  |  Stage machine  |  kstd          |
|  RAII resource guards      |  SPSC rings     |  Spin locks    |
+-----------------------------+---------------------------------+
                              |
+-----------------------------v---------------------------------+
|              UEFI Firmware (Boot Services / Runtime)          |
|  Loaded Image  |  Simple File System  |  GOP  |  TCG2  | ...  |
+---------------------------------------------------------------+
```

The layering is strict:

- Assembly (Arch/X64/*.nasm) owns the VM-exit trampolines, CPUID, MSR, and control-register helpers.
- C (Application/) owns the UEFI protocol glue, the console, and the high-level policy.
- C++ (HyperProbeCxxLib/) owns the pure logic that can be unit-tested on the host: PE parsing, stage transitions, lock-free rings, and the virtualization backend interfaces.

Every resource that can leak is owned by a small RAII class. UEFI pool allocations, protocol handles, TPL levels, VMXON regions, and temporary CR0.WP clears all have named owners that release on every exit path, including early returns and errors. Host tests use mocks that count acquire and release operations to prove the invariants.

## How the Hypervisor Works

When virtualization is enabled the following sequence occurs on every application processor:

1. The BSP allocates a VMXON region (or VMCB for AMD) and the per-CPU VMCS/VMCB.
2. A Latch is counted down by every CPU after it has finished its private setup.
3. The BSP performs the global VMXON / EFER.SVME sequence.
4. A Barrier synchronizes all CPUs before the first VMLAUNCH/VMRUN.
5. Each CPU enters the guest. Subsequent VM exits are delivered to the exit dispatcher.

The exit dispatcher is deliberately allocation-free. Events that must be observed by the UI or the logger are pushed into a per-vCPU lock-free SPSC ring. The ring uses cache-line-aligned head and tail indices, acquire/release ordering, and a PAUSE-based spin when full. Exit handlers never block and never allocate.

CPUID is emulated to hide VMX/SVM when nesting is not offered and to present a vendor leaf when the hypervisor should be visible. MSR and I/O exits for the VMware backdoor and for PS/2 keyboard interception are handled specially; all other exits are passed through or cause a deliberate break into the debugger.

A StopToken (a single atomic flag) is used to request cooperative shutdown of the application processors when virtualization is being torn down.

## How the User Interface Works

Two interfaces share the same underlying model:

- The TUI is a classic text-mode picker that works on every UEFI system. It lists boot targets, shows the Secure Boot summary, and accepts simple commands.
- The graphical UI (when GOP is available) presents a tabbed interface with a boot selector, a Secure Boot detail view, a breakpoint editor, and a live event log.

Both interfaces communicate with the rest of the system through a narrow set of pure interfaces (IUiBackend, IInput, ILogger). The same interfaces are mocked in host tests so the UI logic can be exercised without a real firmware environment.

Keystrokes that arrive while the hypervisor is running (via PS/2 or serial interception) are placed into another SPSC ring and delivered to the break-in UI. The ring guarantees that the exit handler never blocks on the UI.

## Toolchain Prerequisites

The standalone build (the one used by CI and by the top-level Makefile) requires only:

- GCC or Clang with C++20 (C++23 preferred)
- NASM
- GNU ld with i386pep support (binutils)
- Python 3 (for a few host-side tools)
- Make

No EDK2 installation is required for the standalone path. An EDK2 build is also supported via HyperProbePkg.dsc for environments that already have a full EDK2 tree.

## Environment and Dependency Installation

### Linux (Debian/Ubuntu)

```bash
./deploy_linux.sh
```

The script is idempotent. It checks for each package and installs only what is missing. After it finishes:

```bash
make          # produce _out/HyperProbe.efi
make test     # run host unit tests under ASan/UBSan
```

### Windows

```powershell
.\deploy_windows.ps1
```

The script detects WSL and the presence of NASM / a C++ compiler. The recommended path is to use WSL2 and run the Linux deploy script inside the distribution. Native Visual Studio builds are possible but the standalone Makefile targets the GNU toolchain.

## Directory Tree

```
HyperProbe/
├── HyperProbePkg/
│   ├── Application/HyperProbe/
│   │   ├── Arch/X64/          # NASM trampolines and CPU helpers
│   │   ├── Boot/              # Target resolution and boot policy
│   │   ├── Core/              # Entry point, configuration, logging
│   │   ├── Debug/             # Break-in controller and console
│   │   ├── Introspect/        # Linux and Windows guest inspection
│   │   ├── Mem/               # Memory viewer
│   │   ├── Platform/Amd/      # SMU/SMN access
│   │   ├── SecureBoot/        # Signature database audit
│   │   ├── Ui/                # TUI and graphical UI
│   │   └── Vmm/               # VMware backdoor and thin wrappers
│   ├── Include/
│   │   ├── HyperProbe/        # Public C headers
│   │   └── kstd/              # Minimal C++ standard-library subset
│   └── Library/HyperProbeCxxLib/
│       ├── Core/              # Stage machine
│       ├── Parsers/           # Bounds-checked PE/COFF reader
│       ├── Runtime/           # C++ runtime support for freestanding
│       └── Vmm/               # Virtualization backends and exit dispatch
├── tests/host/                # Doctest unit tests (ASan/UBSan)
├── tools/                     # Host-side helpers (SMRAM dump, font conversion)
├── docs/                      # Design notes
├── deploy_linux.sh
├── deploy_windows.ps1
├── Makefile
├── README.md
└── LICENSE
```

## Features

- Full Secure Boot variable audit (PK, KEK, db, dbx, dbt, MokListRT, SbatLevelRT) with bounds-checked EFI_SIGNATURE_LIST parsing.
- CPU feature probe (VMX, SVM, EPT, NPT, unrestricted guest, etc.).
- Optional thin hypervisor that can hide itself or present a vendor leaf.
- Multi-CPU synchronization using Latch and Barrier so every processor reaches each stage of virtualization enable/disable together.
- Lock-free SPSC rings for VM-exit events, break-in keystrokes, and serial mirroring. Exit handlers never allocate or block.
- RAII ownership for every UEFI and virtualization resource.
- Pure interfaces with final mock implementations so the boot menu, break-in controller, Secure Boot audit, and introspectors can be unit-tested on the host.
- Host unit tests that run under AddressSanitizer and UndefinedBehaviorSanitizer.
- Both a classic TUI and a graphical UI.
- Support for the VMware backdoor and for PS/2 keyboard interception while virtualized.
- Linux and Windows guest introspection helpers (SBAT, .linux section, PDB path extraction).

## Building and Running

```bash
make
# produces _out/HyperProbe.efi
```

Copy the EFI binary to a USB stick or to the ESP and launch it from the UEFI shell:

```
fs0:\HyperProbe.efi --sb                         # Secure Boot audit only
fs0:\HyperProbe.efi --cpu                        # CPU feature dump only
fs0:\HyperProbe.efi --tui                        # force the text UI
fs0:\HyperProbe.efi -c \EFI\HyperProbe\hyperprobe.toml --boot x86-iso
```

Host tests:

```bash
make test
```

All tests pass under ASan/UBSan. The parser tests include truncated and randomly corrupted PE images; the kstd tests cover the lock-free rings, the stage machine, and the synchronization primitives.

## Scripts

| Script              | Purpose                                      | When to use                          |
|---------------------|----------------------------------------------|--------------------------------------|
| deploy_linux.sh     | Install build dependencies on Debian/Ubuntu  | First-time setup or CI image         |
| deploy_windows.ps1  | Detect/install NASM, compiler, Python        | Windows host preparation             |
| Makefile            | Standalone build and host test runner       | Everyday development                 |

Example output of deploy_linux.sh:

```
[deploy] HyperProbe environment preparation (Linux)
[deploy] package build-essential already installed
[deploy] package gcc already installed
...
[deploy] Environment ready. Build with: make
```

## Internals: Bounds-Checked Parsing

Untrusted data (UEFI variables, PE images, guest memory) is never accessed with raw pointer arithmetic or C-style casts. A small byte-reader abstraction returns an expected error on any out-of-bounds or overflow condition. Size calculations are checked for both overflow and underflow before they are used. The Secure Boot signature-list walker and the PE/COFF parser are written in this style and are covered by fuzz-style tests that feed random and truncated buffers.

## Internals: Concurrency in a Firmware Environment

The firmware has no threads and no futex. The concurrency primitives that appear in the design are therefore small, readable equivalents:

- A StopToken (single atomic flag) for the application processors started through the UEFI multiprocessor protocol.
- A Latch and a Barrier so every CPU synchronizes at each stage of turning virtualization on and off.
- A wait/notify built on the PAUSE instruction.
- Cache-line-aligned per-CPU counters accessed through atomic operations.

Host-side tools and tests may use the full C++20 concurrency library (jthread, stop_token, latch, barrier, atomic::wait). Coroutines are deliberately excluded from the VM-exit path because nothing on that path may allocate.

## License and Scope

This project is intended for research, education, and legitimate security work on systems you own or are authorized to examine. It is not a production hypervisor and does not attempt to provide a complete virtualization stack.

**License**

This project is licensed under the [<u>MIT License</u>](https://github.com/mayday5000/HyperProbe/blob/main/LICENSE). Copyright (c) 2026 Damian Andres Ulanowicz.
The Terminus font glyphs rasterised into `FontTerminus8x16.c` are licensed under the SIL Open Font License, Version 1.1 (see `docs/licenses/OFL-1.1-Terminus.txt`). OFL section 2 permits bundling and embedding the font data with software under a different licence, provided the copyright notice and the OFL text travel with the data and the reserved font name is not used for a derivative. The rest of the project is MIT; the glyph bitmaps remain under OFL-1.1 and are not re-licensed.


## Detailed Stage Machine

The stage machine is a pure C++ class that records the current phase of the boot process. It is used both by the firmware application and by the host unit tests. Transitions are explicit:

- HpStageFirmwareShell
- HpStageVmmInit
- HpStageVirtOn
- HpStageGuestFirmware
- HpStageGuestBootloader
- HpStageGuestEarlyKernel
- HpStageGuestKernel
- HpStageBreakIn

Each transition is logged and can trigger a configured break rule. The rules themselves are parsed from the configuration file and stored in a small array indexed by ring selector. Because the stage machine has no firmware dependencies it can be driven entirely from host tests, including the failure paths that would be difficult to reproduce on real hardware.

## Memory Management and RAII

Every allocation that originates from UEFI Boot Services (AllocatePool, AllocatePages) is wrapped in a small move-only class. The destructor calls FreePool or FreePages. The same pattern is applied to:

- Protocol handles obtained via HandleProtocol or LocateProtocol
- Events and timers
- The VMXON, VMCS, and VMCB regions
- EPT and NPT page-table hierarchies
- Temporary changes to CR0.WP
- The GOP mode and the text cursor (restored when the UI exits)

Host tests instantiate mock versions of these owners. The mocks increment a counter on acquire and decrement it on release. After every test the counters must be zero, proving that no path (including exceptions and early returns) leaks a resource.

## Lock-Free Rings

The SPSC ring used for VM-exit events, keystrokes, and serial output is a classic power-of-two design:

- Capacity is a compile-time constant and must be a power of two.
- Head and tail are cache-line aligned and each side keeps a cached copy of the other index.
- The producer publishes with a release store on the tail; the consumer observes it with an acquire load.
- The consumer publishes with a release store on the head; the producer observes it with an acquire load.
- Spin loops call cpu_relax() which expands to the PAUSE instruction.

A two-thread stress test pushes and pops millions of items under ThreadSanitizer. Checksums of the transferred data are compared at the end. A separate benchmark (not run in CI) reports operations per second.

## Configuration File Format

Policy is controlled by a TOML subset in `hyperprobe.toml`. Search order on the ESP is the directory of HyperProbe.efi, `\EFI\HyperProbe\hyperprobe.toml`, then `\hyperprobe.toml`. A path can also be passed with `-c`. Example:

```toml
[boot]
default = "x86-iso"     # name of a [target.*] section
timeout = 5
tui     = false

[vmm]
backend         = "auto"   # auto | svm | vmx | off
hide_hypervisor = false
vmware_backdoor = false

[debug]
hotkey                      = "ctrl+alt+f12"
break_on_exit_boot_services = false
break_on_kernel_entry       = false
```

Keys the firmware does not recognise (machine, qemu_args, and similar host-tooling keys) are ignored. Unknown keys produce a warning. The same parser is used by the host tests.

## Platform-Specific Support

On AMD platforms the application can read SMU and SMN registers through the documented mailbox interface. This is used to surface additional CPU and power-management state that is not visible through CPUID. Reads are allowed when the platform is bare metal, the codename is known, and `[platform].smu` is not `off` (the default is `auto`). Write-type messages stay behind `smu_writes = true`, which is off by default. Mailbox polls are bounded and give up instead of spinning.

## Debugging and Break-In

When a break rule fires, the hypervisor stops the affected vCPU and presents a small debugger console. The console can:

- Display general-purpose registers and the current instruction pointer
- Dump a range of guest memory (translated through the EPT/NPT)
- Continue execution
- Single-step (when the hardware supports monitor trap flag or equivalent)

Keystrokes reach the debugger through the same SPSC ring used for the break-in UI, so the exit handler remains non-blocking.

## Testing Strategy

Three layers of tests exist:

1. Host unit tests (doctest + ASan/UBSan) for every pure-logic component.
2. Fuzz-style tests that feed random and truncated buffers to the PE parser and to the EFI_SIGNATURE_LIST walker.
3. Manual QEMU/OVMF integration tests that boot the EFI binary and exercise the TUI and the Secure Boot audit.

The host tests are run on every commit in CI. They must pass with zero sanitizer findings.

## Security Considerations

HyperProbe runs with the highest privilege available in the pre-boot environment. It is therefore essential that:

- All untrusted input (variables, PE images, guest memory, configuration files) is parsed with bounds checks and overflow protection.
- The hypervisor does not offer nested virtualization by default.
- The VMware backdoor and keyboard interception features are opt-in.
- No secrets are logged.

The project does not attempt to bypass Secure Boot. When Secure Boot is enforcing, the application itself must be signed with a key that is trusted by the platform.

## Future Directions

The architecture already separates the virtualization backend behind a pure interface. Adding a new backend (for example a minimal ARM VHE implementation or a different x86 hypervisor) requires only a new final class that implements the same interface. The rest of the system remains unchanged.

The lock-free rings and the multi-CPU synchronization primitives are likewise independent of the underlying instruction set, so they can be reused on any architecture that provides atomic operations and a pause hint.

## Contributing

See CONTRIBUTING.md for coding standards, the required Doxygen style, the RAII rules, and the expectation that every new parser or resource owner is accompanied by host tests that exercise both the success path and the error paths.

## Acknowledgments

The design draws on the UEFI specification, the Intel Software Developer's Manual, the AMD Architecture Programmer's Manual, and the Linux boot protocol documentation. The C++ subset used in freestanding code follows the guidelines published for modern freestanding C++.


## API documentation

A Doxyfile at the repository root produces browsable HTML for every header and source file.

```bash
# one-time
sudo apt-get install doxygen          # or the Windows equivalent

# generate
doxygen Doxyfile

# open
# docs/api/html/index.html
```

See `docs/GENERATING_API_DOCS.md` for details. The generated HTML is not committed; regenerate it after pulling changes.
