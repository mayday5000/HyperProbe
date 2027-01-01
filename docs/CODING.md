# Coding guide

How the code is layered, which C++ is allowed in firmware, and how every file is commented.
Read this before changing `Arch/X64`, `HyperProbeCxxLib` or `kstd`.

## 1. Layering: NASM → C → C++23

```
┌──────────────────────────────────────────────────────────────────────────────┐
│ C++23  HyperProbePkg/Library/HyperProbeCxxLib  +  Include/kstd                 │
│        VMM core (CRTP backends, Dispatcher, VmcsBuilder, observers),        │
│        break rules, stage machine, parsers, self test, C++ runtime          │
├──────────────────────────────────────────────────────────────────────────────┤
│ C      HyperProbePkg/Application/HyperProbe/*                                  │
│        UEFI glue: entry, config, files, boot policy, UI, Secure Boot audit, │
│        memory viewer, introspection, platform probes, debug console         │
├──────────────────────────────────────────────────────────────────────────────┤
│ NASM   HyperProbePkg/Application/HyperProbe/Arch/X64/*.nasm                    │
│        VMX/SVM instruction wrappers, VM-exit/entry trampolines, GDT/IDT/TSS,│
│        exception/NMI stubs, AP trampoline (16→32→64), CR/MSR/port intrinsics│
└──────────────────────────────────────────────────────────────────────────────┘
```

Rules:

- Calls go **downwards** only, plus the few asm → C++ callbacks declared in `HpAsm.h`
  (`HpVmxExitHandler`, `HpVmxResumeFailed`, `HpSvmExitHandler`, `HpHostExceptionHandler`).
- C reaches C++ only through `extern "C"` functions declared in C headers (`Vmm.h`, `Parsers.h`,
  `Platform.h`, `HyperProbe.h`). C++ reaches C through `Runtime/HpCxxBridge.hpp`.
- **Assembler: NASM** (EDK2's native assembler for `.nasm` sources; `-f elf64` in the standalone
  build, `-f win64` under MSVC). One syntax across both builds; no inline asm except one-instruction
  intrinsics in `HpCpu.h`.
- **ABI**: every asm export uses the **Microsoft x64** convention (RCX, RDX, R8, R9; shadow space;
  RBX/RBP/RDI/RSI/R12–R15/XMM6–15 callee-saved) because that is the UEFI ABI. GCC defaults to
  System V, so `HpAsm.h` declares them `HP_ASMCALL` = `__attribute__((ms_abi))`.
- Register save order in the exit trampolines **is** the `HP_GPRS` struct layout (`Vmm.h`); a
  `static_assert` in C++ pins the offsets.

## 2. Freestanding C++ subset

| Allowed | Not allowed |
|---|---|
| templates, concepts, `constexpr`/`consteval`, `enum class`, RAII, lambdas without captures escaping, placement new, `[[nodiscard]]`, `[[no_unique_address]]` | exceptions, RTTI (`dynamic_cast`, `typeid`), the hosted standard library (`<vector>`, `<string>`, iostreams …), thread-safe statics, **global objects with dynamic constructors or non-trivial destructors** |

Flags (both builds): `-std=c++23` (falls back to `-std=c++20`), `-ffreestanding -fno-exceptions
-fno-rtti -fno-threadsafe-statics -fno-use-cxa-atexit -nostdinc++ -mgeneral-regs-only -mno-red-zone
-Wall -Wextra -Werror`. `-mgeneral-regs-only` keeps the compiler away from SSE/AVX so the host never
clobbers guest vector state; deliberate use goes through `FpuStateGuard` (XSAVE/XRSTOR).

### kstd (`Include/kstd`)

| Header | Contents |
|---|---|
| `base.hpp` | fixed-width types, traits, concepts, `move`/`forward`, `bit_cast` (via `__builtin_bit_cast`), bit/align helpers, `KSTD_ASSERT`, `kstd::panic`, placement new |
| `span.hpp` | `span<T>`, bounds-checked unaligned `read_le` |
| `string_view.hpp` | `string_view` with trim/split/iequals, overflow-checked `parse_u64` |
| `optional.hpp`, `expected.hpp` | `optional<T>`, `expected<T,E>`, `Result<T>` = `expected<T,Status>`, `KSTD_TRY` |
| `memory.hpp` | `unique_ptr<T,D>` with `pool_delete` / `page_delete` / `dma_delete`, `make_pooled`, `make_pages` |
| `containers.hpp` | `array`, `static_vector<T,N>` (constinit-able), `ring_buffer<T,N>` |
| `strong.hpp` | `Gpa`, `Gva`, `Hpa`, `Hva` strong address types (no implicit mixing) |
| `sync.hpp` | `SpinLock`, `SpinLockGuard`, `scope_exit` |

Architecture RAII guards (`Vmm/ArchGuards.hpp`): `InterruptGuard` (CLI/restore IF),
`ScopedCr3`, `FpuStateGuard` (XSAVE area), `ScopedVmcs` (VMPTRLD/restore). `ScopedMapping` lands with
the host page tables in phase 2.

### Patterns in use

| Pattern | Where |
|---|---|
| Concept + CRTP (zero-cost static polymorphism) | `vmm::ArchBackend`, `vmm::BackendBase<D>`; `VmxBackend`, `SvmBackend` |
| consteval tables | `Dispatcher<B>::make_table()` (exit dispatch), VMCS field widths, control adjustment checks |
| Observer | `ExitObserver` list (break rules, UI telemetry) |
| Builder | `VmcsBuilder` (batched VMWRITEs with capability-MSR adjustment) |
| State machine | `core::StageMachine` (`HpStageSet`) — forward-only stage transitions |
| Strategy | UI backends (`HP_UI_BACKEND`, C table today), target loaders |
| Visitor | `pe::Image::for_each_section` |
| Command (planned, phase 3) | debug console commands when `DebugConsole.c` moves to C++ |

### No CRT: how C++ runs inside a UEFI image

- **No global constructors.** EDK2 and the standalone link have no `.init_array` runner. Globals
  are `constinit` with trivially destructible types (kstd containers have conditionally trivial
  destructors). `make check-ctors` (part of `make build`) fails if any object contains
  `.init_array`, `.ctors`, `.fini_array` or `.dtors`.
- **Runtime stubs** (`Runtime/CxxRuntime.cpp`): `operator new/delete` (all sized/aligned forms) on
  `HpAlloc`/`HpFree`; `__cxa_pure_virtual` and `kstd::panic` log and halt (`cli; hlt`);
  `__cxa_atexit` and `__dso_handle` exist only to satisfy the linker and do nothing.
- **EDK2 integration**: EDK2 compiles `.cpp` files with the C `CC_FLAGS`, and C++-only flags break
  C files under `-Werror`. All C++ therefore lives in its own library, `HyperProbeCxxLib.inf`, whose
  `[BuildOptions]` add the C++ flags (`GCC:*_*_X64_CC_FLAGS`, plus `CLANGPDB` and `MSFT` variants).
  The application links it through the `HyperProbeCxxLib` library class. Generated `AutoGen.h`
  is wrapped in `extern "C"`.
- **clang/lld** (CLANGPDB toolchain) uses the same flags; MSVC (`MSFT`) uses `/std:c++latest /GR-
  /EHs-c- /Zc:threadSafeInit-`.

## 3. Naming and module boundaries

| Layer | Files | Functions / types | Constants |
|---|---|---|---|
| NASM | `PascalCase.nasm` | `HpAsmVmxLaunchHere`, `HpAsmSvmRunLoop` | `UPPER_CASE` |
| C | `PascalCase.c/.h` | EDK2 style: `HpModuleVerb` (`HpConfigLoad`), types `HP_UPPER_CASE` | `HP_UPPER_CASE` |
| C++ | `PascalCase.cpp/.hpp` | namespaces `kstd`, `hp`, `vmm`, `vmx`, `svm`, `pe`, `core`; types `PascalCase`, functions `snake_case`, members `name_` | `kCamelCase` or `enum class` |
| Python | `snake_case.py` | PEP 8 | `UPPER_CASE` |
| Shell | `kebab-case.sh` | `hp_snake_case` helpers in `scripts/lib/common.sh` | `UPPER_CASE` env vars |

Each directory is one module with one public header. Parsers never include UEFI headers, so they
compile and run in host tests.

## 4. Commenting rules

1. **File header** in every source file (asm, C, C++, Python, shell, PowerShell, EDK2 metadata):
   purpose, module, `SPDX-License-Identifier: GPL-3.0-only`, `Author: Damian Andres Ulanowicz`.
   ```c
   /** @file
     VmxBackend.cpp - Intel VT-x backend (VMXON/VMCS/EPT) behind vmm::ArchBackend.

     SPDX-License-Identifier: GPL-3.0-only
     Author: Damian Andres Ulanowicz
   **/
   ```
2. **Doxygen on every public function, class and struct**: brief, `@param` for each parameter,
   `@return`, preconditions, and the **execution context**, e.g. *"Context: VMX root, interrupts
   off, no firmware calls"* or *"Context: UEFI app, boot services available"*.
3. **Inline comments** on non-obvious low-level code: VMCS field encodings and control bits, exit
   reasons, register save/restore order, EPT/NPT entry bits, MSR meanings — with the reference:
   `// SDM Vol. 3C 24.6.2 (primary processor-based controls)`, `; APM Vol. 2 15.5.1 (VMRUN)`,
   `/* UEFI 2.10 §8.2 GetVariable */`.
4. **Stubs** say what is missing and when: `// TODO(phase 2): build EPT identity map`.
5. **Python**: module docstring + docstrings on public functions/classes. **Shell**: a usage block
   at the top, printed by `-h/--help`. **PowerShell**: comment-based help (`.SYNOPSIS`,
   `.DESCRIPTION`, `.PARAMETER`, `.EXAMPLE`).
6. Comments explain *why* and *what the hardware does*, not what the next line literally says.

### Doxygen (optional)

`Doxyfile` at the repository root generates HTML API docs into `docs/api/` (ignored by git):

```bash
doxygen Doxyfile && xdg-open docs/api/html/index.html
```

## 5. Tooling

| Command | What it enforces |
|---|---|
| `make format` / `make format-check` | `.clang-format` (C/C++), `ruff format` (Python) |
| `make tidy` | `.clang-tidy` (bugprone, clang-analyzer, performance, portability, selected misc/modernize); warnings are errors |
| `make lint` | format check, `ruff check`, `shellcheck` (config in `.shellcheckrc`), config validation |
| `make test` | doctest host tests with ASan + UBSan, pytest |
| `make build` | `-Werror` build + `check-ctors` |
