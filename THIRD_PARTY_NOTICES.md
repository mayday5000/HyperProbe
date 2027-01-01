# Third-party notices

The project itself is licensed under the GNU General Public License v3.0 ([`LICENSE`](LICENSE), © 2026 Damian Andres Ulanowicz).
This file lists **everything third-party** the project bundles, builds against, runs, or took
ideas from, with its licence and how it is used. "Ideas only" means the source was read to
understand a technique; no code, comments, tables or text were copied, and the HyperProbe code was
written independently from public specifications (Intel SDM, AMD APM, UEFI/PI, ACPI, Microsoft PE/COFF).

## 1. Bundled in this repository

| Component | Version | Licence | Where | Use |
|---|---|---|---|---|
| Terminus Font (Dimitar Toshkov Zhekov, Tilman Blumenbach) | TTF 4.46.0 | SIL OFL 1.1 | `HyperProbePkg/Application/HyperProbe/Ui/FontTerminus8x16.c` (rasterised 8x16 glyph table), licence text in `docs/licenses/OFL-1.1-Terminus.txt` | UI font. Bundled with software as permitted by OFL §2; the font name is not used for the derived bitmap. |
| doctest (Viktor Kirilov) | 2.4.11 | MIT | `tests/host/third_party/doctest.h` | Host unit-test framework (not part of the EFI image). |

## 2. Build and run dependencies (not bundled)

| Component | Licence | Use |
|---|---|---|
| TianoCore EDK2 (MdePkg, MdeModulePkg, BaseTools, OVMF) | BSD-2-Clause-Patent | Reference build (`HyperProbePkg.dsc`), UEFI headers/libraries, OVMF firmware for QEMU. |
| GCC / binutils (GNU ld, objdump) | GPL-3.0 with runtime exceptions | Compiler/linker; the runtime exception means the output is not GPL. |
| NASM | BSD-2-Clause | Assembler for `Arch/X64/*.nasm`. |
| QEMU | GPL-2.0 | Emulator for development and CI (run as a separate program). |
| swtpm / libtpms | BSD-3-Clause | Software TPM for the Secure Boot lab (separate program). |
| sbsigntools, efitools | GPL-3.0 / GPL-2.0 | Optional signing/ESL tools (separate programs). |
| OpenSSL | Apache-2.0 | Lab key generation and PKCS#7 signing (separate program). |
| Python 3, pytest, ruff | PSF-2.0, MIT, MIT | Host tooling, tests, lint. |
| clang-format / clang-tidy (LLVM) | Apache-2.0 WITH LLVM-exception | Formatting and static analysis. |
| ShellCheck | GPL-3.0 | Shell script lint (separate program). |
| Optional Python packages: cryptography, pycdlib, pefile, virt-firmware | Apache-2.0/BSD, LGPL-2.0, MIT, GPL-2.0 | Optional accelerators, imported only when installed; never bundled. |
| VMware Workstation/Player | proprietary | Optional nested VT-x test host. |

## 3. References — ideas only, no code copied

| Source | Licence | What was taken (ideas) |
|---|---|---|
| hvclass (local course material, `C:\class\hvclass`) | not redistributable — reference only | Lab structure, VMX bring-up order. Read-only. |
| "Hypervisor Development for the Intel and UEFI Platform" course (Tanda & Dang, 2021) and its setup notes | proprietary course material — reference only | Bring-up order, UEFI-launched VMM layout, WSL/VMware lab setup, debugging tips. Read-only; no text or code reproduced. |
| robang74/llm.asm (© alesha-pro) | MIT | GOP HUD after ExitBootServices, hypercall ABI review, weaknesses to avoid (DESIGN §17). |
| zensmu | MIT — ideas only | UI look: header, tabs, keycap footer; palette colour values sampled (docs/UI.md). |
| brauliobo/ryzen_smu | GPL-2.0 — ideas only | AMD SMN index/data access, SMU mailbox protocol, PM-table commands and sizes as hardware facts (DESIGN §19). Re-implemented from these facts; no code copied. |
| mayday5000/UefiSecureVault-Suite | MIT (the author's own project) | isa-debug-exit + pytest smoke pattern, OVMF+swtpm+SMM scripts, embedded phases (docs/EMBEDDED.md). |
| noahware/hyper-reV | GPL-3.0 — ideas only | Dual-SLAT stealth breakpoints, page hiding, NMI sync. |
| Idov31/NovaHypervisor, Idov31/Silverseal | GPL-3.0 — ideas only | EPT watchpoints, VMX-root COM2 logger, Linux early-boot hook points. |
| Gbps/gbhv | CC-BY-4.0 — ideas only | Module split vmm/vmcs/exit/ept. |
| wbenny/ia32-doc | MIT | Planned (phase 2): generated SDM bitfield headers. Not yet bundled; would be listed in §1 when added. |
| ionescu007/SimpleVisor | no licence — read only | Virtualise-in-place; VMware has no 1 GiB EPT pages. |
| ionescu007/VisualUefi | MIT | Windows/MSVC build idea (docs/SETUP.md). |
| ionescu007/hdk | MSR-LA (non-commercial) — not used | Hyper-V TLFS is used from Microsoft's public PDF instead. |
| usbarmory/go-boot | BSD-3-Clause — ideas only | Pre-boot shell command vocabulary. |
| FFRI/ShadeBIOS (VarPrintPkg) | Apache-2.0 — ideas only | UEFI-variable post-mortem log sink. |
| xoreaxeaxeax/mmiotic, xoreaxeaxeax/smiiiiiiiiiiiiiiii | MIT — ideas only | Latency-coloured memory map; SMI rendezvous/time-in-SMM detection. |
| shubham0d/Platbox | no licence — read only | SMM/platform audit register list (re-derived from specs/CHIPSEC docs). |
| IOActive/uefi_research | no licence — local use only | SMRAM images as a private parser test corpus (never redistributed). |
| machdyne/machboot | per upstream — ideas only | Boot countdown UX. |
| pbatard/uefi-ntfs | GPL-3.0 | Possible future use only as a separate, unmodified .efi driver loaded at run time; never linked. |
| tenox7/lemu | GPL-2.0 — design only | Automation/control socket idea. |
| memhv, SimpleSvm | MIT — ideas only | SVM in place, NPT notes. |
| Teach2Breach/WinVisor | MIT — ideas only | LSTAR trampoline fallback for ring-3 stops. |
| ferrule-os (0BSD), Hypervisor-101-in-Rust (MIT) | — | Evidence for the (rejected) Rust option. |
| robang74/uchaosys | CC BY-NC-ND — not used | No derivatives allowed; not used. |
| Public bootkit samples/mirrors (e.g. BlackLotus) | — | Threat-model reading only; never built or run. |
| QEMU source (q35, SMM, gdbstub, pmemsave paths) | GPL-2.0 — read to verify behaviour | Facts in docs/SMM.md (no code copied). |
| Intel SDM, AMD APM, UEFI 2.10, PI 1.8, ACPI 6.5, Microsoft PE/COFF, Linux BTF docs | specifications | Primary references cited in code comments. |

If you believe something is missing or mis-attributed, please open an issue (see `CONTRIBUTING.md`).
