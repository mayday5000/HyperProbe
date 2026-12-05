# User interface

The UI is a zensmu-style text UI (ideas from zensmu, MIT; no code copied) drawn by one
immediate-mode renderer (`Ui/UiRender.c`) into a cell grid. Each frame is diffed against the
previous one and only changed cells are flushed to the active backends, so the same screen works
on a 1080p framebuffer and on a 115200-baud serial line.

![Boot tab under QEMU/OVMF](ui-reference/boot.png)

## Two UI contexts

| Context | When | Firmware services | Backends | Input |
|---|---|---|---|---|
| **Firmware context** (`HpUiCtxFirmware`) | HyperProbe.efi is a UEFI application (before the guest runs, or the guest returned) | yes | `gop` (Firmware GOP + glyph blitter), `conout` (EFI Shell console, 16 colours), `serial` | ConIn / SimpleTextInputEx, serial |
| **Runtime context** (`HpUiCtxRuntime`) | break-in after launch: HyperProbe is a resident host in VMX root / SVM host mode, **no longer a UEFI app** | **no** | `fb_raw` (framebuffer captured pre-launch by `HpUiCaptureFramebuffer`, guest pixels saved/restored), `serial` | PS/2 port 0x60 snoop, serial |

Backend abstraction (`HP_UI_BACKEND`, `Ui.h`) is a strategy table: `Open`, `Close`, `Flush` cells,
`PollKey`, capabilities (true colour, Unicode box drawing). `[ui] renderer = auto|gop|text` picks
the firmware backend; `serial_mirror = true` adds the ANSI mirror (24-bit, 256 or 16 colours,
UTF-8 box drawing) in both contexts. When the guest changes video mode (i915, amdgpu, simpledrm) the
raw framebuffer backend re-captures the mode or falls back to serial only.

## Layout

```
╭ Ring: UEFI app (Ring 0) │ UI: Firmware GOP │ BS yes │ SB on │ VT-x+EPT │ vCPU 1/4 │ exits 0/s │ OS — ╮
│ 1 Overview  2 Boot  3 CPU  4 Kernel  5 Memory  6 SMM  7 Breakpoints  8 Settings  9 Log   [R-2] [R-3] │
│ ▸ FW shell ─ VMM init ─ virt on ─ guest FW ─ bootloader ─ early kernel ─ kernel ─ BREAK  CPL0 long  │
├──────────────────────────────────────────────────────────────────────────────────────────────────────┤
│ ── Boot targets                                                     Enter boot · e cmdline · d dry-run│
│ ▸ x86-iso        iso     \images\ubuntu-24.04.1-desktop-amd64.iso    Linux EFI stub  signed  sbat    │
│   windows11      efi     \EFI\Microsoft\Boot\bootmgfw.efi            PE/EFI x64      signed          │
│   ...                                                                                                │
╰ 1-9/Tab Tabs  ↑↓ Sel  Enter Boot  d Dry-run  e Cmdline  c Console  F10 Shell  ? Help ─────────────────╯
```

Header (`Ui/UiHeader.c`):

- **Row 1 — pills**: ring context (`UEFI app (Ring 0)` → `VMX root (Ring −1)` / `SVM host (Ring −1)`
  after launch), UI backend, Boot Services yes/no, Secure Boot on/off/setup, virtualisation
  (VT-x+EPT / SVM+NPT / none), vCPU current/total, VM exits per second, detected guest OS.
- **Row 2 — tabs** and the Ring −2 (SMM) / Ring −3 (CSME/PSP) badges.
- **Row 3 — stage strip**: `FirmwareShell → VmmInit → VirtOn → GuestFirmware → GuestBootloader →
  GuestEarlyKernel → GuestKernel → BreakIn` (driven by the C++ stage machine), plus guest CPL and
  mode at break-in.

Tabs: 1 Overview · 2 Boot (target picker with PE/EFI-stub/signature/SBAT sniffing) · 3 CPU ·
4 Kernel (cred, LSM, lockdown, KASLR, IDT/GDT, LSTAR, CR0/CR4, modules, kprobes) · 5 Memory (page
walk, VA map, hexdump, UEFI memory map) · 6 SMM / Platform (SMRR, SMI count, per-CPU SMM flag and
SMRAM dump under QEMU, CSME/PSP status, AMD SMU telemetry) · 7 Breakpoints (`[break]` rules) ·
8 Settings (Live | Staged, dry-run, undo, rollback) · 9 Log (memory ring).

| | |
|---|---|
| ![SMM / Platform tab](ui-reference/smm.png) | ![Break-in](ui-reference/break.png) |

## Palette

`Ui/Theme.c`, one table for every backend (24-bit RGB, xterm-256 index, EFI 16-colour index):

| Role | RGB | Used for |
|---|---|---|
| cyan | `#38BDF8` | highlights, selected label, keycaps |
| teal | `#2DD4BF` | section headers, active tab badge |
| green | `#4ADE80` | OK / live values |
| yellow | `#FACC15` | warnings, PAUSED |
| orange | `#FB923C` | hot values, exit storms |
| red | `#F87171` | errors, Secure Boot violations |
| purple | `#C084FC` | staged values, inspector panels |
| fg / muted / dim | `#E2E8F0` / `#94A3B8` / `#64748B` | text, labels, separators |
| border / bar_bg / row_hl | `#475569` / `#0F172A` / `#1E293B` | frames, bars, selection |

Font: Terminus 8×16 (SIL OFL 1.1) rasterised by `tools/ui/ttf2font.py` into
`Ui/FontTerminus8x16.c`; HyperProbe draws the ▸ ► ◂ ◄ markers itself.

## Keys

As drawn in the keycap footer (`Ui/UiScreens.c`, `Ui/UiHeader.c`):

| Key | Action |
|---|---|
| `1`–`9`, Tab | switch tab |
| ↑ ↓ | move selection; ← → change option / step value |
| `[` `]` | previous / next section (Settings) |
| Enter | boot the selected target (Boot tab, after validation) |
| `d` | dry-run: validate the selected target |
| `e` | edit the kernel command line |
| `s` | make the selected target the default |
| `+` / `-` | boot timeout up / down |
| `a` / Enter | dry-run + apply staged settings (confirm modal: `y`/Enter, `n`/Esc) |
| `u` | undo the last staged change |
| `R` | roll back to the configuration loaded at startup |
| `c` | open the `hp>` debug console |
| `g` | go: resume the guest (runtime context only) |
| F10 | exit to the UEFI shell (firmware context) |
| `?` | help |
| Ctrl+Alt+F12 (`[debug] hotkey`), serial `^]^]` | global break-in |

## Roadmap for the UI

Port the renderer and widgets to C++ (`kstd::span` cell buffers, strategy backends via concepts)
in phase 3; optional host client over serial/QMP; optional e1000 HTTP UI (idea from llm.asm), off
by default. See [ROADMAP.md](ROADMAP.md).
