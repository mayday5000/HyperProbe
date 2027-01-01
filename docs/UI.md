<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- Author: Damian Andres Ulanowicz -->
# User interface

The UI is a zensmu-style text UI (ideas from zensmu, MIT; no code copied) drawn by one
immediate-mode renderer (`Ui/UiRender.c`) into a double-buffered cell grid with a 4-level modal
region save/restore stack. Each frame diffs back/front buffers and batches contiguous dirty runs
(`DrawRun`) inside DEC 2026 synchronized output (`\x1b[?2026h`..`\x1b[?2026l`), so the same screen
works smoothly on a 1080p framebuffer and on a 115200-baud serial line.

![Boot tab under QEMU/OVMF](ui-reference/boot.png)

## Two UI contexts

| Context | When | Firmware services | Backends | Input |
|---|---|---|---|---|
| **Pre-boot context** (`HpUiCtxPreBoot`) | `HyperProbe.efi` is a UEFI application (before guest launch, or if guest returned) | yes | `gop` (Firmware GOP + glyph blitter), `conout` (EFI Shell console, 16 colours), `serial` | ConIn / SimpleTextInputEx, serial |
| **Runtime context** (`HpUiCtxRuntime`) | Break-in after launch: HyperProbe is a resident host in VMX root / SVM host mode, **no longer a UEFI app** | **no** | `fb_raw` (framebuffer captured pre-launch by `HpUiCaptureFramebuffer`, guest pixels saved/restored), `serial` | PS/2 port 0x60 snoop, serial |

Backend abstraction (`HP_UI_BACKEND`, `Ui.h`) provides `Init`, `Leave`, `BeginFrame`, `Draw`,
`DrawRun`, `Flush`, and `PollKey`. `[ui] renderer = auto|gop|text` selects the firmware backend;
`serial_mirror = true` adds the ANSI mirror (24-bit, 256, or 16 colours with UTF-8 box drawing)
in both contexts.

## Layout

```
╭ [HyperProbe] <CPU Brand>                                     [GOP][BS:yes][SB:on][SVM+NPT][vCPU 1/4][0 exits/s][OS] ╮
│ 1:Over 2:Boot 3:CPU 4:Kern 5:Mem 6:SMM 7:Brk 8:Cfg 9:Log 0:SB                                  [R-2 SMIs] [R-3 PSP] │
│ Ring -3|-2|-1|0|1|2|3 │ [VTL 0] [Sess 1] │ [Firmware/Shell]  guest CPL0 long+paging                                 │
│ Main > Boot                                                            F5:Play F6:Stop F4:Disasm f:FS B:BIOS i:Info │
├─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────┤
│ ── Boot targets                                                                Enter boot · e cmdline · d dry-run   │
│ ▸ x86-iso        iso     \images\ubuntu-24.04.1-desktop-amd64.iso              Linux EFI stub  signed  sbat         │
│   windows11      efi     \EFI\Microsoft\Boot\bootmgfw.efi                      PE/EFI x64      signed               │
│   ...                                                                                                               │
╰ 1-0/Tab:Tabs ↑↓:Sel Enter:Boot d:Dry-run e:Cmdline b:Brk0 u:Undo U:Rollback F1:Help F10:Shell R:Reboot M:SMRAM c:Con╯
```

5-row Header (`Ui/UiHeader.c`):

- **Row 0 — identity & telemetry pills**: `[HyperProbe]`, CPU brand string, UI backend, `BS:yes/no`,
  `SB:on/off/setup`, virtualisation (`VT-x+EPT` / `SVM+NPT` / `NO VIRT`), `vCPU current/total`,
  `exits/s` (when VMM active), and detected guest OS.
- **Row 1 — 10-tab strip** (`1:Overview` through `9:Log` plus `0:Secure Boot`, active tab as a
  teal badge) and Ring −2 (SMM / live QEMU SMM) / Ring −3 (CSME/PSP) badges.
- **Row 2 — Ring, VTL, Session & Stage bar**:
  - Full privilege ring legend `Ring -3|-2|-1|0|1|2|3` with the active ring highlighted.
  - Immediately right of `Ring #`: live **`[VTL 0]` / `[VTL 1]`** pill (Microsoft Hypervisor TLFS
    VSM tracker; `VTL -` before VSM is observed).
  - Immediately right of `VTL 0/1`: live **`[Sess #]`** pill (`Sess 0`, `Sess 1`, …) once Windows
    Session Manager is active.
  - Current stage pill (`Firmware/Shell` → `VMM init` → `Virt ON` → `Guest FW` → `Bootloader` →
    `Early kernel` → `Kernel` → `Break-in`), plus live SMM or Disasm action hints or guest CPL/mode.
- **Row 3 — Breadcrumb & top-bar action strip**: `Main > <Tab> [> <Popup>]` on the left; quick
  global actions (`F5:Play F6:Stop F4:Disasm f:FS B:BIOS i:Info`) on the right.
- **Row 4 — Horizontal divider rule**.

Tabs (`HpTabCount = 10`): `1` Overview · `2` Boot (target picker with PE/EFI-stub/signature/SBAT
sniffing) · `3` CPU · `4` Kernel · `5` Memory (UEFI memory map, page walk, safe RAM hexdump) ·
`6` SMM / Platform (SMRR/TSEG, SMI count, AMD SMU telemetry, CSME/PSP) · `7` Breakpoints
(per-ring `3/0/-1/-2/-3` rules plus interactive VTL 0/1 and Windows Session 0/#/Any toggles) ·
`8` Settings (Live | Staged, dry-run, apply, undo, rollback) · `9` Log (memory ring) ·
`0` Secure Boot (`E` ESP boot binaries, `K` NVRAM key stores, `D` db/dbx analyzer, `C` BCD hive
analyzer).

| | |
|---|---|
| ![SMM / Platform tab](ui-reference/smm.png) | ![Break-in](ui-reference/break.png) |

## Palette

`Ui/Theme.c`, one table for every backend (24-bit RGB, xterm-256 index, EFI 16-colour index):

| Role | RGB | Used for |
|---|---|---|
| cyan | `#38BDF8` | highlights, selected label, keycaps, `Sess 0` |
| teal | `#2DD4BF` | section headers, active tab badge, `VTL 0` |
| green | `#4ADE80` | OK / live values |
| yellow | `#FACC15` | warnings, PAUSED |
| orange | `#FB923C` | hot values, break-in, `VTL 1`, live SMM |
| red | `#F87171` | errors, Secure Boot violations |
| purple | `#C084FC` | staged values, inspector panels, `Sess 1+` |
| fg / muted / dim | `#E2E8F0` / `#94A3B8` / `#64748B` | text, labels, separators |
| border / bar_bg / row_hl | `#475569` / `#0F172A` / `#1E293B` | frames, bars, selection |

Font: Terminus 8×16 (SIL OFL 1.1) rasterised by `tools/ui/ttf2font.py` into
`Ui/FontTerminus8x16.c`; HyperProbe draws the ▸ ► ◂ ◄ markers itself.

## Keys

Derived directly from the verified keymap in `Ui/UiHeader.c`, `Ui/UiScreens.c`, and `Ui/UiFacade.cpp`
(verified by `tests/host/test_facade.cpp` so no footer keycap can be dead):

| Key | Action |
|---|---|
| `1`–`9`, `0`, Tab | Switch tabs (`1` Overview .. `9` Log, `0` Secure Boot) |
| ↑ ↓ / ← → | Move selection / step setting value (Settings tab) |
| Enter | Boot selected target (Boot), apply (Settings), toggle breakpoint (Breakpoints), edit/act (Popup) |
| `d` / `e` / `b` / `A` | Boot tab: dry-run validate / edit cmdline / stage `ring0` break / cycle target `arch` |
| `a` / `s` / `c` / `u` / `U` | Settings: apply staged / **Save** to `hyperprobe.toml` / clear file or BIOS / undo / **Rollback** to startup config |
| `E` / `K` / `D` / `C` | Secure Boot tab (`0`): ESP binaries / NVRAM stores / db-dbx analyzer / BCD analyzer |
| `F1` | Open context-sensitive Help overlay |
| `F4` | Open Disassembly + Watch + Command panel (`w` Watch, `r` Regs, `t` Step, `g` Go) |
| `F5` / `F6` | Play (resume / apply popup edits) / Stop |
| `F10` | Toggle embedded UEFI Shell panel under the header (`PgUp`/`PgDn` scroll, `Esc`/`F10` close) |
| `f` / `B` / `i` | **Attached UEFI FS Browser** (`fs0:`, `fs1:`, dirs, `..`, load `.toml` or pick file) / **BIOS Picker** (`Enter` browse, `s` save, `c` default OVMF) / System Info |
| `M` / `n` | SMRAM analyzer (Intel/AMD structures) / Windows NT structure inspector (`_EPROCESS`, `_KPCR`, `_PEB`) |
| `R` | Reboot menu (`y` cold boot, `w` warm boot, `Esc` cancel) |
| `c` | Open the `hp>` debug console |
| `Esc` | Close active popup / cancel modal |
| Ctrl+Alt+F12 (`[debug] hotkey`), serial `^]^]` | Global Ring -1 break-in |

## Roadmap for the UI

All interactive popup panels (Help, Disasm, Shell, System Info, SMRAM Analyzer, NT Inspector,
FS Browser, BIOS Picker, Reboot, Secure Boot ESP/NVRAM/db/BCD) are implemented in C++ via the
freestanding MVI `UiFacade`. Optional future work includes a host ratatui client over serial/QMP
and an opt-in e1000 HTTP UI. See [ROADMAP.md](ROADMAP.md).
