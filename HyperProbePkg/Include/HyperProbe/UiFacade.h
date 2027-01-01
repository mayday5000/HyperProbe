/**
 * @file    UiFacade.h
 * @brief   Freestanding Model-View-Intent C façade over HyperProbe's C++ UI models.
 *
 * Exposes:
 *   - Authoritative keybinding table (shared by footer and dispatcher)
 *   - Panel lifecycle (Open / Close / IsOpen / ActiveCommand / Title / Lines)
 *   - Interactive key dispatch (Tab / Shift-Tab / arrows / Enter / F5 / x / PgUp / PgDn)
 *   - One-shot consumed UI side-effect queue (no stale/sticky events)
 *   - Firmware data hooks (Sysinfo, Vendor, Ring, Guest OS, FS entries, NT/SMRAM/BCD/db)
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Author: Damian Andres Ulanowicz
 */
#ifndef HP_UI_FACADE_H_
#define HP_UI_FACADE_H_

#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
  HpCmdNone = 0,
  HpCmdHelp,
  HpCmdPlay,
  HpCmdStop,
  HpCmdShell,
  HpCmdFiles,
  HpCmdBios,
  HpCmdReboot,
  HpCmdSysinfo,
  HpCmdNt,
  HpCmdSmram,
  HpCmdSmramMem,
  HpCmdEsp,
  HpCmdNvram,
  HpCmdDb,
  HpCmdBcd,
  HpCmdDisasm,
  HpCmdCount
} HP_UI_COMMAND;

typedef enum {
  HpFxNone = 0,
  HpFxToast,
  HpFxRequestHexEdit,
  HpFxRequestTextEdit,
  HpFxOpenFilePicker,
  HpFxFsNavigate,
  HpFxFsPickFile,
  HpFxBiosSelected,
  HpFxBiosCleared,
  HpFxSaveConfig,
  HpFxExportNt,
  HpFxApplyNt,
  HpFxApplySmram,
  HpFxExportSmramMem,
  HpFxExportEsp,
  HpFxReplaceEsp,
  HpFxExportNvram,
  HpFxReplaceNvram,
  HpFxUpdateDb,
  HpFxApplyBcd,
  HpFxRebootCold,
  HpFxRebootWarm,
  HpFxPlayGuest,
  HpFxStopGuest
} HP_UI_EFFECT_KIND;

typedef struct {
  HP_UI_EFFECT_KIND kind;
  uint32_t          index;
  uint64_t          value;
  char              text[96];
} HP_UI_EFFECT;

typedef struct {
  char          key[8];
  HP_UI_COMMAND command;
  const char   *label;
} HP_UI_KEYBIND;

const HP_UI_KEYBIND *HpUiKeybinds(size_t *count);
HP_UI_COMMAND        HpUiCommandFor(const char *key);

bool          HpUiFacadeOpen(HP_UI_COMMAND command);
void          HpUiFacadeClose(void);
bool          HpUiFacadeIsOpen(void);
HP_UI_COMMAND HpUiFacadeActiveCommand(void);
const char   *HpUiFacadeTitle(void);
size_t        HpUiFacadeLineCount(void);
bool          HpUiFacadeLine(size_t i, char *buf, size_t cap);

/** Interactive key handler for the open panel. Returns true if the key was consumed. */
bool HpUiFacadeHandleKey(uint16_t scan, uint16_t ch, bool shift);

/** Submit a validated hex value from the in-UI input modal to the active popup (NT/SMRAM/Watch). */
bool HpUiFacadeSubmitHex(uint64_t value);

/** Submit a text string from the in-UI input modal (shell command, watch expr, export path). */
bool HpUiFacadeSubmitText(const char *text);

/** Consume the next one-shot UI side effect (FIFO). Returns false when empty. */
bool HpUiFacadeTakeEffect(HP_UI_EFFECT *out);

/** Live firmware context feeders. */
void HpUiFacadeSetViewportRows(size_t rows);
void HpUiFacadeSetCpuVendor(bool is_amd);
void HpUiFacadeSetRing(int8_t ring);
void HpUiFacadeSetGuestOs(uint8_t guest_os); /* 0=Unknown, 1=Linux, 2=Windows */
void HpUiFacadeSetTargetArch(const char *arch);
void HpUiFacadeSetSysinfo(const char *processor, uint32_t cpus, uint64_t mem_bytes,
                          const char *bios_vendor, const char *bios_ver);
void HpUiFacadeClearFs(void);
void HpUiFacadeSetFsLocation(uint32_t vol_idx, const char *dir_path);
bool HpUiFacadeAddFsEntry(const char *name, bool directory, bool selectable);
bool HpUiFacadeAddFsItem(const char *name, const char *label, uint64_t size,
                         bool directory, bool selectable, bool is_volume,
                         bool is_parent, uint32_t vol_idx);
void HpUiFacadeOpenFilePicker(HP_UI_COMMAND for_cmd, uint32_t idx);
bool HpUiFacadeLoadDbEsl(const uint8_t *blob, size_t len, bool is_dbx);
bool HpUiFacadeLoadBcdHive(const uint8_t *blob, size_t len);
size_t HpUiFacadeRebuildBcdHive(uint8_t *buf, size_t cap);
void HpUiFacadeSetSmramWindow(uint64_t base, uint64_t size, bool locked, uint32_t smi_count);
bool HpUiFacadePickBios(const char *path, bool boot_services_up);
void HpUiFacadeClearBios(void);
const char *HpUiFacadeBiosPath(void);

/** Fill the open NT structure from guest memory. No-op if NT is not open. */
size_t HpUiFacadeReadNt(uint64_t base,
                        bool (*reader)(uint64_t va, void *buf, size_t len, void *ctx),
                        void *ctx);

/** Push edited NT fields back. Returns how many the writer accepted. */
size_t HpUiFacadeWriteNt(uint64_t base,
                         bool (*writer)(uint64_t va, uint64_t value, size_t len, void *ctx),
                         void *ctx);

/** Apply staged SMRAM edits through a writer. Returns fields written. */
size_t HpUiFacadePlaySmram(bool (*writer)(unsigned source, uint32_t address,
                                          uint8_t size, uint64_t value, void *ctx),
                           void *ctx);

#ifdef __cplusplus
}
#endif
#endif
