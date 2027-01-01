/** @file
  Tui.c - Boot splash with countdown and a volume / file browser.

  Used when no hyperprobe.toml target is configured, or when --tui is given.
  Text-mode only (SIMPLE_TEXT_OUTPUT) so it works identically on GOP consoles,
  serial terminals and VMware/QEMU consoles.

  SPDX-License-Identifier: GPL-3.0-only
  Author: Damian Andres Ulanowicz
**/
#include <HyperProbe/HyperProbe.h>

/* -------------------------------------------------------------------------- */
/* Constants                                                                  */
/* -------------------------------------------------------------------------- */

#define HP_TUI_ATTR_NORMAL        EFI_TEXT_ATTR(EFI_LIGHTGRAY, EFI_BLACK)
#define HP_TUI_ATTR_TITLE         EFI_TEXT_ATTR(EFI_WHITE, EFI_BLUE)
#define HP_TUI_ATTR_SELECTED      EFI_TEXT_ATTR(EFI_BLACK, EFI_CYAN)
#define HP_TUI_ATTR_DIM           EFI_TEXT_ATTR(EFI_BLUE, EFI_BLACK)
#define HP_TUI_ATTR_HOT           EFI_TEXT_ATTR(EFI_YELLOW, EFI_BLACK)

enum {
  HP_TUI_MAX_ENTRIES = 256,
  HP_TUI_NAME_CHARS = 128,
  HP_TUI_VISIBLE_ROWS = 18,
  HP_TUI_KEY_POLL_US = 10000,
  HP_TUI_SPLASH_TICK_US = 100000,
  HP_TUI_TICKS_PER_SECOND = 10,
  HP_TUI_LINE_CHARS = 160,
  HP_TUI_ESC_BYTE = 0x1B,
  HP_TUI_DEL_BYTE = 0x7F,
  HP_ASCII_PRINTABLE_MIN = 0x20,
  HP_ASCII_PRINTABLE_MAX = 0x7F
};

/* -------------------------------------------------------------------------- */
/* Console helpers                                                            */
/* -------------------------------------------------------------------------- */
STATIC VOID TuiSetAttribute(UINTN attribute)
{
    gHpST->ConOut->SetAttribute(gHpST->ConOut, attribute);
}

/**
 * @brief Non-blocking key read from ConIn, falling back to the raw serial port.
 *
 * @param key  Receives the key if one is available.
 * @return TRUE if a key was read.
 */
STATIC BOOLEAN TuiPollKey(EFI_INPUT_KEY *key)
{
    CHAR8 serialByte;

    if (!EFI_ERROR(gHpST->ConIn->ReadKeyStroke(gHpST->ConIn, key))) {
        return TRUE;
    }

    if (HpSerialGetc(&serialByte)) {
        key->ScanCode = SCAN_NULL;
        key->UnicodeChar = (CHAR16)(UINT8)serialByte;

        if (serialByte == HP_TUI_ESC_BYTE) {
            key->ScanCode = SCAN_ESC;
        }

        return TRUE;
    }

    return FALSE;
}

/**
 * @brief Block until a key is available.
 *
 * @param key  Receives the key.
 */
STATIC VOID TuiWaitKey(EFI_INPUT_KEY *key)
{
    while (!TuiPollKey(key)) {
        gHpBS->Stall(HP_TUI_KEY_POLL_US);
    }
}

/**
 * @brief Read a line of ASCII input with simple editing.
 *
 * @param buffer  Destination buffer.
 * @param size    Size of the buffer in bytes.
 * @param prompt  Prompt string (may be NULL).
 * @return Number of characters stored (excluding the NUL).
 */
UINTN HpReadLine(CHAR8 *buffer, UINTN size, CONST CHAR8 *prompt)
{
    UINTN length = 0;
    EFI_INPUT_KEY key;

    HpPrint("%s", prompt);

    for (;;) {
        TuiWaitKey(&key);

        if (key.UnicodeChar == CHAR_CARRIAGE_RETURN ||
            key.UnicodeChar == CHAR_LINEFEED) {
            HpPrint("\n");
            break;
        }

        if ((key.UnicodeChar == CHAR_BACKSPACE ||
             key.UnicodeChar == HP_TUI_DEL_BYTE) &&
            length > 0) {
            length--;
            HpPrint("\b \b");
            continue;
        }

        if (key.UnicodeChar >= HP_ASCII_PRINTABLE_MIN &&
            key.UnicodeChar < HP_ASCII_PRINTABLE_MAX &&
            length + 1 < size) {
            buffer[length++] = (CHAR8)key.UnicodeChar;
            HpPrint("%c", (INT32)key.UnicodeChar);
        }
    }

    buffer[length] = '\0';
    return length;
}

/* -------------------------------------------------------------------------- */
/* Splash / countdown                                                         */
/* -------------------------------------------------------------------------- */
/**
 * @brief Tui splash.
 */
EFI_STATUS HpTuiSplash(IN CONST HP_CPU_INFO *Cpu,
                       IN CONST HP_CONFIG *Cfg,
                       IN UINT32 TimeoutSec,
                       OUT BOOLEAN *Interrupted)
{
    UINT32 ticks = TimeoutSec * HP_TUI_TICKS_PER_SECOND;
    EFI_INPUT_KEY key;
    HP_TARGET *target = HpConfigDefaultNativeTarget((HP_CONFIG *)Cfg);

    (VOID)Cpu;
    *Interrupted = FALSE;

    TuiSetAttribute(HP_TUI_ATTR_HOT);
    HpPrint("\n Booting '%s' (%s) %ls\n",
            (target != NULL) ? target->Name : "?",
            (target != NULL) ? HpTargetKindName(target->Kind) : "?",
            (target != NULL) ? target->Path : L"");
    TuiSetAttribute(HP_TUI_ATTR_NORMAL);

    while (ticks > 0) {
        if (TuiPollKey(&key)) {
            if (key.ScanCode == SCAN_ESC || key.ScanCode == SCAN_F10) {
                *Interrupted = TRUE;
                return EFI_SUCCESS;
            }

            if (key.UnicodeChar == L'b' || key.UnicodeChar == L'B') {
                ((HP_CONFIG *)Cfg)->ShowTui = TRUE;
                return EFI_NOT_READY;
            }

            if (key.UnicodeChar == CHAR_CARRIAGE_RETURN) {
                break;
            }
        }

        if (HpBreakInPending()) {
            *Interrupted = TRUE;
            return EFI_SUCCESS;
        }

        if ((ticks % HP_TUI_TICKS_PER_SECOND) == 0) {
            HpPrint("\r autoboot in %u s ", ticks / HP_TUI_TICKS_PER_SECOND);
        }

        gHpBS->Stall(HP_TUI_SPLASH_TICK_US);
        ticks--;
    }

    HpPrint("\n");
    return EFI_SUCCESS;
}

/* -------------------------------------------------------------------------- */
/* Directory browser                                                          */
/* -------------------------------------------------------------------------- */
typedef struct {
    CHAR16  Name[HP_TUI_NAME_CHARS];
    BOOLEAN IsDirectory;
    UINT64  Size;
} HP_TUI_ENTRY;

/**
 * @brief True when an entry can be selected as a boot target or config.
 *
 * @param entry  Entry to test.
 * @return TRUE for directories, .iso, .efi and .toml files.
 */
STATIC BOOLEAN TuiIsBootable(CONST HP_TUI_ENTRY *entry)
{
    if (entry->IsDirectory) {
        return TRUE;
    }

    if (HpEndsWithIW(entry->Name, L".iso")) {
        return TRUE;
    }

    if (HpEndsWithIW(entry->Name, L".efi")) {
        return TRUE;
    }

    if (HpEndsWithIW(entry->Name, L".toml")) {
        return TRUE;
    }

    return FALSE;
}

/**
 * @brief List the contents of a directory into an entry array.
 *
 * @param volume  Volume handle.
 * @param dir     Directory path.
 * @param entries Destination array.
 * @param max     Maximum number of entries to store.
 * @return Number of entries stored.
 */
STATIC UINTN TuiListDirectory(EFI_HANDLE volume,
                                CONST CHAR16 *dir,
                                HP_TUI_ENTRY *entries,
                                UINTN max)
{
    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *fileSystem;
    EFI_FILE_PROTOCOL *root = NULL;
    EFI_FILE_PROTOCOL *directory = NULL;
    UINTN count = 0;
    UINT8 infoBuffer[sizeof(EFI_FILE_INFO) + 512];

    if (EFI_ERROR(gHpBS->HandleProtocol(volume,
                                        &gHpSimpleFsGuid,
                                        (VOID **)&fileSystem)) ||
        EFI_ERROR(fileSystem->OpenVolume(fileSystem, &root))) {
        return 0;
    }

    if (EFI_ERROR(root->Open(root, &directory, (CHAR16 *)dir,
                             EFI_FILE_MODE_READ, 0))) {
        root->Close(root);
        return 0;
    }

    /* Offer ".." when we are not already at the root. */
    if (dir[1] != L'\0' && count < max) {
        HpStrCpyW(entries[count].Name, HP_TUI_NAME_CHARS, L"..");
        entries[count].IsDirectory = TRUE;
        entries[count].Size = 0;
        count++;
    }

    for (;;) {
        UINTN infoSize = sizeof(infoBuffer);
        EFI_FILE_INFO *info = (EFI_FILE_INFO *)infoBuffer;

        if (EFI_ERROR(directory->Read(directory, &infoSize, infoBuffer)) ||
            infoSize == 0) {
            break;
        }

        /* Skip "." and ".." reported by the firmware. */
        if (info->FileName[0] == L'.' &&
            (info->FileName[1] == L'\0' ||
             (info->FileName[1] == L'.' && info->FileName[2] == L'\0'))) {
            continue;
        }

        if (count >= max) {
            break;
        }

        HpStrCpyW(entries[count].Name, HP_TUI_NAME_CHARS, info->FileName);
        entries[count].IsDirectory = ((info->Attribute & EFI_FILE_DIRECTORY) != 0);
        entries[count].Size = info->FileSize;
        count++;
    }

    directory->Close(directory);
    root->Close(root);
    return count;
}

/**
 * @brief Draw the browser header.
 *
 * @param where  Current location string.
 */
STATIC VOID TuiDrawHeader(CONST CHAR16 *where)
{
    /* Home cursor instead of calling ClearScreen on every keypress so there is
       neither full-screen flashing nor endless downward scrolling. */
    if (gHpST != NULL && gHpST->ConOut != NULL) {
        gHpST->ConOut->SetCursorPosition(gHpST->ConOut, 0, 0);
    }

    TuiSetAttribute(HP_TUI_ATTR_TITLE);
    HpPrint(" HyperProbe %s - select a target (.iso / .efi / .toml)                        \n",
            HP_VERSION_STR);

    TuiSetAttribute(HP_TUI_ATTR_NORMAL);
    HpPrint(" %-76ls\n", where);
    HpPrint(" Up/Down move  Enter open/boot  Backspace up  C console  Esc back/exit       \n");
    HpPrint("                                                                              \n");
}

/**
 * @brief Pop one path component (go to the parent directory).
 *
 * @param dir  Path buffer (modified in place).
 */
/**
 * @brief Drop the last path component of a UEFI path.
 *
 * A path of "\\" or a single character is left as the root.
 *
 * @param dir  Path buffer, modified in place.
 */
STATIC VOID TuiGoUp (CHAR16 *dir)
{
  UINTN length = HpStrLenW (dir);

  if (length <= 1) return;

  while (length > 1 && dir[length - 1] != L'\\') length--;
  dir[length > 1 ? length - 1 : 1] = L'\0';
}

/**
 * @brief Interactive volume and file picker.
 *
 * @param Volume     Receives the selected volume handle.
 * @param Path       Receives the selected path.
 * @param PathChars  Capacity of Path in characters.
 * @return EFI_SUCCESS on selection, EFI_ABORTED on Esc at the top level,
 *         EFI_NOT_READY if the user asked for the console or loaded a config.
 */
EFI_STATUS HpTuiPickTarget(OUT EFI_HANDLE *Volume,
                           OUT CHAR16 *Path,
                           IN UINTN PathChars)
{
    HP_VOLUME volumes[HP_MAX_VOLUMES];
    UINTN volumeCount;
    UINTN selection = 0;
    UINTN i;
    EFI_INPUT_KEY key;
    HP_TUI_ENTRY *entries;
    CHAR16 currentDir[HP_PATH_MAX];
    CHAR8 line[HP_TUI_LINE_CHARS];

    entries = (HP_TUI_ENTRY *)HpAllocZero(sizeof(HP_TUI_ENTRY) * HP_TUI_MAX_ENTRIES);

    if (entries == NULL) {
        return EFI_OUT_OF_RESOURCES;
    }

    /* ---- volume selection loop ---- */
    for (;;) {
        volumeCount = HpEnumerateVolumes(volumes, HP_MAX_VOLUMES);
        selection = 0;

        for (;;) {
            TuiDrawHeader(L"Volumes (SimpleFileSystem handles):");

            for (i = 0; i < volumeCount; i++) {
                CONST CHAR16 *label = (volumes[i].Label[0] != L'\0')
                                          ? volumes[i].Label
                                          : L"(no label)";
                UINTN attribute = (i == selection)
                                      ? HP_TUI_ATTR_SELECTED
                                      : HP_TUI_ATTR_NORMAL;

                TuiSetAttribute(attribute);
                HpSPrint(line, sizeof(line),
                         "  fs%u:  %-24ls %6u MiB %s",
                         (UINT32)i,
                         label,
                         (UINT32)(volumes[i].SizeBytes >> 20),
                         volumes[i].IsBootVolume ? "[boot volume]" : "");
                HpPrint("%-70s\n", line);
            }

            TuiSetAttribute(HP_TUI_ATTR_NORMAL);

            if (volumeCount == 0) {
                HpPrint("  no file systems found                                                       \n");
            }
            for (i = volumeCount ? volumeCount : 1; i < HP_TUI_VISIBLE_ROWS; i++) {
                HpPrint("                                                                              \n");
            }

            TuiWaitKey(&key);

            if (key.ScanCode == SCAN_UP && selection > 0) {
                selection--;
            } else if (key.ScanCode == SCAN_DOWN && selection + 1 < volumeCount) {
                selection++;
            } else if (key.ScanCode == SCAN_ESC) {
                HpFree(entries);
                return EFI_ABORTED;
            } else if (key.UnicodeChar == L'c' || key.UnicodeChar == L'C') {
                HpFree(entries);
                gBs.WantConsole = TRUE;
                return EFI_NOT_READY;
            } else if (key.UnicodeChar == CHAR_CARRIAGE_RETURN && volumeCount > 0) {
                break;
            }
        }

        *Volume = volumes[selection].Handle;
        HpStrCpyW(currentDir, HP_PATH_MAX, L"\\");

        /* ---- directory browser loop ---- */
        for (;;) {
            UINTN entryCount = TuiListDirectory(*Volume, currentDir,
                                                  entries, HP_TUI_MAX_ENTRIES);
            UINTN top = 0;
            CHAR16 where[HP_PATH_MAX + 16];

            selection = 0;

            for (;;) {
                {
                  UINTN prefix = HpStrLenW (L"Browsing ");
                  HpStrCpyW (where, HP_ARRAY_SIZE (where), L"Browsing ");
                  HpStrCpyW (where + prefix, HP_ARRAY_SIZE (where) - prefix, currentDir);
                }
                TuiDrawHeader(where);

                if (selection < top) {
                    top = selection;
                }

                if (selection >= top + HP_TUI_VISIBLE_ROWS) {
                    top = selection - HP_TUI_VISIBLE_ROWS + 1;
                }

                for (i = top; i < entryCount && i < top + HP_TUI_VISIBLE_ROWS; i++) {
                    UINTN attribute;

                    if (i == selection) {
                        attribute = HP_TUI_ATTR_SELECTED;
                    } else if (TuiIsBootable(&entries[i])) {
                        attribute = HP_TUI_ATTR_NORMAL;
                    } else {
                        attribute = HP_TUI_ATTR_DIM;
                    }

                    TuiSetAttribute(attribute);

                    if (entries[i].IsDirectory) {
                        HpSPrint(line, sizeof(line), "  %ls\\", entries[i].Name);
                    } else {
                        HpSPrint(line, sizeof(line),
                                 "  %-48ls %10u KiB",
                                 entries[i].Name,
                                 (UINT32)(entries[i].Size >> 10));
                    }

                    HpPrint("%-78s\n", line);
                }

                TuiSetAttribute(HP_TUI_ATTR_NORMAL);
                for (i = (entryCount > top ? entryCount - top : 0); i < HP_TUI_VISIBLE_ROWS; i++) {
                    HpPrint("                                                                              \n");
                }
                TuiWaitKey(&key);

                if (key.ScanCode == SCAN_UP && selection > 0) {
                    selection--;
                    continue;
                }

                if (key.ScanCode == SCAN_DOWN && selection + 1 < entryCount) {
                    selection++;
                    continue;
                }

                if (key.ScanCode == SCAN_PAGE_DOWN) {
                    selection = (selection + HP_TUI_VISIBLE_ROWS < entryCount)
                                    ? selection + HP_TUI_VISIBLE_ROWS
                                    : (entryCount ? entryCount - 1 : 0);
                    continue;
                }

                if (key.ScanCode == SCAN_PAGE_UP) {
                    selection = (selection > HP_TUI_VISIBLE_ROWS)
                                    ? selection - HP_TUI_VISIBLE_ROWS
                                    : 0;
                    continue;
                }

                if (key.ScanCode == SCAN_ESC) {
                    /* Back to the volume list. */
                    break;
                }

                if (key.UnicodeChar == L'c' || key.UnicodeChar == L'C') {
                    HpFree(entries);
                    gBs.WantConsole = TRUE;
                    return EFI_NOT_READY;
                }

                /* Go up on Backspace, Left, or Enter on "..". */
                if (key.UnicodeChar == CHAR_BACKSPACE ||
                    key.ScanCode == SCAN_LEFT ||
                    (key.UnicodeChar == CHAR_CARRIAGE_RETURN &&
                     entryCount > 0 &&
                     entries[selection].IsDirectory &&
                     entries[selection].Name[0] == L'.' &&
                     entries[selection].Name[1] == L'.')) {
                    TuiGoUp(currentDir);
                    break;
                }

                if (key.UnicodeChar == CHAR_CARRIAGE_RETURN && entryCount > 0) {
                    UINTN length = HpStrLenW(currentDir);

                    if (entries[selection].IsDirectory) {
                        if (length > 1 && length + 1 < HP_PATH_MAX) {
                            currentDir[length++] = L'\\';
                        }

                        HpStrCpyW(currentDir + length,
                                  HP_PATH_MAX - length,
                                  entries[selection].Name);
                        break;
                    }

                    if (!TuiIsBootable(&entries[selection])) {
                        continue;
                    }

                    /* Build the full path of the selected file. */
                    HpStrCpyW(Path, PathChars, currentDir);
                    length = HpStrLenW(Path);

                    if (length > 1 && length + 1 < PathChars) {
                        Path[length++] = L'\\';
                    }

                    HpStrCpyW(Path + length, PathChars - length, entries[selection].Name);

                    /* A .toml file is a configuration, not a boot target. */
                    if (HpEndsWithIW(Path, L".toml")) {
                        HP_CONFIG *config = &gBs.Config;
                        VOID *data;
                        UINTN dataSize;

                        if (!EFI_ERROR(HpReadFile(*Volume, Path, &data, &dataSize,
                                                 EfiLoaderData))) {
                            HpConfigDefaults(config);
                            HpConfigParse((CONST CHAR8 *)data, dataSize, config);
                            HpStrCpyW(config->SourcePath, HP_PATH_MAX, Path);
                            HpFreePages(data, HP_PAGES(dataSize + 1));
                        }

                        gHpST->ConOut->ClearScreen(gHpST->ConOut);
                        HpConfigPrint(config);
                        HpFree(entries);
                        config->ShowTui = FALSE;
                        return EFI_NOT_READY;
                    }

                    gHpST->ConOut->ClearScreen(gHpST->ConOut);
                    HpFree(entries);
                    return EFI_SUCCESS;
                }
            }

            /* ESC from the file browser returns to the volume list. */
            if (key.ScanCode == SCAN_ESC) {
                break;
            }
        }
    }
}
