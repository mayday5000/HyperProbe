/** @file
  Tui.c - Boot splash with countdown and a volume / file browser used when no
  hyperprobe.toml target is configured (or --tui is given). Text-mode only
  (SIMPLE_TEXT_OUTPUT) so it works identically on GOP consoles, serial
  terminals and VMware/QEMU consoles.

  SPDX-License-Identifier: MIT
  Author: Damian Andres Ulanowicz
**/
#include <HyperProbe/HyperProbe.h>

#define ATTR_NORMAL EFI_TEXT_ATTR (EFI_LIGHTGRAY, EFI_BLACK)
#define ATTR_TITLE  EFI_TEXT_ATTR (EFI_WHITE, EFI_BLUE)
#define ATTR_SEL    EFI_TEXT_ATTR (EFI_BLACK, EFI_CYAN)
#define ATTR_DIM    EFI_TEXT_ATTR (EFI_BLUE, EFI_BLACK)
#define ATTR_HOT    EFI_TEXT_ATTR (EFI_YELLOW, EFI_BLACK)
#define MAX_ENTRIES 256

STATIC VOID Attr (UINTN A)
{
  gHpST->ConOut->SetAttribute (gHpST->ConOut, A);
}
STATIC __attribute__ ((unused)) VOID At (UINTN X, UINTN Y)
{
  gHpST->ConOut->SetCursorPosition (gHpST->ConOut, X, Y);
}

/* Non-blocking key read from ConIn, falling back to the raw serial port. */
STATIC BOOLEAN PollKey (EFI_INPUT_KEY *K)
{
  CHAR8 c;
  if (!EFI_ERROR (gHpST->ConIn->ReadKeyStroke (gHpST->ConIn, K))) return TRUE;
  if (HpSerialGetc (&c)) {
    K->ScanCode = SCAN_NULL;
    K->UnicodeChar = (CHAR16)(UINT8)c;
    if (c == 0x1B) K->ScanCode = SCAN_ESC;
    return TRUE;
  }
  return FALSE;
}
STATIC VOID WaitKey (EFI_INPUT_KEY *K)
{
  while (!PollKey (K)) gHpBS->Stall (10000);
}

UINTN HpReadLine (CHAR8 *Buf, UINTN Size, CONST CHAR8 *Prompt)
{
  UINTN n = 0;
  EFI_INPUT_KEY k;
  HpPrint ("%s", Prompt);
  for (;;) {
    WaitKey (&k);
    if (k.UnicodeChar == CHAR_CARRIAGE_RETURN || k.UnicodeChar == CHAR_LINEFEED) {
      HpPrint ("\n");
      break;
    }
    if ((k.UnicodeChar == CHAR_BACKSPACE || k.UnicodeChar == 0x7F) && n) {
      n--;
      HpPrint ("\b \b");
      continue;
    }
    if (k.UnicodeChar >= 0x20 && k.UnicodeChar < 0x7F && n + 1 < Size) {
      Buf[n++] = (CHAR8)k.UnicodeChar;
      HpPrint ("%c", (INT32)k.UnicodeChar);
    }
  }
  Buf[n] = 0;
  return n;
}

EFI_STATUS HpTuiSplash (IN CONST HP_CPU_INFO *Cpu, IN CONST HP_CONFIG *Cfg, IN UINT32 TimeoutSec,
                        OUT BOOLEAN *Interrupted)
{
  UINT32 ticks = TimeoutSec * 10;
  EFI_INPUT_KEY k;
  HP_TARGET *t = HpConfigDefaultNativeTarget ((HP_CONFIG *)Cfg);
  *Interrupted = FALSE;
  Attr (ATTR_HOT);
  HpPrint ("\n Booting '%s' (%s) %ls\n", t ? t->Name : "?", t ? HpTargetKindName (t->Kind) : "?", t ? t->Path : L"");
  Attr (ATTR_NORMAL);
  HpPrint (" VMM backend: %s   hotkey: %s / serial %s\n",
           Cpu->Vendor == HpCpuAmd     ? "SVM"
           : Cpu->Vendor == HpCpuIntel ? "VT-x"
                                       : "none",
           Cfg->Hotkey, Cfg->SerialEscape);
  HpPrint (" [Enter] boot  [B] browse  [C] console  [Esc] UEFI shell\n");
  while (ticks--) {
    if (PollKey (&k)) {
      if (k.ScanCode == SCAN_ESC) return EFI_ABORTED;
      if (k.UnicodeChar == L'c' || k.UnicodeChar == L'C' || k.ScanCode == SCAN_F10) {
        *Interrupted = TRUE;
        return EFI_SUCCESS;
      }
      if (k.UnicodeChar == L'b' || k.UnicodeChar == L'B') {
        ((HP_CONFIG *)Cfg)->ShowTui = TRUE;
        return EFI_NOT_READY;
      }
      if (k.UnicodeChar == CHAR_CARRIAGE_RETURN) break;
    }
    if (HpBreakInPending ()) {
      *Interrupted = TRUE;
      return EFI_SUCCESS;
    }
    if ((ticks % 10) == 0) HpPrint ("\r autoboot in %u s ", ticks / 10);
    gHpBS->Stall (100000);
  }
  HpPrint ("\n");
  return EFI_SUCCESS;
}

typedef struct {
  CHAR16 Name[128];
  BOOLEAN Dir;
  UINT64 Size;
} ENTRY;

STATIC BOOLEAN Bootable (CONST ENTRY *E)
{
  return E->Dir || HpEndsWithIW (E->Name, L".iso") || HpEndsWithIW (E->Name, L".efi") ||
         HpEndsWithIW (E->Name, L".toml");
}

STATIC UINTN ListDir (EFI_HANDLE Vol, CONST CHAR16 *Dir, ENTRY *E, UINTN Max)
{
  EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *fs;
  EFI_FILE_PROTOCOL *root = NULL, *d = NULL;
  UINTN n = 0;
  UINT8 buf[sizeof (EFI_FILE_INFO) + 512];
  if (EFI_ERROR (gHpBS->HandleProtocol (Vol, &gHpSimpleFsGuid, (VOID **)&fs)) || EFI_ERROR (fs->OpenVolume (fs, &root)))
    return 0;
  if (EFI_ERROR (root->Open (root, &d, (CHAR16 *)Dir, EFI_FILE_MODE_READ, 0))) {
    root->Close (root);
    return 0;
  }
  if (Dir[1] != 0 && n < Max) {
    HpStrCpyW (E[n].Name, 128, L"..");
    E[n].Dir = TRUE;
    E[n].Size = 0;
    n++;
  }
  for (;;) {
    UINTN sz = sizeof (buf);
    EFI_FILE_INFO *fi = (EFI_FILE_INFO *)buf;
    if (EFI_ERROR (d->Read (d, &sz, buf)) || sz == 0) break;
    if (fi->FileName[0] == L'.' && (fi->FileName[1] == 0 || (fi->FileName[1] == L'.' && fi->FileName[2] == 0)))
      continue;
    if (n >= Max) break;
    HpStrCpyW (E[n].Name, 128, fi->FileName);
    E[n].Dir = (fi->Attribute & EFI_FILE_DIRECTORY) != 0;
    E[n].Size = fi->FileSize;
    n++;
  }
  d->Close (d);
  root->Close (root);
  return n;
}

STATIC VOID Header (CONST CHAR16 *Where)
{
  gHpST->ConOut->ClearScreen (gHpST->ConOut);
  Attr (ATTR_TITLE);
  HpPrint (" HyperProbe %s - select a target (.iso / .efi / .toml)                          \n", HP_VERSION_STR);
  Attr (ATTR_NORMAL);
  HpPrint (" %ls\n", Where);
  HpPrint (" Up/Down move  Enter open/boot  Backspace up  C console  Esc back/exit\n\n");
}

/* Returns EFI_SUCCESS with Volume/Path, EFI_ABORTED on Esc at top level,  *
 * EFI_NOT_READY if the user asked for the console.                       */
EFI_STATUS HpTuiPickTarget (OUT EFI_HANDLE *Volume, OUT CHAR16 *Path, IN UINTN PathChars)
{
  HP_VOLUME vols[HP_MAX_VOLUMES];
  UINTN nv, sel = 0, i;
  EFI_INPUT_KEY k;
  ENTRY *ents = (ENTRY *)HpAllocZero (sizeof (ENTRY) * MAX_ENTRIES);
  CHAR16 dir[HP_PATH_MAX];
  CHAR8 tmp[160];
  if (!ents) return EFI_OUT_OF_RESOURCES;

volumes:
  nv = HpEnumerateVolumes (vols, HP_MAX_VOLUMES);
  sel = 0;
  for (;;) {
    Header (L"Volumes (SimpleFileSystem handles):");
    for (i = 0; i < nv; i++) {
      Attr (i == sel ? ATTR_SEL : ATTR_NORMAL);
      HpSPrint (tmp, sizeof (tmp), "  fs%u:  %-24ls %6u MiB %s", (UINT32)i,
                vols[i].Label[0] ? vols[i].Label : L"(no label)", (UINT32)(vols[i].SizeBytes >> 20),
                vols[i].IsBootVolume ? "[boot volume]" : "");
      HpPrint ("%-70s\n", tmp);
    }
    Attr (ATTR_NORMAL);
    if (!nv) HpPrint ("  no file systems found\n");
    WaitKey (&k);
    if (k.ScanCode == SCAN_UP && sel)
      sel--;
    else if (k.ScanCode == SCAN_DOWN && sel + 1 < nv)
      sel++;
    else if (k.ScanCode == SCAN_ESC) {
      HpFree (ents);
      return EFI_ABORTED;
    } else if (k.UnicodeChar == L'c' || k.UnicodeChar == L'C') {
      HpFree (ents);
      gBs.WantConsole = TRUE;
      return EFI_NOT_READY;
    } else if (k.UnicodeChar == CHAR_CARRIAGE_RETURN && nv)
      break;
  }
  *Volume = vols[sel].Handle;
  HpStrCpyW (dir, HP_PATH_MAX, L"\\");

  for (;;) {
    UINTN ne = ListDir (*Volume, dir, ents, MAX_ENTRIES), top = 0, rows = 18;
    CHAR16 where[HP_PATH_MAX + 16];
    sel = 0;
    for (;;) {
      HpStrCpyW (where, HP_ARRAY_SIZE (where), L"Browsing ");
      HpStrCpyW (where + 9, HP_ARRAY_SIZE (where) - 9, dir);
      Header (where);
      if (sel < top) top = sel;
      if (sel >= top + rows) top = sel - rows + 1;
      for (i = top; i < ne && i < top + rows; i++) {
        Attr (i == sel ? ATTR_SEL : Bootable (&ents[i]) ? ATTR_NORMAL : ATTR_DIM);
        if (ents[i].Dir)
          HpSPrint (tmp, sizeof (tmp), "  %ls\\", ents[i].Name);
        else
          HpSPrint (tmp, sizeof (tmp), "  %-48ls %10u KiB", ents[i].Name, (UINT32)(ents[i].Size >> 10));
        HpPrint ("%-70s\n", tmp);
      }
      Attr (ATTR_NORMAL);
      WaitKey (&k);
      if (k.ScanCode == SCAN_UP && sel)
        sel--;
      else if (k.ScanCode == SCAN_DOWN && sel + 1 < ne)
        sel++;
      else if (k.ScanCode == SCAN_PAGE_DOWN)
        sel = (sel + rows < ne) ? sel + rows : (ne ? ne - 1 : 0);
      else if (k.ScanCode == SCAN_PAGE_UP)
        sel = (sel > rows) ? sel - rows : 0;
      else if (k.ScanCode == SCAN_ESC)
        goto volumes;
      else if (k.UnicodeChar == L'c' || k.UnicodeChar == L'C') {
        HpFree (ents);
        gBs.WantConsole = TRUE;
        return EFI_NOT_READY;
      } else if (k.UnicodeChar == CHAR_BACKSPACE || k.ScanCode == SCAN_LEFT ||
                 (k.UnicodeChar == CHAR_CARRIAGE_RETURN && ne && ents[sel].Dir && ents[sel].Name[0] == L'.' &&
                  ents[sel].Name[1] == L'.')) {
        UINTN l = HpStrLenW (dir); /* go up */
        if (l > 1) {
          while (l > 1 && dir[l - 1] != L'\\') l--;
          dir[l > 1 ? l - 1 : 1] = 0;
          if (l == 1) dir[1] = 0;
        }
        break;
      } else if (k.UnicodeChar == CHAR_CARRIAGE_RETURN && ne) {
        UINTN l = HpStrLenW (dir);
        if (ents[sel].Dir) {
          if (l > 1 && l + 1 < HP_PATH_MAX) dir[l++] = L'\\';
          HpStrCpyW (dir + l, HP_PATH_MAX - l, ents[sel].Name);
          break;
        }
        if (!Bootable (&ents[sel])) continue;
        HpStrCpyW (Path, PathChars, dir);
        l = HpStrLenW (Path);
        if (l > 1 && l + 1 < PathChars) Path[l++] = L'\\';
        HpStrCpyW (Path + l, PathChars - l, ents[sel].Name);
        if (HpEndsWithIW (Path, L".toml")) { /* load config */
          HP_CONFIG *c = &gBs.Config;
          EFI_HANDLE v = *Volume;
          VOID *data;
          UINTN sz;
          if (!EFI_ERROR (HpReadFile (v, Path, &data, &sz, EfiLoaderData))) {
            HpConfigDefaults (c);
            HpConfigParse ((CONST CHAR8 *)data, sz, c);
            HpStrCpyW (c->SourcePath, HP_PATH_MAX, Path);
            HpFree (data);
          }
          gHpST->ConOut->ClearScreen (gHpST->ConOut);
          HpConfigPrint (c);
          HpFree (ents);
          c->ShowTui = FALSE;
          return EFI_NOT_READY; /* re-run main loop */
        }
        gHpST->ConOut->ClearScreen (gHpST->ConOut);
        HpFree (ents);
        return EFI_SUCCESS;
      }
    }
  }
}
