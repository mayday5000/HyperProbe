/**
 * @file    UiFs.c
 * @brief   Live multi-volume attached UEFI Simple File System enumerator
 *          feeding the interactive FsBrowser popup (UiFacade).
 *
 * Enumerates every attached EFI_SIMPLE_FILE_SYSTEM_PROTOCOL handle (ESP,
 * secondary disks, USB drives, CD/ISO partitions) and lists any directory
 * on demand with directories sorted ahead of files.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Author: Damian Andres Ulanowicz
 */
#include <HyperProbe/Ui.h>
#include <HyperProbe/UiFacade.h>
#include <HyperProbe/Platform.h>

enum {
  kFsVolumeListSentinel = 0xFFFFFFFFu,
  kFsMaxDirEntries      = 126u
};

typedef struct {
  CHAR8   Name[64];
  UINT64  Size;
  BOOLEAN IsDir;
} HP_FS_DIR_ITEM;

STATIC VOID FsWideToAscii (CHAR8 *Dst, UINTN DstSize, CONST CHAR16 *Src)
{
  UINTN i = 0;

  if (!Dst || DstSize == 0) return;
  if (!Src) { Dst[0] = 0; return; }
  while (Src[i] && i + 1 < DstSize) {
    Dst[i] = Src[i] < 0x80 ? (CHAR8)Src[i] : '?';
    i++;
  }
  Dst[i] = 0;
}

BOOLEAN HpUiFsResolveVolume (UINTN VolIdx, EFI_HANDLE *OutHandle)
{
  STATIC HP_VOLUME vols[HP_MAX_VOLUMES];
  UINTN            nv;

  if (!OutHandle || !gHpBS || !gHpRt.BootServices) return FALSE;
  nv = HpEnumerateVolumes (vols, HP_MAX_VOLUMES);
  if (VolIdx >= nv) return FALSE;
  *OutHandle = vols[VolIdx].Handle;
  return TRUE;
}

VOID HpUiFsShowVolumes (VOID)
{
  STATIC HP_VOLUME vols[HP_MAX_VOLUMES];
  UINTN            nv, i;

  HpUiFacadeClearFs ();
  HpUiFacadeSetFsLocation (kFsVolumeListSentinel, "\\");

  if (!gHpBS || !gHpRt.BootServices) return;
  nv = HpEnumerateVolumes (vols, HP_MAX_VOLUMES);
  for (i = 0; i < nv; i++) {
    CHAR8 volName[16];
    CHAR8 label[48];
    CHAR8 lblRaw[36];

    HpSPrint (volName, sizeof (volName), "fs%u:", (UINT32)i);
    FsWideToAscii (lblRaw, sizeof (lblRaw), vols[i].Label[0] ? vols[i].Label : L"(no label)");
    HpSPrint (label, sizeof (label), "%s%s", lblRaw, vols[i].IsBootVolume ? " [boot]" : "");
    HpUiFacadeAddFsItem (volName, label, vols[i].SizeBytes, TRUE, FALSE, TRUE, FALSE, (UINT32)i);
  }
}

VOID HpUiFsShowDir (UINTN VolIdx, CONST CHAR8 *DirPathA)
{
  EFI_HANDLE                       vol = NULL;
  EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *fs  = NULL;
  EFI_FILE_PROTOCOL               *root = NULL, *dir = NULL;
  CHAR16                           dirW[HP_PATH_MAX];
  CONST CHAR8                     *normDir = (DirPathA && DirPathA[0]) ? DirPathA : "\\";
  STATIC HP_FS_DIR_ITEM            items[kFsMaxDirEntries];
  UINTN                            count = 0, i;
  UINT8                            buf[sizeof (EFI_FILE_INFO) + 512];

  if (VolIdx == kFsVolumeListSentinel) {
    HpUiFsShowVolumes ();
    return;
  }

  HpUiFacadeClearFs ();
  HpUiFacadeSetFsLocation ((UINT32)VolIdx, normDir);

  /* Always provide [..] as row 0 to ascend to parent directory or volume list. */
  HpUiFacadeAddFsItem ("..",
                       (normDir[0] == '\\' && normDir[1] == '\0') ? "(back to UEFI volumes)" : "(parent directory)",
                       0, TRUE, FALSE, FALSE, TRUE, (UINT32)VolIdx);

  if (!HpUiFsResolveVolume (VolIdx, &vol)) return;
  if (EFI_ERROR (gHpBS->HandleProtocol (vol, &gHpSimpleFsGuid, (VOID **)&fs)) ||
      EFI_ERROR (fs->OpenVolume (fs, &root))) {
    return;
  }

  HpAsciiToWide (dirW, HP_ARRAY_SIZE (dirW), normDir);
  if (EFI_ERROR (root->Open (root, &dir, dirW, EFI_FILE_MODE_READ, 0))) {
    root->Close (root);
    return;
  }

  for (;;) {
    UINTN          sz = sizeof (buf);
    EFI_FILE_INFO *fi = (EFI_FILE_INFO *)buf;

    if (EFI_ERROR (dir->Read (dir, &sz, buf)) || sz == 0) break;
    if (fi->FileName[0] == L'.' &&
        (fi->FileName[1] == 0 || (fi->FileName[1] == L'.' && fi->FileName[2] == 0))) {
      continue;
    }
    if (count >= kFsMaxDirEntries) break;

    FsWideToAscii (items[count].Name, sizeof (items[count].Name), fi->FileName);
    items[count].Size  = fi->FileSize;
    items[count].IsDir = (fi->Attribute & EFI_FILE_DIRECTORY) != 0;
    count++;
  }

  dir->Close (dir);
  root->Close (root);

  /* Emit directories first, then selectable files. */
  for (i = 0; i < count; i++) {
    if (items[i].IsDir) {
      HpUiFacadeAddFsItem (items[i].Name, "", 0, TRUE, FALSE, FALSE, FALSE, (UINT32)VolIdx);
    }
  }
  for (i = 0; i < count; i++) {
    if (!items[i].IsDir) {
      HpUiFacadeAddFsItem (items[i].Name, "", items[i].Size, FALSE, TRUE, FALSE, FALSE, (UINT32)VolIdx);
    }
  }
}
