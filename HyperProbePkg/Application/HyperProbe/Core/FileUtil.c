/** @file
  FileUtil.c - Volume enumeration, file loading and device-path building on
  top of EFI_SIMPLE_FILE_SYSTEM_PROTOCOL.

  SPDX-License-Identifier: GPL-3.0-only
  Author: Damian Andres Ulanowicz
**/
#include <HyperProbe/HyperProbe.h>

/* -------------------------------------------------------------------------- */
/* FileUtil                                                                   */
/* -------------------------------------------------------------------------- */
STATIC UINTN DpNodeLen (CONST EFI_DEVICE_PATH_PROTOCOL *N)
{
  return (UINTN)N->Length[0] | ((UINTN)N->Length[1] << 8);
}

/**
 * @brief Dp is end.
 */
STATIC BOOLEAN DpIsEnd (CONST EFI_DEVICE_PATH_PROTOCOL *N)
{
  return N->Type == END_DEVICE_PATH_TYPE && N->SubType == END_ENTIRE_DEVICE_PATH_SUBTYPE;
}
/**
 * @brief Dp Size.
 */
STATIC UINTN DpSize (CONST EFI_DEVICE_PATH_PROTOCOL *Dp)
{
  CONST UINT8 *p = (CONST UINT8 *)Dp;

  if (!Dp) return 0;
  while (!DpIsEnd ((CONST EFI_DEVICE_PATH_PROTOCOL *)p)) {
    UINTN l = DpNodeLen ((CONST EFI_DEVICE_PATH_PROTOCOL *)p);

    if (l < 4) break;
    p += l;
  }

  return (UINTN)(p - (CONST UINT8 *)Dp); /* without END    */
}

/**
 * @brief Hp Get Boot Volume.
 */
EFI_STATUS HpGetBootVolume (OUT EFI_HANDLE *Device, OUT CHAR16 *ImageDir, IN UINTN DirChars)
{
  EFI_LOADED_IMAGE_PROTOCOL *li = NULL;
  CONST UINT8 *p;
  UINTN n = 0, i, lastSep = 0;
  EFI_STATUS st = gHpBS->HandleProtocol (gHpImage, &gHpLoadedImageGuid, (VOID **)&li);

  if (EFI_ERROR (st)) return st;
  *Device = li->DeviceHandle;
  ImageDir[0] = 0;
  /* Concatenate all media file-path nodes, e.g. "\EFI\HyperProbe\HyperProbe.efi". */
  for (p = (CONST UINT8 *)li->FilePath; p && !DpIsEnd ((CONST EFI_DEVICE_PATH_PROTOCOL *)p);
       p += DpNodeLen ((CONST EFI_DEVICE_PATH_PROTOCOL *)p)) {
    CONST EFI_DEVICE_PATH_PROTOCOL *nd = (CONST EFI_DEVICE_PATH_PROTOCOL *)p;

    if (DpNodeLen (nd) < 4) break;
    if (nd->Type == MEDIA_DEVICE_PATH && nd->SubType == MEDIA_FILEPATH_DP) {
      CONST CHAR16 *s = (CONST CHAR16 *)(p + 4);
      UINTN chars = (DpNodeLen (nd) - 4) / 2;

      for (i = 0; i < chars && s[i] && n + 1 < DirChars; i++) ImageDir[n++] = s[i];
    }
  }

  ImageDir[n] = 0;

  for (i = 0; i < n; i++)
    if (ImageDir[i] == L'\\') lastSep = i;
  ImageDir[lastSep] = 0; /* keep dir only  */

  if (ImageDir[0] == 0 && DirChars > 1) {
    ImageDir[0] = L'\\';
    ImageDir[1] = 0;
  }

  return EFI_SUCCESS;
}

VOID HpConnectAllControllers (VOID)
{
  EFI_HANDLE *hs = NULL;
  UINTN       count = 0, i;

  if (!gHpBS || !gHpBS->ConnectController) return;
  if (EFI_ERROR (gHpBS->LocateHandleBuffer (AllHandles, NULL, NULL, &count, &hs)) || !hs) return;
  for (i = 0; i < count; i++) {
    gHpBS->ConnectController (hs[i], NULL, NULL, TRUE);
  }
  HpFree (hs);
}

/**
 * @brief Hp Enumerate Volumes.
 */
UINTN HpEnumerateVolumes (OUT HP_VOLUME *Vols, IN UINTN Max)
{
  EFI_HANDLE *hs = NULL;
  UINTN count = 0, i, out = 0;

  if (EFI_ERROR (gHpBS->LocateHandleBuffer (ByProtocol, &gHpSimpleFsGuid, NULL, &count, &hs))) return 0;
  for (i = 0; i < count && out < Max; i++) {
    HP_VOLUME *v = &Vols[out];
    EFI_FILE_PROTOCOL *root = NULL;
    UINT8 infoBuf[512];
    UINTN sz = sizeof (infoBuf);

    HpMemSet (v, 0, sizeof (*v));
    v->Handle = hs[i];

    if (EFI_ERROR (gHpBS->HandleProtocol (hs[i], &gHpSimpleFsGuid, (VOID **)&v->Fs))) continue;
    if (!EFI_ERROR (v->Fs->OpenVolume (v->Fs, &root))) {
      if (!EFI_ERROR (root->GetInfo (root, &gHpFsInfoGuid, &sz, infoBuf))) {
        EFI_FILE_SYSTEM_INFO *fi = (EFI_FILE_SYSTEM_INFO *)infoBuf;

        HpStrCpyW (v->Label, HP_ARRAY_SIZE (v->Label), fi->VolumeLabel);
        v->SizeBytes = fi->VolumeSize;
      }

      root->Close (root);
    }

    v->IsBootVolume = (hs[i] == gBs.BootDevice);
    out++;
  }

  HpFree (hs);
  return out;
}

/* "fs2:\images\x.iso" -> 3rd SimpleFS handle (firmware enumeration order; the  *
 * UEFI shell's fsN numbering usually matches on OVMF but is not guaranteed).   *
 * "\x.iso" or "x.iso" -> boot volume.                                          */
/**
 * @brief Resolve path.
 */
EFI_STATUS HpResolvePath (IN CONST CHAR16 *Spec, OUT EFI_HANDLE *Volume, OUT CHAR16 *Path, IN UINTN PathChars)
{
  CONST CHAR16 *rest = Spec;
  UINTN i;
  *Volume = gBs.BootDevice;
  if ((Spec[0] == L'f' || Spec[0] == L'F') && (Spec[1] == L's' || Spec[1] == L'S') && Spec[2] >= L'0' &&
      Spec[2] <= L'9') {
    UINTN idx = 0;
    HP_VOLUME vols[HP_MAX_VOLUMES];
    UINTN n;

    for (i = 2; Spec[i] >= L'0' && Spec[i] <= L'9'; i++) idx = idx * 10 + (Spec[i] - L'0');
    if (Spec[i] != L':') return EFI_INVALID_PARAMETER;
    rest = Spec + i + 1;
    n = HpEnumerateVolumes (vols, HP_MAX_VOLUMES);

    if (idx >= n) return EFI_NOT_FOUND;
    *Volume = vols[idx].Handle;
  }

  if (rest[0] != L'\\' && PathChars > 1) {
    Path[0] = L'\\';

    HpStrCpyW (Path + 1, PathChars - 1, rest);
  } else
    HpStrCpyW (Path, PathChars, rest);

  for (i = 0; Path[i]; i++)
    if (Path[i] == L'/') Path[i] = L'\\';
  return EFI_SUCCESS;
}

/**
 * @brief Hp Read File.
 */
EFI_STATUS HpReadFile (IN EFI_HANDLE Volume, IN CONST CHAR16 *Path, OUT VOID **Data, OUT UINTN *Size,
                       IN EFI_MEMORY_TYPE Type)
{
  EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *fs;
  EFI_FILE_PROTOCOL *root = NULL, *f = NULL;
  UINT8 infoBuf[sizeof (EFI_FILE_INFO) + 512];
  UINTN isz = sizeof (infoBuf), want, got;
  EFI_PHYSICAL_ADDRESS pa = 0;
  EFI_STATUS st;
  UINT8 *dst;

  *Data = NULL;
  *Size = 0;
  st = gHpBS->HandleProtocol (Volume, &gHpSimpleFsGuid, (VOID **)&fs);

  if (EFI_ERROR (st)) return st;
  st = fs->OpenVolume (fs, &root);

  if (EFI_ERROR (st)) return st;
  st = root->Open (root, &f, (CHAR16 *)Path, EFI_FILE_MODE_READ, 0);
  root->Close (root);

  if (EFI_ERROR (st)) return st;
  st = f->GetInfo (f, &gHpFileInfoGuid, &isz, infoBuf);

  if (EFI_ERROR (st)) {
    f->Close (f);
    return st;
  }

  want = (UINTN)((EFI_FILE_INFO *)infoBuf)->FileSize;
  /* Page allocations: big ISOs, page-aligned for RamDisk, caller picks type. */
  st = gHpBS->AllocatePages (AllocateAnyPages, Type, HP_PAGES (want + 1), &pa);

  if (EFI_ERROR (st)) {
    f->Close (f);
    return st;
  }

  dst = (UINT8 *)(UINTN)pa;

  for (got = 0; got < want;) {
    UINTN chunk = want - got;

    if (chunk > (16u << 20)) chunk = 16u << 20; /* 16 MiB reads + progress */
    st = f->Read (f, &chunk, dst + got);

    if (EFI_ERROR (st) || chunk == 0) break;
    got += chunk;

    if (want > (64u << 20)) HpPrint ("\r  loading %ls: %u / %u MiB", Path, (UINT32)(got >> 20), (UINT32)(want >> 20));
  }

  if (want > (64u << 20)) HpPrint ("\n");
  f->Close (f);

  if (got != want) {
    gHpBS->FreePages (pa, HP_PAGES (want + 1));
    return EFI_ERROR (st) ? st : EFI_DEVICE_ERROR;
  }

  dst[want] = 0; /* text-friendly  */
  *Data = dst;
  *Size = want;
  return EFI_SUCCESS;
}

/**
 * @brief Ensure every intermediate parent directory of @p Path exists on @p Root.
 *
 * @param Root  Opened volume root directory handle.
 * @param Path  Absolute UEFI path (e.g. L"\\EFI\\HyperProbe\\hyperprobe.toml").
 */
STATIC VOID EnsureParentDirs (EFI_FILE_PROTOCOL *Root, CONST CHAR16 *Path)
{
  CHAR16 dir[HP_PATH_MAX];
  UINTN  i;

  if (!Root || !Path) return;
  for (i = 1; Path[i] && i + 1 < HP_ARRAY_SIZE (dir); i++) {
    if (Path[i] == L'\\') {
      EFI_FILE_PROTOCOL *d = NULL;
      HpMemCopy (dir, Path, i * sizeof (CHAR16));
      dir[i] = 0;
      if (!EFI_ERROR (Root->Open (Root, &d, dir,
                                  EFI_FILE_MODE_READ | EFI_FILE_MODE_WRITE | EFI_FILE_MODE_CREATE,
                                  EFI_FILE_DIRECTORY)) && d) {
        d->Close (d);
      }
    }
  }
}

/**
 * @brief Write a buffer to a file, creating parent directories and replacing any existing file.
 *
 * @param Volume  Volume handle.
 * @param Path    Absolute path on the volume.
 * @param Data    Bytes to write.
 * @param Size    Number of bytes.
 * @return EFI_SUCCESS or the file error.
 */
EFI_STATUS HpWriteFile (IN EFI_HANDLE Volume, IN CONST CHAR16 *Path, IN CONST VOID *Data, IN UINTN Size)
{
  EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *fs;
  EFI_FILE_PROTOCOL *root = NULL, *f = NULL, *old = NULL;
  EFI_STATUS st;
  UINTN left = Size;

  if (!gHpBS || !Volume || !Path || !Path[0] || (!Data && Size)) return EFI_INVALID_PARAMETER;
  st = gHpBS->HandleProtocol (Volume, &gHpSimpleFsGuid, (VOID **)&fs);
  if (EFI_ERROR (st)) return st;
  st = fs->OpenVolume (fs, &root);
  if (EFI_ERROR (st)) return st;

  EnsureParentDirs (root, Path);

  /* Delete any pre-existing file first so shorter overwrites never leave trailing bytes.
     Per UEFI 2.10 §13.5, Delete() closes the handle automatically. */
  if (!EFI_ERROR (root->Open (root, &old, (CHAR16 *)Path, EFI_FILE_MODE_READ | EFI_FILE_MODE_WRITE, 0)) && old) {
    old->Delete (old);
  }

  st = root->Open (root, &f, (CHAR16 *)Path,
                   EFI_FILE_MODE_READ | EFI_FILE_MODE_WRITE | EFI_FILE_MODE_CREATE, 0);
  root->Close (root);
  if (EFI_ERROR (st)) return st;

  if (Size > 0) st = f->Write (f, &left, (VOID *)Data);
  if (!EFI_ERROR (st) && f->Flush) f->Flush (f);
  f->Close (f);
  if (EFI_ERROR (st)) return st;
  return left == Size ? EFI_SUCCESS : EFI_DEVICE_ERROR;
}

/* Cheap existence/validity check: size + the first HeadLen bytes (no full read). */
/**
 * @brief File probe.
 */
EFI_STATUS HpFileProbe (IN EFI_HANDLE Volume, IN CONST CHAR16 *Path, OUT UINT64 *Size, OUT UINT8 *Head,
                        IN OUT UINTN *HeadLen)
{
  EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *fs;
  EFI_FILE_PROTOCOL *root = NULL, *f = NULL;
  UINT8 infoBuf[sizeof (EFI_FILE_INFO) + 512];
  UINTN isz = sizeof (infoBuf);
  EFI_STATUS st;

  st = gHpBS->HandleProtocol (Volume, &gHpSimpleFsGuid, (VOID **)&fs);

  if (EFI_ERROR (st)) return st;
  st = fs->OpenVolume (fs, &root);

  if (EFI_ERROR (st)) return st;
  st = root->Open (root, &f, (CHAR16 *)Path, EFI_FILE_MODE_READ, 0);
  root->Close (root);

  if (EFI_ERROR (st)) return st;
  st = f->GetInfo (f, &gHpFileInfoGuid, &isz, infoBuf);

  if (!EFI_ERROR (st)) {
    *Size = ((EFI_FILE_INFO *)infoBuf)->FileSize;
    if (((EFI_FILE_INFO *)infoBuf)->Attribute & EFI_FILE_DIRECTORY) st = EFI_INVALID_PARAMETER;
  }

  if (!EFI_ERROR (st) && Head && HeadLen && *HeadLen) st = f->Read (f, HeadLen, Head);
  f->Close (f);
  return st;
}

EFI_DEVICE_PATH_PROTOCOL *HpFileDevicePath (IN EFI_HANDLE Device, IN CONST CHAR16 *Path)
{
  EFI_DEVICE_PATH_PROTOCOL *base = NULL;
  UINTN baseSz, pathBytes, nodeLen;
  UINT8 *out, *p;

  if (EFI_ERROR (gHpBS->HandleProtocol (Device, &gHpDevicePathGuid, (VOID **)&base))) base = NULL;
  baseSz = DpSize (base);
  pathBytes = (HpStrLenW (Path) + 1) * sizeof (CHAR16);
  nodeLen = 4 + pathBytes;
  out = (UINT8 *)HpAllocZero (baseSz + nodeLen + 4);

  if (!out) return NULL;
  if (baseSz) HpMemCopy (out, base, baseSz);
  p = out + baseSz;
  p[0] = MEDIA_DEVICE_PATH;
  p[1] = MEDIA_FILEPATH_DP;
  p[2] = (UINT8)(nodeLen & 0xFF);
  p[3] = (UINT8)(nodeLen >> 8);
  HpMemCopy (p + 4, Path, pathBytes);
  p += nodeLen;
  p[0] = END_DEVICE_PATH_TYPE;
  p[1] = END_ENTIRE_DEVICE_PATH_SUBTYPE;
  p[2] = 4;
  p[3] = 0;
  return (EFI_DEVICE_PATH_PROTOCOL *)out;
}
