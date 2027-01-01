/**
 * @file    SbExport.c
 * @brief   Export a UEFI variable to a file on a volume.
 *
 * Reads the variable with the two-call GetVariable pattern and writes the
 * raw bytes through HpWriteFile. This is the real export path for PK, KEK,
 * db, and dbx. Authenticated updates still go through SetVariable; this
 * function only reads and stores.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#include <HyperProbe/HyperProbe.h>

/**
 * @brief Copy one NVRAM variable to a file.
 *
 * @param Name    Variable name, for example L"db".
 * @param Guid    Variable vendor GUID.
 * @param Volume  Volume to write on.
 * @param Path    Absolute path on that volume.
 * @return EFI_SUCCESS, or the GetVariable or write error.
 */
EFI_STATUS HpSbExportVariable(IN CONST CHAR16 *Name, IN EFI_GUID *Guid,
                              IN EFI_HANDLE Volume, IN CONST CHAR16 *Path)
{
  UINTN sz = 0;
  VOID *buf;
  EFI_STATUS st;

  if (Name == NULL || Guid == NULL || Path == NULL || gHpRT == NULL || gHpRT->GetVariable == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  st = gHpRT->GetVariable((CHAR16 *)Name, Guid, NULL, &sz, NULL);
  if (st != EFI_BUFFER_TOO_SMALL || sz == 0) return st;

  buf = HpAlloc(sz);
  if (!buf) return EFI_OUT_OF_RESOURCES;

  st = gHpRT->GetVariable((CHAR16 *)Name, Guid, NULL, &sz, buf);
  if (!EFI_ERROR(st)) st = HpWriteFile(Volume, Path, buf, sz);

  HpFree(buf);
  return st;
}
