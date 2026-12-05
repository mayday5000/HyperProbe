/** @file
  BootTarget.c - Launch the selected guest boot target from UEFI.

    .efi    LoadImage/StartImage (shim, grub, systemd-boot, UKI, Windows bootmgfw)
    kernel  Linux EFI-stub bzImage/UKI with cmdline + initrd= (no bootloader)
    .iso    loaded into EfiReservedMemoryType pages and registered as a virtual
            CD through EFI_RAM_DISK_PROTOCOL; the firmware's El Torito + FAT
            drivers then expose its ESP and we start \EFI\BOOT\BOOTX64.EFI.
            RamDiskDxe also publishes an ACPI NFIT entry, so a Linux guest can
            find the medium again as /dev/pmemN (CONFIG_ACPI_NFIT=y) - needed
            by live ISOs (casper/dracut) after ExitBootServices.

  In phase 2+ this runs *after* the VMM has virtualised the current CPU, so
  everything from here on (shim -> grub -> kernel) executes as the guest.

  SPDX-License-Identifier: MIT
  Author: Damian Andres Ulanowicz
**/
#include <HyperProbe/HyperProbe.h>

STATIC UINTN DpLen (CONST EFI_DEVICE_PATH_PROTOCOL *D)
{
  CONST UINT8 *p = (CONST UINT8 *)D;
  while (!(p[0] == END_DEVICE_PATH_TYPE && p[1] == END_ENTIRE_DEVICE_PATH_SUBTYPE)) {
    UINTN l = p[2] | (p[3] << 8);
    if (l < 4) break;
    p += l;
  }
  return (UINTN)(p - (CONST UINT8 *)D);
}

STATIC EFI_STATUS StartEfi (EFI_HANDLE Vol, CONST CHAR16 *Path, CONST CHAR8 *Cmdline)
{
  EFI_DEVICE_PATH_PROTOCOL *dp = HpFileDevicePath (Vol, Path);
  EFI_HANDLE img = NULL;
  EFI_STATUS st;
  UINTN exitSz = 0;
  CHAR16 *exitData = NULL;
  STATIC CHAR16 opts[600];
  if (!dp) return EFI_OUT_OF_RESOURCES;
  HP_INFO ("LoadImage %ls\n", Path);
  st = gHpBS->LoadImage (FALSE, gHpImage, dp, NULL, 0, &img);
  HpFree (dp);
  if (st == EFI_SECURITY_VIOLATION || st == EFI_ACCESS_DENIED) {
    HP_ERR ("LoadImage(%ls) rejected by Secure Boot policy (%lx): image not in db / hash in dbx / SBAT revoked\n", Path,
            st);
    HP_ERR ("  hint: 'sb' in the console shows db/dbx/MOK state; firmware may still have loaded it (status %lx)\n", st);
    if (st == EFI_SECURITY_VIOLATION && img) gHpBS->UnloadImage (img);
    return st;
  }
  if (EFI_ERROR (st)) {
    HP_ERR ("LoadImage failed: %lx\n", st);
    return st;
  }
  if (Cmdline && Cmdline[0]) {
    EFI_LOADED_IMAGE_PROTOCOL *li = NULL;
    if (!EFI_ERROR (gHpBS->HandleProtocol (img, &gHpLoadedImageGuid, (VOID **)&li))) {
      HpAsciiToWide (opts, HP_ARRAY_SIZE (opts), Cmdline);
      li->LoadOptions = opts;
      li->LoadOptionsSize = (UINT32)((HpStrLenW (opts) + 1) * sizeof (CHAR16));
    }
  }
  HP_INFO ("StartImage %ls%s%s\n", Path, Cmdline && Cmdline[0] ? " options: " : "", Cmdline ? Cmdline : "");
  st = gHpBS->StartImage (img, &exitSz, &exitData);
  if (exitData) {
    HP_WARN ("image exit data: %ls\n", exitData);
    gHpBS->FreePool (exitData);
  }
  return st;
}

STATIC EFI_STATUS StartIso (EFI_HANDLE Vol, CONST CHAR16 *Path, CONST CHAR16 *Loader)
{
  EFI_RAM_DISK_PROTOCOL *rd = NULL;
  VOID *data = NULL;
  UINTN size = 0, n = 0, i, rdLen;
  EFI_DEVICE_PATH_PROTOCOL *rdDp = NULL, *tmp;
  EFI_HANDLE rdHandle = NULL, *hs = NULL;
  EFI_STATUS st;

  st = gHpBS->LocateProtocol (&gHpRamDiskGuid, NULL, (VOID **)&rd);
  if (EFI_ERROR (st)) {
    HP_ERR ("firmware has no EFI_RAM_DISK_PROTOCOL (RamDiskDxe); cannot mount ISO\n");
    return st;
  }
  st = HpReadFile (Vol, Path, &data, &size, EfiReservedMemoryType);
  if (EFI_ERROR (st)) {
    HP_ERR ("cannot read %ls: %lx\n", Path, st);
    return st;
  }
  st = rd->Register ((UINT64)(UINTN)data, size, &gHpVirtualCdGuid, NULL, &rdDp);
  if (EFI_ERROR (st)) {
    HP_ERR ("RamDisk Register failed: %lx\n", st);
    return st;
  }
  HP_INFO ("ISO %ls registered as virtual CD (%u MiB at 0x%lx)\n", Path, (UINT32)(size >> 20), (UINT64)(UINTN)data);

  tmp = rdDp;
  if (!EFI_ERROR (gHpBS->LocateDevicePath (&gHpDevicePathGuid, &tmp, &rdHandle)))
    gHpBS->ConnectController (rdHandle, NULL, NULL, TRUE); /* El Torito -> FAT */

  rdLen = DpLen (rdDp);
  st = gHpBS->LocateHandleBuffer (ByProtocol, &gHpSimpleFsGuid, NULL, &n, &hs);
  if (EFI_ERROR (st)) return st;
  st = EFI_NOT_FOUND;
  for (i = 0; i < n; i++) {
    EFI_DEVICE_PATH_PROTOCOL *dp = NULL;
    if (EFI_ERROR (gHpBS->HandleProtocol (hs[i], &gHpDevicePathGuid, (VOID **)&dp))) continue;
    if (DpLen (dp) >= rdLen && HpMemCmp (dp, rdDp, rdLen) == 0) {
      st = StartEfi (hs[i], Loader[0] ? Loader : L"\\EFI\\BOOT\\BOOTX64.EFI", NULL);
      break;
    }
  }
  HpFree (hs);
  if (st == EFI_NOT_FOUND) HP_ERR ("no EFI-bootable El Torito image found inside %ls\n", Path);
  return st;
}

EFI_STATUS HpBootTarget (IN EFI_HANDLE Volume, IN CONST CHAR16 *Path, IN CONST HP_TARGET *T OPTIONAL,
                         IN CONST HP_CONFIG *Cfg)
{
  HP_TARGET_KIND kind = T ? T->Kind : HpKindNone;
  (VOID) Cfg;
  if (kind == HpKindNone) kind = HpEndsWithIW (Path, L".iso") ? HpKindIso : HpKindEfi;
  HpPrint ("\nHYPERPROBE: BOOT %s %ls\n", HpTargetKindName (kind), Path);
  switch (kind) {
    case HpKindIso: return StartIso (Volume, Path, T ? T->Loader : L"");
    case HpKindEfi: return StartEfi (Volume, Path, T ? T->Cmdline : NULL);
    case HpKindKernel: {
      /* EFI stub: initrd=\path is resolved by the stub on the kernel's own volume. */
      CHAR8 cmd[700];
      CHAR8 initrd[HP_PATH_MAX];
      HpWideToAscii (initrd, sizeof (initrd), T->Initrd);
      HpSPrint (cmd, sizeof (cmd), "%s%s %s", initrd[0] ? "initrd=" : "", initrd, T->Cmdline);
      return StartEfi (Volume, Path, cmd);
    }
    default:
      HP_ERR ("target kind '%s' is executed by the host tooling (hyperprobe_tools), not by HyperProbe.efi\n",
              HpTargetKindName (kind));
      return EFI_UNSUPPORTED;
  }
}
