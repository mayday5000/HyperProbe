/** @file
  BootTarget.c - Launch the selected guest boot target from UEFI.

  Supported kinds:
    .efi    LoadImage/StartImage (shim, grub, systemd-boot, UKI, Windows bootmgfw)
    kernel  Linux EFI-stub bzImage/UKI with cmdline + initrd= (no bootloader)
    .iso    Loaded into EfiReservedMemoryType pages and registered as a virtual
            CD through EFI_RAM_DISK_PROTOCOL. The firmware's El Torito + FAT
            drivers then expose its ESP and we start \EFI\BOOT\BOOTX64.EFI.
            RamDiskDxe also publishes an ACPI NFIT entry, so a Linux guest can
            find the medium again as /dev/pmemN (CONFIG_ACPI_NFIT=y).

  In phase 2+ this runs after the VMM has virtualised the current CPU, so
  everything from here on (shim -> grub -> kernel) executes as the guest.

  Spec: UEFI 2.10, §7.4 (LoadImage/StartImage), §13.4 (RAM Disk Protocol).

  SPDX-License-Identifier: GPL-3.0-only
  Author: Damian Andres Ulanowicz
**/
#include <HyperProbe/HyperProbe.h>

/* -------------------------------------------------------------------------- */
/* Constants                                                                  */
/* -------------------------------------------------------------------------- */
enum {
    HP_LOAD_OPTIONS_CHARS    = 600u,
    HP_KERNEL_CMDLINE_CHARS  = 700u,
    HP_DEVICE_PATH_NODE_MIN  = 4u,
    HP_DEVICE_PATH_MAX_BYTES = 4096u
};

STATIC CONST CHAR16 kDefaultEfiLoader[] = L"\\EFI\\BOOT\\BOOTX64.EFI";

/* -------------------------------------------------------------------------- */
/* Device-path helpers                                                        */
/* -------------------------------------------------------------------------- */
STATIC UINTN DevicePathLength(CONST EFI_DEVICE_PATH_PROTOCOL *devicePath)
{
    CONST UINT8 *start  = (CONST UINT8 *)devicePath;
    CONST UINT8 *cursor = start;

    if (devicePath == NULL) {
        return 0;
    }

    while ((UINTN)(cursor - start) + HP_DEVICE_PATH_NODE_MIN <= HP_DEVICE_PATH_MAX_BYTES &&
           !(cursor[0] == END_DEVICE_PATH_TYPE &&
             cursor[1] == END_ENTIRE_DEVICE_PATH_SUBTYPE)) {
        UINTN nodeLength = cursor[2] | (cursor[3] << 8);

        /* Guard against a corrupt node that would loop forever or overrun max length. */
        if (nodeLength < HP_DEVICE_PATH_NODE_MIN ||
            (UINTN)(cursor - start) + nodeLength > HP_DEVICE_PATH_MAX_BYTES) {
            break;
        }

        cursor += nodeLength;
    }

    return (UINTN)(cursor - start);
}

/* -------------------------------------------------------------------------- */
/* EFI image launcher                                                         */
/* -------------------------------------------------------------------------- */
/**
 * @brief Start efi image.
 */
STATIC EFI_STATUS StartEfiImage(EFI_HANDLE volume,
                                  CONST CHAR16 *path,
                                  CONST CHAR8 *cmdline)
{
    EFI_DEVICE_PATH_PROTOCOL *devicePath;
    EFI_HANDLE image = NULL;
    EFI_STATUS status;
    UINTN exitDataSize = 0;
    CHAR16 *exitData = NULL;
    STATIC CHAR16 loadOptions[HP_LOAD_OPTIONS_CHARS];

    devicePath = HpFileDevicePath(volume, path);

    if (devicePath == NULL) {
        return EFI_OUT_OF_RESOURCES;
    }

    HP_INFO("LoadImage %ls\n", path);
    status = gHpBS->LoadImage(FALSE, gHpImage, devicePath, NULL, 0, &image);
    HpFree(devicePath);

    /* Secure Boot can reject the image before it ever runs. */
    if (status == EFI_SECURITY_VIOLATION || status == EFI_ACCESS_DENIED) {
        HP_ERR("LoadImage(%ls) rejected by Secure Boot policy (%lx): "
               "image not in db / hash in dbx / SBAT revoked\n",
               path, status);
        HP_ERR("  hint: 'sb' in the console shows db/dbx/MOK state; "
               "firmware may still have loaded it (status %lx)\n",
               status);

        if (status == EFI_SECURITY_VIOLATION && image != NULL) {
            gHpBS->UnloadImage(image);
        }

        return status;
    }

    if (EFI_ERROR(status)) {
        HP_ERR("LoadImage failed: %lx\n", status);
        return status;
    }

    /* Attach the command line when the caller supplied one. */
    if (cmdline != NULL && cmdline[0] != '\0') {
        EFI_LOADED_IMAGE_PROTOCOL *loadedImage = NULL;

        if (!EFI_ERROR(gHpBS->HandleProtocol(image,
                                             &gHpLoadedImageGuid,
                                             (VOID **)&loadedImage))) {
            HpAsciiToWide(loadOptions, HP_ARRAY_SIZE(loadOptions), cmdline);
            loadedImage->LoadOptions = loadOptions;
            loadedImage->LoadOptionsSize =
                (UINT32)((HpStrLenW(loadOptions) + 1) * sizeof(CHAR16));
        }
    }

    HP_INFO("StartImage %ls%s%s\n",
            path,
            (cmdline != NULL && cmdline[0] != '\0') ? " options: " : "",
            (cmdline != NULL) ? cmdline : "");

    status = gHpBS->StartImage(image, &exitDataSize, &exitData);

    if (exitData != NULL) {
        HP_WARN("image exit data: %ls\n", exitData);
        gHpBS->FreePool(exitData);
    }

    return status;
}

/* -------------------------------------------------------------------------- */
/* ISO / El Torito launcher                                                   */
/* -------------------------------------------------------------------------- */
/**
 * @brief Start iso.
 */
STATIC EFI_STATUS StartIso(EFI_HANDLE volume,
                             CONST CHAR16 *path,
                             CONST CHAR16 *loader)
{
    EFI_RAM_DISK_PROTOCOL *ramDisk = NULL;
    EFI_DEVICE_PATH_PROTOCOL *ramDiskPath = NULL;
    EFI_DEVICE_PATH_PROTOCOL *tmp;
    EFI_HANDLE ramDiskHandle = NULL;
    EFI_HANDLE *handles = NULL;
    UINTN handleCount = 0;
    UINTN ramDiskPathLength;
    UINTN i;
    VOID *data = NULL;
    UINTN size = 0;
    EFI_STATUS status;
    CONST CHAR16 *loaderPath;

    status = gHpBS->LocateProtocol(&gHpRamDiskGuid, NULL, (VOID **)&ramDisk);

    if (EFI_ERROR(status)) {
        HP_ERR("firmware has no EFI_RAM_DISK_PROTOCOL (RamDiskDxe); cannot mount ISO\n");
        return status;
    }

    status = HpReadFile(volume, path, &data, &size, EfiReservedMemoryType);

    if (EFI_ERROR(status)) {
        HP_ERR("cannot read %ls: %lx\n", path, status);
        return status;
    }

    status = ramDisk->Register((UINT64)(UINTN)data,
                               size,
                               &gHpVirtualCdGuid,
                               NULL,
                               &ramDiskPath);

    if (EFI_ERROR(status)) {
        HP_ERR("RamDisk Register failed: %lx\n", status);
        HpFreePages(data, HP_PAGES(size + 1));
        return status;
    }

    HP_INFO("ISO %ls registered as virtual CD (%u MiB at 0x%lx)\n",
            path,
            (UINT32)(size >> 20),
            (UINT64)(UINTN)data);

    /* Connect the new device path so El Torito and FAT drivers bind. */
    tmp = ramDiskPath;

    if (!EFI_ERROR(gHpBS->LocateDevicePath(&gHpDevicePathGuid, &tmp, &ramDiskHandle))) {
        gHpBS->ConnectController(ramDiskHandle, NULL, NULL, TRUE);
    }

    /* Find the Simple File System handle whose device path is under the RAM disk. */
    ramDiskPathLength = DevicePathLength(ramDiskPath);
    status = gHpBS->LocateHandleBuffer(ByProtocol,
                                       &gHpSimpleFsGuid,
                                       NULL,
                                       &handleCount,
                                       &handles);

    if (EFI_ERROR(status)) {
        if (ramDisk->Unregister != NULL && ramDiskPath != NULL) {
            ramDisk->Unregister(ramDiskPath);
        }
        HpFreePages(data, HP_PAGES(size + 1));
        return status;
    }

    status = EFI_NOT_FOUND;
    loaderPath = (loader != NULL && loader[0] != L'\0') ? loader : kDefaultEfiLoader;

    for (i = 0; i < handleCount; i++) {
        EFI_DEVICE_PATH_PROTOCOL *handlePath = NULL;

        if (EFI_ERROR(gHpBS->HandleProtocol(handles[i],
                                            &gHpDevicePathGuid,
                                            (VOID **)&handlePath))) {
            continue;
        }

        /* The handle's path must start with the RAM-disk path. */
        if (DevicePathLength(handlePath) >= ramDiskPathLength &&
            HpMemCmp(handlePath, ramDiskPath, ramDiskPathLength) == 0) {
            status = StartEfiImage(handles[i], loaderPath, NULL);
            break;
        }
    }

    HpFree(handles);

    if (status == EFI_NOT_FOUND) {
        HP_ERR("no EFI-bootable El Torito image found inside %ls\n", path);
        if (ramDisk->Unregister != NULL && ramDiskPath != NULL) {
            ramDisk->Unregister(ramDiskPath);
        }
        HpFreePages(data, HP_PAGES(size + 1));
    }

    return status;
}

/* -------------------------------------------------------------------------- */
/* Public entry point                                                         */
/* -------------------------------------------------------------------------- */
/**
 * @brief Boot target.
 */
EFI_STATUS HpBootTarget(IN EFI_HANDLE Volume,
                        IN CONST CHAR16 *Path,
                        IN CONST HP_TARGET *T OPTIONAL,
                        IN CONST HP_CONFIG *Cfg)
{
    HP_TARGET_KIND kind = (T != NULL) ? T->Kind : HpKindNone;

    (VOID)Cfg;

    /* Infer the kind from the file extension when the config did not say. */
    if (kind == HpKindNone) {
        kind = HpEndsWithIW(Path, L".iso") ? HpKindIso : HpKindEfi;
    }

    HpPrint("\nHYPERPROBE: BOOT %s %ls\n", HpTargetKindName(kind), Path);

    switch (kind) {
    case HpKindIso:
        return StartIso(Volume, Path, (T != NULL) ? T->Loader : L"");

    case HpKindEfi:
        return StartEfiImage(Volume, Path, (T != NULL) ? T->Cmdline : NULL);

    case HpKindKernel: {
        /* EFI stub: initrd=\path is resolved by the stub on the kernel volume. */
        CHAR8 cmdline[HP_KERNEL_CMDLINE_CHARS];
        CHAR8 initrd[HP_PATH_MAX];

        if (T == NULL) {
            return EFI_INVALID_PARAMETER;
        }

        HpWideToAscii(initrd, sizeof(initrd), T->Initrd);
        HpSPrint(cmdline,
                 sizeof(cmdline),
                 "%s%s %s",
                 (initrd[0] != '\0') ? "initrd=" : "",
                 initrd,
                 T->Cmdline);

        return StartEfiImage(Volume, Path, cmdline);
    }

    default:
        HP_ERR("target kind '%s' is executed by the host tooling "
               "(hyperprobe_tools), not by HyperProbe.efi\n",
               HpTargetKindName(kind));
        return EFI_UNSUPPORTED;
    }
}
