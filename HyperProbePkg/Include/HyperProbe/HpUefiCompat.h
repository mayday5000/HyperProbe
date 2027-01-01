/** @file
  HpUefiCompat.h - Minimal, self-contained UEFI definitions used by the
  standalone (non-EDK2) build of HyperProbe.

  Only what HyperProbe needs is declared here. Names and layouts follow the
  UEFI 2.10 specification so that the same sources compile unchanged against
  real EDK2 headers (see HpBase.h). Written from the UEFI specification; no
  code copied from EDK2 or gnu-efi.

  SPDX-License-Identifier: GPL-3.0-only
  Author: Damian Andres Ulanowicz
**/
#ifndef HP_UEFI_COMPAT_H_
#define HP_UEFI_COMPAT_H_

typedef unsigned long long UINT64;
typedef signed long long INT64;
typedef unsigned int UINT32;
typedef signed int INT32;
typedef unsigned short UINT16;
typedef signed short INT16;
typedef unsigned char UINT8;
typedef signed char INT8;
typedef char CHAR8;

typedef unsigned short CHAR16; /* requires -fshort-wchar for L"" */
typedef UINT64 UINTN;
typedef INT64 INTN;
typedef unsigned char BOOLEAN;
typedef void VOID;
typedef UINTN EFI_STATUS;
typedef VOID *EFI_HANDLE;
typedef VOID *EFI_EVENT;
typedef UINTN EFI_TPL;
typedef UINT64 EFI_PHYSICAL_ADDRESS;
typedef UINT64 EFI_VIRTUAL_ADDRESS;

#define TRUE  ((BOOLEAN)1)
#define FALSE ((BOOLEAN)0)
#ifndef NULL
#define NULL ((VOID *)0)
#endif
#define IN
#define OUT
#define OPTIONAL
#define CONST  const
#define STATIC static
#define EFIAPI __attribute__ ((ms_abi))

typedef struct {
  UINT32 Data1;
  UINT16 Data2;
  UINT16 Data3;
  UINT8 Data4[8];
} EFI_GUID;

#define MAX_BIT                0x8000000000000000ULL
#define ENCODE_ERROR(a)        ((EFI_STATUS)(MAX_BIT | (a)))
#define EFI_ERROR(a)           (((INTN)(EFI_STATUS)(a)) < 0)
#define EFI_SUCCESS            ((EFI_STATUS)0)
#define EFI_LOAD_ERROR         ENCODE_ERROR (1)
#define EFI_INVALID_PARAMETER  ENCODE_ERROR (2)
#define EFI_UNSUPPORTED        ENCODE_ERROR (3)
#define EFI_BAD_BUFFER_SIZE    ENCODE_ERROR (4)
#define EFI_BUFFER_TOO_SMALL   ENCODE_ERROR (5)
#define EFI_NOT_READY          ENCODE_ERROR (6)
#define EFI_DEVICE_ERROR       ENCODE_ERROR (7)
#define EFI_OUT_OF_RESOURCES   ENCODE_ERROR (9)
#define EFI_NOT_FOUND          ENCODE_ERROR (14)
#define EFI_ACCESS_DENIED      ENCODE_ERROR (15)
#define EFI_ABORTED            ENCODE_ERROR (21)
#define EFI_SECURITY_VIOLATION ENCODE_ERROR (26)
#define EFI_COMPROMISED_DATA   ENCODE_ERROR (33)
#ifndef EFI_TIMEOUT
#define EFI_TIMEOUT ENCODE_ERROR (18)
#endif
#ifndef EFI_PROTOCOL_ERROR
#define EFI_PROTOCOL_ERROR ENCODE_ERROR (24)
#endif
#define EFI_INCOMPATIBLE_VERSION ENCODE_ERROR (25)

/* ---- Table header / time ---------------------------------------------- */
typedef struct {
  UINT64 Signature;
  UINT32 Revision;
  UINT32 HeaderSize;
  UINT32 CRC32;
  UINT32 Reserved;
} EFI_TABLE_HEADER;
typedef struct {
  UINT16 Year;
  UINT8 Month, Day, Hour, Minute, Second, Pad1;
  UINT32 Nanosecond;
  INT16 TimeZone;
  UINT8 Daylight, Pad2;
} EFI_TIME;

/* ---- Device path -------------------------------------------------------- */
typedef struct {
  UINT8 Type;
  UINT8 SubType;
  UINT8 Length[2];
} EFI_DEVICE_PATH_PROTOCOL;
#define MEDIA_DEVICE_PATH              0x04
#define MEDIA_FILEPATH_DP              0x04
#define END_DEVICE_PATH_TYPE           0x7F
#define END_ENTIRE_DEVICE_PATH_SUBTYPE 0xFF

/* ---- Memory ------------------------------------------------------------- */
typedef enum { AllocateAnyPages, AllocateMaxAddress, AllocateAddress, MaxAllocateType } EFI_ALLOCATE_TYPE;

typedef enum {
  EfiReservedMemoryType,
  EfiLoaderCode,
  EfiLoaderData,
  EfiBootServicesCode,
  EfiBootServicesData,
  EfiRuntimeServicesCode,
  EfiRuntimeServicesData,
  EfiConventionalMemory,
  EfiUnusableMemory,
  EfiACPIReclaimMemory,
  EfiACPIMemoryNVS,
  EfiMemoryMappedIO,
  EfiMemoryMappedIOPortSpace,
  EfiPalCode,
  EfiPersistentMemory,
  EfiUnacceptedMemoryType,
  EfiMaxMemoryType
} EFI_MEMORY_TYPE;
typedef struct {
  UINT32 Type;
  EFI_PHYSICAL_ADDRESS PhysicalStart;
  EFI_VIRTUAL_ADDRESS VirtualStart;
  UINT64 NumberOfPages;
  UINT64 Attribute;
} EFI_MEMORY_DESCRIPTOR;

typedef enum { AllHandles, ByRegisterNotify, ByProtocol } EFI_LOCATE_SEARCH_TYPE;
typedef enum { EfiResetCold, EfiResetWarm, EfiResetShutdown, EfiResetPlatformSpecific } EFI_RESET_TYPE;
#define EFI_OPEN_PROTOCOL_GET_PROTOCOL 0x00000002

/* ---- Console ------------------------------------------------------------ */
typedef struct {
  UINT16 ScanCode;
  CHAR16 UnicodeChar;
} EFI_INPUT_KEY;
typedef struct _EFI_SIMPLE_TEXT_INPUT_PROTOCOL EFI_SIMPLE_TEXT_INPUT_PROTOCOL;

struct _EFI_SIMPLE_TEXT_INPUT_PROTOCOL {
  EFI_STATUS (EFIAPI *Reset) (EFI_SIMPLE_TEXT_INPUT_PROTOCOL *This, BOOLEAN Ext);
  EFI_STATUS (EFIAPI *ReadKeyStroke) (EFI_SIMPLE_TEXT_INPUT_PROTOCOL *This, EFI_INPUT_KEY *Key);
  EFI_EVENT WaitForKey;
};

typedef struct {
  UINT32 KeyShiftState;
  UINT8 KeyToggleState;
} EFI_KEY_STATE;
typedef struct {
  EFI_INPUT_KEY Key;
  EFI_KEY_STATE KeyState;
} EFI_KEY_DATA;
typedef EFI_STATUS (EFIAPI *EFI_KEY_NOTIFY_FUNCTION) (EFI_KEY_DATA *KeyData);
typedef struct _EFI_SIMPLE_TEXT_INPUT_EX_PROTOCOL EFI_SIMPLE_TEXT_INPUT_EX_PROTOCOL;

struct _EFI_SIMPLE_TEXT_INPUT_EX_PROTOCOL {
  EFI_STATUS (EFIAPI *Reset) (EFI_SIMPLE_TEXT_INPUT_EX_PROTOCOL *This, BOOLEAN Ext);
  EFI_STATUS (EFIAPI *ReadKeyStrokeEx) (EFI_SIMPLE_TEXT_INPUT_EX_PROTOCOL *This, EFI_KEY_DATA *KeyData);
  EFI_EVENT WaitForKeyEx;

  EFI_STATUS (EFIAPI *SetState) (EFI_SIMPLE_TEXT_INPUT_EX_PROTOCOL *This, UINT8 *KeyToggleState);
  EFI_STATUS (EFIAPI *RegisterKeyNotify) (EFI_SIMPLE_TEXT_INPUT_EX_PROTOCOL *This, EFI_KEY_DATA *KeyData,
                                          EFI_KEY_NOTIFY_FUNCTION Fn, VOID **NotifyHandle);

  EFI_STATUS (EFIAPI *UnregisterKeyNotify) (EFI_SIMPLE_TEXT_INPUT_EX_PROTOCOL *This, VOID *NotifyHandle);
};
#define EFI_SHIFT_STATE_VALID     0x80000000
#define EFI_RIGHT_SHIFT_PRESSED   0x00000001
#define EFI_LEFT_SHIFT_PRESSED    0x00000002
#define EFI_RIGHT_CONTROL_PRESSED 0x00000004
#define EFI_LEFT_CONTROL_PRESSED  0x00000008
#define EFI_RIGHT_ALT_PRESSED     0x00000010
#define EFI_LEFT_ALT_PRESSED      0x00000020

#define SCAN_NULL            0x00
#define SCAN_UP              0x01
#define SCAN_DOWN            0x02
#define SCAN_RIGHT           0x03
#define SCAN_LEFT            0x04
#define SCAN_HOME            0x05
#define SCAN_END             0x06
#define SCAN_PAGE_UP         0x09
#define SCAN_PAGE_DOWN       0x0A
#define SCAN_F1              0x0B
#define SCAN_F10             0x14
#define SCAN_F12             0x16
#define SCAN_ESC             0x17
#define CHAR_BACKSPACE       0x0008
#define CHAR_LINEFEED        0x000A
#define CHAR_CARRIAGE_RETURN 0x000D

typedef struct {
  INT32 MaxMode;
  INT32 Mode;
  INT32 Attribute;
  INT32 CursorColumn;
  INT32 CursorRow;
  BOOLEAN CursorVisible;
} SIMPLE_TEXT_OUTPUT_MODE;
typedef struct _EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL;

struct _EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL {
  EFI_STATUS (EFIAPI *Reset) (EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *This, BOOLEAN Ext);
  EFI_STATUS (EFIAPI *OutputString) (EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *This, CHAR16 *String);
  EFI_STATUS (EFIAPI *TestString) (EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *This, CHAR16 *String);
  EFI_STATUS (EFIAPI *QueryMode) (EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *This, UINTN Mode, UINTN *Cols, UINTN *Rows);
  EFI_STATUS (EFIAPI *SetMode) (EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *This, UINTN Mode);
  EFI_STATUS (EFIAPI *SetAttribute) (EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *This, UINTN Attribute);
  EFI_STATUS (EFIAPI *ClearScreen) (EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *This);
  EFI_STATUS (EFIAPI *SetCursorPosition) (EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *This, UINTN Col, UINTN Row);
  EFI_STATUS (EFIAPI *EnableCursor) (EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *This, BOOLEAN Visible);
  SIMPLE_TEXT_OUTPUT_MODE *Mode;
};
#define EFI_BLACK            0x00
#define EFI_BLUE             0x01
#define EFI_GREEN            0x02
#define EFI_CYAN             0x03
#define EFI_RED              0x04
#define EFI_LIGHTGRAY        0x07
#define EFI_YELLOW           0x0E
#define EFI_WHITE            0x0F
#define EFI_BACKGROUND_BLACK 0x00
#define EFI_BACKGROUND_BLUE  0x10
#define EFI_BACKGROUND_CYAN  0x30
#define EFI_TEXT_ATTR(f, b)  ((f) | ((b) << 4))

/* ---- Runtime services --------------------------------------------------- */
typedef struct {
  EFI_TABLE_HEADER Hdr;
  VOID *GetTime, *SetTime, *GetWakeupTime, *SetWakeupTime, *SetVirtualAddressMap, *ConvertPointer;

  EFI_STATUS (EFIAPI *GetVariable) (CHAR16 *Name, EFI_GUID *Guid, UINT32 *Attr, UINTN *Size, VOID *Data);
  EFI_STATUS (EFIAPI *GetNextVariableName) (UINTN *NameSize, CHAR16 *Name, EFI_GUID *Guid);
  EFI_STATUS (EFIAPI *SetVariable) (CHAR16 *Name, EFI_GUID *Guid, UINT32 Attr, UINTN Size, VOID *Data);
  VOID *GetNextHighMonotonicCount;

  VOID (EFIAPI *ResetSystem) (EFI_RESET_TYPE Type, EFI_STATUS Status, UINTN Size, VOID *Data);
  VOID *UpdateCapsule, *QueryCapsuleCapabilities, *QueryVariableInfo;
} EFI_RUNTIME_SERVICES;

typedef VOID (EFIAPI *EFI_EVENT_NOTIFY) (EFI_EVENT Event, VOID *Context);
#define EVT_SIGNAL_EXIT_BOOT_SERVICES 0x00000201U
#define TPL_NOTIFY                    16U

/* ---- Boot services ------------------------------------------------------ */
typedef struct {
  EFI_TABLE_HEADER Hdr;
  VOID *RaiseTPL, *RestoreTPL;

  EFI_STATUS (EFIAPI *AllocatePages) (EFI_ALLOCATE_TYPE Type, EFI_MEMORY_TYPE MemType, UINTN Pages,
                                      EFI_PHYSICAL_ADDRESS *Mem);

  EFI_STATUS (EFIAPI *FreePages) (EFI_PHYSICAL_ADDRESS Mem, UINTN Pages);
  EFI_STATUS (EFIAPI *GetMemoryMap) (UINTN *Size, EFI_MEMORY_DESCRIPTOR *Map, UINTN *Key, UINTN *DescSize,
                                     UINT32 *DescVer);

  EFI_STATUS (EFIAPI *AllocatePool) (EFI_MEMORY_TYPE Type, UINTN Size, VOID **Buffer);
  EFI_STATUS (EFIAPI *FreePool) (VOID *Buffer);
  EFI_STATUS (EFIAPI *CreateEvent) (UINT32 Type, EFI_TPL NotifyTpl, EFI_EVENT_NOTIFY NotifyFunction,
                                    VOID *NotifyContext, EFI_EVENT *Event);
  VOID *SetTimer;

  EFI_STATUS (EFIAPI *WaitForEvent) (UINTN Count, EFI_EVENT *Events, UINTN *Index);
  VOID *SignalEvent, *CloseEvent, *CheckEvent;
  VOID *InstallProtocolInterface, *ReinstallProtocolInterface, *UninstallProtocolInterface;

  EFI_STATUS (EFIAPI *HandleProtocol) (EFI_HANDLE Handle, EFI_GUID *Protocol, VOID **Interface);
  VOID *Reserved;
  VOID *RegisterProtocolNotify;

  EFI_STATUS (EFIAPI *LocateHandle) (EFI_LOCATE_SEARCH_TYPE Type, EFI_GUID *Protocol, VOID *Key, UINTN *Size,
                                     EFI_HANDLE *Buffer);

  EFI_STATUS (EFIAPI *LocateDevicePath) (EFI_GUID *Protocol, EFI_DEVICE_PATH_PROTOCOL **DevicePath, EFI_HANDLE *Device);
  VOID *InstallConfigurationTable;

  EFI_STATUS (EFIAPI *LoadImage) (BOOLEAN BootPolicy, EFI_HANDLE Parent, EFI_DEVICE_PATH_PROTOCOL *Path, VOID *Src,
                                  UINTN SrcSize, EFI_HANDLE *Image);

  EFI_STATUS (EFIAPI *StartImage) (EFI_HANDLE Image, UINTN *ExitDataSize, CHAR16 **ExitData);
  EFI_STATUS (EFIAPI *Exit) (EFI_HANDLE Image, EFI_STATUS Status, UINTN ExitDataSize, CHAR16 *ExitData);
  EFI_STATUS (EFIAPI *UnloadImage) (EFI_HANDLE Image);
  EFI_STATUS (EFIAPI *ExitBootServices) (EFI_HANDLE Image, UINTN MapKey);
  VOID *GetNextMonotonicCount;

  EFI_STATUS (EFIAPI *Stall) (UINTN Microseconds);
  EFI_STATUS (EFIAPI *SetWatchdogTimer) (UINTN Timeout, UINT64 Code, UINTN DataSize, CHAR16 *Data);
  EFI_STATUS (EFIAPI *ConnectController) (EFI_HANDLE Controller, EFI_HANDLE *Driver,
                                          EFI_DEVICE_PATH_PROTOCOL *Remaining, BOOLEAN Recursive);
  VOID *DisconnectController;

  EFI_STATUS (EFIAPI *OpenProtocol) (EFI_HANDLE Handle, EFI_GUID *Protocol, VOID **Interface, EFI_HANDLE Agent,
                                     EFI_HANDLE Controller, UINT32 Attributes);
  VOID *CloseProtocol, *OpenProtocolInformation;
  VOID *ProtocolsPerHandle;

  EFI_STATUS (EFIAPI *LocateHandleBuffer) (EFI_LOCATE_SEARCH_TYPE Type, EFI_GUID *Protocol, VOID *Key, UINTN *Count,
                                           EFI_HANDLE **Buffer);

  EFI_STATUS (EFIAPI *LocateProtocol) (EFI_GUID *Protocol, VOID *Registration, VOID **Interface);
  VOID *InstallMultipleProtocolInterfaces, *UninstallMultipleProtocolInterfaces;
  VOID *CalculateCrc32;

  VOID (EFIAPI *CopyMem) (VOID *Dst, VOID *Src, UINTN Len);
  VOID (EFIAPI *SetMem) (VOID *Buf, UINTN Len, UINT8 Value);
  VOID *CreateEventEx;
} EFI_BOOT_SERVICES;

/* Graphics Output Protocol (UEFI 2.10 12.9) - used by the GOP UI renderer. */
typedef enum {
  PixelRedGreenBlueReserved8BitPerColor,
  PixelBlueGreenRedReserved8BitPerColor,
  PixelBitMask,
  PixelBltOnly,
  PixelFormatMax
} EFI_GRAPHICS_PIXEL_FORMAT;
typedef struct {
  UINT32 RedMask, GreenMask, BlueMask, ReservedMask;
} EFI_PIXEL_BITMASK;
typedef struct {
  UINT32 Version, HorizontalResolution, VerticalResolution;
  EFI_GRAPHICS_PIXEL_FORMAT PixelFormat;
  EFI_PIXEL_BITMASK PixelInformation;
  UINT32 PixelsPerScanLine;
} EFI_GRAPHICS_OUTPUT_MODE_INFORMATION;
typedef struct {
  UINT32 MaxMode, Mode;
  EFI_GRAPHICS_OUTPUT_MODE_INFORMATION *Info;
  UINTN SizeOfInfo;
  EFI_PHYSICAL_ADDRESS FrameBufferBase;
  UINTN FrameBufferSize;
} EFI_GRAPHICS_OUTPUT_PROTOCOL_MODE;
typedef struct _EFI_GRAPHICS_OUTPUT_PROTOCOL EFI_GRAPHICS_OUTPUT_PROTOCOL;

struct _EFI_GRAPHICS_OUTPUT_PROTOCOL {
  EFI_STATUS (EFIAPI *QueryMode) (EFI_GRAPHICS_OUTPUT_PROTOCOL *This, UINT32 ModeNumber, UINTN *SizeOfInfo,
                                  EFI_GRAPHICS_OUTPUT_MODE_INFORMATION **Info);

  EFI_STATUS (EFIAPI *SetMode) (EFI_GRAPHICS_OUTPUT_PROTOCOL *This, UINT32 ModeNumber);
  VOID *Blt;
  EFI_GRAPHICS_OUTPUT_PROTOCOL_MODE *Mode;
};
typedef struct {
  EFI_GUID VendorGuid;
  VOID *VendorTable;
} EFI_CONFIGURATION_TABLE;

typedef struct {
  EFI_TABLE_HEADER Hdr;
  CHAR16 *FirmwareVendor;
  UINT32 FirmwareRevision;
  EFI_HANDLE ConsoleInHandle;
  EFI_SIMPLE_TEXT_INPUT_PROTOCOL *ConIn;
  EFI_HANDLE ConsoleOutHandle;
  EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *ConOut;
  EFI_HANDLE StandardErrorHandle;
  EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *StdErr;
  EFI_RUNTIME_SERVICES *RuntimeServices;
  EFI_BOOT_SERVICES *BootServices;
  UINTN NumberOfTableEntries;
  EFI_CONFIGURATION_TABLE *ConfigurationTable;
} EFI_SYSTEM_TABLE;

/* ---- Loaded image / file system ---------------------------------------- */
typedef struct {
  UINT32 Revision;
  EFI_HANDLE ParentHandle;
  EFI_SYSTEM_TABLE *SystemTable;
  EFI_HANDLE DeviceHandle;
  EFI_DEVICE_PATH_PROTOCOL *FilePath;
  VOID *Reserved;
  UINT32 LoadOptionsSize;
  VOID *LoadOptions;
  VOID *ImageBase;
  UINT64 ImageSize;
  EFI_MEMORY_TYPE ImageCodeType;
  EFI_MEMORY_TYPE ImageDataType;
  VOID *Unload;
} EFI_LOADED_IMAGE_PROTOCOL;

typedef struct _EFI_FILE_PROTOCOL EFI_FILE_PROTOCOL;

struct _EFI_FILE_PROTOCOL {
  UINT64 Revision;

  EFI_STATUS (EFIAPI *Open) (EFI_FILE_PROTOCOL *This, EFI_FILE_PROTOCOL **New, CHAR16 *Name, UINT64 Mode, UINT64 Attr);
  EFI_STATUS (EFIAPI *Close) (EFI_FILE_PROTOCOL *This);
  EFI_STATUS (EFIAPI *Delete) (EFI_FILE_PROTOCOL *This);
  EFI_STATUS (EFIAPI *Read) (EFI_FILE_PROTOCOL *This, UINTN *Size, VOID *Buffer);
  EFI_STATUS (EFIAPI *Write) (EFI_FILE_PROTOCOL *This, UINTN *Size, VOID *Buffer);
  EFI_STATUS (EFIAPI *GetPosition) (EFI_FILE_PROTOCOL *This, UINT64 *Pos);
  EFI_STATUS (EFIAPI *SetPosition) (EFI_FILE_PROTOCOL *This, UINT64 Pos);
  EFI_STATUS (EFIAPI *GetInfo) (EFI_FILE_PROTOCOL *This, EFI_GUID *Type, UINTN *Size, VOID *Buffer);
  EFI_STATUS (EFIAPI *SetInfo) (EFI_FILE_PROTOCOL *This, EFI_GUID *Type, UINTN Size, VOID *Buffer);
  EFI_STATUS (EFIAPI *Flush) (EFI_FILE_PROTOCOL *This);
};
#define EFI_FILE_MODE_READ   0x0000000000000001ULL
#define EFI_FILE_MODE_WRITE  0x0000000000000002ULL
#define EFI_FILE_MODE_CREATE 0x8000000000000000ULL
#define EFI_FILE_DIRECTORY   0x0000000000000010ULL

typedef struct {
  UINT64 Size;
  UINT64 FileSize;
  UINT64 PhysicalSize;
  EFI_TIME CreateTime;
  EFI_TIME LastAccessTime;
  EFI_TIME ModificationTime;
  UINT64 Attribute;
  CHAR16 FileName[1];
} EFI_FILE_INFO;
typedef struct {
  UINT64 Size;
  BOOLEAN ReadOnly;
  UINT64 VolumeSize;
  UINT64 FreeSpace;
  UINT32 BlockSize;
  CHAR16 VolumeLabel[1];
} EFI_FILE_SYSTEM_INFO;

typedef struct _EFI_SIMPLE_FILE_SYSTEM_PROTOCOL EFI_SIMPLE_FILE_SYSTEM_PROTOCOL;

struct _EFI_SIMPLE_FILE_SYSTEM_PROTOCOL {
  UINT64 Revision;

  EFI_STATUS (EFIAPI *OpenVolume) (EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *This, EFI_FILE_PROTOCOL **Root);
};

/* ---- RAM disk (UEFI 2.6+) ---------------------------------------------- */
typedef struct {
  EFI_STATUS (EFIAPI *Register) (UINT64 Base, UINT64 Size, EFI_GUID *Type, EFI_DEVICE_PATH_PROTOCOL *Parent,
                                 EFI_DEVICE_PATH_PROTOCOL **DevicePath);

  EFI_STATUS (EFIAPI *Unregister) (EFI_DEVICE_PATH_PROTOCOL *DevicePath);
} EFI_RAM_DISK_PROTOCOL;

/* ---- Variable attributes ------------------------------------------------ */
#define EFI_VARIABLE_NON_VOLATILE                          0x00000001
#define EFI_VARIABLE_BOOTSERVICE_ACCESS                    0x00000002
#define EFI_VARIABLE_RUNTIME_ACCESS                        0x00000004
#define EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS 0x00000020

#endif /* HP_UEFI_COMPAT_H_ */
