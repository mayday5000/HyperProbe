/**
 * @file    SbUpdate.c
 * @brief   Gated update of a Secure Boot authenticated variable (PK/KEK/db/dbx).
 *
 * Validates that the caller passes a plausible EFI_VARIABLE_AUTHENTICATION_2
 * header (16-byte EFI_TIME + 24-byte WIN_CERTIFICATE_UEFI_GUID carrying
 * EFI_CERT_TYPE_PKCS7_GUID) and sets the authenticated-write attribute bit
 * before calling RuntimeServices->SetVariable.
 *
 * Spec: UEFI 2.10, Section 8.2.2 (Using the EFI_VARIABLE_AUTHENTICATION_2 descriptor).
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Author: Damian Andres Ulanowicz
 */
#include <HyperProbe/HyperProbe.h>

enum {
  kAuthTimeSize         = 16u, /* sizeof(EFI_TIME) */
  kWinCertUefiGuidSize  = 24u, /* dwLength(4) + wRevision(2) + wCertificateType(2) + CertType(16) */
  kAuth2HeaderMinBytes  = kAuthTimeSize + kWinCertUefiGuidSize,
  kWinCertRevision      = 0x0200u,
  kWinCertTypeEfiGuid   = 0x0EF1u
};

/* EFI_CERT_TYPE_PKCS7_GUID: 4AAFD29D-68DF-49EE-8AA9-347D375665A7 */
STATIC CONST EFI_GUID kCertTypePkcs7Guid = {
  0x4AAFD29D, 0x68DF, 0x49EE, {0x8A, 0xA9, 0x34, 0x7D, 0x37, 0x56, 0x65, 0xA7}
};

/**
 * @brief Update one authenticated Secure Boot key store.
 *
 * Rejects payloads shorter than a valid EFI_VARIABLE_AUTHENTICATION_2 header,
 * payloads whose WIN_CERTIFICATE_UEFI_GUID header is malformed or non-PKCS7,
 * or calls missing EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS.
 *
 * @param Name  Variable name (e.g. L"db", L"dbx", L"KEK", L"PK").
 * @param Guid  Vendor GUID.
 * @param Attr  Attributes (must include EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS).
 * @param Data  Authenticated payload.
 * @param Size  Payload size in bytes.
 * @return EFI_SUCCESS, EFI_SECURITY_VIOLATION, or the SetVariable status.
 */
EFI_STATUS HpSbUpdateVariable (IN CONST CHAR16 *Name, IN EFI_GUID *Guid, IN UINT32 Attr,
                               IN CONST VOID *Data, IN UINTN Size)
{
  CONST UINT8 *bytes;
  UINT32       dwLength;
  UINT16       wRevision;
  UINT16       wCertType;
  EFI_GUID     certGuid;

  if (Name == NULL || Guid == NULL || Data == NULL || Size < kAuth2HeaderMinBytes) {
    return EFI_SECURITY_VIOLATION;
  }

  if ((Attr & EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS) == 0) {
    return EFI_SECURITY_VIOLATION;
  }

  bytes = (CONST UINT8 *)Data;
  HpMemCopy(&dwLength, bytes + kAuthTimeSize + 0, sizeof(dwLength));
  HpMemCopy(&wRevision, bytes + kAuthTimeSize + 4, sizeof(wRevision));
  HpMemCopy(&wCertType, bytes + kAuthTimeSize + 6, sizeof(wCertType));
  HpMemCopy(&certGuid, bytes + kAuthTimeSize + 8, sizeof(certGuid));

  if (dwLength < kWinCertUefiGuidSize || (UINTN)dwLength > Size - kAuthTimeSize) {
    return EFI_SECURITY_VIOLATION;
  }

  if (wRevision != kWinCertRevision || wCertType != kWinCertTypeEfiGuid) {
    return EFI_SECURITY_VIOLATION;
  }

  if (!HpGuidEq(&certGuid, &kCertTypePkcs7Guid)) {
    return EFI_SECURITY_VIOLATION;
  }

  if (gHpRT == NULL || gHpRT->SetVariable == NULL) {
    return EFI_UNSUPPORTED;
  }

  return gHpRT->SetVariable((CHAR16 *)Name, Guid, Attr, Size, (VOID *)Data);
}
