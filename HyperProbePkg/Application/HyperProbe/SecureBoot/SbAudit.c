/** @file
  SbAudit.c - Secure Boot / measured boot state audit (pre-ExitBootServices).

  Reads the UEFI global and db variables, shim's MOK/SBAT variables, and
  checks for TCG2 (TPM 2.0) support, so a failing shim -> grub -> kernel
  chain can be explained before (and while) it runs. Phase 3 adds runtime
  tracing of GetVariable/SetVariable and LoadImage verdicts from the VMM.

  SPDX-License-Identifier: MIT
  Author: Damian Andres Ulanowicz
**/
#include <HyperProbe/HyperProbe.h>

STATIC EFI_GUID mCertX509 = {0xA5C059A1, 0x94E4, 0x4AA7, {0x87, 0xB5, 0xAB, 0x15, 0x5C, 0x2B, 0xF0, 0x72}};
STATIC EFI_GUID mCertSha256 = {0xC1C41626, 0x504C, 0x4092, {0xAC, 0xA9, 0x41, 0xF9, 0x36, 0x93, 0x43, 0x28}};

typedef struct {
  EFI_GUID SignatureType;
  UINT32 SignatureListSize;
  UINT32 SignatureHeaderSize;
  UINT32 SignatureSize;
} HP_ESL;

STATIC EFI_STATUS GetVar (CONST CHAR16 *Name, EFI_GUID *Guid, VOID **Data, UINTN *Size, UINT32 *Attr)
{
  UINTN sz = 0;
  EFI_STATUS st;
  *Data = NULL;
  *Size = 0;
  st = gHpRT->GetVariable ((CHAR16 *)Name, Guid, Attr, &sz, NULL);
  if (st == EFI_SUCCESS) return EFI_NOT_FOUND; /* zero-length variable: nothing to report */
  if (st != EFI_BUFFER_TOO_SMALL) return st;
  *Data = HpAlloc (sz + 1);
  if (!*Data) return EFI_OUT_OF_RESOURCES;
  st = gHpRT->GetVariable ((CHAR16 *)Name, Guid, Attr, &sz, *Data);
  if (EFI_ERROR (st)) {
    HpFree (*Data);
    *Data = NULL;
    return st;
  }
  *Size = sz;
  return EFI_SUCCESS;
}

STATIC INTN GetU8 (CONST CHAR16 *Name, EFI_GUID *Guid)
{
  VOID *d;
  UINTN sz;
  INTN v;
  if (EFI_ERROR (GetVar (Name, Guid, &d, &sz, NULL)) || !sz) return -1;
  v = *(UINT8 *)d;
  HpFree (d);
  return v;
}

STATIC VOID DumpDb (CONST CHAR16 *Name, EFI_GUID *Guid, BOOLEAN Verbose)
{
  VOID *d;
  UINTN sz, off = 0, x509 = 0, sha = 0, other = 0;
  UINT32 attr = 0;
  EFI_STATUS st = GetVar (Name, Guid, &d, &sz, &attr);
  if (EFI_ERROR (st)) {
    HpPrint ("  %-10ls : (absent)\n", Name);
    return;
  }
  while (off + sizeof (HP_ESL) <= sz) {
    HP_ESL *l = (HP_ESL *)((UINT8 *)d + off);
    UINTN cnt;
    if (l->SignatureListSize < sizeof (HP_ESL) || off + l->SignatureListSize > sz || l->SignatureSize == 0) break;
    cnt = (l->SignatureListSize - sizeof (HP_ESL) - l->SignatureHeaderSize) / l->SignatureSize;
    if (HpGuidEq (&l->SignatureType, &mCertX509))
      x509 += cnt;
    else if (HpGuidEq (&l->SignatureType, &mCertSha256))
      sha += cnt;
    else
      other += cnt;
    if (Verbose)
      HpPrint ("      ESL @%u: %s x%u (sig size %u)\n", (UINT32)off,
               HpGuidEq (&l->SignatureType, &mCertX509)     ? "X509"
               : HpGuidEq (&l->SignatureType, &mCertSha256) ? "SHA256"
                                                            : "other",
               (UINT32)cnt, l->SignatureSize);
    off += l->SignatureListSize;
  }
  HpPrint ("  %-10ls : %6u bytes  x509=%u sha256=%u other=%u attr=0x%x%s\n", Name, (UINT32)sz, (UINT32)x509,
           (UINT32)sha, (UINT32)other, attr,
           (attr & EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS) ? " (auth)" : "");
  HpFree (d);
}

VOID HpSecureBootAudit (BOOLEAN Verbose)
{
  INTN sb = GetU8 (L"SecureBoot", &gHpGlobalVariableGuid);
  INTN setup = GetU8 (L"SetupMode", &gHpGlobalVariableGuid);
  INTN audit = GetU8 (L"AuditMode", &gHpGlobalVariableGuid);
  INTN deployed = GetU8 (L"DeployedMode", &gHpGlobalVariableGuid);
  INTN mokSb = GetU8 (L"MokSBStateRT", &gHpShimLockGuid);
  VOID *p = NULL, *tcg = NULL;
  UINTN sz, i;
  BOOLEAN finalEvents = FALSE;

  HpPrint ("\nSecure Boot audit\n");
  HpPrint ("  SecureBoot=%d SetupMode=%d AuditMode=%d DeployedMode=%d  => %s\n", (INT32)sb, (INT32)setup, (INT32)audit,
           (INT32)deployed,
           sb == 1      ? "ENFORCING"
           : setup == 1 ? "SETUP MODE (keys can be enrolled)"
                        : "disabled");
  DumpDb (L"PK", &gHpGlobalVariableGuid, Verbose);
  DumpDb (L"KEK", &gHpGlobalVariableGuid, Verbose);
  DumpDb (L"db", &gHpImageSecurityDbGuid, Verbose);
  DumpDb (L"dbx", &gHpImageSecurityDbGuid, Verbose);
  if (Verbose) DumpDb (L"dbt", &gHpImageSecurityDbGuid, Verbose);
  /* shim exposes *RT mirrors of its boot-time variables. */
  DumpDb (L"MokListRT", &gHpShimLockGuid, Verbose);
  DumpDb (L"MokListXRT", &gHpShimLockGuid, Verbose);
  if (mokSb >= 0) HpPrint ("  MokSBStateRT = %d (1 = shim validation disabled by user)\n", (INT32)mokSb);
  if (!EFI_ERROR (GetVar (L"SbatLevelRT", &gHpShimLockGuid, &p, &sz, NULL)) && p != NULL) {
    CHAR8 *s = (CHAR8 *)p;
    s[sz] = 0;
    for (i = 0; i < sz; i++)
      if (s[i] == '\n') s[i] = ' ';
    HpPrint ("  SbatLevelRT = %s\n", s);
    HpFree (p);
  }
  HpPrint ("  shim lock protocol: %s\n", EFI_ERROR (gHpBS->LocateProtocol (&gHpShimLockGuid, NULL, &p))
                                             ? "not installed (shim not running)"
                                             : "PRESENT");
  HpPrint ("  TCG2 (TPM 2.0)    : %s\n",
           EFI_ERROR (gHpBS->LocateProtocol (&gHpTcg2ProtocolGuid, NULL, &tcg)) ? "absent" : "present");
  for (i = 0; i < gHpST->NumberOfTableEntries; i++)
    if (HpGuidEq (&gHpST->ConfigurationTable[i].VendorGuid, &gHpTcg2FinalEventsGuid)) finalEvents = TRUE;
  HpPrint ("  TCG2 final events : %s\n", finalEvents ? "config table present" : "not published yet");
  /* TODO(phase3): GetEventLog(EFI_TCG2_EVENT_LOG_FORMAT_TCG_2) parse + PCR replay */
}
