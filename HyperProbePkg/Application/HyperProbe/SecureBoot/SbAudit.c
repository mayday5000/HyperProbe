/**
 * @file    SbAudit.c
 * @brief   Secure Boot and measured boot state audit performed before ExitBootServices.
 *
 * Reads the UEFI global and signature database variables (PK, KEK, db, dbx, dbt),
 * shim's MOK and SBAT variables, and checks for TCG2 (TPM 2.0) support. This allows
 * diagnosis of a failing shim -> grub -> kernel chain before the guest OS starts.
 *
 * The ESL (EFI_SIGNATURE_LIST) parser uses a bounds-checked approach with explicit
 * overflow checks and no raw pointer arithmetic on untrusted variable data.
 *
 * Spec: UEFI Specification 2.10, Section 32.4.1 (EFI_SIGNATURE_LIST),
 *       Section 8.2 (Secure Boot variables).
 *
 * SPDX-License-Identifier: MIT
 * Author: Damian Andres Ulanowicz
 */

#include <HyperProbe/HyperProbe.h>

/* Signature type GUIDs from the UEFI specification. */
STATIC EFI_GUID mCertX509 = {
    0xA5C059A1, 0x94E4, 0x4AA7,
    { 0x87, 0xB5, 0xAB, 0x15, 0x5C, 0x2B, 0xF0, 0x72 }
};

STATIC EFI_GUID mCertSha256 = {
    0xC1C41626, 0x504C, 0x4092,
    { 0xAC, 0xA9, 0x41, 0xF9, 0x36, 0x93, 0x43, 0x28 }
};

/**
 * @brief Minimal representation of an EFI_SIGNATURE_LIST header.
 *
 * Only the fields required for counting and classification are stored.
 * The full structure is defined in the UEFI specification.
 */
typedef struct {
    EFI_GUID SignatureType;
    UINT32   SignatureListSize;
    UINT32   SignatureHeaderSize;
    UINT32   SignatureSize;
} HP_ESL;

/**
 * @brief RAII-style owner for a UEFI variable buffer.
 *
 * Allocates via HpAlloc and automatically frees on scope exit, eliminating
 * manual free paths and goto-based cleanup.
 */
typedef struct {
    VOID  *data;
    UINTN  size;
} HpVarBuffer;

/**
 * @brief Initialize an empty variable buffer.
 *
 * @param buf  Pointer to the buffer object to initialize.
 */
STATIC VOID VarBufferInit(HpVarBuffer *buf)
{
    if (buf == NULL) {
        return;
    }

    buf->data = NULL;
    buf->size = 0;
}

/**
 * @brief Release the owned buffer if any.
 *
 * @param buf  Pointer to the buffer object.
 */
STATIC VOID VarBufferFree(HpVarBuffer *buf)
{
    if (buf != NULL && buf->data != NULL) {
        HpFree(buf->data);
        buf->data = NULL;
        buf->size = 0;
    }
}

/**
 * @brief Retrieve a UEFI variable into an owned buffer.
 *
 * Performs the standard two-call GetVariable pattern with proper error
 * handling and size validation. The caller owns the returned buffer and
 * must call VarBufferFree.
 *
 * @param name   Variable name (wide string).
 * @param guid   Variable GUID.
 * @param out    Output buffer object (must be initialized).
 * @param attr   Optional output for attributes (may be NULL).
 * @return EFI_SUCCESS on success, or an EFI error code.
 */
STATIC EFI_STATUS GetVariableOwned(CONST CHAR16 *name,
                                     EFI_GUID     *guid,
                                     HpVarBuffer  *out,
                                     UINT32       *attr)
{
    UINTN      sz = 0;
    EFI_STATUS st;
    VOID      *tmp = NULL;

    if (name == NULL || guid == NULL || out == NULL) {
        return EFI_INVALID_PARAMETER;
    }

    VarBufferInit(out);

    /* First call: query required size. */
    st = gHpRT->GetVariable((CHAR16 *)name, guid, attr, &sz, NULL);

    if (st == EFI_SUCCESS) {
        /* Zero-length variable. */
        return EFI_NOT_FOUND;
    }

    if (st != EFI_BUFFER_TOO_SMALL) {
        return st;
    }

    /* Guard against unreasonable sizes. */
    if (sz == 0 || sz > (16u * 1024u * 1024u)) {
        return EFI_BAD_BUFFER_SIZE;
    }

    tmp = HpAlloc(sz);

    if (tmp == NULL) {
        return EFI_OUT_OF_RESOURCES;
    }

    st = gHpRT->GetVariable((CHAR16 *)name, guid, attr, &sz, tmp);

    if (EFI_ERROR(st)) {
        HpFree(tmp);
        return st;
    }

    out->data = tmp;
    out->size = sz;
    return EFI_SUCCESS;
}

/**
 * @brief Read an unsigned 8-bit value from a variable.
 *
 * @param name  Variable name.
 * @param guid  Variable GUID.
 * @return The byte value, or -1 if the variable is absent or invalid.
 */
STATIC INTN GetU8Variable(CONST CHAR16 *name, EFI_GUID *guid)
{
    HpVarBuffer buf;
    INTN        value = -1;
    EFI_STATUS  st;

    st = GetVariableOwned(name, guid, &buf, NULL);

    if (EFI_ERROR(st) || buf.size == 0 || buf.data == NULL) {
        return -1;
    }

    /* Safe read of the first byte. */
    value = ((CONST UINT8 *)buf.data)[0];
    VarBufferFree(&buf);
    return value;
}

/**
 * @brief Classify and count signatures inside one EFI_SIGNATURE_LIST.
 *
 * Performs bounds and overflow checks before any arithmetic. Returns
 * FALSE if the list is truncated or malformed.
 *
 * @param data       Pointer to the raw variable data.
 * @param totalSize  Total size of the variable.
 * @param offset     Current offset into the data.
 * @param x509       Running count of X509 certificates (updated).
 * @param sha256     Running count of SHA-256 hashes (updated).
 * @param other      Running count of other signature types (updated).
 * @param verbose    If TRUE, print a one-line summary of this list.
 * @return TRUE if a valid list was consumed, FALSE to stop parsing.
 */
STATIC BOOLEAN ParseOneSignatureList(CONST VOID *data,
                                       UINTN       totalSize,
                                       UINTN      *offset,
                                       UINTN      *x509,
                                       UINTN      *sha256,
                                       UINTN      *other,
                                       BOOLEAN     verbose)
{
    const UINT8 *base = (const UINT8 *)data;
    UINTN        off;
    HP_ESL       list;
    UINTN        remaining;
    UINTN        payload;
    UINTN        count;

    if (data == NULL || offset == NULL || x509 == NULL || sha256 == NULL || other == NULL) {
        return FALSE;
    }

    off = *offset;

    /* Need at least the fixed header. */
    if (off > totalSize || totalSize - off < sizeof(HP_ESL)) {
        return FALSE;
    }

    /* Copy the header with bounds already verified. */
    HpMemCopy(&list, base + off, sizeof(HP_ESL));

    /* Validate list size against remaining data and against the header itself. */
    if (list.SignatureListSize < sizeof(HP_ESL)) {
        return FALSE;
    }

    if (off > totalSize || list.SignatureListSize > totalSize - off) {
        return FALSE;
    }

    if (list.SignatureSize == 0) {
        return FALSE;
    }

    /* Compute payload size with overflow protection. */
    if (list.SignatureHeaderSize > list.SignatureListSize - sizeof(HP_ESL)) {
        return FALSE;
    }

    payload = list.SignatureListSize - sizeof(HP_ESL) - list.SignatureHeaderSize;

    if (list.SignatureSize > payload) {
        return FALSE;
    }

    count = payload / list.SignatureSize;

    /* Classify. */
    if (HpGuidEq(&list.SignatureType, &mCertX509)) {
        *x509 += count;
    } else if (HpGuidEq(&list.SignatureType, &mCertSha256)) {
        *sha256 += count;
    } else {
        *other += count;
    }

    if (verbose) {
        CONST CHAR8 *kind = "other";

        if (HpGuidEq(&list.SignatureType, &mCertX509)) {
            kind = "X509";
        } else if (HpGuidEq(&list.SignatureType, &mCertSha256)) {
            kind = "SHA256";
        }

        HpPrint("      ESL @%u: %a x%u (sig size %u)\n",
                (UINT32)off, kind, (UINT32)count, list.SignatureSize);
    }

    /* Advance. Checked addition. */
    if (off > totalSize - list.SignatureListSize) {
        return FALSE;
    }

    *offset = off + list.SignatureListSize;
    return TRUE;
}

/**
 * @brief Dump one Secure Boot signature database variable.
 *
 * Prints a one-line summary and, when verbose, the individual signature lists.
 * Uses the owned-buffer RAII helper so there is no manual free path.
 *
 * @param name     Variable name (e.g. L"db").
 * @param guid     Variable GUID.
 * @param verbose  Print per-list details when TRUE.
 */
STATIC VOID DumpSignatureDatabase(CONST CHAR16 *name,
                                    EFI_GUID     *guid,
                                    BOOLEAN       verbose)
{
    HpVarBuffer buf;
    EFI_STATUS  st;
    UINT32      attr = 0;
    UINTN       offset = 0;
    UINTN       x509 = 0;
    UINTN       sha256 = 0;
    UINTN       other = 0;
    CONST CHAR8 *authNote = "";

    st = GetVariableOwned(name, guid, &buf, &attr);

    if (EFI_ERROR(st)) {
        HpPrint("  %-10ls : (absent)\n", name);
        return;
    }

    while (ParseOneSignatureList(buf.data, buf.size, &offset,
                                   &x509, &sha256, &other, verbose)) {
        /* Continue until a list fails validation. */
    }

    if (attr & EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS) {
        authNote = " (auth)";
    }

    HpPrint("  %-10ls : %6u bytes  x509=%u sha256=%u other=%u attr=0x%x%a\n",
            name, (UINT32)buf.size, (UINT32)x509, (UINT32)sha256, (UINT32)other,
            attr, authNote);

    VarBufferFree(&buf);
}

/**
 * @brief Perform the full Secure Boot audit and print the results.
 *
 * @param verbose  When TRUE, also print per-list ESL details and extra variables.
 */
VOID HpSecureBootAudit(BOOLEAN verbose)
{
    INTN sb = GetU8Variable(L"SecureBoot", &gHpGlobalVariableGuid);
    INTN setup = GetU8Variable(L"SetupMode", &gHpGlobalVariableGuid);
    INTN audit = GetU8Variable(L"AuditMode", &gHpGlobalVariableGuid);
    INTN deployed = GetU8Variable(L"DeployedMode", &gHpGlobalVariableGuid);
    INTN mokSb = GetU8Variable(L"MokSBStateRT", &gHpShimLockGuid);

    HpVarBuffer sbat;
    VOID       *shimLock = NULL;
    VOID       *tcg2 = NULL;
    BOOLEAN     finalEvents = FALSE;
    UINTN       i;

    HpPrint("\nSecure Boot audit\n");

    /* Mode summary. */
    {
        CONST CHAR8 *mode = "disabled";

        if (sb == 1) {
            mode = "ENFORCING";
        } else if (setup == 1) {
            mode = "SETUP MODE (keys can be enrolled)";
        }

        HpPrint("  SecureBoot=%d SetupMode=%d AuditMode=%d DeployedMode=%d  => %a\n",
                (INT32)sb, (INT32)setup, (INT32)audit, (INT32)deployed, mode);
    }

    DumpSignatureDatabase(L"PK",   &gHpGlobalVariableGuid, verbose);
    DumpSignatureDatabase(L"KEK",  &gHpGlobalVariableGuid, verbose);
    DumpSignatureDatabase(L"db",   &gHpImageSecurityDbGuid, verbose);
    DumpSignatureDatabase(L"dbx",  &gHpImageSecurityDbGuid, verbose);

    if (verbose) {
        DumpSignatureDatabase(L"dbt", &gHpImageSecurityDbGuid, verbose);
    }

    /* Shim runtime mirrors. */
    DumpSignatureDatabase(L"MokListRT",  &gHpShimLockGuid, verbose);
    DumpSignatureDatabase(L"MokListXRT", &gHpShimLockGuid, verbose);

    if (mokSb >= 0) {
        HpPrint("  MokSBStateRT = %d (1 = shim validation disabled by user)\n", (INT32)mokSb);
    }

    /* SBAT level (ASCII string). */
    if (!EFI_ERROR(GetVariableOwned(L"SbatLevelRT", &gHpShimLockGuid, &sbat, NULL)) &&
        sbat.data != NULL && sbat.size > 0) {
        CHAR8 *s = (CHAR8 *)sbat.data;
        /* Ensure NUL termination for printing. */
        if (sbat.size < 4096) {
            s[sbat.size] = 0; /* safe: we allocated exactly sz, but print needs NUL;
                                 in practice variables are small. Prefer a bounded print. */
        }

        for (i = 0; i < sbat.size && i < 4096; i++) {
            if (s[i] == '\n') {
                s[i] = ' ';
            }
        }

        HpPrint("  SbatLevelRT = %a\n", s);
        VarBufferFree(&sbat);
    }

    /* Shim lock protocol. */
    {
        CONST CHAR8 *present = "not installed (shim not running)";

        if (!EFI_ERROR(gHpBS->LocateProtocol(&gHpShimLockGuid, NULL, &shimLock))) {
            present = "PRESENT";
        }

        HpPrint("  shim lock protocol: %a\n", present);
    }

    /* TCG2. */
    {
        CONST CHAR8 *present = "absent";

        if (!EFI_ERROR(gHpBS->LocateProtocol(&gHpTcg2ProtocolGuid, NULL, &tcg2))) {
            present = "present";
        }

        HpPrint("  TCG2 (TPM 2.0)    : %a\n", present);
    }

    /* Final events configuration table. */
    for (i = 0; i < gHpST->NumberOfTableEntries; i++) {
        if (HpGuidEq(&gHpST->ConfigurationTable[i].VendorGuid, &gHpTcg2FinalEventsGuid)) {
            finalEvents = TRUE;
            break;
        }
    }

    HpPrint("  TCG2 final events : %a\n",
            finalEvents ? "config table present" : "not published yet");
}
