/** @file
  Parsers.h - C API of the bounds-checked C++ parsers in HyperProbeCxxLib/Parsers.
  Every parser takes (buffer, length) and never reads outside it; malformed
  input yields FALSE, never a fault.

  SPDX-License-Identifier: GPL-3.0-only
  Author: Damian Andres Ulanowicz
**/
#ifndef HP_PARSERS_H_
#define HP_PARSERS_H_
#include "HpBase.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Summary of a PE/COFF image (PE/COFF spec rev 12.0; UEFI 2.10 section 2.1.1). */
typedef struct {
  UINT16 Machine;       /**< 0x8664 x64, 0xAA64 arm64, 0x5064 riscv64, 0x14C ia32 */
  UINT16 Subsystem;     /**< 10 EFI app, 11 boot driver, 12 runtime driver */
  BOOLEAN Pe32Plus;     /**< optional header magic 0x20B */
  BOOLEAN Signed;       /**< security directory (Authenticode) present */
  BOOLEAN LinuxEfiStub; /**< "HdrS" boot protocol header or .linux section */
  BOOLEAN HasSbat;      /**< .sbat section (shim SBAT revocation, needed for shim >= 15.3) */
  UINT32 EntryRva;
  UINT32 SizeOfImage;
  UINT16 NumberOfSections;

  CHAR8 PdbName[64]; /**< CodeView RSDS path tail, "" if stripped */
} HP_PE_INFO;

/**
  Parse the PE headers in @p Buf.
  @param Buf  start of the file (at least the headers; sections optional).
  @param Len  bytes available in @p Buf.
  @param Out  filled on success.
  @return TRUE if Buf holds a valid MZ/PE image header.
  Context: any; no allocation.
**/
BOOLEAN HpPeInspect (CONST VOID *Buf, UINTN Len, HP_PE_INFO *Out);

/** Short display name for a PE machine type ("x64", "arm64", "rv64", "ia32", "?"). */
CONST CHAR8 *HpPeMachineName (UINT16 Machine);

#ifdef __cplusplus
}
#endif
#endif /* HP_PARSERS_H_ */
