/** @file
  AmdSmn.c - System Management Network access through the root-complex
  index/data pair, and the guest-trap recorder used by the VMM.

  The SMN is reached by writing an address to the index register and reading
  or writing the data register, both in PCI config space of bus 0 device 0
  function 0. The index is restored after every access so firmware and the
  guest see the pair as they left it.

  SPDX-License-Identifier: MIT
**/
#include <HyperProbe/AmdSmu.h>
#include <HyperProbe/Platform.h>

/* -------------------------------------------------------------------------- */
/* File-local constants                                                       */
/* -------------------------------------------------------------------------- */

enum {
    /* PCI config mechanism #1. */
    kPciConfigEnable  = 0x80000000,
    kPciBusShift      = 16,
    kPciDevShift      = 11,
    kPciFnShift       = 8,
    kPciRegAlignMask  = 0xFC,
    kPciConfigAddress = 0xCF8,
    kPciConfigData    = 0xCFC,

    /* SMN index/data pair on 00:00.0. */
    kSmnIndex         = 0xC4,
    kSmnData          = 0xC8,

    /* Other index/data pairs the guest may use. */
    kAltIndex0        = 0x60,
    kAltData0         = 0x64,
    kAltIndex1        = 0xB8,
    kAltData1         = 0xBC,

    kRootComplexBdf   = 0,
    kBdfShift         = 8,
    kBdfMask          = 0xFFFF,
    kMailboxArgBytes  = 24,       /* 6 args * 4 bytes */
    kKindPlainSmn     = 0,
    kKindMailbox      = 1
};

/* -------------------------------------------------------------------------- */
/* Trace buffer                                                               */
/* -------------------------------------------------------------------------- */

HP_SMN_TRACE gHpSmnTrace[HP_SMN_TRACE_MAX];
UINTN gHpSmnTraceHead;

/* -------------------------------------------------------------------------- */
/* PCI config write                                                           */
/* -------------------------------------------------------------------------- */
/**
 * @brief Pci write32.
 *
 * @param bus
 * @param device
 * @param function
 * @param offset
 * @param value
 */
STATIC VOID PciWrite32(UINT8 bus, UINT8 device, UINT8 function, UINT16 offset, UINT32 value)
{
    UINT32 address = kPciConfigEnable |
                     ((UINT32)bus << kPciBusShift) |
                     ((UINT32)device << kPciDevShift) |
                     ((UINT32)function << kPciFnShift) |
                     (offset & kPciRegAlignMask);

    HpOut32(kPciConfigAddress, address);
    HpOut32(kPciConfigData, value);
}

/* -------------------------------------------------------------------------- */
/* SMN access                                                                 */
/* -------------------------------------------------------------------------- */
/**
 * @brief Amd smn read.
 *
 * @param address
 * @param value
 * @return
 */
EFI_STATUS HpAmdSmnRead(UINT32 address, UINT32 *value)
{
    UINT32 savedIndex;

    if (!gHpAmd.Present) {
        return EFI_UNSUPPORTED;
    }

    savedIndex = HpPciRead32(0, 0, 0, kSmnIndex);
    PciWrite32(0, 0, 0, kSmnIndex, address);
    *value = HpPciRead32(0, 0, 0, kSmnData);
    PciWrite32(0, 0, 0, kSmnIndex, savedIndex);
    return EFI_SUCCESS;
}

/**
 * @brief Write one 32-bit SMN register.
 *
 * @param address  SMN address.
 * @param value    Value to write.
 * @return EFI_SUCCESS, or EFI_UNSUPPORTED if no AMD root complex.
 */
EFI_STATUS HpAmdSmnWrite(UINT32 address, UINT32 value)
{
    UINT32 savedIndex;

    if (!gHpAmd.Present) {
        return EFI_UNSUPPORTED;
    }

    savedIndex = HpPciRead32(0, 0, 0, kSmnIndex);
    PciWrite32(0, 0, 0, kSmnIndex, address);
    PciWrite32(0, 0, 0, kSmnData, value);
    PciWrite32(0, 0, 0, kSmnIndex, savedIndex);
    return EFI_SUCCESS;
}

/* -------------------------------------------------------------------------- */
/* Guest trap recorder                                                        */
/* -------------------------------------------------------------------------- */
/**
 * @brief Record a guest access to an SMN index/data pair.
 *
 * @param vcpu
 * @param pciAddr
 * @param value
 * @param isWrite
 */
VOID HpAmdSmnTrapRecord(UINT8 vcpu, UINT32 pciAddr, UINT32 value, BOOLEAN isWrite)
{
    STATIC UINT32 rememberedIndex[3];
    UINT32 offset = pciAddr & kPciRegAlignMask;
    UINT32 bdf = (pciAddr >> kBdfShift) & kBdfMask;
    INTN slot = -1;
    HP_SMN_TRACE *trace;
    BOOLEAN isMailbox;

    /* Only the root complex. */
    if (bdf != kRootComplexBdf) {
        return;
    }

    if (offset == kAltIndex0 || offset == kAltData0) {
        slot = 0;
    } else if (offset == kAltIndex1 || offset == kAltData1) {
        slot = 1;
    } else if (offset == kSmnIndex || offset == kSmnData) {
        slot = 2;
    }
    if (slot < 0) {
        return;
    }

    /* An index write just remembers the SMN address for this pair. */
    if (offset == kAltIndex0 || offset == kAltIndex1 || offset == kSmnIndex) {
        if (isWrite) {
            rememberedIndex[slot] = value;
        }
        return;
    }

    /* Data access: record it. */
    trace = &gHpSmnTrace[gHpSmnTraceHead++ % HP_SMN_TRACE_MAX];
    trace->SmnAddr = rememberedIndex[slot];
    trace->Value = value;
    trace->Write = isWrite;
    trace->Vcpu = vcpu;
    trace->Tsc = 0;

    isMailbox = (rememberedIndex[slot] == gHpAmd.Rsmu.Cmd) ||
                (rememberedIndex[slot] == gHpAmd.Rsmu.Rsp) ||
                (rememberedIndex[slot] == gHpAmd.Mp1.Cmd) ||
                (rememberedIndex[slot] == gHpAmd.Mp1.Rsp) ||
                (rememberedIndex[slot] >= gHpAmd.Rsmu.Args &&
                 rememberedIndex[slot] < gHpAmd.Rsmu.Args + kMailboxArgBytes);
    trace->Kind = isMailbox ? kKindMailbox : kKindPlainSmn;
}
