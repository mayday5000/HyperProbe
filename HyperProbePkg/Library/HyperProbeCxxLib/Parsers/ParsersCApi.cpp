/**
 * @file    ParsersCApi.cpp
 * @brief   C ABI wrapper for the C++ PE/COFF parser.
 *
 * Provides the functions declared in HyperProbe/Parsers.h so that the rest
 * of the UEFI application can call the bounds-checked C++ parser without
 * depending on C++ types. The implementation itself lives in PeImage.cpp
 * and is host-testable.
 *
 * Spec: Microsoft PE/COFF specification rev 12.0.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Author: Damian Andres Ulanowicz
 */

#include "PeImage.hpp"

#include <HyperProbe/Parsers.h>

extern "C" {

/**
 * @brief Return a short human-readable name for a PE machine type.
 *
 * @param machine  The Machine field from the COFF header.
 * @return Static string ("x64", "arm64", "rv64", "ia32", or "?").
 */
CONST CHAR8 *HpPeMachineName(UINT16 machine)
{
    switch (machine) {
        case 0x8664: return "x64";
        case 0xAA64: return "arm64";
        case 0x5064: return "rv64";
        case 0x014C: return "ia32";
        default:     return "?";
    }
}

/**
 * @brief Inspect a PE image and fill a summary structure.
 *
 * All parsing is performed by the bounds-checked C++ Image class.
 * On any failure (truncated image, invalid headers, etc.) the function
 * returns FALSE and leaves *out unmodified.
 *
 * @param buf   Pointer to the raw image bytes (may be a file or a loaded image).
 * @param len   Length of the buffer in bytes.
 * @param out   Output summary (must not be NULL).
 * @return TRUE on success, FALSE on invalid input or parse failure.
 */
BOOLEAN HpPeInspect(CONST VOID *buf, UINTN len, HP_PE_INFO *out)
{
    if (buf == nullptr || out == nullptr || len == 0) {
        return FALSE;
    }

    const kstd::bytes view(static_cast<const kstd::u8 *>(buf), len);
    auto result = hp::pe::Image::parse(view);

    if (!result) {
        return FALSE;
    }

    const hp::pe::Image &image = result.value();

    *out = HP_PE_INFO{};
    out->Machine          = image.machine();
    out->Subsystem        = image.subsystem();
    out->Pe32Plus         = image.pe32plus();
    out->Signed           = image.has_security_dir();
    out->EntryRva         = image.entry_rva();
    out->SizeOfImage      = image.size_of_image();
    out->NumberOfSections = image.section_count();

    bool hasLinuxSection = false;
    bool hasSbat         = false;

    image.visit_sections([&](const hp::pe::Section &section) {
        const kstd::string_view name(section.name);

        if (name == ".linux") {
            hasLinuxSection = true;
        }

        if (name == ".sbat") {
            hasSbat = true;
        }

        return true; /* continue visiting */
    });

    out->LinuxEfiStub = image.linux_hdrs() || hasLinuxSection;
    out->HasSbat      = hasSbat;

    /* Extract the leaf name of the PDB path (after the last slash or backslash). */
    const kstd::string_view pdb = image.pdb_path();
    kstd::usize slash = 0;

    for (kstd::usize i = 0; i < pdb.size(); ++i) {
        if (pdb[i] == '/' || pdb[i] == '\\') {
            slash = i + 1;
        }
    }

    kstd::copy_to(out->PdbName, pdb.substr(slash));

    return TRUE;
}

} /* extern "C" */
