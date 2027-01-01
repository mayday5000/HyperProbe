/**
 * @file    PeImage.hpp
 * @brief   Bounds-checked PE/COFF reader with a section visitor.
 *
 * Module:  HyperProbeCxxLib/Parsers
 * Spec:    Microsoft PE/COFF specification rev 12.0 (sections 2-6);
 *          Linux boot protocol (Documentation/arch/x86/boot.rst) for "HdrS".
 * Context: any; host-testable (tests/host/test_parsers.cpp).
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Author:  Damian Andres Ulanowicz
 */
#pragma once
#include <kstd/kstd.hpp>

namespace hp::pe {

using kstd::bytes;
using kstd::u16;
using kstd::u32;
using kstd::u64;
using kstd::usize;

/// One section header, decoded.
struct Section {
  char name[9]; ///< 8-byte name, NUL-terminated
  u32 virtual_size, virtual_address, raw_size, raw_offset;
  u32 characteristics;
};

/// Visitor concept: anything callable as `bool(const Section&)`; return false to stop.
template <class V>
concept SectionVisitor = requires (V v, const Section &s) {
  { v (s) } -> kstd::same_as<bool>;
};

/** @brief Parsed view of a PE image. Holds a span, never copies the file. */
class Image {
public:
  /**
   * @brief  Validate headers and build the view.
   * @return Status::invalid_argument when MZ/PE signatures or sizes are wrong.
   */
  static kstd::Result<Image> parse (bytes file) noexcept;

  u16 machine () const noexcept { return machine_; }
  u16 subsystem () const noexcept { return subsystem_; }
  bool pe32plus () const noexcept { return pe32plus_; }
  u32 entry_rva () const noexcept { return entry_; }
  u32 size_of_image () const noexcept { return image_size_; }
  u16 section_count () const noexcept { return nsect_; }
  /// Data directory 4 (Certificate Table) present = Authenticode signed (not verified here).
  bool has_security_dir () const noexcept { return sec_dir_size_ != 0; }
  /// Linux EFI stub: boot-protocol magic "HdrS" at 0x202.
  bool linux_hdrs () const noexcept;
  /// CodeView RSDS PDB path (debug directory 6), empty when stripped/out of buffer.
  kstd::string_view pdb_path () const noexcept;

  /// Visit every section header (bounds-checked). Stops early when @p v returns false.
  template <SectionVisitor V> void visit_sections (V &&v) const noexcept
  {
    for (u16 i = 0; i < nsect_; ++i) {
      Section s{};

      if (!read_section (i, s) || !v (s)) return;
    }
  }

private:
  bool read_section (u16 i, Section &s) const noexcept;
  /// Map an RVA to a file offset using the section table (0 on failure).
  usize rva_to_offset (u32 rva) const noexcept;

  bytes file_;
  usize sect_off_ = 0;
  u16 machine_ = 0, subsystem_ = 0, nsect_ = 0;
  bool pe32plus_ = false;
  u32 entry_ = 0, image_size_ = 0, sec_dir_size_ = 0, dbg_rva_ = 0, dbg_size_ = 0;
};

} // namespace hp::pe
