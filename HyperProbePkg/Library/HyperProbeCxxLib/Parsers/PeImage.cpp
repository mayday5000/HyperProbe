/**
 * @file    PeImage.cpp
 * @brief   PE/COFF reader implementation + C API (HpPeInspect, HpPeMachineName).
 *
 * Module:  HyperProbeCxxLib/Parsers
 * SPDX-License-Identifier: MIT
 * Author:  Damian Andres Ulanowicz
 */
#include "PeImage.hpp"

namespace hp::pe {

using kstd::fail;
using kstd::read_le;
using kstd::Status;

namespace {
// PE/COFF spec offsets (rev 12.0).
constexpr usize kDosLfanew = 0x3C;       ///< e_lfanew: file offset of "PE\0\0"
constexpr u32 kPeSignature = 0x00004550; ///< "PE\0\0"
constexpr u16 kMagicPe32 = 0x10B, kMagicPe32Plus = 0x20B;

constexpr usize kCoffSize = 20; ///< COFF file header after the signature
constexpr usize kSectionHeaderSize = 40;
constexpr u32 kDebugTypeCodeView = 2;

constexpr u32 kCodeViewRsds = 0x53445352; ///< "RSDS"
} // namespace

/**
 * @brief Parse.
 *
 * @param f
 * @return
 */
kstd::Result<Image> Image::parse (bytes f) noexcept
{
  u16 mz = 0;
  u32 lfanew = 0, sig = 0;

  if (!read_le (f, 0, mz) || mz != 0x5A4D) return fail (Status::invalid_argument); // "MZ"
  if (!read_le (f, kDosLfanew, lfanew) || !read_le (f, lfanew, sig) || sig != kPeSignature)
    return fail (Status::invalid_argument);

  Image img;

  img.file_ = f;
  const usize coff = usize (lfanew) + 4;
  u16 opt_size = 0;

  if (!read_le (f, coff + 0, img.machine_) || !read_le (f, coff + 2, img.nsect_) || !read_le (f, coff + 16, opt_size))
    return fail (Status::invalid_argument);

  const usize opt = coff + kCoffSize;
  u16 magic = 0;

  if (!read_le (f, opt, magic) || (magic != kMagicPe32 && magic != kMagicPe32Plus))
    return fail (Status::invalid_argument);
  img.pe32plus_ = magic == kMagicPe32Plus;
  // Field offsets inside the optional header differ between PE32 and PE32+
  // only after BaseOfCode; data directories start at 96 (PE32) / 112 (PE32+).
  const usize dirs = opt + (img.pe32plus_ ? 112 : 96);
  u32 ndirs = 0;

  if (!read_le (f, opt + 16, img.entry_) || !read_le (f, opt + 56, img.image_size_) ||
      !read_le (f, opt + 68, img.subsystem_) || !read_le (f, dirs - 4, ndirs))
    return fail (Status::invalid_argument);

  if (ndirs > 4) (void)read_le (f, dirs + 4 * 8 + 4, img.sec_dir_size_); // dir 4: Certificate Table
  if (ndirs > 6) {
    (void)read_le (f, dirs + 6 * 8, img.dbg_rva_);
    (void)read_le (f, dirs + 6 * 8 + 4, img.dbg_size_);
  }

  img.sect_off_ = opt + opt_size;
  return img;
}

/**
 * @brief Read section.
 *
 * @param i
 * @param s
 * @return
 */
bool Image::read_section (u16 i, Section &s) const noexcept
{
  const usize o = sect_off_ + usize (i) * kSectionHeaderSize;

  bytes h = file_.subspan (o, kSectionHeaderSize);

  if (h.size () < kSectionHeaderSize) return false;
  for (int k = 0; k < 8; ++k) s.name[k] = char (h[usize (k)]);
  s.name[8] = 0;
  return read_le (h, 8, s.virtual_size) && read_le (h, 12, s.virtual_address) && read_le (h, 16, s.raw_size) &&
         read_le (h, 20, s.raw_offset) && read_le (h, 36, s.characteristics);
}

/**
 * @brief Rva to offset.
 *
 * @param rva
 * @return
 */
usize Image::rva_to_offset (u32 rva) const noexcept
{
  usize off = 0;

  visit_sections ([&] (const Section &s) {
    if (rva >= s.virtual_address && rva < s.virtual_address + kstd::max (s.virtual_size, s.raw_size)) {
      off = usize (s.raw_offset) + (rva - s.virtual_address);
      return false;
    }

    return true;
  });
  return off;
}

/**
 * @brief Linux hdrs.
 *
 * @return
 */
bool Image::linux_hdrs () const noexcept
{
  u32 m = 0;

  return read_le (file_, 0x202, m) && m == 0x53726448; // "HdrS" (boot protocol >= 2.00)
}

/**
 * @brief Pdb path.
 *
 * @return
 */
kstd::string_view Image::pdb_path () const noexcept
{
  // IMAGE_DEBUG_DIRECTORY entries are 28 bytes: Type @12, SizeOfData @16, PointerToRawData @24.
  const usize dir = rva_to_offset (dbg_rva_);

  for (usize e = 0; dir && e + 28 <= dbg_size_; e += 28) {
    u32 type = 0, size = 0, raw = 0, cv = 0;

    if (!read_le (file_, dir + e + 12, type) || !read_le (file_, dir + e + 16, size) ||
        !read_le (file_, dir + e + 24, raw))
      return {};

    if (type != kDebugTypeCodeView || !read_le (file_, raw, cv) || cv != kCodeViewRsds) continue;
    // RSDS: sig(4) GUID(16) age(4) then NUL-terminated path
    bytes p = file_.subspan (usize (raw) + 24, size > 24 ? size - 24 : 0);
    usize n = 0;

    while (n < p.size () && p[n]) ++n;
    return {reinterpret_cast<const char *> (p.data ()), n};
  }

  return {};
}

} // namespace hp::pe
