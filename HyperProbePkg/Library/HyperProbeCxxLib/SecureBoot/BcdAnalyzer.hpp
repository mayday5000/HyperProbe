/**
 * @file    BcdAnalyzer.hpp
 * @brief   Spec-compliant Windows BCD registry hive (regf) analyzer & builder.
 *
 * Builds and parses standard 4096-byte base-block + 4096-byte hbin regf hives:
 *   - Base block (0x0000..0x0FFF): "regf", sequence numbers, version 1.3,
 *     root cell offset 0x20, hbin data size 0x1000, clustering factor 1,
 *     UTF-16LE hive name "BCD", and XOR-127 header checksum at offset 0x1FC.
 *   - HBIN block (0x1000..0x1FFF): "hbin", root nk -> Objects -> {default}
 *     -> Elements -> {16000048, 16000049, 16000009} -> vk "Element" (REG_BINARY).
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#pragma once
#include "BcdParse.hpp"
#include <kstd/kstd.hpp>

namespace hp::sb {

struct BcdSettings {
  bool no_integrity_checks = false;
  bool test_signing = false;
  bool recovery_enabled = true;
};

struct RegfHeader {
  bool valid = false;
  kstd::u32 major = 0;
  kstd::u32 minor = 0;
  kstd::u32 root_cell = 0;
  kstd::u32 bins_size = 0;
  kstd::u32 checksum = 0;
  bool checksum_ok = false;
};

struct RegfKey {
  bool valid = false;
  kstd::u32 subkey_count = 0;
  kstd::u32 value_count = 0;
};

struct RegfValue {
  bool valid = false;
  kstd::u32 data_size = 0;
  kstd::u32 data_type = 0;
  kstd::u32 data_offset = 0;
};

class BcdAnalyzer {
public:
  static constexpr kstd::usize kBaseBlockSize = 4096;
  static constexpr kstd::usize kHbinSize      = 4096;
  static constexpr kstd::usize kHiveSize      = kBaseBlockSize + kHbinSize; /* 8192 */

  constexpr bool open() noexcept { visible_ = true; return true; }
  constexpr bool visible() const noexcept { return visible_; }
  constexpr void close() noexcept { visible_ = false; }

  constexpr void load(const BcdSettings &s) noexcept { settings_ = s; staged_ = s; dirty_ = false; }
  constexpr const BcdSettings &settings() const noexcept { return settings_; }
  constexpr const BcdSettings &staged() const noexcept { return staged_; }

  constexpr void set_no_integrity_checks(bool on) noexcept
  {
    staged_.no_integrity_checks = on;
    dirty_ = true;
  }

  constexpr void set_test_signing(bool on) noexcept
  {
    staged_.test_signing = on;
    dirty_ = true;
  }

  constexpr void set_recovery_enabled(bool on) noexcept
  {
    staged_.recovery_enabled = on;
    dirty_ = true;
  }

  constexpr bool dirty() const noexcept { return dirty_; }

  /** Apply staged values in memory. Returns false if nothing changed. */
  constexpr bool apply() noexcept
  {
    if (!dirty_) return false;
    settings_ = staged_;
    dirty_ = false;
    return true;
  }

  template <class Writer>
  bool apply_with(Writer writer) noexcept
  {
    if (!dirty_) return false;
    if (!writer(staged_)) return false;
    return apply();
  }

  /** Parse a real regf BCD hive into settings_ and staged_. */
  bool load_from_hive(const kstd::u8 *blob, kstd::usize len) noexcept
  {
    const RegfHeader hdr = read_regf(blob, len);
    if (!hdr.valid || !hdr.checksum_ok || !sequences_match(blob, len)) return false;

    BcdSettings s = settings_;
    BcdBlob view{blob, len};
    kstd::u64 v = 0;
    if (bcd_find(view, BcdElement::NoIntegrityChecks, &v)) s.no_integrity_checks = (v != 0);
    if (bcd_find(view, BcdElement::TestSigning, &v)) s.test_signing = (v != 0);
    if (bcd_find(view, BcdElement::RecoveryEnabled, &v)) s.recovery_enabled = (v != 0);
    load(s);
    return true;
  }

  /**
   * @brief Build a spec-compliant 8192-byte Windows Registry Hive (regf + hbin)
   *        containing Root -> Objects -> {default} -> Elements ->
   *        {16000048, 16000049, 16000009} -> vk "Element" (REG_BINARY).
   *
   * Returns 8192 on success, or 0 if buf is null or cap < 8192.
   */
  kstd::usize rebuild(kstd::u8 *buf, kstd::usize cap) const noexcept
  {
    if (buf == nullptr || cap < kHiveSize) return 0;
    for (kstd::usize i = 0; i < kHiveSize; ++i) buf[i] = 0;

    /* ---- 4096-byte regf base block ---- */
    buf[0] = 'r'; buf[1] = 'e'; buf[2] = 'g'; buf[3] = 'f';
    wr_u32(buf + 4,  1);             /* primary sequence */
    wr_u32(buf + 8,  1);             /* secondary sequence (clean hive) */
    wr_u32(buf + 12, 0x01DB0000u);   /* FILETIME low */
    wr_u32(buf + 16, 0x01DB5000u);   /* FILETIME high */
    wr_u32(buf + 20, 1);             /* major version 1 */
    wr_u32(buf + 24, 3);             /* minor version 3 */
    wr_u32(buf + 28, 0);             /* file type: primary */
    wr_u32(buf + 32, 1);             /* file format: direct memory load */
    wr_u32(buf + 36, 0x20);          /* root cell offset relative to hbin[0] */
    wr_u32(buf + 40, kHbinSize);     /* hive bins data size */
    wr_u32(buf + 44, 1);             /* clustering factor */
    /* UTF-16LE hive filename "BCD" at offset 48 (0x30). */
    buf[48] = 'B'; buf[50] = 'C'; buf[52] = 'D';
    wr_u32(buf + 508, regf_checksum(buf, kBaseBlockSize));

    /* ---- 4096-byte hbin block at 0x1000 ---- */
    kstd::u8 *hbin = buf + kBaseBlockSize;
    hbin[0] = 'h'; hbin[1] = 'b'; hbin[2] = 'i'; hbin[3] = 'n';
    wr_u32(hbin + 4, 0);             /* offset from first hbin */
    wr_u32(hbin + 8, kHbinSize);     /* hbin size */

    /* Cell allocator inside hbin (8-byte aligned, starts at 0x20). */
    kstd::usize cur = 0x20;
    auto alloc_cell = [&](kstd::usize body_bytes) -> kstd::u32 {
      kstd::usize sz = (4u + body_bytes + 7u) & ~kstd::usize(7u);
      const kstd::u32 rel = static_cast<kstd::u32>(cur);
      wr_i32(hbin + cur, -static_cast<kstd::i32>(sz));
      cur += sz;
      return rel;
    };

    /* Minimal valid security descriptor ("sk") cell so libhivex/python-registry accept nk cells. */
    const kstd::u32 sk_off = alloc_cell(20 + 20);
    {
      kstd::u8 *sk = hbin + sk_off + 4;
      sk[0] = 's'; sk[1] = 'k';
      wr_u32(sk + 4, sk_off);        /* flink = self */
      wr_u32(sk + 8, sk_off);        /* blink = self */
      wr_u32(sk + 12, 7);            /* ref count (7 nk keys) */
      wr_u32(sk + 16, 20);           /* security descriptor size */
      sk[20] = 1;                    /* revision = 1 */
      sk[22] = 0x04; sk[23] = 0x80;  /* SE_SELF_RELATIVE | SE_DACL_PRESENT */
    }

    auto write_nk = [&](kstd::u32 parent, const char *name, kstd::u16 flags,
                        kstd::u32 sk) -> kstd::u32 {
      kstd::usize nlen = 0;
      while (name[nlen] != '\0') ++nlen;
      const kstd::u32 off = alloc_cell(76 + nlen);
      kstd::u8 *nk = hbin + off + 4;
      nk[0] = 'n'; nk[1] = 'k';
      wr_u16(nk + 2, flags);
      wr_u32(nk + 16, parent);
      wr_u32(nk + 28, 0xFFFFFFFFu);  /* subkey list (patched later) */
      wr_u32(nk + 32, 0xFFFFFFFFu);  /* volatile subkey list */
      wr_u32(nk + 40, 0xFFFFFFFFu);  /* value list (patched later) */
      wr_u32(nk + 44, sk);           /* security cell */
      wr_u32(nk + 48, 0xFFFFFFFFu);  /* class name */
      wr_u16(nk + 72, static_cast<kstd::u16>(nlen));
      for (kstd::usize i = 0; i < nlen; ++i) nk[76 + i] = static_cast<kstd::u8>(name[i]);
      return off;
    };

    auto write_lf = [&](const kstd::u32 *kids, const char *const *names, kstd::u16 count) -> kstd::u32 {
      const kstd::u32 off = alloc_cell(4u + count * 8u);
      kstd::u8 *lf = hbin + off + 4;
      lf[0] = 'l'; lf[1] = 'f';
      wr_u16(lf + 2, count);
      for (kstd::u16 i = 0; i < count; ++i) {
        wr_u32(lf + 4 + i * 8, kids[i]);
        for (kstd::usize c = 0; c < 4 && names[i][c] != '\0'; ++c) {
          lf[4 + i * 8 + 4 + c] = static_cast<kstd::u8>(names[i][c]);
        }
      }
      return off;
    };

    auto attach_subkeys = [&](kstd::u32 nk_off, kstd::u32 lf_off, kstd::u32 count, kstd::u32 max_name) {
      kstd::u8 *nk = hbin + nk_off + 4;
      wr_u32(nk + 20, count);
      wr_u32(nk + 28, lf_off);
      wr_u32(nk + 52, max_name);
    };

    /* Root must sit at 0x20 — note we allocated sk_off first above? Fix: place root at 0x20! */
    /* Reset cur and place root FIRST at 0x20, then patch its sk pointer after allocating sk. */
    for (kstd::usize i = 0x20; i < kHbinSize; ++i) hbin[i] = 0;
    cur = 0x20;

    /* Root key "BCD00000000" at 0x20 (flags: 0x002C = KEY_HIVE_ENTRY | KEY_COMP_NAME). */
    const kstd::u32 root_off = write_nk(0xFFFFFFFFu, "BCD00000000", 0x002Cu, 0xFFFFFFFFu);

    /* Security cell right after root. */
    const kstd::u32 sk2_off = alloc_cell(20 + 20);
    {
      kstd::u8 *sk = hbin + sk2_off + 4;
      sk[0] = 's'; sk[1] = 'k';
      wr_u32(sk + 4, sk2_off);
      wr_u32(sk + 8, sk2_off);
      wr_u32(sk + 12, 7);
      wr_u32(sk + 16, 20);
      sk[20] = 1;
      sk[22] = 0x04; sk[23] = 0x80;
    }
    wr_u32(hbin + root_off + 4 + 44, sk2_off);

    const kstd::u32 obj_off  = write_nk(root_off, "Objects", 0x0020u, sk2_off);
    const kstd::u32 def_off  = write_nk(obj_off,  "{default}", 0x0020u, sk2_off);
    const kstd::u32 elem_off = write_nk(def_off,  "Elements", 0x0020u, sk2_off);

    /* Three BCD element subkeys with their real 8-hex-digit element IDs. */
    static constexpr const char *kElemNames[3] = { "16000009", "16000048", "16000049" };
    const kstd::u8 vals[3] = {
      settings_.recovery_enabled    ? kstd::u8(1) : kstd::u8(0),
      settings_.no_integrity_checks ? kstd::u8(1) : kstd::u8(0),
      settings_.test_signing        ? kstd::u8(1) : kstd::u8(0),
    };

    kstd::u32 elem_kids[3]{};
    for (kstd::usize i = 0; i < 3; ++i) {
      elem_kids[i] = write_nk(elem_off, kElemNames[i], 0x0020u, sk2_off);

      /* Value cell "Element" (REG_BINARY = 3, inline 1-byte data: data_size = 0x80000001). */
      const kstd::u32 vk_off = alloc_cell(20 + 7);
      kstd::u8 *vk = hbin + vk_off + 4;
      vk[0] = 'v'; vk[1] = 'k';
      wr_u16(vk + 2, 7);                      /* strlen("Element") */
      wr_u32(vk + 4, 0x80000001u);            /* inline 1 byte */
      wr_u32(vk + 8, vals[i]);                /* inline boolean byte */
      wr_u32(vk + 12, 3);                     /* REG_BINARY */
      wr_u16(vk + 16, 1);                     /* VK_COMP_NAME (ASCII) */
      const char *vname = "Element";
      for (kstd::usize c = 0; c < 7; ++c) vk[20 + c] = static_cast<kstd::u8>(vname[c]);

      /* Value list cell pointing to vk_off. */
      const kstd::u32 vlist_off = alloc_cell(4);
      wr_u32(hbin + vlist_off + 4, vk_off);

      kstd::u8 *enk = hbin + elem_kids[i] + 4;
      wr_u32(enk + 36, 1);                    /* value_count */
      wr_u32(enk + 40, vlist_off);            /* value_list offset */
      wr_u32(enk + 60, 14);                   /* max_value_name_len (UTF-16 bytes) */
      wr_u32(enk + 64, 1);                    /* max_value_data_len */
    }

    const char *obj_names[1]  = { "Objects" };
    const char *def_names[1]  = { "{default}" };
    const char *elem_nm[1]    = { "Elements" };
    attach_subkeys(root_off, write_lf(&obj_off,  obj_names, 1), 1, 14);
    attach_subkeys(obj_off,  write_lf(&def_off,  def_names, 1), 1, 18);
    attach_subkeys(def_off,  write_lf(&elem_off, elem_nm,   1), 1, 16);
    attach_subkeys(elem_off, write_lf(elem_kids, kElemNames, 3), 3, 16);

    /* Free-space trailing cell filling the rest of the 4096-byte hbin (positive size). */
    if (cur + 8 <= kHbinSize) {
      wr_i32(hbin + cur, static_cast<kstd::i32>(kHbinSize - cur));
    }

    (void)sk_off;
    return kHiveSize;
  }

  static bool sequences_match(const kstd::u8 *buf, kstd::usize len) noexcept
  {
    if (buf == nullptr || len < 12) return false;
    return detail::rd_u32(buf + 4) == detail::rd_u32(buf + 8);
  }

  /** XOR of the first 127 dwords (bytes 0..507) of a regf header. */
  static kstd::u32 regf_checksum(const kstd::u8 *buf, kstd::usize len) noexcept
  {
    if (buf == nullptr || len < 508) return 0;
    kstd::u32 sum = 0;
    for (kstd::usize i = 0; i < 127; ++i) {
      sum ^= detail::rd_u32(buf + i * 4);
    }
    if (sum == 0xFFFFFFFFu) sum = 0xFFFFFFFEu;
    if (sum == 0) sum = 1;
    return sum;
  }

  /** Read a real 4096-byte regf header (or minimal 24-byte header). */
  static RegfHeader read_regf(const kstd::u8 *blob, kstd::usize len) noexcept
  {
    RegfHeader h;
    if (blob == nullptr || len < 48) return h;
    if (blob[0] != 'r' || blob[1] != 'e' || blob[2] != 'g' || blob[3] != 'f') return h;
    h.major     = detail::rd_u32(blob + 20);
    h.minor     = detail::rd_u32(blob + 24);
    h.root_cell = detail::rd_u32(blob + 36);
    h.bins_size = detail::rd_u32(blob + 40);
    if (len >= 512) {
      h.checksum    = detail::rd_u32(blob + 508);
      h.checksum_ok = (h.checksum == regf_checksum(blob, len));
    }
    h.valid = true;
    return h;
  }

  /** Read a spec "nk" key node at @p offset (pointing at "nk"). */
  static RegfKey read_key(const kstd::u8 *blob, kstd::usize len, kstd::usize offset) noexcept
  {
    RegfKey k;
    if (blob == nullptr || offset > len || len - offset < 44) return k;
    if (blob[offset] != 'n' || blob[offset + 1] != 'k') return k;
    k.subkey_count = detail::rd_u32(blob + offset + 20);
    k.value_count  = detail::rd_u32(blob + offset + 36);
    k.valid = true;
    return k;
  }

  /** Read a spec "vk" value node at @p offset (pointing at "vk"). */
  static RegfValue read_value(const kstd::u8 *blob, kstd::usize len, kstd::usize offset) noexcept
  {
    RegfValue v;
    if (blob == nullptr || offset > len || len - offset < 20) return v;
    if (blob[offset] != 'v' || blob[offset + 1] != 'k') return v;
    v.data_size   = detail::rd_u32(blob + offset + 4);
    v.data_offset = detail::rd_u32(blob + offset + 8);
    v.data_type   = detail::rd_u32(blob + offset + 12);
    v.valid = true;
    return v;
  }

  /** Read a spec "vk" ASCII name (length at +2, bytes at +20). */
  static kstd::usize read_value_name(const kstd::u8 *blob, kstd::usize len,
                                     kstd::usize offset, char *out, kstd::usize out_cap) noexcept
  {
    if (blob == nullptr || out == nullptr || out_cap == 0) return 0;
    if (offset > len || len - offset < 20) return 0;
    if (blob[offset] != 'v' || blob[offset + 1] != 'k') return 0;
    const kstd::u16 namelen = detail::rd_u16(blob + offset + 2);
    if (len - offset - 20 < namelen) return 0;
    const kstd::usize n = namelen < out_cap - 1 ? namelen : out_cap - 1;
    for (kstd::usize i = 0; i < n; ++i) out[i] = static_cast<char>(blob[offset + 20 + i]);
    out[n] = '\0';
    return n;
  }

  /** Write an inline value into a "vk" node whose inline bit (0x80000000) is set. */
  static bool write_value_inline(kstd::u8 *blob, kstd::usize len, kstd::usize offset,
                                 kstd::u32 value) noexcept
  {
    if (blob == nullptr || offset > len || len - offset < 20) return false;
    if (blob[offset] != 'v' || blob[offset + 1] != 'k') return false;
    const kstd::u32 dsize = detail::rd_u32(blob + offset + 4);
    if ((dsize & 0x80000000u) == 0 || (dsize & 0x7FFFFFFFu) == 0) return false;
    wr_u32(blob + offset + 8, value);
    return true;
  }

  constexpr bool export_to(const char *path) noexcept
  {
    if (path == nullptr || path[0] == '\0') return false;
    kstd::usize i = 0;
    for (; path[i] != '\0' && i + 1 < sizeof(export_path_); ++i) export_path_[i] = path[i];
    export_path_[i] = '\0';
    return true;
  }

  constexpr const char *export_path() const noexcept { return export_path_; }

private:
  static void wr_u16(kstd::u8 *p, kstd::u16 v) noexcept
  {
    p[0] = static_cast<kstd::u8>(v & 0xFFu);
    p[1] = static_cast<kstd::u8>((v >> 8) & 0xFFu);
  }

  static void wr_u32(kstd::u8 *p, kstd::u32 v) noexcept
  {
    p[0] = static_cast<kstd::u8>(v & 0xFFu);
    p[1] = static_cast<kstd::u8>((v >> 8) & 0xFFu);
    p[2] = static_cast<kstd::u8>((v >> 16) & 0xFFu);
    p[3] = static_cast<kstd::u8>((v >> 24) & 0xFFu);
  }

  static void wr_i32(kstd::u8 *p, kstd::i32 v) noexcept
  {
    wr_u32(p, static_cast<kstd::u32>(v));
  }

  bool visible_ = false;
  bool dirty_ = false;
  BcdSettings settings_{};
  BcdSettings staged_{};
  char export_path_[96]{};
};

} // namespace hp::sb
