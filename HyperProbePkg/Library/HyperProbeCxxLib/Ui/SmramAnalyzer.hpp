/**
 * @file    SmramAnalyzer.hpp
 * @brief   SMRAM analyzer panel.
 *
 * On entry the panel shows the SMRAM window. The user picks a structure,
 * tabs through its fields, edits field bytes, and presses Play. Play
 * writes through a caller-supplied writer and records the real result.
 *
 * Fields carry a source so MSR numbers are not stored as save-state
 * offsets. Counts are derived from the arrays.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#pragma once
#include <kstd/kstd.hpp>

namespace hp::smram {

enum class Vendor : kstd::u8 { Unknown = 0, Intel, Amd };

enum class FieldSource : kstd::u8 {
  SaveState = 0,
  Msr,
  Flag
};

struct Field {
  const char *name;
  kstd::u32 address;
  kstd::u8 size;
  FieldSource source;
};

struct Struct {
  const char *name;
  const Field *fields;
  kstd::usize field_count;
};

/* Intel SDM Vol. 3C Table 32-2: 64-bit SMM Save State Map (offsets from SMBASE + 0x8000). */
inline constexpr Field kIntelSaveState[] = {
    {"smbase",     0xFF00, 4, FieldSource::SaveState},
    {"io_restart", 0xFF02, 2, FieldSource::SaveState},
    {"rax",        0xFFF8, 8, FieldSource::SaveState},
    {"rip",        0xFFD8, 8, FieldSource::SaveState},
    {"rflags",     0xFFD0, 8, FieldSource::SaveState},
};
inline constexpr Field kIntelSmrr[] = {
    {"physbase", 0x1F2, 8, FieldSource::Msr},
    {"physmask", 0x1F3, 8, FieldSource::Msr},
};
inline constexpr Field kIntelSmi[] = {
    {"smi_count", 0x34, 4, FieldSource::Msr},
    {"smi_pending", 0x00, 1, FieldSource::Flag},
};
/* AMD64 APM Vol. 2 Table 10-1: 64-bit SMM State-Save Area (offsets from SMBASE). */
inline constexpr Field kAmdSaveState[] = {
    {"smbase",     0xFEF8, 4, FieldSource::SaveState},
    {"io_restart", 0xFEC8, 2, FieldSource::SaveState},
    {"rax",        0xFF58, 8, FieldSource::SaveState},
    {"rip",        0xFF78, 8, FieldSource::SaveState},
    {"rflags",     0xFF70, 8, FieldSource::SaveState},
};
inline constexpr Field kAmdTseg[] = {
    {"smm_addr", 0xC0010112, 8, FieldSource::Msr},
    {"smm_mask", 0xC0010113, 8, FieldSource::Msr},
    {"smmlock", 0x0000, 1, FieldSource::Flag},
};
inline constexpr Field kAmdSmi[] = {
    {"smi_count", 0x00, 4, FieldSource::Flag},
    {"smi_pending", 0x04, 1, FieldSource::Flag},
};

inline constexpr Struct kIntelStructs[] = {
    {"save-state", kIntelSaveState, sizeof(kIntelSaveState) / sizeof(kIntelSaveState[0])},
    {"smrr", kIntelSmrr, sizeof(kIntelSmrr) / sizeof(kIntelSmrr[0])},
    {"smi", kIntelSmi, sizeof(kIntelSmi) / sizeof(kIntelSmi[0])},
};
inline constexpr Struct kAmdStructs[] = {
    {"save-state", kAmdSaveState, sizeof(kAmdSaveState) / sizeof(kAmdSaveState[0])},
    {"tseg", kAmdTseg, sizeof(kAmdTseg) / sizeof(kAmdTseg[0])},
    {"smi", kAmdSmi, sizeof(kAmdSmi) / sizeof(kAmdSmi[0])},
};

struct Window {
  kstd::u64 base = 0;
  kstd::u64 size = 0;
  bool locked = false;
  kstd::u32 smi_count = 0;
};

struct Effect {
  bool applied = false;
  kstd::u32 fields_written = 0;
  kstd::u32 fields_failed = 0;
  kstd::u64 last_address = 0;
  kstd::u64 last_value = 0;
};

/** Write one field. Return false if the write is rejected. */
using FieldWriter = bool (*)(FieldSource source, kstd::u32 address, kstd::u8 size,
                             kstd::u64 value, void *ctx);

class Analyzer {
public:
  static constexpr kstd::usize kCap = 16;

  constexpr bool visible() const noexcept { return visible_; }
  constexpr void open(Vendor v) noexcept
  {
    visible_ = true;
    vendor_ = v;
    current_ = nullptr;
    field_ = 0;
    effect_ = {};
  }
  constexpr void close() noexcept { visible_ = false; }

  constexpr Vendor vendor() const noexcept { return vendor_; }
  constexpr void set_window(const Window &w) noexcept { window_ = w; }
  constexpr const Window &window() const noexcept { return window_; }

  constexpr kstd::usize struct_count() const noexcept
  {
    if (vendor_ == Vendor::Intel) return sizeof(kIntelStructs) / sizeof(kIntelStructs[0]);
    if (vendor_ == Vendor::Amd) return sizeof(kAmdStructs) / sizeof(kAmdStructs[0]);
    return 0;
  }

  constexpr const Struct *structure(kstd::usize i) const noexcept
  {
    if (vendor_ == Vendor::Intel && i < struct_count()) return &kIntelStructs[i];
    if (vendor_ == Vendor::Amd && i < struct_count()) return &kAmdStructs[i];
    return nullptr;
  }

  constexpr bool select(const char *name) noexcept
  {
    if (name == nullptr) return false;
    for (kstd::usize i = 0; i < struct_count(); ++i) {
      const Struct *s = structure(i);
      if (same(s->name, name)) {
        current_ = s;
        field_ = 0;
        for (kstd::usize k = 0; k < kCap; ++k) edited_[k] = false;
        return true;
      }
    }
    return false;
  }

  constexpr const Struct *current() const noexcept { return current_; }
  constexpr kstd::usize field_index() const noexcept { return field_; }

  constexpr void tab_next() noexcept
  {
    if (current_ == nullptr || current_->field_count == 0) return;
    field_ = (field_ + 1) % current_->field_count;
  }
  constexpr void tab_prev() noexcept
  {
    if (current_ == nullptr || current_->field_count == 0) return;
    field_ = field_ == 0 ? current_->field_count - 1 : field_ - 1;
  }
  constexpr const Field *current_field() const noexcept
  {
    if (current_ == nullptr || field_ >= current_->field_count) return nullptr;
    return &current_->fields[field_];
  }

  /**
   * @brief Stage a value, masked to the field size. Rejects an index past
   *        the structure's field count.
   */
  constexpr bool edit_current(kstd::u64 value) noexcept
  {
    if (current_ == nullptr || field_ >= current_->field_count || field_ >= kCap) return false;
    const kstd::u8 size = current_->fields[field_].size;
    kstd::u64 mask = size >= 8 ? ~0ull : (1ull << (size * 8)) - 1ull;
    staged_[field_] = value & mask;
    edited_[field_] = true;
    return true;
  }

  /**
   * @brief Apply staged fields through @p writer. A null writer, or a
   *        writer that returns false, counts as a failure and is not
   *        reported as applied.
   */
  Effect play(FieldWriter writer, void *ctx) noexcept
  {
    effect_ = {};
    if (current_ == nullptr || writer == nullptr) return effect_;
    for (kstd::usize i = 0; i < current_->field_count && i < kCap; ++i) {
      if (!edited_[i]) continue;
      const Field &f = current_->fields[i];
      if (writer(f.source, f.address, f.size, staged_[i], ctx)) {
        effect_.fields_written += 1;
        effect_.last_address = f.address;
        effect_.last_value = staged_[i];
        edited_[i] = false;
      } else {
        effect_.fields_failed += 1;
      }
    }
    effect_.applied = effect_.fields_written > 0 && effect_.fields_failed == 0;
    return effect_;
  }

  constexpr kstd::u64 staged_value(kstd::usize i) const noexcept
  {
    return i < kCap ? staged_[i] : 0;
  }
  constexpr bool is_edited(kstd::usize i) const noexcept
  {
    return i < kCap && edited_[i];
  }

  constexpr const Effect &last_effect() const noexcept { return effect_; }

private:
  constexpr bool same(const char *a, const char *b) const noexcept
  {
    while (*a != '\0' && *a == *b) { ++a; ++b; }
    return *a == '\0' && *b == '\0';
  }

  bool visible_ = false;
  Vendor vendor_ = Vendor::Unknown;
  Window window_{};
  const Struct *current_ = nullptr;
  kstd::usize field_ = 0;
  kstd::u64 staged_[kCap]{};
  bool edited_[kCap]{};
  Effect effect_{};
};

} // namespace hp::smram
