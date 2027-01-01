/**
 * @file    NtInspector.hpp
 * @brief   Debugging window for NT kernel structures.
 *
 * Shown in debugging mode when the guest is Windows. The user tabs
 * between structures and between fields, edits a field value, and can
 * export the current structure to a file on the UEFI file system.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#pragma once
#include "NtStructs.hpp"
#include <kstd/kstd.hpp>

namespace hp::ui {

struct NtFieldValue {
  kstd::u64 value = 0;
  bool present = false;
  bool edited = false;
};

/**
 * @brief One open inspector window over a single NT structure.
 */
class NtInspector {
public:
  constexpr bool visible() const noexcept { return visible_; }
  constexpr void open() noexcept { visible_ = true; }
  constexpr void close() noexcept { visible_ = false; }

  /**
   * @brief Select a structure by name. Resets the field cursor and
   *        clears edits. Returns false if the name is unknown.
   */
  constexpr bool select(const char *name) noexcept
  {
    const NtStruct *s = nt_struct_by_name(name);
    if (s == nullptr) return false;
    current_ = s;
    field_ = 0;
    for (kstd::usize i = 0; i < kValueCap; ++i) {
      values_[i] = {};
    }
    value_count_ = s->field_count < kValueCap ? s->field_count : kValueCap;
    /* A new structure must not inherit the previous export path. */
    export_ready_ = false;
    export_path_[0] = '\0';
    return true;
  }

  constexpr const NtStruct *current() const noexcept { return current_; }
  constexpr kstd::usize field_index() const noexcept { return field_; }

  /** Tab moves to the next field, wrapping at the end. */
  constexpr void tab_next() noexcept
  {
    if (current_ == nullptr || current_->field_count == 0) return;
    field_ = (field_ + 1) % current_->field_count;
  }

  /** Shift-Tab moves to the previous field. */
  constexpr void tab_prev() noexcept
  {
    if (current_ == nullptr || current_->field_count == 0) return;
    field_ = field_ == 0 ? current_->field_count - 1 : field_ - 1;
  }

  constexpr const NtField *current_field() const noexcept
  {
    if (current_ == nullptr || field_ >= current_->field_count) return nullptr;
    return &current_->fields[field_];
  }

  /**
   * @brief Fill field values from guest memory. @p reader returns false
   *        when the address cannot be read; that field stays at zero.
   */
  kstd::usize read_fields(kstd::u64 base,
                          bool (*reader)(kstd::u64 va, void *buf, kstd::usize len, void *ctx),
                          void *ctx) noexcept
  {
    if (current_ == nullptr || reader == nullptr) return 0;
    kstd::usize filled = 0;
    for (kstd::usize i = 0; i < value_count_; ++i) {
      const NtField &f = current_->fields[i];
      const kstd::usize size = f.size > 8 ? 8 : (f.size == 0 ? 1 : f.size);
      kstd::u64 raw = 0;
      if (reader(base + f.offset, &raw, size, ctx)) {
        const kstd::u64 mask = size >= 8 ? ~0ull : ((1ull << (size * 8)) - 1ull);
        values_[i].value = raw & mask;
        values_[i].present = true;
        filled += 1;
      }
    }
    return filled;
  }
  /**
   * @brief Push edited fields back through @p writer. A field the writer
   *        rejects stays edited so the UI can show it failed.
   */
  kstd::usize write_fields(kstd::u64 base,
                           bool (*writer)(kstd::u64 va, kstd::u64 value, kstd::usize len, void *ctx),
                           void *ctx) noexcept
  {
    if (current_ == nullptr || writer == nullptr) return 0;
    kstd::usize written = 0;
    for (kstd::usize i = 0; i < value_count_; ++i) {
      if (!values_[i].edited) continue;
      const NtField &f = current_->fields[i];
      const kstd::usize size = f.size > 8 ? 8 : (f.size == 0 ? 1 : f.size);
      const kstd::u64 mask = size >= 8 ? ~0ull : ((1ull << (size * 8)) - 1ull);
      if (writer(base + f.offset, values_[i].value & mask, size, ctx)) {
        values_[i].edited = false;
        written += 1;
      }
    }
    return written;
  }

  constexpr bool edit_current(kstd::u64 value) noexcept
  {
    if (current_ == nullptr || field_ >= value_count_) return false;
    const kstd::usize size = current_->fields[field_].size;
    const kstd::u64 mask = (size == 0 || size >= 8) ? ~0ull : ((1ull << (size * 8)) - 1ull);
    values_[field_].value = value & mask;
    values_[field_].edited = true;
    return true;
  }

  /** Field value. Out of range returns a static empty value, never a bad reference. */
  const NtFieldValue &value(kstd::usize i) const noexcept
  {
    static const NtFieldValue kEmpty{};
    if (i >= value_count_) return kEmpty;
    return values_[i];
  }

  constexpr kstd::usize edited_count() const noexcept
  {
    kstd::usize n = 0;
    for (kstd::usize i = 0; i < value_count_; ++i) {
      if (values_[i].edited) n += 1;
    }
    return n;
  }

  /**
   * @brief Record a UEFI file-system path for the export of this structure.
   */
  constexpr bool set_export_path(const char *path) noexcept
  {
    if (path == nullptr || path[0] == '\0' || current_ == nullptr) return false;
    kstd::usize i = 0;
    for (; path[i] != '\0' && i + 1 < sizeof(export_path_); ++i) {
      export_path_[i] = path[i];
    }
    export_path_[i] = '\0';
    export_ready_ = true;
    return true;
  }

  constexpr bool export_ready() const noexcept { return export_ready_; }
  constexpr const char *export_path() const noexcept { return export_path_; }

private:
  static constexpr kstd::usize kValueCap = 32;

  bool visible_ = false;
  bool export_ready_ = false;
  const NtStruct *current_ = nullptr;
  kstd::usize field_ = 0;
  kstd::usize value_count_ = 0;
  NtFieldValue values_[kValueCap]{};
  char export_path_[96]{};
};

} // namespace hp::ui
