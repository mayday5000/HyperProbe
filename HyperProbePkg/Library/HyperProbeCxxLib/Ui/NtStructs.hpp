/**
 * @file    NtStructs.hpp
 * @brief   NT kernel structures offered for inspection in debugging mode.
 *
 * Field lists include explicit byte sizes so 1-byte BOOLEANs (e.g.
 * _PEB.BeingDebugged) and 15-byte ASCII image names are read and written
 * without clobbering adjacent fields. Default offsets match Windows 10/11
 * 2004-23H2; callers can override offsets from PDB profiles at runtime.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#pragma once
#include <kstd/kstd.hpp>

namespace hp::ui {

enum class NtFieldKind : kstd::u8 {
  U8 = 0,
  U32,
  U64,
  Pointer,
  Char
};

struct NtField {
  const char *name;
  kstd::u32 offset;
  NtFieldKind kind;
  kstd::u8 size; ///< exact byte width (1 for BOOLEAN, 4 for U32, 8 for U64/Ptr, 15 for ImageFileName)
};

struct NtStruct {
  const char *name;
  const NtField *fields;
  kstd::usize field_count;
};

/* _EPROCESS, the fields a debugger inspects first (Win10/11 2004-23H2 default profile). */
inline constexpr NtField kEprocessFields[] = {
    {"UniqueProcessId",    0x440, NtFieldKind::U64,     8},
    {"ActiveProcessLinks", 0x448, NtFieldKind::Pointer, 8},
    {"Token",              0x4B8, NtFieldKind::Pointer, 8},
    {"ImageFileName",      0x5A8, NtFieldKind::Char,    15},
    {"Peb",                0x550, NtFieldKind::Pointer, 8},
    {"Session",            0x558, NtFieldKind::Pointer, 8},
    {"DirectoryTableBase", 0x028, NtFieldKind::U64,     8},
};

/* _MM_SESSION_SPACE (referenced by _EPROCESS.Session). */
inline constexpr NtField kMmSessionSpaceFields[] = {
    {"SessionId",          0x008, NtFieldKind::U32,     4},
};

/* _KPCR. */
inline constexpr NtField kKpcrFields[] = {
    {"GdtBase",            0x000, NtFieldKind::Pointer, 8},
    {"IdtBase",            0x038, NtFieldKind::Pointer, 8},
    {"Self",               0x018, NtFieldKind::Pointer, 8},
    {"CurrentPrcb",        0x020, NtFieldKind::Pointer, 8},
    {"Prcb.CurrentThread", 0x188, NtFieldKind::Pointer, 8},
};

/* _PEB. BeingDebugged is a 1-byte BOOLEAN at +0x002. */
inline constexpr NtField kPebFields[] = {
    {"ImageBaseAddress",   0x010, NtFieldKind::Pointer, 8},
    {"Ldr",                0x018, NtFieldKind::Pointer, 8},
    {"ProcessParameters",  0x020, NtFieldKind::Pointer, 8},
    {"BeingDebugged",      0x002, NtFieldKind::U8,      1},
};

inline constexpr NtStruct kNtStructs[] = {
    {"_EPROCESS",         kEprocessFields,       sizeof(kEprocessFields) / sizeof(kEprocessFields[0])},
    {"_KPCR",             kKpcrFields,           sizeof(kKpcrFields) / sizeof(kKpcrFields[0])},
    {"_PEB",              kPebFields,            sizeof(kPebFields) / sizeof(kPebFields[0])},
    {"_MM_SESSION_SPACE", kMmSessionSpaceFields, sizeof(kMmSessionSpaceFields) / sizeof(kMmSessionSpaceFields[0])},
};

constexpr kstd::usize nt_struct_count() noexcept
{
  return sizeof(kNtStructs) / sizeof(kNtStructs[0]);
}

constexpr const NtStruct *nt_struct(kstd::usize i) noexcept
{
  if (i >= nt_struct_count()) return nullptr;
  return &kNtStructs[i];
}

constexpr const NtStruct *nt_struct_by_name(const char *name) noexcept
{
  if (name == nullptr) return nullptr;
  for (kstd::usize i = 0; i < nt_struct_count(); ++i) {
    const char *a = kNtStructs[i].name;
    const char *b = name;
    while (*a != '\0' && *a == *b) { ++a; ++b; }
    if (*a == '\0' && *b == '\0') return &kNtStructs[i];
  }
  return nullptr;
}

} // namespace hp::ui
