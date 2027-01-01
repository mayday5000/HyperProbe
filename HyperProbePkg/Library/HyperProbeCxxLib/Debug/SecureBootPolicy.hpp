/**
 * @file    SecureBootPolicy.hpp
 * @brief   Pure Secure Boot policy summary. No firmware calls.
 *
 * Interprets the mode flags and the presence of PK, KEK, db, dbx, shim MOK,
 * SBAT, and a TPM 2.0 protocol. Used by the audit UI and by host tests.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#pragma once
#include <kstd/kstd.hpp>

namespace hp::sb {

enum class Mode : kstd::u8 {
  Disabled = 0,
  Setup,       ///< SetupMode=1: keys can be enrolled
  Audit,       ///< AuditMode=1
  Enforcing,   ///< SecureBoot=1
  Deployed     ///< DeployedMode=1 and SecureBoot=1
};

struct VariablePresence {
  bool pk = false;
  bool kek = false;
  bool db = false;
  bool dbx = false;
  bool mok_list = false;
  bool sbat = false;
  bool shim_lock = false;
  bool tpm2 = false;
};

struct Flags {
  int secure_boot = -1;   ///< -1 absent, 0 off, 1 on
  int setup_mode = -1;
  int audit_mode = -1;
  int deployed_mode = -1;
};

/**
 * @brief Decide the Secure Boot mode from the UEFI mode flags.
 */
constexpr Mode mode_from(const Flags &f) noexcept
{
  if (f.secure_boot == 1 && f.deployed_mode == 1) return Mode::Deployed;
  if (f.secure_boot == 1) return Mode::Enforcing;
  if (f.audit_mode == 1) return Mode::Audit;
  if (f.setup_mode == 1) return Mode::Setup;
  return Mode::Disabled;
}

constexpr const char *mode_name(Mode m) noexcept
{
  switch (m) {
    case Mode::Setup: return "SETUP MODE (keys can be enrolled)";
    case Mode::Audit: return "AUDIT";
    case Mode::Enforcing: return "ENFORCING";
    case Mode::Deployed: return "DEPLOYED";
    case Mode::Disabled: return "disabled";
  }
  return "disabled";
}

/**
 * @brief True when the platform has the minimum enforcing set: PK, KEK, db.
 */
constexpr bool has_enforcing_set(const VariablePresence &p) noexcept
{
  return p.pk && p.kek && p.db;
}

/**
 * @brief True when a TPM 2.0 protocol was located.
 */
constexpr bool tpm2_present(const VariablePresence &p) noexcept
{
  return p.tpm2;
}

} // namespace hp::sb
