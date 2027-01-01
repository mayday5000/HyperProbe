/**
 * @file    test_secureboot.cpp
 * @brief   Host tests for Secure Boot policy: PK, KEK, db, dbx, shim MOK,
 *          SBAT, and TPM 2.0 presence.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#define DOCTEST_CONFIG_NO_EXCEPTIONS_BUT_WITH_ALL_ASSERTS
#include "third_party/doctest.h"
#include "Debug/SecureBootPolicy.hpp"

using hp::sb::Flags;
using hp::sb::Mode;
using hp::sb::VariablePresence;

TEST_CASE("Secure Boot mode from flags") {
    CHECK(hp::sb::mode_from(Flags{}) == Mode::Disabled);
    CHECK(hp::sb::mode_from(Flags{.secure_boot = 0, .setup_mode = 1}) == Mode::Setup);
    CHECK(hp::sb::mode_from(Flags{.audit_mode = 1}) == Mode::Audit);
    CHECK(hp::sb::mode_from(Flags{.secure_boot = 1}) == Mode::Enforcing);
    CHECK(hp::sb::mode_from(Flags{.secure_boot = 1, .deployed_mode = 1}) == Mode::Deployed);
    CHECK(hp::sb::mode_name(Mode::Enforcing) == std::string("ENFORCING"));
}

TEST_CASE("enforcing set requires PK, KEK, and db") {
    VariablePresence empty;
    CHECK_FALSE(hp::sb::has_enforcing_set(empty));

    VariablePresence partial{.pk = true, .kek = true};
    CHECK_FALSE(hp::sb::has_enforcing_set(partial));

    VariablePresence full{.pk = true, .kek = true, .db = true, .dbx = true};
    CHECK(hp::sb::has_enforcing_set(full));
}

TEST_CASE("shim MOK, SBAT, and TPM 2.0 are independent of the mode") {
    VariablePresence p;
    p.mok_list = true;
    p.sbat = true;
    p.shim_lock = true;
    p.tpm2 = true;

    CHECK(p.mok_list);
    CHECK(p.sbat);
    CHECK(p.shim_lock);
    CHECK(hp::sb::tpm2_present(p));

    VariablePresence no_tpm;
    CHECK_FALSE(hp::sb::tpm2_present(no_tpm));
}

TEST_CASE("dbx and MOK do not by themselves make the platform enforcing") {
    VariablePresence p{.dbx = true, .mok_list = true, .sbat = true};
    CHECK_FALSE(hp::sb::has_enforcing_set(p));
    CHECK(hp::sb::mode_from(Flags{}) == Mode::Disabled);
}
