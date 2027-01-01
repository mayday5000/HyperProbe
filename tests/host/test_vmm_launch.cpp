/**
 * @file    test_vmm_launch.cpp
 * @brief   Host tests for Phase-2 VMM building blocks: 2 MiB EPT and NPT
 *          identity maps, host-page hiding, VMCS control adjustment, VMCB
 *          offsets, and VMX/SVM exit normalisation.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#define DOCTEST_CONFIG_NO_EXCEPTIONS_BUT_WITH_ALL_ASSERTS
#include "third_party/doctest.h"
#include "Vmm/SlatTables.hpp"
#include "Vmm/SvmDefs.hpp"
#include "Vmm/VmxDefs.hpp"
#include <memory>

TEST_CASE("Intel EPT 2 MiB identity map configures WB RAM and UC MMIO") {
  auto slat = std::make_unique<hp::vmm::IdentitySlat> ();
  const kstd::u64 pa = 0x10000000ull;
  const kstd::u64 eptp = hp::vmm::build_ept_identity (*slat, pa);

  /* EPTP: WB (6) in bits [2:0], 4-level walk-1 (3) in bits [5:3]. */
  CHECK ((eptp & 0x3Full) == (6u | (3u << 3)));
  CHECK ((eptp & ~0xFFFull) == pa);

  /* Entry 0 (0 MiB, RAM): Large=1, RWX, WB (6 << 3). */
  const kstd::u64 ram_pde = slat->pd[0][0];
  CHECK ((ram_pde & hp::vmx::ept::Large) != 0);
  CHECK (((ram_pde >> hp::vmx::ept::MemTypeShift) & 7u) == 6u);

  /* Entry [3][0] (3 GiB, MMIO): Large=1, UC (0 << 3). */
  const kstd::u64 mmio_pde = slat->pd[3][0];
  CHECK ((mmio_pde & ~0x1FFFFFull) == 0xC0000000ull);
  CHECK (((mmio_pde >> hp::vmx::ept::MemTypeShift) & 7u) == 0u);

  /* Hiding a 2 MiB GPA range remaps its physical address to the dummy page. */
  CHECK (hp::vmm::slat_hide_2m_range (*slat, 0x00200000ull, 0x00800000ull));
  CHECK ((slat->pd[0][1] & ~0x1FFFFFull) == 0x00800000ull);
  CHECK_FALSE (hp::vmm::slat_hide_2m_range (*slat, 0x200000000ull, 0x00800000ull));
}

TEST_CASE("AMD NPT 2 MiB identity map sets U/S=1 and PCD on MMIO") {
  auto slat = std::make_unique<hp::vmm::IdentitySlat> ();
  const kstd::u64 pa = 0x20000000ull;
  const kstd::u64 ncr3 = hp::vmm::build_npt_identity (*slat, pa);

  CHECK (ncr3 == pa);
  /* PML4/PDPT/PD must all have Present | Write | User (0x7). */
  CHECK ((slat->pml4[0] & 0x7u) == 0x7u);
  CHECK ((slat->pdpt[0] & 0x7u) == 0x7u);
  CHECK ((slat->pd[0][0] & 0x87u) == 0x87u); /* P|RW|US|PS */
  CHECK ((slat->pd[3][0] & (1ull << 4)) != 0); /* PCD set for MMIO */
}

TEST_CASE("VMX capability control adjustment enforces allowed-0 and allowed-1 bits") {
  const kstd::u64 cap = (0x000000FFull << 32) | 0x00000016ull;
  CHECK (hp::vmx::adjust_controls (0x00000101u, cap) == 0x17u);
}
