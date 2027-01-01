/**
 * @file    test_slat_smp.cpp
 * @brief   Host tests for Phase 1 & Phase 2 VMM robustness: dynamic >4 GiB
 *          SLAT (EPT/NPT), 2 MiB -> 4 KiB splitting & 4 KiB host-page cloaking,
 *          GPA -> HPA translation, GDT segment decoding (code/data/null/64-bit
 *          TSS), VMX/SVM I/O & MSR bitmaps, and x86-64 instruction-length decoder.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#define DOCTEST_CONFIG_NO_EXCEPTIONS_BUT_WITH_ALL_ASSERTS
#include "third_party/doctest.h"

#include "Vmm/InstrLen.hpp"
#include "Vmm/SegmentDesc.hpp"
#include "Vmm/SlatTables.hpp"

#include <cstring>
#include <vector>

using namespace hp::vmm;

TEST_CASE("dynamic >4 GiB EPT and NPT mapping + 4 KiB split-page host cloaking") {
  IdentitySlat ept{};
  const u64 ept_pa = 0x20000000ull;
  const u64 eight_gib = 8ull * 1024ull * 1024ull * 1024ull;

  const u64 eptp = build_ept_identity(ept, ept_pa, eight_gib, 0xC0000000ull, true);
  CHECK((eptp & 7ull) == 6ull);
  /* PDPT entries 4..7 should be 1 GiB WB leaves covering 4..8 GiB. */
  CHECK((ept.pdpt[4] & hp::vmx::ept::Large) != 0);
  CHECK((ept.pdpt[7] & ~0x3FFFFFFFull) == 7ull * IdentitySlat::kPage1G);
  CHECK(ept.pdpt[8] == 0);

  /* GPA -> HPA translation on 1 GiB leaf above 4 GiB. */
  u64 hpa = 0;
  CHECK(slat_translate_gpa(ept, 0x140001234ull, true, hpa));
  CHECK(hpa == 0x140001234ull);

  /* Split the 2 MiB range at 0x00400000 into 512 x 4 KiB entries and cloak only 0x00405000. */
  alignas(4096) u64 pt4k[512]{};
  const u64 pt_pa    = 0x21000000ull;
  const u64 dummy_pa = 0x22000000ull;
  CHECK(slat_split_2m_to_4k(ept, 0x00400000ull, pt4k, pt_pa, true));
  CHECK((ept.pd[0][2] & hp::vmx::ept::Large) == 0);
  CHECK((ept.pd[0][2] & ~0xFFFull) == pt_pa);

  CHECK(slat_hide_4k_page(pt4k, 0x00405000ull, dummy_pa, true));

  /* Adjacent 4 KiB pages stay identity-mapped; cloaked page redirects to dummy_pa. */
  CHECK(slat_translate_gpa(ept, 0x00404123ull, true, hpa, pt4k));
  CHECK(hpa == 0x00404123ull);
  CHECK(slat_translate_gpa(ept, 0x00405789ull, true, hpa, pt4k));
  CHECK(hpa == dummy_pa + 0x789ull);
  CHECK(slat_translate_gpa(ept, 0x00406000ull, true, hpa, pt4k));
  CHECK(hpa == 0x00406000ull);

  /* Same test for AMD NPT. */
  IdentitySlat npt{};
  const u64 ncr3 = build_npt_identity(npt, ept_pa, eight_gib, 0xC0000000ull, true);
  CHECK(ncr3 == ept_pa);
  CHECK((npt.pdpt[5] & (1ull << 7)) != 0);
  CHECK(slat_translate_gpa(npt, 0x180000456ull, false, hpa));
  CHECK(hpa == 0x180000456ull);
  alignas(4096) u64 npt4k[512]{};
  CHECK(slat_split_2m_to_4k(npt, 0x00200000ull, npt4k, pt_pa, false));
  CHECK(slat_hide_4k_page(npt4k, 0x00201000ull, 0, false)); /* non-present */
  CHECK_FALSE(slat_translate_gpa(npt, 0x00201000ull, false, hpa, npt4k));
  CHECK(slat_translate_gpa(npt, 0x00202000ull, false, hpa, npt4k));
  CHECK(hpa == 0x00202000ull);
}

TEST_CASE("GDT segment decoder produces valid VMX AR and SVM attrib for code, data, null, and 64-bit TSS") {
  HostGdtTss gt{};
  const u64 tss_base = 0x0000000123456000ull;
  gt.init(tss_base);
  const auto *gdt = reinterpret_cast<const u8 *>(gt.gdt);
  const u16 lim   = sizeof(gt.gdt) - 1u;

  /* Null selector -> unusable (bit 16 set in VMX AR). */
  auto nul = decode_gdt_segment(gdt, lim, 0x00, false);
  CHECK_FALSE(nul.valid);
  CHECK(nul.vmx_ar == 0x10000u);
  CHECK(nul.svm_attrib == 0);

  /* 64-bit code selector 0x08 (G=1, L=1, P=1, S=1, Type=0xB). */
  auto cs = decode_gdt_segment(gdt, lim, HostGdtTss::kCodeSel, false);
  CHECK(cs.valid);
  CHECK(cs.base == 0);
  CHECK(cs.limit == 0xFFFFFFFFu);
  CHECK(cs.vmx_ar == 0xA09Bu);
  CHECK(cs.svm_attrib == 0x0A9Bu);

  /* 64-bit data selector 0x10. */
  auto ds = decode_gdt_segment(gdt, lim, HostGdtTss::kDataSel, false);
  CHECK(ds.valid);
  CHECK(ds.limit == 0xFFFFFFFFu);
  CHECK(ds.vmx_ar == 0xC093u);
  CHECK(ds.svm_attrib == 0x0C93u);

  /* 16-byte 64-bit TSS descriptor at 0x18 preserves full 64-bit base. */
  auto tr = decode_gdt_segment(gdt, lim, HostGdtTss::kTssSel, true);
  CHECK(tr.valid);
  CHECK(tr.base == tss_base);
  CHECK(tr.limit == sizeof(gt.tss) - 1u);
  CHECK((tr.vmx_ar & 0xFFu) == 0x89u);
}

TEST_CASE("VMX and SVM I/O and MSR bitmap helpers set exact architectural bits") {
  std::vector<u8> iobm(4096, 0);
  bitmap_set_io_port(iobm.data(), 4096, 0x0060u);
  CHECK((iobm[0x0060u >> 3] & (1u << (0x0060u & 7u))) != 0);
  bitmap_set_io_port(iobm.data(), 4096, 0x5658u);
  CHECK((iobm[0x5658u >> 3] & (1u << (0x5658u & 7u))) != 0);

  std::vector<u8> vmx_msr(4096, 0);
  CHECK(vmx_bitmap_set_msr(vmx_msr.data(), 0x3Au, true, true));
  CHECK((vmx_msr[0x3Au >> 3] & (1u << (0x3Au & 7u))) != 0);
  CHECK((vmx_msr[2048u + (0x3Au >> 3)] & (1u << (0x3Au & 7u))) != 0);
  CHECK(vmx_bitmap_set_msr(vmx_msr.data(), 0xC0000080u, false, true));
  CHECK((vmx_msr[1024u + (0x80u >> 3)] & (1u << (0x80u & 7u))) == 0);
  CHECK((vmx_msr[3072u + (0x80u >> 3)] & (1u << (0x80u & 7u))) != 0);

  std::vector<u8> svm_msr(8192, 0);
  CHECK(svm_bitmap_set_msr(svm_msr.data(), 0xC0000080u, false, true));
  /* 0xC0000080 -> base 0x800, bit_pos = 0x80 * 2 = 256 -> byte 32, write bit = bit 1. */
  CHECK(svm_msr[0x0800u + 32u] == 0x02u);
  CHECK(svm_bitmap_set_msr(svm_msr.data(), 0xC0010114u, true, true));
  CHECK((svm_msr[0x1000u + ((0x114u * 2u) >> 3)] & 0x03u) != 0);
}

TEST_CASE("x86-64 instruction-length decoder handles all common VM-exit instructions") {
  const u8 cpuid[]    = {0x0F, 0xA2};
  const u8 rdmsr[]    = {0x0F, 0x32};
  const u8 wrmsr[]    = {0x0F, 0x30};
  const u8 vmcall[]   = {0x0F, 0x01, 0xC1};
  const u8 vmmcall[]  = {0x0F, 0x01, 0xD9};
  const u8 xsetbv[]   = {0x0F, 0x01, 0xD1};
  const u8 hlt[]      = {0xF4};
  const u8 in_dx[]    = {0xEC};
  const u8 in_imm8[]  = {0xE4, 0x60};
  const u8 rep_insb[] = {0xF3, 0x6C};
  const u8 mov_cr4[]  = {0x0F, 0x22, 0xE0};       /* mov cr4, rax */
  const u8 mov_cr8[]  = {0x44, 0x0F, 0x22, 0xC0}; /* mov cr8, rax */
  const u8 invept[]   = {0x66, 0x0F, 0x38, 0x80, 0x02}; /* invept rax, [rdx] */
  const u8 mov_imm64[] = {0x48, 0xB8, 1, 2, 3, 4, 5, 6, 7, 8};

  CHECK(decode_x64_instr_len(cpuid, sizeof(cpuid)) == 2);
  CHECK(decode_x64_instr_len(rdmsr, sizeof(rdmsr)) == 2);
  CHECK(decode_x64_instr_len(wrmsr, sizeof(wrmsr)) == 2);
  CHECK(decode_x64_instr_len(vmcall, sizeof(vmcall)) == 3);
  CHECK(decode_x64_instr_len(vmmcall, sizeof(vmmcall)) == 3);
  CHECK(decode_x64_instr_len(xsetbv, sizeof(xsetbv)) == 3);
  CHECK(decode_x64_instr_len(hlt, sizeof(hlt)) == 1);
  CHECK(decode_x64_instr_len(in_dx, sizeof(in_dx)) == 1);
  CHECK(decode_x64_instr_len(in_imm8, sizeof(in_imm8)) == 2);
  CHECK(decode_x64_instr_len(rep_insb, sizeof(rep_insb)) == 2);
  CHECK(decode_x64_instr_len(mov_cr4, sizeof(mov_cr4)) == 3);
  CHECK(decode_x64_instr_len(mov_cr8, sizeof(mov_cr8)) == 4);
  CHECK(decode_x64_instr_len(invept, sizeof(invept)) == 5);
  CHECK(decode_x64_instr_len(mov_imm64, sizeof(mov_imm64)) == 10);

  /* Truncated inputs return 0 safely without OOB reads. */
  CHECK(decode_x64_instr_len(nullptr, 4) == 0);
  CHECK(decode_x64_instr_len(cpuid, 1) == 0);
  CHECK(decode_x64_instr_len(in_imm8, 1) == 0);
}
