/**
 * @file    BreakPolicy.cpp
 * @brief   Parse the [break] ring rules from hyperprobe.toml and describe how
 *          the VMM arms each one (C API: HpBreakRulesParse / HpRingSelName).
 *
 *   ring3  : off | first-user-process | process:"name"
 *   ring0  : off | kernel-entry | start_kernel | symbol:"name" | first-exception
 *   ring_1 : off | vmm-launch | exit:"cpuid,msr,ept-violation"
 *   ring_2 : off | sw-smi | smi:0xNN | smm-entry          (smm-entry: QEMU backend only)
 *   ring_3 : off | me-psp-access
 *
 * The grammar is mirrored by tools/hyperprobe_tools/config.py (validate_break);
 * keep both in sync. Unknown kinds are kept but marked disabled with a
 * "unknown rule" mechanism so the UI shows the mistake instead of hiding it.
 *
 * Module:  HyperProbeCxxLib/Debug
 * Context: UEFI app (config time). No allocation.
 *
 * SPDX-License-Identifier: MIT
 * Author:  Damian Andres Ulanowicz
 */
#include "../Runtime/HpCxxBridge.hpp"

namespace hp::brk {

using kstd::string_view;

/// One accepted rule kind per ring, with its implementation mechanism.
struct KindInfo {
  HP_RING_SEL ring;

  string_view kind;
  bool takes_arg;
  bool needs_qemu;
  const char *mechanism;
};

/// Compile-time rule table (docs/DESIGN.md section 5).
inline constexpr KindInfo kKinds[] = {
    {HpRingSel3, "first-user-process", false, false,
     "first CPL0->CPL3 transition: SYSRET/IRET seen via CR3 write + #DB/MTF"},
    {HpRingSel3, "process", true, false,
     "task_struct.comm / EPROCESS.ImageFileName match on CR3 switch (MOV-CR3 exit / EPT A-bit)"},
    {HpRingSel0, "kernel-entry", false, false,
     "EFI stub / startup_64 entry: EPT/NPT X-trap on the kernel load address"},
    {HpRingSel0, "start_kernel", false, false,
     "dual-root stealth breakpoint on start_kernel (System.map/kallsyms + KASLR slide)"},
    {HpRingSel0, "symbol", true, false, "dual-root stealth breakpoint on the symbol page + MTF/TF re-arm"},
    {HpRingSel0, "first-exception", false, false, "exception bitmap: first CPL0 #PF/#GP/#UD after ExitBootServices"},
    {HpRingSelM1, "vmm-launch", false, false, "stop just before the first VMLAUNCH/VMRUN (all vCPUs)"},
    {HpRingSelM1, "exit", true, false, "VM-exit dispatcher: break when the exit reason is in the list"},
    {HpRingSelM2, "sw-smi", false, false, "trap OUT to the FADT SMI_CMD port (default 0xB2) before forwarding"},
    {HpRingSelM2, "smi", true, false, "trap OUT to the FADT SMI_CMD port, filter on the SW-SMI value"},
    {HpRingSelM2, "smm-entry", false, true,
     "QEMU backend: HMP 'info registers' SMM flag poll or TCG plugin SMM entry/RSM"},
    {HpRingSelM3, "me-psp-access", false, false,
     "EPT/NPT trap on guest MMIO to HECI/MEI BAR or AMD PSP mailbox + PCI cfg intercept"},
};

/**
 * @brief  Parse one rule string into @p out.
 * @param  ring  which ring this rule belongs to (decides the allowed kinds).
 * @param  spec  raw config value, e.g. `symbol:"start_kernel"`.
 */
void parse_rule (HP_RING_SEL ring, string_view spec, HP_BREAK_RULE &out) noexcept
{
  out = HP_BREAK_RULE{};
  out.Ring = ring;
  kstd::copy_to (out.Spec, spec);
  spec = spec.trim ();

  if (spec.empty () || spec.iequals ("off")) {
    out.Mechanism = "-";
    return;
  }

  string_view arg;
  const string_view kind = spec.split_first (':', arg);

  kstd::copy_to (out.Kind, kind.trim ());
  kstd::copy_to (out.Arg, arg.trim ().unquote ());

  for (const KindInfo &k : kKinds) {
    if (k.ring != ring || !(k.kind == kind.trim ())) continue;
    if (k.takes_arg && arg.trim ().unquote ().empty ()) break; // e.g. "symbol:" without a name
    out.Enabled = TRUE;
    out.NeedsQemu = k.needs_qemu;
    out.Mechanism = k.mechanism;

    if (kind.trim () == "smi") kstd::copy_to (out.Kind, "sw-smi"); // smi:N is sw-smi with a filter
    return;
  }

  out.Mechanism = "unknown rule (see docs/DESIGN.md section 5)";
}

} // namespace hp::brk

extern "C" {

CONST CHAR8 *HpRingSelName (HP_RING_SEL R)
{
  static constexpr const char *kNames[] = {"Ring 3", "Ring 0", "Ring -1", "Ring -2", "Ring -3"};

  return unsigned (R) < sizeof (kNames) / sizeof (kNames[0]) ? kNames[R] : "?";
}

/**
 * @brief Break rules parse.
 *
 * @param Cfg
 * @param R
 * @return
 */
UINTN HpBreakRulesParse (IN CONST HP_CONFIG *Cfg, OUT HP_BREAK_RULE *R)
{
  const char *src[HpRingSelCount] = {Cfg->BreakRing3, Cfg->BreakRing0, Cfg->BreakRingM1, Cfg->BreakRingM2,
                                     Cfg->BreakRingM3};

  for (unsigned i = 0; i < HpRingSelCount; ++i) hp::brk::parse_rule (HP_RING_SEL (i), src[i], R[i]);
  return HpRingSelCount;
}

} // extern "C"
