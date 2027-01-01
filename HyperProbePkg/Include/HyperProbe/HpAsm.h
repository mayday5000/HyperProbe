/** @file
  HpAsm.h - C prototypes for the NASM layer (Application/HyperProbe/Arch/X64).

  Layering (docs/CODING.md): asm (this ABI) -> C (UEFI glue, intrinsics in
  HpCpu.h) -> C++ (VMM core, debugger, parsers, UI) in HyperProbeCxxLib.

  ABI: every symbol uses the Microsoft x64 calling convention, declared here
  with HP_ASMCALL. EDK2 GCC5 compiles normal functions with the SysV ABI, so
  the attribute is what keeps one .nasm source valid for GCC5, CLANGPDB and
  MSVC builds.

  Return codes of VMX wrappers: 0 = VMsucceed, 1 = VMfailInvalid (CF=1),
  2 = VMfailValid (ZF=1, read VMCS field 0x4400) — Intel SDM Vol.3C 31.2.

  SPDX-License-Identifier: GPL-3.0-only
  Author: Damian Andres Ulanowicz
**/
#ifndef HP_ASM_H_
#define HP_ASM_H_

#ifdef __cplusplus
extern "C" {
#endif

#if defined(_MSC_VER)
#define HP_ASMCALL
#else
#define HP_ASMCALL __attribute__ ((ms_abi))
#endif

typedef unsigned char HP_U8;
typedef unsigned short HP_U16;
typedef unsigned int HP_U32;
typedef unsigned long long HP_U64;

/** Pseudo-descriptor for LGDT/LIDT/SGDT/SIDT (SDM Vol.3A 3.5.1, figure 3-11). */
#pragma pack(push, 1)
typedef struct {
  HP_U16 Limit;
  HP_U64 Base;
} HP_DTR;
#pragma pack(pop)

/* ---- CpuAsm.nasm ------------------------------------------------------- */
/** Load GDTR from @p Gdtr. Context: ring 0, any. */
void HP_ASMCALL HpAsmLgdt (const HP_DTR *Gdtr);
/** Load IDTR from @p Idtr. Context: ring 0; interrupts should be off. */
void HP_ASMCALL HpAsmLidt (const HP_DTR *Idtr);
void HP_ASMCALL HpAsmSgdt (HP_DTR *Gdtr); /**< store GDTR */
void HP_ASMCALL HpAsmSidt (HP_DTR *Idtr); /**< store IDTR */
/** Load TR; the TSS descriptor must be type 9 (available). VMX host TR must be non-null (SDM 26.2.3). */
void HP_ASMCALL HpAsmLtr (HP_U16 Selector);
HP_U16 HP_ASMCALL HpAsmStr (void); /**< store TR selector */
HP_U64 HP_ASMCALL HpAsmReadCr0 (void);
HP_U64 HP_ASMCALL HpAsmReadCr2 (void);
HP_U64 HP_ASMCALL HpAsmReadCr3 (void);
HP_U64 HP_ASMCALL HpAsmReadCr4 (void);

void HP_ASMCALL HpAsmWriteCr0 (HP_U64 V);
void HP_ASMCALL HpAsmWriteCr3 (HP_U64 V);
void HP_ASMCALL HpAsmWriteCr4 (HP_U64 V);
/** RDMSR. @warning #GP on an unimplemented MSR; use HpSafeRdmsr (host IDT fix-up) for probing. */
HP_U64 HP_ASMCALL HpAsmReadMsr (HP_U32 Index);

void HP_ASMCALL HpAsmWriteMsr (HP_U32 Index, HP_U64 Value);
HP_U64 HP_ASMCALL HpAsmReadRflags (void);

void HP_ASMCALL HpAsmCli (void);
void HP_ASMCALL HpAsmSti (void);
/** XSAVE64/XRSTOR64 of the components in @p Mask. @pre Area 64-byte aligned, sized per CPUID.0Dh. */
void HP_ASMCALL HpAsmXsave (void *Area, HP_U64 Mask);
void HP_ASMCALL HpAsmXrstor (const void *Area, HP_U64 Mask);
HP_U64 HP_ASMCALL HpAsmXgetbv (HP_U32 Index);
void HP_ASMCALL HpAsmXsetbv (HP_U32 Index, HP_U64 Value);
/** Reload CS (far return) and DS/ES/SS after loading a new GDT. */
void HP_ASMCALL HpAsmReloadSegments (HP_U16 Cs, HP_U16 Ds);
/** Fault-safe MSR and memory accessors wired to __hp_extable in HostCpu.cpp. */
HP_U8 HP_ASMCALL HpAsmSafeRdmsr (HP_U32 Index, HP_U64 *OutVal);
HP_U8 HP_ASMCALL HpAsmSafeWrmsr (HP_U32 Index, HP_U64 Val);
HP_U8 HP_ASMCALL HpAsmSafeRead64 (HP_U64 Addr, HP_U64 *OutVal);
HP_U8 HP_ASMCALL HpAsmSafeCopy (void *Dst, const void *Src, HP_U64 Len);
/** Issue a hypercall instruction from guest context (VMCALL on Intel, VMMCALL on AMD). */
HP_U64 HP_ASMCALL HpAsmVmcall (HP_U64 Fn, HP_U64 Arg1, HP_U64 Arg2);
HP_U64 HP_ASMCALL HpAsmVmmcall (HP_U64 Fn, HP_U64 Arg1, HP_U64 Arg2);

typedef struct {
  HP_U64 FaultRip;
  HP_U64 ResumeRip;
} HP_EXTABLE_ENTRY;

extern const HP_EXTABLE_ENTRY HpAsmExTableStart[];
extern const HP_EXTABLE_ENTRY HpAsmExTableEnd[];

/* ---- VmxAsm.nasm ------------------------------------------------------- */
HP_U8 HP_ASMCALL HpAsmVmxOn (HP_U64 *VmxonPa); /**< enter VMX root (SDM 31.3 VMXON) */
HP_U8 HP_ASMCALL HpAsmVmxOff (void);

HP_U8 HP_ASMCALL HpAsmVmClear (HP_U64 *VmcsPa); /**< launch state := clear */
HP_U8 HP_ASMCALL HpAsmVmPtrLd (HP_U64 *VmcsPa); /**< make VMCS current */
HP_U8 HP_ASMCALL HpAsmVmRead (HP_U64 Field, HP_U64 *Value);
HP_U8 HP_ASMCALL HpAsmVmWrite (HP_U64 Field, HP_U64 Value);
HP_U8 HP_ASMCALL HpAsmInvEpt (HP_U64 Type, void *Desc);
HP_U8 HP_ASMCALL HpAsmInvVpid (HP_U64 Type, void *Desc);
/**
  Launch the current VMCS so that the *calling context* continues as the guest.
  @retval 0     now running as the guest (VMLAUNCH succeeded).
  @retval 1/2   VMLAUNCH failed; still in VMX root; read VM-instruction error.
  @pre The VMCS host/guest/control areas are complete; HOST_RIP = HpAsmVmxExitStub.
**/
HP_U8 HP_ASMCALL HpAsmVmxLaunchHere (void);
/** VM-exit entry point (VMCS HOST_RIP). Not callable. */
void HpAsmVmxExitStub (void);

/* ---- SvmAsm.nasm ------------------------------------------------------- */
void HP_ASMCALL HpAsmClgi (void); /**< GIF := 0 (APM Vol.2 15.17) */
void HP_ASMCALL HpAsmStgi (void); /**< GIF := 1 */
void HP_ASMCALL HpAsmVmsave (HP_U64 VmcbPa);
void HP_ASMCALL HpAsmVmload (HP_U64 VmcbPa);
void HP_ASMCALL HpAsmInvlpga (HP_U64 Va, HP_U32 Asid);
/**
  VMRUN loop for one vCPU. Never returns while the guest runs; on each
  #VMEXIT calls HpSvmExitHandler (Gprs) and resumes when it returns non-zero.
  @pre EFER.SVME=1, VM_HSAVE_PA set, VMCBs 4 KiB aligned (APM 15.5.1).
**/
void HP_ASMCALL HpAsmSvmRunLoop (HP_U64 GuestVmcbPa, HP_U64 HostVmcbPa, void *Gprs);
/**
  Blue-pill SVM launch in place: seeds GuestVmcb RSP/RIP/RFLAGS, switches the
  VMM host loop onto HostStackTop, and returns 0 *as the virtualized guest*.
  Clean devirtualization restores guest state and clears EFER.SVME.
**/
HP_U8 HP_ASMCALL HpAsmSvmLaunchHere (HP_U64 GuestVmcbPa, HP_U64 HostVmcbPa, void *Gprs, HP_U64 HostStackTop);

/* ---- ExceptionStubs.nasm / ApTrampoline.nasm --------------------------- */
extern const HP_U64 HpAsmExceptionStubTable[32]; /**< host IDT entry points, vectors 0-31 */
extern const HP_U8 HpApTrampolineStart[];        /**< AP real-mode blob (gated) */
extern const HP_U8 HpApTrampolineEnd[];
extern HP_U8 HpApTrampolinePatch[];

/* ---- implemented in C++ (HyperProbeCxxLib), called from asm -------------- */
HP_U8 HP_ASMCALL HpVmxExitHandler (void *Gprs);

void HP_ASMCALL HpVmxResumeFailed (HP_U64 Status);
HP_U8 HP_ASMCALL HpSvmExitHandler (void *Gprs);

void HP_ASMCALL HpHostExceptionHandler (void *Frame);

#ifdef __cplusplus
}
#endif
#endif /* HP_ASM_H_ */
