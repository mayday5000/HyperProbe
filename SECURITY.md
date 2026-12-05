# Security policy

## What this project is

<!-- project-name -->HyperProbe<!-- /project-name --> is a **research and debugging tool**: a thin
hypervisor that runs *below* an operating system to observe and stop its boot. By design it can
read and (when you ask it to) change guest memory, registers and control flow, and it inspects
Secure Boot, TPM, SMM and platform state. It is **not** a security boundary and is not hardened
against a malicious guest (for example, there is no IOMMU protection yet — see `docs/DESIGN.md`
§22). Run it only on machines and virtual machines you own or are authorised to test, preferably
under QEMU/OVMF or a dedicated lab machine.

Reports about "HyperProbe can see/modify the guest" are expected behaviour, not vulnerabilities.

## Supported versions

The project is in early development (`0.1.0-dev`). Only the latest commit on the default branch
receives fixes.

## Reporting a vulnerability

Please report privately; do **not** open a public issue for:

- bugs that let a guest compromise or crash the hypervisor/host in a way that defeats a documented
  safety rule (DESIGN §22: read-only defaults, SMU allowlist, hypercall CPL/capability checks);
- memory-safety bugs in the parsers (PE, BTF, TOML, ESL, SMRAM) reachable from untrusted input
  (boot media, guest memory, UEFI variables);
- anything in the host tooling (`tools/`, `scripts/`) that writes outside its output directories
  or executes untrusted input;
- signing/key handling problems in the Secure Boot lab tooling.

How to report:

1. Use GitHub's **private vulnerability reporting** ("Security" tab → "Report a vulnerability") on
   this repository once it is published.
2. Include the affected commit, host (QEMU version / hardware), configuration (`hyperprobe.toml`),
   steps to reproduce, and the serial log (`_run/serial.log`) if relevant.

You can expect an acknowledgement within 7 days and a status update within 30 days. Coordinated
disclosure is preferred: please allow up to 90 days for a fix before publishing details. Credit is
given in `CHANGELOG.md` unless you prefer to stay anonymous.

## Out of scope

- Firmware, SMM, CSME/PSP or OS vulnerabilities that HyperProbe merely *observes* — report those to
  the respective vendor. If HyperProbe helped you find one, we are happy to hear about it after
  coordinated disclosure.
- Using the tool against systems you are not authorised to test.
