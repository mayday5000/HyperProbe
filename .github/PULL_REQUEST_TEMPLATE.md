<!-- SPDX-License-Identifier: GPL-3.0-only -->
## What and why

<!-- What does this change and why? Link the issue / ROADMAP item. -->

## How was it tested?

- [ ] `make build test` (standalone build + host tests)
- [ ] `make lint` and `make tidy`
- [ ] `make smoke` (QEMU/OVMF self test)
- [ ] EDK2 build (`scripts/build.sh edk2 DEBUG`)
- [ ] Other (VMware nested / real hardware / variant): ...

## Checklist

- [ ] Follows the layering and comment rules in `docs/CODING.md` (SPDX header, Doxygen, SDM/APM/UEFI references, `TODO(phase N)` on stubs)
- [ ] No global constructors, exceptions, RTTI or hosted std library in firmware code
- [ ] New behaviour that writes hardware/guest state is opt-in and documented (DESIGN §22)
- [ ] Third-party ideas/code attributed in `THIRD_PARTY_NOTICES.md` (no GPL/unlicensed code copied)
- [ ] `CHANGELOG.md` updated under `[Unreleased]`
