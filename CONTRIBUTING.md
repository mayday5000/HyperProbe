# Contributing to <!-- project-name -->HyperProbe<!-- /project-name -->

Thanks for your interest! The project is in early development, so the most useful contributions
right now are bug reports with serial logs, testing on real hardware or VMware, and focused pull
requests that follow the roadmap ([`docs/ROADMAP.md`](docs/ROADMAP.md)).

By participating you agree to the [Code of Conduct](CODE_OF_CONDUCT.md).

## Getting set up

```bash
./setup/setup-linux.sh            # report what is installed (Linux/WSL); --install to add it
make build test                   # standalone EFI build + host unit tests (doctest, pytest)
make smoke                        # boot the image headless in QEMU/OVMF, self test via isa-debug-exit
make lint                         # clang-format check, ruff, shellcheck, config validation
make tidy                         # clang-tidy
```

Full toolchain notes (EDK2, Windows, VMware nested): [`docs/SETUP.md`](docs/SETUP.md).

## Ground rules

- **Layering** — NASM → C → C++23, calls only go downwards. Read [`docs/CODING.md`](docs/CODING.md)
  before touching `Arch/X64`, `HyperProbeCxxLib` or `kstd`.
- **No global constructors**, no exceptions, no RTTI, no hosted standard library in firmware code.
  `make build` fails if a dynamic initialiser sneaks in (`check-ctors`).
- **Comments** — every file starts with the SPDX/author header; every public function, class and
  struct has a Doxygen block (parameters, return, preconditions, execution context such as
  "runs in VMX root, interrupts off"); non-obvious low-level code cites the Intel SDM / AMD APM /
  UEFI section. Stubs carry `TODO(phase N)`.
- **Safety** — read-only by default; anything that writes MSRs, SMU mailboxes, UEFI variables or
  guest memory must be opt-in through configuration and documented in DESIGN §22.
- **Licences** — only contribute code you wrote or that is under an MIT-compatible licence. Code
  from GPL or unlicensed projects must not be copied; ideas are fine and must be attributed in
  [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
- **Tests** — parsers and `kstd` changes need host tests in `tests/host`; Python tooling changes
  need pytest cases in `tests/python`. Keep `make smoke` green.

## Commits and pull requests

- One logical change per PR; describe *why* and how you tested it (QEMU variant, hardware).
- Use clear commit messages (imperative mood, e.g. "vmm: handle XSETBV exits").
- Add an entry under `## [Unreleased]` in [`CHANGELOG.md`](CHANGELOG.md).
- By submitting a contribution you agree to license it under the GNU General Public License v3.0, the licence of this project.

## Reporting bugs

Use the issue templates. Attach `_run/serial.log`, the `hyperprobe.toml` you used, the QEMU command
line (printed by `scripts/run-qemu.sh`) or the hardware/firmware version. Security issues: see
[`SECURITY.md`](SECURITY.md).
