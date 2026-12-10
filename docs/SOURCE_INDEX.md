# Source index

Use the **File List** and the left-hand tree to browse every unit.

## Layout

| Path | Contents |
|------|----------|
| `HyperProbePkg/Include/HyperProbe` | Public C headers |
| `HyperProbePkg/Include/kstd` | Freestanding C++ subset |
| `HyperProbePkg/Application/HyperProbe` | UEFI application (C) |
| `HyperProbePkg/Library/HyperProbeCxxLib` | C++ library (VMM, parsers, stage machine) |
| `scripts` | Build, QEMU, ISO, setup scripts |
| `tools` | Host-side tools |
| `tests` | Host unit tests |
| `setup` / `config` | Environment and sample config |
| `deploy_linux.sh` / `deploy_windows.ps1` | Idempotent dependency installers |

Open **Files** in the navigation bar, or go directly to `files.html`.
The tree view groups files by directory, so C sources, C++ sources and scripts
are reachable without knowing the path in advance.
