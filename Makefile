# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
#
# HyperProbe - top-level developer entry point.
#
# Two builds share one source tree:
#   * standalone (this file): gcc/g++ + nasm + GNU ld (i386pep) -> PE32+ EFI app.
#     Zero dependencies beyond a stock Linux/WSL toolchain; used by CI and quick loops.
#   * EDK2 (HyperProbePkg/HyperProbePkg.dsc): the reference build (`make edk2`).
#
# Layering (docs/CODING.md): Arch/X64/*.nasm  ->  C (UEFI glue)  ->  C++23 (HyperProbeCxxLib, kstd)
#
# Output lives in _out/ (not build/) on purpose: build/ folders are wiped on
# some shared machines.

# ----------------------------------------------------------------- tools ----
export PYTHONDONTWRITEBYTECODE := 1
CC        ?= gcc
CXX       ?= g++
NASM      ?= nasm
LD        ?= ld
PYTHON    ?= python3
OUT       := _out
PKG       := HyperProbePkg
APP       := $(PKG)/Application/HyperProbe
CXXLIB    := $(PKG)/Library/HyperProbeCxxLib

# C++23 if the compiler supports it, else C++20 (kstd needs concepts + consteval).
CXXSTD    := $(shell $(CXX) -std=c++23 -E -x c++ /dev/null >/dev/null 2>&1 && echo c++23 || echo c++20)
IS_GCC    := $(shell $(CC) --version 2>/dev/null | grep -qiE 'gcc|free software foundation' && echo 1 || echo 0)
GCC_WARNS := $(if $(filter 1,$(IS_GCC)),-Wduplicated-cond -Wlogical-op,)

# ---------------------------------------------------------------- sources ---
C_SRCS    := $(wildcard $(APP)/Core/*.c $(APP)/Ui/*.c $(APP)/Boot/*.c $(APP)/SecureBoot/*.c \
                        $(APP)/Mem/*.c $(APP)/Debug/*.c $(APP)/Introspect/*.c $(APP)/Platform/Amd/*.c \
                        $(APP)/Vmm/Vmware/*.c)
CXX_SRCS  := $(wildcard $(CXXLIB)/*/*.cpp)
ASM_SRCS  := $(wildcard $(APP)/Arch/X64/*.nasm)
OBJS      := $(patsubst $(PKG)/%.c,$(OUT)/obj/%.o,$(C_SRCS)) \
             $(patsubst $(PKG)/%.cpp,$(OUT)/obj/%.o,$(CXX_SRCS)) \
             $(patsubst $(PKG)/%.nasm,$(OUT)/obj/%.o,$(ASM_SRCS))

# ------------------------------------------------------------------ flags ---
# Freestanding, MS-ABI-agnostic UEFI code: no red zone (interrupts/VM exits
# would clobber it), no SSE in generated code (host must not touch guest XMM
# state; FpuStateGuard for deliberate use), short wchar for CHAR16.
COMMON    := -ffreestanding -fno-stack-protector -fno-stack-check -fshort-wchar -mno-red-zone \
             -fno-builtin -fno-strict-aliasing -fpie -fvisibility=hidden -mcmodel=small \
             -fno-asynchronous-unwind-tables -fno-ident -mgeneral-regs-only -O2 -g0 \
             -Wall -Wextra -Werror -Wshadow -Wnull-dereference -Wundef -Wimplicit-fallthrough $(GCC_WARNS) \
             -Wno-unused-parameter -Wno-missing-field-initializers \
             -MMD -MP -DHYPERPROBE_STANDALONE -I$(PKG)/Include
CFLAGS    := -std=gnu11 $(COMMON)
CXXFLAGS  := -std=$(CXXSTD) $(COMMON) -fno-exceptions -fno-rtti -fno-threadsafe-statics \
             -fno-use-cxa-atexit -nostdinc++ -DKSTD_FREESTANDING -Wno-volatile
NASMFLAGS := -f elf64 -Werror
LDFLAGS   := -m i386pep --subsystem 10 -e UefiMain --image-base 0x10000000 \
             --dynamicbase --file-alignment 0x200 --section-alignment 0x1000 \
             -nostdlib --no-insert-timestamp -s

# Host unit tests (kstd + parsers + UI + BCD regf + VMM) with sanitizers.
TEST_CXXFLAGS := -std=$(CXXSTD) -g -O1 -Wall -Wextra -Werror -fno-exceptions -fno-rtti \
                 -fsanitize=address,undefined -fno-sanitize-recover=all -I$(PKG)/Include -I$(CXXLIB)
TEST_SRCS     := tests/host/support.cpp $(CXXLIB)/Parsers/PeImage.cpp $(CXXLIB)/Ui/UiFacade.cpp
HAS_HIVEX     := $(shell [ -f /usr/include/hivex.h ] && echo 1 || echo 0)
TESTS         := $(OUT)/tests/test_kstd $(OUT)/tests/test_parsers $(OUT)/tests/test_features \
                 $(OUT)/tests/test_secureboot $(OUT)/tests/test_ui $(OUT)/tests/test_ui_render \
                 $(OUT)/tests/test_bcd_regf $(OUT)/tests/test_vmm_launch $(OUT)/tests/test_slat_smp \
                 $(OUT)/tests/test_vtl_session $(OUT)/tests/test_nested_virt $(OUT)/tests/test_robustness_v120 $(OUT)/tests/test_ui_fs_config_v121 $(OUT)/tests/test_bios_config_v122 $(OUT)/tests/test_robustness_v123 $(OUT)/tests/test_gdb_stub \
                 $(OUT)/tests/test_fuzz_corpus $(OUT)/tests/test_labs \
                 $(OUT)/tests/test_help_smram $(OUT)/tests/test_fs_bios $(OUT)/tests/test_shell \
                 $(OUT)/tests/test_nt $(OUT)/tests/test_new_features $(OUT)/tests/test_edge_cases \
                 $(OUT)/tests/test_linux_sysinfo $(OUT)/tests/test_smram_analyzer \
                 $(OUT)/tests/test_secureboot_ui $(OUT)/tests/test_facade $(OUT)/tests/test_side_effects
ifeq ($(HAS_HIVEX),1)
TESTS         += $(OUT)/tests/test_bcd_hivex
endif

# ------------------------------------------------------------------ rules ---
.DEFAULT_GOAL := build

$(OUT)/obj/%.o: $(PKG)/%.c
	@mkdir -p $(dir $@)
	@echo "  CC    $<"
	@$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/obj/%.o: $(PKG)/%.cpp
	@mkdir -p $(dir $@)
	@echo "  CXX   $<"
	@$(CXX) $(CXXFLAGS) -c $< -o $@

$(OUT)/obj/%.o: $(PKG)/%.nasm
	@mkdir -p $(dir $@)
	@echo "  NASM  $<"
	@$(NASM) $(NASMFLAGS) $< -o $@

$(OUT)/HyperProbe.efi: $(OBJS)
	@$(LD) $(LDFLAGS) -o $@ $(OBJS)
	@echo "built $@ ($$(stat -c %s $@) bytes, C++ std=$(CXXSTD))"

$(OUT)/tests/test_%: tests/host/test_%.cpp $(TEST_SRCS) $(wildcard $(PKG)/Include/kstd/*.hpp)
	@mkdir -p $(dir $@)
	@echo "  TEST  $@"
	@$(CXX) $(TEST_CXXFLAGS) $< $(TEST_SRCS) -o $@

# test_bcd_hivex uses hivex for registry hive parsing.
$(OUT)/tests/test_bcd_hivex: tests/host/test_bcd_hivex.cpp
	@mkdir -p $(dir $@)
	@echo "  TEST  $@"
	@$(CXX) $(TEST_CXXFLAGS) $< -lhivex -o $@
$(OUT)/tests/test_ui: tests/host/test_ui.cpp $(TEST_SRCS)
	@mkdir -p $(dir $@)
	@echo "  TEST  $@"
	@$(CXX) $(TEST_CXXFLAGS) $< $(TEST_SRCS) -lcapstone -o $@

$(OUT)/tests/test_ui_render: tests/host/test_ui_render.cpp $(TEST_SRCS) $(APP)/Ui/UiRender.c $(APP)/Ui/UiHeader.c $(APP)/Ui/UiBackends.c $(APP)/Ui/Theme.c $(APP)/Ui/FontTerminus8x16.c
	@mkdir -p $(dir $@)
	@echo "  TEST  $@"
	@$(CC) -std=gnu11 -g -O1 -Wall -Wextra -Werror -Wno-unused-parameter -fshort-wchar -fsanitize=address,undefined -fno-sanitize-recover=all -DHYPERPROBE_STANDALONE -I$(PKG)/Include -c $(APP)/Ui/UiRender.c -o $(OUT)/tests/UiRender.host.o
	@$(CC) -std=gnu11 -g -O1 -Wall -Wextra -Werror -Wno-unused-parameter -fshort-wchar -fsanitize=address,undefined -fno-sanitize-recover=all -DHYPERPROBE_STANDALONE -I$(PKG)/Include -c $(APP)/Ui/UiHeader.c -o $(OUT)/tests/UiHeader.host.o
	@$(CC) -std=gnu11 -g -O1 -Wall -Wextra -Werror -Wno-unused-parameter -fshort-wchar -fsanitize=address,undefined -fno-sanitize-recover=all -DHYPERPROBE_STANDALONE -I$(PKG)/Include -c $(APP)/Ui/UiBackends.c -o $(OUT)/tests/UiBackends.host.o
	@$(CC) -std=gnu11 -g -O1 -Wall -Wextra -Werror -Wno-unused-parameter -fshort-wchar -fsanitize=address,undefined -fno-sanitize-recover=all -DHYPERPROBE_STANDALONE -I$(PKG)/Include -c $(APP)/Ui/Theme.c -o $(OUT)/tests/Theme.host.o
	@$(CC) -std=gnu11 -g -O1 -Wall -Wextra -Werror -Wno-unused-parameter -fshort-wchar -fsanitize=address,undefined -fno-sanitize-recover=all -DHYPERPROBE_STANDALONE -I$(PKG)/Include -c $(APP)/Ui/FontTerminus8x16.c -o $(OUT)/tests/FontTerminus8x16.host.o
	@$(CXX) $(TEST_CXXFLAGS) -DHYPERPROBE_STANDALONE -fshort-wchar $< $(TEST_SRCS) $(OUT)/tests/UiRender.host.o $(OUT)/tests/UiHeader.host.o $(OUT)/tests/UiBackends.host.o $(OUT)/tests/Theme.host.o $(OUT)/tests/FontTerminus8x16.host.o -o $@

$(OUT)/tests/test_nested_virt: tests/host/test_nested_virt.cpp $(TEST_SRCS) $(APP)/Mem/MemView.c $(APP)/Introspect/WinIntrospect.c
	@mkdir -p $(dir $@)
	@echo "  TEST  $@"
	@$(CC) -std=gnu11 -g -O1 -Wall -Wextra -Werror -Wno-unused-parameter -fshort-wchar -fsanitize=address,undefined -fno-sanitize-recover=all -DHYPERPROBE_STANDALONE -I$(PKG)/Include -c $(APP)/Mem/MemView.c -o $(OUT)/tests/MemView.host.o
	@$(CC) -std=gnu11 -g -O1 -Wall -Wextra -Werror -Wno-unused-parameter -fshort-wchar -fsanitize=address,undefined -fno-sanitize-recover=all -DHYPERPROBE_STANDALONE -I$(PKG)/Include -c $(APP)/Introspect/WinIntrospect.c -o $(OUT)/tests/WinIntrospect.host.o
	@$(CXX) $(TEST_CXXFLAGS) -DHYPERPROBE_STANDALONE -fshort-wchar $< $(TEST_SRCS) $(OUT)/tests/MemView.host.o $(OUT)/tests/WinIntrospect.host.o -o $@

$(OUT)/tests/test_ui_fs_config_v121: tests/host/test_ui_fs_config_v121.cpp $(TEST_SRCS) $(APP)/Core/Config.c $(APP)/Ui/UiRender.c $(APP)/Ui/UiHeader.c $(APP)/Ui/UiBackends.c $(APP)/Ui/Theme.c $(APP)/Ui/FontTerminus8x16.c
	@mkdir -p $(dir $@)
	@echo "  TEST  $@"
	@$(CC) -std=gnu11 -g -O1 -Wall -Wextra -Werror -Wno-unused-parameter -fshort-wchar -fsanitize=address,undefined -fno-sanitize-recover=all -DHYPERPROBE_STANDALONE -I$(PKG)/Include -c $(APP)/Core/Config.c -o $(OUT)/tests/Config.host.o
	@$(CC) -std=gnu11 -g -O1 -Wall -Wextra -Werror -Wno-unused-parameter -fshort-wchar -fsanitize=address,undefined -fno-sanitize-recover=all -DHYPERPROBE_STANDALONE -I$(PKG)/Include -c $(APP)/Ui/UiRender.c -o $(OUT)/tests/UiRender.v121.host.o
	@$(CC) -std=gnu11 -g -O1 -Wall -Wextra -Werror -Wno-unused-parameter -fshort-wchar -fsanitize=address,undefined -fno-sanitize-recover=all -DHYPERPROBE_STANDALONE -I$(PKG)/Include -c $(APP)/Ui/UiHeader.c -o $(OUT)/tests/UiHeader.v121.host.o
	@$(CC) -std=gnu11 -g -O1 -Wall -Wextra -Werror -Wno-unused-parameter -fshort-wchar -fsanitize=address,undefined -fno-sanitize-recover=all -DHYPERPROBE_STANDALONE -I$(PKG)/Include -c $(APP)/Ui/UiBackends.c -o $(OUT)/tests/UiBackends.v121.host.o
	@$(CC) -std=gnu11 -g -O1 -Wall -Wextra -Werror -Wno-unused-parameter -fshort-wchar -fsanitize=address,undefined -fno-sanitize-recover=all -DHYPERPROBE_STANDALONE -I$(PKG)/Include -c $(APP)/Ui/Theme.c -o $(OUT)/tests/Theme.v121.host.o
	@$(CC) -std=gnu11 -g -O1 -Wall -Wextra -Werror -Wno-unused-parameter -fshort-wchar -fsanitize=address,undefined -fno-sanitize-recover=all -DHYPERPROBE_STANDALONE -I$(PKG)/Include -c $(APP)/Ui/FontTerminus8x16.c -o $(OUT)/tests/FontTerminus8x16.v121.host.o
	@$(CXX) $(TEST_CXXFLAGS) -DHYPERPROBE_STANDALONE -fshort-wchar $< $(TEST_SRCS) $(OUT)/tests/Config.host.o $(OUT)/tests/UiRender.v121.host.o $(OUT)/tests/UiHeader.v121.host.o $(OUT)/tests/UiBackends.v121.host.o $(OUT)/tests/Theme.v121.host.o $(OUT)/tests/FontTerminus8x16.v121.host.o -o $@

$(OUT)/tests/test_bios_config_v122: tests/host/test_bios_config_v122.cpp $(TEST_SRCS) $(APP)/Core/Config.c $(APP)/Ui/UiRender.c $(APP)/Ui/UiHeader.c $(APP)/Ui/UiBackends.c $(APP)/Ui/Theme.c $(APP)/Ui/FontTerminus8x16.c
	@mkdir -p $(dir $@)
	@echo "  TEST  $@"
	@$(CC) -std=gnu11 -g -O1 -Wall -Wextra -Werror -Wno-unused-parameter -fshort-wchar -fsanitize=address,undefined -fno-sanitize-recover=all -DHYPERPROBE_STANDALONE -I$(PKG)/Include -c $(APP)/Core/Config.c -o $(OUT)/tests/Config.v122.host.o
	@$(CC) -std=gnu11 -g -O1 -Wall -Wextra -Werror -Wno-unused-parameter -fshort-wchar -fsanitize=address,undefined -fno-sanitize-recover=all -DHYPERPROBE_STANDALONE -I$(PKG)/Include -c $(APP)/Ui/UiRender.c -o $(OUT)/tests/UiRender.v122.host.o
	@$(CC) -std=gnu11 -g -O1 -Wall -Wextra -Werror -Wno-unused-parameter -fshort-wchar -fsanitize=address,undefined -fno-sanitize-recover=all -DHYPERPROBE_STANDALONE -I$(PKG)/Include -c $(APP)/Ui/UiHeader.c -o $(OUT)/tests/UiHeader.v122.host.o
	@$(CC) -std=gnu11 -g -O1 -Wall -Wextra -Werror -Wno-unused-parameter -fshort-wchar -fsanitize=address,undefined -fno-sanitize-recover=all -DHYPERPROBE_STANDALONE -I$(PKG)/Include -c $(APP)/Ui/UiBackends.c -o $(OUT)/tests/UiBackends.v122.host.o
	@$(CC) -std=gnu11 -g -O1 -Wall -Wextra -Werror -Wno-unused-parameter -fshort-wchar -fsanitize=address,undefined -fno-sanitize-recover=all -DHYPERPROBE_STANDALONE -I$(PKG)/Include -c $(APP)/Ui/Theme.c -o $(OUT)/tests/Theme.v122.host.o
	@$(CC) -std=gnu11 -g -O1 -Wall -Wextra -Werror -Wno-unused-parameter -fshort-wchar -fsanitize=address,undefined -fno-sanitize-recover=all -DHYPERPROBE_STANDALONE -I$(PKG)/Include -c $(APP)/Ui/FontTerminus8x16.c -o $(OUT)/tests/FontTerminus8x16.v122.host.o
	@$(CXX) $(TEST_CXXFLAGS) -DHYPERPROBE_STANDALONE -fshort-wchar $< $(TEST_SRCS) $(OUT)/tests/Config.v122.host.o $(OUT)/tests/UiRender.v122.host.o $(OUT)/tests/UiHeader.v122.host.o $(OUT)/tests/UiBackends.v122.host.o $(OUT)/tests/Theme.v122.host.o $(OUT)/tests/FontTerminus8x16.v122.host.o -o $@

$(OUT)/tests/test_robustness_v123: tests/host/test_robustness_v123.cpp $(TEST_SRCS) $(CXXLIB)/Parsers/ParsersCApi.cpp $(APP)/Core/Config.c $(APP)/Ui/UiRender.c $(APP)/Ui/UiHeader.c $(APP)/Ui/UiBackends.c $(APP)/Ui/Theme.c $(APP)/Ui/FontTerminus8x16.c
	@mkdir -p $(dir $@)
	@echo "  TEST  $@"
	@$(CC) -std=gnu11 -g -O1 -Wall -Wextra -Werror -Wno-unused-parameter -fshort-wchar -fsanitize=address,undefined -fno-sanitize-recover=all -DHYPERPROBE_STANDALONE -I$(PKG)/Include -c $(APP)/Core/Config.c -o $(OUT)/tests/Config.v123.host.o
	@$(CC) -std=gnu11 -g -O1 -Wall -Wextra -Werror -Wno-unused-parameter -fshort-wchar -fsanitize=address,undefined -fno-sanitize-recover=all -DHYPERPROBE_STANDALONE -I$(PKG)/Include -c $(APP)/Ui/UiRender.c -o $(OUT)/tests/UiRender.v123.host.o
	@$(CC) -std=gnu11 -g -O1 -Wall -Wextra -Werror -Wno-unused-parameter -fshort-wchar -fsanitize=address,undefined -fno-sanitize-recover=all -DHYPERPROBE_STANDALONE -I$(PKG)/Include -c $(APP)/Ui/UiHeader.c -o $(OUT)/tests/UiHeader.v123.host.o
	@$(CC) -std=gnu11 -g -O1 -Wall -Wextra -Werror -Wno-unused-parameter -fshort-wchar -fsanitize=address,undefined -fno-sanitize-recover=all -DHYPERPROBE_STANDALONE -I$(PKG)/Include -c $(APP)/Ui/UiBackends.c -o $(OUT)/tests/UiBackends.v123.host.o
	@$(CC) -std=gnu11 -g -O1 -Wall -Wextra -Werror -Wno-unused-parameter -fshort-wchar -fsanitize=address,undefined -fno-sanitize-recover=all -DHYPERPROBE_STANDALONE -I$(PKG)/Include -c $(APP)/Ui/Theme.c -o $(OUT)/tests/Theme.v123.host.o
	@$(CC) -std=gnu11 -g -O1 -Wall -Wextra -Werror -Wno-unused-parameter -fshort-wchar -fsanitize=address,undefined -fno-sanitize-recover=all -DHYPERPROBE_STANDALONE -I$(PKG)/Include -c $(APP)/Ui/FontTerminus8x16.c -o $(OUT)/tests/FontTerminus8x16.v123.host.o
	@$(CXX) $(TEST_CXXFLAGS) -DHYPERPROBE_STANDALONE -fshort-wchar $< $(TEST_SRCS) $(CXXLIB)/Parsers/ParsersCApi.cpp $(OUT)/tests/Config.v123.host.o $(OUT)/tests/UiRender.v123.host.o $(OUT)/tests/UiHeader.v123.host.o $(OUT)/tests/UiBackends.v123.host.o $(OUT)/tests/Theme.v123.host.o $(OUT)/tests/FontTerminus8x16.v123.host.o -o $@

# Header dependencies generated by -MMD (rebuild objects when a header changes).
-include $(OBJS:.o=.d)

# --------------------------------------------------------------- targets ---
build: $(OUT)/HyperProbe.efi check-ctors ## Build HyperProbe.efi (standalone toolchain)

check-ctors: $(OBJS) ## Fail if any object needs dynamic initialisation (no CRT to run it)
	@bad=$$(for o in $(filter %.o,$(OBJS)); do objdump -h $$o | grep -qE '\.(init_array|ctors|fini_array|dtors)' && echo $$o; done); \
	if [ -n "$$bad" ]; then echo "error: global constructors/destructors in:"; echo "$$bad"; exit 1; fi

check: $(OUT)/HyperProbe.efi ## Show PE headers of the built image
	objdump -h -p $< | grep -E "Subsystem|ImageBase|DllCharacteristics|\.reloc|\.text|\.data|Magic"

edk2: ## Reference EDK2 build (needs EDK2=<edk2 tree>, default ../edk2; see docs/SETUP.md)
	scripts/build.sh edk2 DEBUG

host-tests: $(TESTS) ## Run C++ host unit tests (doctest + ASan/UBSan)
	@for t in $(TESTS); do echo "== $$t"; $$t || exit 1; done

test: host-tests ## Host unit tests (doctest + ASan/UBSan + pytest)
	$(PYTHON) -m pytest -q tests/python

esp: build ## Build the FAT ESP image (_out/esp.img)
	scripts/mkesp.sh

iso: build ## Build a hybrid El Torito ISO (_out/hyperprobe.iso)
	scripts/mkiso.sh

run: build ## Boot in QEMU/OVMF (VARIANT=svm|vmx|smm|secureboot)
	scripts/run-qemu.sh $(or $(VARIANT),svm)

smoke: build ## Headless QEMU smoke test (exit code via isa-debug-exit)
	scripts/run-qemu.sh --smoke svm

smoke-vmm: build ## Headless QEMU live VMM launch + CPUID/VMMCALL + clean devirt test
	scripts/run-qemu.sh --smoke-vmm svm

check-hygiene: ## Verify Doxygen, TOML configs, EDK2 .inf sync, SPDX, zero numeric #define, docs links
	@$(PYTHON) tools/check_hygiene.py

debug: build ## QEMU paused with gdbstub on :1234 + gdb init script
	scripts/debug-qemu.sh

# Files checked by clang-format / clang-tidy (the generated glyph table and vendored doctest are excluded).
FMT_SRCS  := $(filter-out %FontTerminus8x16.c,$(C_SRCS) $(CXX_SRCS) $(wildcard $(PKG)/Include/*/*.h $(PKG)/Include/*/*.hpp \
             $(CXXLIB)/*/*.hpp tests/host/*.cpp))
TIDY_TARGET := --target=x86_64-unknown-linux-gnu -ffreestanding -fshort-wchar -DHYPERPROBE_STANDALONE -I$(PKG)/Include
CLANG_FORMAT ?= clang-format
CLANG_TIDY   ?= clang-tidy
SHELLCHECK   ?= shellcheck

format: ## clang-format C/C++ sources, ruff format Python
	$(CLANG_FORMAT) -i $(FMT_SRCS)
	$(PYTHON) -m ruff format tools tests/python

format-check: ## Fail if any C/C++/Python file is not formatted
	$(CLANG_FORMAT) --dry-run -Werror $(FMT_SRCS)
	$(PYTHON) -m ruff format --check tools tests/python

tidy: ## clang-tidy (.clang-tidy) on the C and C++ sources
	$(CLANG_TIDY) --quiet $(filter-out %FontTerminus8x16.c,$(C_SRCS)) -- -std=gnu11 $(TIDY_TARGET)
	$(CLANG_TIDY) --quiet $(CXX_SRCS) -- -std=c++23 -fno-exceptions -fno-rtti -nostdinc++ -DKSTD_FREESTANDING \
	    -I$(CXXLIB) $(TIDY_TARGET)

lint: format-check ## format-check + ruff + shellcheck + config validation
	$(PYTHON) -m ruff check tools tests/python
	$(SHELLCHECK) scripts/*.sh scripts/lib/*.sh setup/*.sh
	scripts/validate-config.sh config/hyperprobe.toml

docs-check: ## Offline check of relative links and #anchors in the Markdown docs
	$(PYTHON) tools/check_links.py

clean: ## Remove build outputs
	rm -rf $(OUT)

help: ## List targets
	@grep -E '^[a-z0-9-]+:.*## ' $(MAKEFILE_LIST) | sed -E 's/:.*## /\t/' | expand -t 14

.PHONY: build check-ctors check edk2 host-tests test esp iso run smoke smoke-vmm check-hygiene debug format format-check tidy lint docs-check clean help
