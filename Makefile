# Multiwire (MWR1) — Freestanding Encrypted Multi-Channel Multiplayer UDP Transport

SAPPHIRE  ?= $(HOME)/Projects/sapphire/sapphire
HYDRO     ?= $(HOME)/Projects/sapphire/hydro
BUILD_DIR ?= build
QEMU_A64  ?= qemu-aarch64

MWR_MODS := multiwire/bitpack.asm multiwire/pacer.asm multiwire/channels.asm multiwire/transport.asm
MWR_DEPS := multiwire/lib.asm $(MWR_MODS)

.PHONY: all hydro check test exe clean

all: check test exe

$(BUILD_DIR):
	@mkdir -p $(BUILD_DIR)

# Compile Hydro (.hydro) sources to reproducible portable Sapphire assembly (.asm)
hydro: $(MWR_MODS) tests/test_core.asm

multiwire/bitpack.asm: src/bitpack.hydro
	@mkdir -p multiwire
	$(HYDRO) compile -t portable --reproducible $< -o $@

multiwire/pacer.asm: src/pacer.hydro
	@mkdir -p multiwire
	$(HYDRO) compile -t portable --reproducible $< -o $@

multiwire/channels.asm: src/channels.hydro
	@mkdir -p multiwire
	$(HYDRO) compile -t portable --reproducible $< -o $@

multiwire/transport.asm: src/transport.hydro
	@mkdir -p multiwire
	$(HYDRO) compile -t portable --reproducible $< -o $@

tests/test_core.asm: tests/test_core.hydro $(MWR_MODS)
	$(HYDRO) compile -t portable --reproducible $< -o $@

# Static multi-OS/arch Sapphire contract verification (sysv_x64, aapcs64, darwin_a64)
check: $(MWR_DEPS) tests/test_core.asm
	$(SAPPHIRE) check --emit exe --prune --target sysv_x64,aapcs64,darwin_a64 --contracts tests/exe_smoke.asm
	$(SAPPHIRE) check --target sysv_x64,aapcs64,darwin_a64 --contracts tests/host_test.asm

# Native x86-64 + QEMU AArch64 host verification suites
$(BUILD_DIR)/multiwire_test_x64: tests/host_test.asm $(MWR_DEPS) tests/test_core.asm | $(BUILD_DIR)
	$(SAPPHIRE) build --target sysv_x64 -o $@ tests/host_test.asm
	@chmod +x $@

$(BUILD_DIR)/multiwire_test_arm64: tests/host_test.asm $(MWR_DEPS) tests/test_core.asm | $(BUILD_DIR)
	$(SAPPHIRE) build --target aapcs64 -o $@ tests/host_test.asm
	@chmod +x $@

test: $(BUILD_DIR)/multiwire_test_x64 $(BUILD_DIR)/multiwire_test_arm64
	./$(BUILD_DIR)/multiwire_test_x64
	$(QEMU_A64) ./$(BUILD_DIR)/multiwire_test_arm64

# Dual-arch freestanding EXE1 smoke builds
exe: $(MWR_DEPS) | $(BUILD_DIR)
	$(SAPPHIRE) build --emit exe --target sysv_x64 --prune -o $(BUILD_DIR)/multiwire_smoke_x64.exe tests/exe_smoke.asm
	$(SAPPHIRE) build --emit exe --target aapcs64  --prune -o $(BUILD_DIR)/multiwire_smoke_arm64.exe tests/exe_smoke.asm

clean:
	rm -rf $(BUILD_DIR)
