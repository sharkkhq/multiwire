# Multiwire (`MWR1`)

**Freestanding Encrypted Multi-Channel Multiplayer UDP Transport** written in [Hydro](https://github.com/sharkkhq/sapphire) and compiled to reproducible, dual-architecture portable [Sapphire](https://github.com/sharkkhq/sapphire) assembly (`sysv_x64`, `aapcs64`, `darwin_a64`, `EXE1`).

Multiwire is **100% Sans-IO**: zero OS socket syscalls, zero libc, zero heap allocations, zero mutable globals, and `0` bytes emitted on import (`region text`). Callers own all session state (`256 B` `MwrSession`), scratch buffers, and UDP socket I/O, making Multiwire directly embeddable in deterministic network simulators, freestanding kernels, and cross-platform multiplayer servers and clients.

## Key Properties

- **Universal `1200 B` Safe Path MTU**: Fits inside IPv6 `1280 B` minimum MTU with tunnel/PPPoE headroom (`24 B` AAD header + `<= 1160 B` ciphertext + `16 B` Poly1305 tag).
- **Stateless `BLAKE3` Anti-Amplification Retry Cookies**: Enforces `udp_len >= 256 B` (`MWR_MIN_INIT_BYTES`) before touching Noise state; unverified peers receive at most a `64 B` stateless `MWR_PKT_RETRY_COOKIE` (`0.25×` hard amplification ceiling) with `0 B` server memory allocated.
- **Authenticated `Noise_IK` & `Noise_XX` Handshakes**: Wraps `Noise_IK_25519_ChaChaPoly_SHA256` (1-RTT with known server static key) and `Noise_XX_25519_ChaChaPoly_SHA256` (3-message mutual discovery) with prologue `"MWR1-NOISE-v1"`, plus generic AEAD-sealed handover tickets (`mwr_ticket_seal` / `mwr_ticket_open`) over opaque caller byte spans.
- **Per-Datagram `ChaCha20-Poly1305` AEAD, 256-Bit Replay Window & Key Ratcheting**:
  - Strictly monotonic 64-bit packet nonces (never reset on rekey).
  - 256-bit sliding `MwrReplayWindow` checked **before** AEAD and committed **only after** AEAD succeeds (tampered packets cannot poison the replay window).
  - Independent directional `BLAKE3` key ratcheting (`"MWR1-REKEY-C2S-v1"` / `"MWR1-REKEY-S2C-v1"`) with a `5000 ms` `rx_key_prev` grace window for out-of-order packets and explicit `secure_zero` scrubbing upon expiry.
  - Stateless per-datagram `RAW`, `LZ4`, and `ZSTD` compression (`<= 4096 B` uncompressed bomb cap).
- **6-Channel Zero-HOL Multiplexer**: Independent sequence spaces (`Ch 0` unreliable-sequenced, `Ch 1` unreliable-priority, `Ch 2..5` reliable-ordered), 32-packet SACK tracking, and bounded fragment reassembly (`MWR_FF_ZSTD_BULK` support).
- **Westwood+ Congestion Control & Token-Bucket Pacer**: Pure integer RTT/bandwidth estimation (`MwrCongestionState`, `48 B`), dwell-time subtraction, and BDP-based loss recovery.
- **Bounds-Checked Little-Endian Bitstream Codec**: `BitWriter` / `BitReader` (`1..64` bits, LEB128 varints, byte alignment, overflow flags).

## Repository Layout

```text
sapphire.toml            Package manifest (multiwire = "multiwire")
Makefile                 Build, contract verification, x64/ARM64 tests, EXE1 smoke
docs/spec.md             Complete MWR1 wire specification & state machines
src/
  transport.hydro        Cookies, Noise_IK/XX, tickets, AEAD, replay window, rekey, codecs
  channels.hydro         6-channel batch packer/unpacker, 32-bit SACK, fragment reassembler
  pacer.hydro            Westwood+ RTT/BWE estimation & token-bucket pacing
  bitpack.hydro          Bounds-checked LE BitWriter / BitReader & LEB128 varints
multiwire/
  lib.asm                Zero-byte-on-import umbrella package module
  transport.asm          Reproducible portable Sapphire assembly (generated from src/)
  channels.asm           Reproducible portable Sapphire assembly (generated from src/)
  pacer.asm              Reproducible portable Sapphire assembly (generated from src/)
  bitpack.asm            Reproducible portable Sapphire assembly (generated from src/)
tests/
  test_core.hydro        8 end-to-end verification tests
  host_test.asm          Dual-arch + macOS native test runner (sysv_x64, aapcs64, darwin_a64)
  exe_smoke.asm          Dual-arch freestanding EXE1 smoke binary
```

## Building & Testing

Requires the `hydro` and `sapphire` toolchain binaries (defaulting to `~/Projects/sapphire/`) and `qemu-aarch64` for ARM64 execution on x86-64 hosts:

```sh
make hydro   # Recompile src/*.hydro -> multiwire/*.asm (reproducible)
make check   # Static Sapphire contract verification (sysv_x64, aapcs64, darwin_a64)
make test    # Run native x86-64 & QEMU AArch64 verification suites
make exe     # Build dual-arch freestanding EXE1 smoke binaries
make all     # check + test + exe
```

## License

See [LICENSE](LICENSE).
