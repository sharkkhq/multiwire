// multiwire/lib.asm — Multiwire (MWR1) Umbrella Package Module
// Freestanding encrypted multi-channel UDP transport (0 bytes emitted on import).

module_version 1, 0, 0

import "std/mem.asm" as smem
import "std/crypto/fe25519.asm" as fe25519
import "std/crypto/x25519.asm" as x25519
import "std/crypto/sha256.asm" as sha256
import "std/crypto/chacha20_poly1305.asm" as aead
import "std/crypto/blake3.asm" as blake3
import "std/crypto/noise.asm" as noise
import "std/compress/lz4.asm" as lz4
import "std/compress/zstd.asm" as zstd

import "multiwire/bitpack.asm" as bitpack
import "multiwire/pacer.asm" as pacer
import "multiwire/channels.asm" as channels
import "multiwire/transport.asm" as transport

region text, align=16
    emit smem.text
    emit fe25519.text
    emit x25519.text
    emit sha256.text
    emit aead.text
    emit blake3.text
    emit noise.text
    emit lz4.text
    emit zstd.text
    emit bitpack.text
    emit pacer.text
    emit channels.text
    emit transport.text
end
