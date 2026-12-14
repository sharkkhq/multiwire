# Multiwire (`MWR1`) Protocol Specification

Version `1.0.0` — Freestanding Encrypted Multi-Channel Multiplayer UDP Transport.

All wire and in-memory structures are **little-endian**, naturally aligned C-layout structs with **zero implicit padding**. Unknown flag bits, non-zero reserved fields, out-of-range channel IDs, and `codec == 3` are rejected immediately with `MWR_ERR_INVAL`.

---

## 1. Transport Constants & MTU Budget

| Constant | Value | Description |
| :--- | ---: | :--- |
| `MWR_MAGIC` | `0x3152574D` | `"MWR1"` little-endian |
| `MWR_TICKET_MAGIC` | `0x544B574D` | `"MWKT"` little-endian |
| `MWR_VERSION` | `1` | Wire protocol version |
| `MWR_SAFE_MTU` | `1200 B` | Universal IPv4/IPv6/PPPoE/VPN safe UDP payload ceiling |
| `MWR_DATA_HDR_SIZE` | `24 B` | Unencrypted AEAD Associated Data (AAD) header |
| `MWR_TAG_SIZE` | `16 B` | RFC 8439 Poly1305 authentication tag |
| `MWR_MAX_CIPHER_PAYLOAD` | `1160 B` | `1200 - 24 - 16` |
| `MWR_MAX_UNCOMP_PAYLOAD` | `4096 B` | Per-datagram decompression bomb ceiling |
| `MWR_MIN_INIT_BYTES` | `256 B` | Minimum UDP length for `INIT_IK`/`INIT_XX` (`64 / 256 = 0.25×` cap) |
| `MWR_REKEY_MAX_PKTS` | `2^30` | Automatic TX key ratchet packet threshold |
| `MWR_REKEY_MAX_MS` | `900,000 ms` | Automatic TX key ratchet time threshold (`15 min`) |
| `MWR_REKEY_GRACE_MS` | `5,000 ms` | `rx_key_prev` grace window for late out-of-order packets |
| Noise Prologue | `"MWR1-NOISE-v1"` | 13-byte Noise handshake prologue |
| Rekey Context (C→S) | `"MWR1-REKEY-C2S-v1"` | 17-byte `BLAKE3` key derivation context |
| Rekey Context (S→C) | `"MWR1-REKEY-S2C-v1"` | 17-byte `BLAKE3` key derivation context |

---

## 2. Wire Structures

### 2.1 Cleartext Handshake & Stateless Retry Cookie

**`MwrCleartextHdr` (`16 B`)** — Preamble for handshake (`0x01..0x06`) and retry cookie datagrams:

| Offset | Size | Field | Description |
| :--- | ---: | :--- | :--- |
| `+0x00` | `4` | `magic` | `MWR_MAGIC` (`0x3152574D`) |
| `+0x04` | `1` | `version` | `1` |
| `+0x05` | `1` | `pkt_type` | `0x01=INIT_IK`, `0x02=INIT_XX`, `0x03=RETRY_COOKIE`, `0x04=RESP_IK`, `0x05=RESP_XX`, `0x06=FIN_XX` |
| `+0x06` | `2` | `flags` | Bit 0: `HAS_COOKIE`, Bit 1: `HAS_TICKET` (mask `0x0003`) |
| `+0x08` | `4` | `session_id` | `0` on initial C→S; server-assigned on `RESP_*` |
| `+0x0C` | `2` | `payload_len` | Trailing payload bytes (`16 + payload_len <= udp_len <= 1200`) |
| `+0x0E` | `2` | `reserved0` | Must be `0` |

**`MwrRetryCookie` (`48 B`)** — Stateless anti-amplification token (`RETRY_COOKIE` datagram = `16 + 48 = 64 B`):

| Offset | Size | Field | Description |
| :--- | ---: | :--- | :--- |
| `+0x00` | `8` | `time_bucket_30s` | `floor(unix_sec / 30)`; server accepts `{cur, cur - 1}` |
| `+0x08` | `4` | `key_epoch` | Rotating server cookie secret epoch |
| `+0x0C` | `4` | `reserved0` | Must be `0` |
| `+0x10` | `32` | `mac_blake3` | `BLAKE3_KEYED(cookie_key, ip16 \|\| le16(port) \|\| le64(bucket) \|\| cli_epub32)` |

Clients **MUST** zero-pad `INIT_IK` and `INIT_XX` datagrams to at least `256 B`. Servers **MUST** silently drop any `INIT_IK`/`INIT_XX` with `udp_len < 256` before minting a cookie or touching Noise state.

### 2.2 Generic AEAD Handover Ticket

**`MwrTicketHdr` (`32 B`)** — Authenticated as AAD for an opaque caller payload (`<= 1024 B`):

| Offset | Size | Field | Description |
| :--- | ---: | :--- | :--- |
| `+0x00` | `4` | `magic` | `MWR_TICKET_MAGIC` (`0x544B574D`) |
| `+0x04` | `2` | `version` | `1` |
| `+0x06` | `2` | `flags` | Opaque caller-defined flags |
| `+0x08` | `4` | `key_id` | Rotating cluster ticket key selector |
| `+0x0C` | `2` | `payload_len` | Opaque plaintext/ciphertext byte length |
| `+0x0E` | `2` | `reserved0` | Must be `0` |
| `+0x10` | `12` | `nonce12` | 96-bit `ChaCha20-Poly1305` nonce |
| `+0x1C` | `4` | `expires_delta_s` | Caller-defined validity metadata |

Wire layout: `[MwrTicketHdr (32 B)][Ciphertext (payload_len B)][Poly1305 Tag (16 B)]`.

### 2.3 Encrypted Post-Handshake Datagram

**`MwrDataHdr` (`24 B`)** — Unencrypted outer header authenticated as AEAD AAD:

| Offset | Size | Field | Description |
| :--- | ---: | :--- | :--- |
| `+0x00` | `4` | `magic` | `MWR_MAGIC` (`0x3152574D`) |
| `+0x04` | `1` | `version` | `1` |
| `+0x05` | `1` | `pkt_type` | `0x10=DATA`, `0x11=KEEPALIVE`, `0x12=REKEY_COMMIT`, `0x13=MIGRATE`, `0x14=DISCONNECT` |
| `+0x06` | `1` | `flags` | Bit 0: `KEY_PHASE`, Bits [2:1]: `CODEC` (`0=RAW, 1=LZ4, 2=ZSTD, 3=INVAL`), Bit 3: `ECN_ECHO` |
| `+0x07` | `1` | `reserved0` | Must be `0` |
| `+0x08` | `4` | `session_id` | Opaque server-assigned routing ID |
| `+0x0C` | `2` | `plain_len` | Uncompressed payload length (`<= 4096 B`) |
| `+0x0E` | `2` | `cipher_len` | Ciphertext length excluding 16 B tag (`<= 1160 B`) |
| `+0x10` | `8` | `pkt_nonce` | Strictly session-lifetime monotonic 64-bit counter (`nonce12 = [0u32, le64(pkt_nonce)]`) |

Wire layout: `[MwrDataHdr (24 B)][AEAD Ciphertext (cipher_len B)][Poly1305 Tag (16 B)]`.

### 2.4 Replay Window & Key Rotation

**`MwrReplayWindow` (`40 B`)**: `highest_nonce: u64` + `bitmap: [4]u64` (bit `i` = 1 iff `highest_nonce - i` was authenticated, `0 <= i < 256`).
1. **Pre-check before AEAD**: Drop stale (`delta >= 256`) or duplicate (`bitmap[delta] == 1`) nonces before invoking Poly1305.
2. **Phase-aware AEAD open**:
   - If `hdr_phase == rx_key_phase`: open with `rx_key`.
   - If `hdr_phase != rx_key_phase`: if `has_rx_prev` and `pkt_nonce < rx_rekey_boundary_nonce` and `now_ms <= rekey_grace_until_ms`, try `rx_key_prev`. Otherwise derive `rx_key_next = BLAKE3_KDF(rx_key, directional_ctx)` and try `rx_key_next`; **only if authentication succeeds**, promote `rx_key_prev = rx_key`, `rx_key = rx_key_next`, `rx_key_phase = hdr_phase`, `rx_rekey_boundary_nonce = pkt_nonce`, `rekey_grace_until_ms = now_ms + 5000`.
   - Once `now_ms > rekey_grace_until_ms`, `rx_key_prev` is explicitly zero-scrubbed (`secure_zero`).
3. **Commit after AEAD**: Update `MwrReplayWindow` **only after** Poly1305 succeeds.
4. **Nonce monotonicity**: `tx_nonce` never resets on rekey; exhausting `2^64 - 2` returns `MWR_ERR_NONCE_EXHAUSTED`.

---

## 3. Six-Channel Multi-Channel Framing (`MWR_PKT_DATA`)

Multiwire multiplexes six independent channels inside each decrypted `MWR_PKT_DATA` payload with zero cross-channel head-of-line blocking:

| Channel | Delivery Semantics | Typical Use |
| :-: | :--- | :--- |
| **`Ch 0`** | Unreliable-Sequenced (drop stale `chan_seq`) | High-frequency inputs, movement, ephemeral telemetry |
| **`Ch 1`** | Unreliable-Priority | State snapshots and delta replication |
| **`Ch 2`** | Reliable-Ordered (32-packet SACK) | Latency-critical control and interactive commands |
| **`Ch 3`** | Reliable-Ordered (32-packet SACK) | Transactional state mutations |
| **`Ch 4`** | Reliable-Ordered (32-packet SACK) | Medium-priority progression / UI / metadata |
| **`Ch 5`** | Reliable-Ordered (32-packet SACK + bulk `ZSTD` fragmentation) | Chat and large bulk state transfers |

### 3.1 Framing Headers

- **`MwrBatchHdr` (`16 B`)**: `ack_bitmap: u32 (+0)`, `ack_pkt_seq: u32 (+4)`, `server_tick: u32 (+8)`, `frame_count: u8 (+12)`, `batch_flags: u8 (+13)`, `tx_delay_us16: u16 (+14)`.
- **`MwrChannelFrameHdr` (`8 B`)**: `channel_id: u8 (+0)`, `frame_flags: u8 (+1)`, `opcode: u16 (+2)`, `chan_seq: u16 (+4)`, `body_len: u16 (+6)`.
  - `frame_flags`: Bit 0 `IS_FRAGMENT`, Bit 1 `FRAG_FIRST`, Bit 2 `FRAG_LAST`, Bit 3 `ZSTD_BULK` (mask `0x0F`).
- **`MwrFragPrefix` (`8 B`)** (immediately after `MwrChannelFrameHdr` when `FRAG_FIRST` is set): `msg_id: u16 (+0)`, `frag_count: u16 (+2, 1..4096)`, `total_bytes: u32 (+4, <= 4 MiB)`.
- **`MwrChannelAckBlock` (`8 B`)** (appended after all `frame_count` frames when `MWR_BF_HAS_CHAN_ACKS` is set): `channel_id: u8 (+0, 2..5)`, `reserved0: u8 (+1, must be 0)`, `cum_ack_seq: u16 (+2)`, `sack_mask: u32 (+4)` (bit `i` = 1 iff `cum_ack_seq + 1 + i` received).

---

## 4. Westwood+ Congestion Pacer (`MwrCongestionState`, `48 B`)

- **RTT**: Subtracts peer dwell time (`tx_delay_us16 * 16 µs`), tracks `min_rtt_us`, and maintains RFC 6298 `srtt_us` / `rttvar_us` (`RTO = max(200 ms, srtt + 4 * rttvar)`).
- **Bandwidth Estimate**: Low-pass filtered `bwe_bps = (7 * bwe_bps + sample_bps) >> 3`.
- **Token-Bucket Pacing**: `pacing_rate_bps = clamp(bwe_bps * 1.15, 32 KiB/s, 10 MiB/s)`; each send advances `next_send_us = max(now_us, next_send_us) + (pkt_bytes * 1_000_000) / pacing_rate_bps`.
- **Loss Recovery**: Once per loss epoch, sets `ssthresh_bytes = cwnd_bytes = max(4 * 1200, (bwe_bps * min_rtt_us) / 1_000_000)`.

---

## 5. Bitstream Codec (`BitWriter` / `BitReader`, `32 B` each)

- Little-endian LSB-first `bitw_write_bits` / `bitr_read_bits` supporting `1..64` bits with zero shift-by-64 UB and zero unaligned memory accesses.
- `bitw_align_byte` / `bitr_align_byte` for zero-padded byte alignment.
- `bitw_write_varint` / `bitr_read_varint` for unsigned LEB128 (`<= 10` bytes, overflow-checked on 10th byte).
- Strict capacity/length checking sets `overflow = 1` and returns `false` without any out-of-bounds read or write.
