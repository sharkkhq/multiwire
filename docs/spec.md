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
| `+0x06` | `2` | `flags` | Bit 0: `HAS_COOKIE` (mask `0x0001`) |
| `+0x08` | `4` | `session_id` | **Must be `0`** on `INIT_IK`/`INIT_XX`; authenticated `session_id` is delivered inside the encrypted Noise `RESP_*` payload (never trusted from cleartext headers) |
| `+0x0C` | `2` | `payload_len` | Trailing payload bytes (`16 + payload_len <= udp_len <= 1200`; minimum Noise msg1 length `96 B` for `INIT_IK`, `32 B` for `INIT_XX`) |
| `+0x0E` | `2` | `reserved0` | Must be `0` |

**`MwrRetryCookie` (`48 B`)** — Stateless anti-amplification token (`RETRY_COOKIE` datagram = `16 + 48 = 64 B`):

| Offset | Size | Field | Description |
| :--- | ---: | :--- | :--- |
| `+0x00` | `8` | `time_bucket_30s` | `floor(unix_sec / 30)`; server accepts `{cur, cur - 1}` (60 s max lifetime) |
| `+0x08` | `4` | `key_epoch` | Rotating server cookie secret epoch |
| `+0x0C` | `4` | `reserved0` | Must be `0` |
| `+0x10` | `32` | `mac_blake3` | `BLAKE3_KEYED(cookie_key, ip16 \|\| le16(port) \|\| le64(bucket) \|\| cli_epub32)` |

Clients **MUST** zero-pad `INIT_IK` and `INIT_XX` datagrams to at least `256 B`. Both `mwr_cookie_mint` and `mwr_cookie_verify_init` enforce `udp_len >= 256` (`64 / 256 = 0.25×` hard amplification cap), `hdr.session_id == 0`, and minimum Noise msg1 lengths before touching Noise state. Servers accepting handover tickets across the 60 s cookie window **SHOULD** maintain a bounded 60 s replay cache keyed by `(cli_epub32, ticket_nonce12)` to reject replayed `INIT_IK` handshakes.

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
1. **Pre-AEAD Validation & Replay Pre-check**: Validate `pkt_type in 0x10..0x14`, flags, codec, MTU, and required codec scratch capacity (`MWR_SCRATCH_ZSTD_DEC_MIN` for `ZSTD`) **before** AEAD so undersized caller scratch never burns a valid nonce. Drop stale (`delta >= 256`) or duplicate (`bitmap[delta] == 1`) nonces before invoking Poly1305.
2. **Phase-aware AEAD Open**:
   - If `hdr_phase == rx_key_phase`: open with `rx_key`.
   - If `hdr_phase != rx_key_phase`: if `has_rx_prev` and `pkt_nonce < rx_rekey_boundary_nonce` and `now_ms <= rekey_grace_until_ms`, try `rx_key_prev`. Otherwise, only if `has_rx == 0` or `pkt_nonce > rx_rekey_boundary_nonce`, derive `rx_key_next = BLAKE3_KDF(rx_key, directional_ctx)` and try `rx_key_next`; **only if authentication succeeds**, promote `rx_key_prev = rx_key`, `rx_key = rx_key_next`, `rx_key_phase = hdr_phase`, `rx_rekey_boundary_nonce = pkt_nonce`, `rekey_grace_until_ms = now_ms + 5000`.
   - Once `now_ms > rekey_grace_until_ms`, `rx_key_prev` is explicitly zero-scrubbed (`secure_zero`).
3. **Commit after AEAD & Scratch Scrubbing**: Update `MwrReplayWindow` **only after** Poly1305 succeeds. An authenticated `MWR_PKT_REKEY_COMMIT` clears `tx_rekey_pending`. Intermediate codec scratch (`io.scratch[0..1168]`) is zero-scrubbed on both success and error paths, and `io.dst[0..plain_len]` is zero-scrubbed if decompression fails.
4. **Transactional Single-in-Flight TX Ratchet & Nonce Monotonicity**: Auto-rekey runs only after all input, compression, and MTU checks succeed. Only one unacknowledged TX key-phase ratchet (`tx_rekey_pending == 1`) may be in flight at a time, preventing 1-bit `KEY_PHASE` desynchronization. `tx_nonce` never resets on rekey (`0 .. 2^64 - 2`; exceeding `MWR_MAX_NONCE` returns `MWR_ERR_NONCE_EXHAUSTED`).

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

- **`MwrBatchHdr` (`16 B`)**: `ack_bitmap: u32 (+0)`, `ack_pkt_seq: u32 (+4)`, `server_tick: u32 (+8)`, `frame_count: u8 (+12)`, `batch_flags: u8 (+13)`, `tx_delay_us16: u16 (+14)`. `MWR_BF_ACK_ONLY` requires `frame_count == 0`; `MWR_BF_HAS_CHAN_ACKS` requires at least one unique `MwrChannelAckBlock` and exact `pos == len` consumption.
- **`MwrChannelFrameHdr` (`8 B`)**: `channel_id: u8 (+0)`, `frame_flags: u8 (+1)`, `opcode: u16 (+2)`, `chan_seq: u16 (+4, initial sequence = 1)`, `body_len: u16 (+6)`.
  - `frame_flags`: Bit 0 `IS_FRAGMENT`, Bit 1 `FRAG_FIRST`, Bit 2 `FRAG_LAST`, Bit 3 `ZSTD_BULK` (mask `0x0F`). Non-fragment frames (`IS_FRAGMENT == 0`) must have `frame_flags == 0`; fragments are permitted only on reliable channels (`Ch 2..5`).
- **`MwrFragPrefix` (`8 B`)** (immediately after `MwrChannelFrameHdr` when `FRAG_FIRST` is set): `msg_id: u16 (+0)`, `frag_count: u16 (+2, 1..4096)`, `total_bytes: u32 (+4, <= 4 MiB)`. Geometry `(frag_count - 1) * chunk_size < total_bytes <= frag_count * chunk_size` and `FRAG_LAST <=> (frag_idx + 1 == frag_count)` are validated atomically before activating reassembly. Every fragment write is strictly bounded by `total_bytes`.
- **`MwrChannelAckBlock` (`8 B`)** (appended after all `frame_count` frames when `MWR_BF_HAS_CHAN_ACKS` is set): `channel_id: u8 (+0, 2..5)`, `reserved0: u8 (+1, must be 0)`, `cum_ack_seq: u16 (+2)`, `sack_mask: u32 (+4)` (bit `i` = 1 iff `cum_ack_seq + 1 + i` received). Receivers **MUST** gate `mwr_sack_on_rx` on `mwr_frag_reasm_feed >= 0` for fragmented frames (preventing Fragment #0 loss deadlock), and senders bound `mwr_sack_find_missing` to `[tx_una_seq - 1, tx_highest_seq]` so forged `cum_ack_seq` values emit zero phantom retransmissions.

---

## 4. Westwood+ Congestion Pacer (`MwrCongestionState`, `48 B`)

- **RTT (RFC 9002 Anti-Poisoning)**: Updates `min_rtt_us` from `raw_rtt_us` **before** subtracting peer dwell time (`tx_delay_us16 * 16 µs`), and clamps `adj_rtt = max(min_rtt_us, raw_rtt_us - dwell_us)` so spoofed peer delays cannot poison `min_rtt_us` or `srtt_us`. Maintains RFC 6298 `srtt_us` / `rttvar_us` (`RTO = max(200 ms, srtt + 4 * rttvar)`).
- **Bandwidth Estimate**: Low-pass filtered `bwe_bps = (7 * bwe_bps + sample_bps) >> 3`. Zero-byte ACKs (`acked_bytes == 0`) update RTT only and never alter `bwe_bps` or `cwnd_bytes`.
- **Token-Bucket Pacing**: `pacing_rate_bps = clamp(bwe_bps * 1.15, 32 KiB/s, 10 MiB/s)`; each send advances `next_send_us = max(now_us, next_send_us) + (pkt_bytes * 1_000_000) / pacing_rate_bps`.
- **Loss Recovery**: Uses wraparound-safe 32-bit serial comparison `((pkt_seq - loss_epoch_seq) as i32) > 0` and anchors `loss_epoch_seq = highest_sent_seq` once per recovery epoch, setting `ssthresh_bytes = cwnd_bytes = max(4 * 1200, (bwe_bps * min_rtt_us) / 1_000_000)`.

---

## 5. Bitstream Codec (`BitWriter` / `BitReader`, `32 B` each)

- Little-endian LSB-first `bitw_write_bits` / `bitr_read_bits` supporting `1..64` bits with zero shift-by-64 UB and zero unaligned memory accesses.
- `bitw_align_byte` / `bitr_align_byte` for zero-padded byte alignment.
- `bitw_write_varint` / `bitr_read_varint` for unsigned LEB128 (`<= 10` bytes, overflow-checked on 10th byte).
- Strict capacity/length checking sets `overflow = 1` and returns `false` without any out-of-bounds read or write.
