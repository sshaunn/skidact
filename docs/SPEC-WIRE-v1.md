# Skidact Wire & Persistence Format Specification (v1)

Status: Normative for `skidact-core` `1.0.0-rc.3` and `skidact-net` `1.0.0-rc.3`.

All multi-byte integers in binary formats are **little-endian** unless explicitly noted.

---

## 1. `node.key` v1 (`SKKY`)

Persistent Ed25519 node identity keypair stored on disk with POSIX mode `0600` (directory `0700`, `O_NOFOLLOW`, `fsync`-before-rename).

### 1.1 Legacy v0 Format (32 bytes)

- `0..32`: Raw 32-byte Ed25519 secret seed.
- Automatically upgraded in-place to v1 on load while preserving the exact `NodeId`.

### 1.2 v1 Format (42 bytes)

| Offset | Size | Field | Description |
| --- | --- | --- | --- |
| `0` | `4` | `magic` | ASCII `"SKKY"` (`[0x53, 0x4B, 0x4B, 0x59]`) |
| `4` | `1` | `version` | `0x01` |
| `5` | `1` | `algorithm` | `0x01` (Ed25519) |
| `6` | `32` | `seed` | 32-byte Ed25519 secret seed |
| `38` | `4` | `crc32c` | Castagnoli CRC32C (`0x82F63B78`) over bytes `0..38` |

The public `NodeId` is the 32-byte Ed25519 verifying key derived from `seed`, formatted in lowercase hex (64 characters) when serialized as text.

---

## 2. Revocation & Burn Write-Ahead Log (`WAL` v1, `SKWL`)

Crash-safe append-only log storing burned/revoked `TicketId` entries and a monotonic `high_water_unix_s` clock floor. Maximum file size is `16 MiB` (`16_777_216` bytes).

### 2.1 Header (20 bytes)

| Offset | Size | Field | Description |
| --- | --- | --- | --- |
| `0` | `4` | `magic` | ASCII `"SKWL"` (`[0x53, 0x4B, 0x57, 0x4C]`) |
| `4` | `1` | `version` | `0x01` |
| `5` | `3` | `reserved` | `[0x00, 0x00, 0x00]` (must be zero) |
| `8` | `8` | `high_water_unix_s` | `u64` LE monotonic Unix timestamp floor |
| `16` | `4` | `crc32c` | Castagnoli CRC32C over bytes `0..16` |

### 2.2 Record (36 bytes)

| Offset | Size | Field | Description |
| --- | --- | --- | --- |
| `0` | `16` | `ticket_id` | 16-byte `TicketId` |
| `16` | `8` | `exp_unix_s` | `u64` LE ticket expiration timestamp |
| `24` | `8` | `observed_now_unix_s` | `u64` LE observed timestamp at burn/revoke |
| `32` | `4` | `crc32c` | Castagnoli CRC32C over bytes `0..32` |

All-zero 36-byte trailing records or partial trailing records from an interrupted write are treated as clean EOF and trigger compaction.

---

## 3. Capability Ticket (`SKTK v2`)

Binary capability ticket signed by an issuer `NodeKeypair` for a specific subject `NodeId`. Total encoded length is bounded to `169..=4096` bytes (`MAX_TICKET_BYTES = 4096`).

### 3.1 Binary Layout

| Offset | Size | Field | Description |
| --- | --- | --- | --- |
| `0` | `4` | `magic` | ASCII `"SKTK"` (`[0x53, 0x4B, 0x54, 0x4B]`) |
| `4` | `1` | `version` | `0x02` |
| `5` | `1` | `flags` | Bitmask (`0x01` = `FLAG_ONE_TIME`; bits `1..7` must be `0`) |
| `6` | `2` | `reserved` | `[0x00, 0x00]` (must be zero) |
| `8` | `32` | `issuer_id` | 32-byte Ed25519 public key of issuer |
| `40` | `32` | `subject_id` | 32-byte Ed25519 public key of subject |
| `72` | `16` | `ticket_id` | 16-byte unique ticket identifier |
| `88` | `8` | `iat_unix_s` | `u64` LE issued-at Unix seconds |
| `96` | `8` | `exp_unix_s` | `u64` LE expiration Unix seconds (`exp > iat`, `exp - iat <= 86400`) |
| `104` | `1` | `allow_pub_count` | `u8` count of topic entries (`0..=32`) |
| `105` | var | `allow_pub[]` | `allow_pub_count` entries: `[len: u8, utf8_bytes: [u8; len]]` |
| `len - 64` | `64` | `signature` | Ed25519 signature over `b"skidact.ticket.v2\0" \|\| body` |

### 3.2 Topic Constraints

- Each topic length is `1..=68` bytes (`MAX_TOPIC_LEN = 68`).
- Allowed characters: ASCII alphanumeric (`A-Z`, `a-z`, `0-9`), `.`, `-`, `_`.
- Entries in `allow_pub[]` MUST be strictly sorted in ascending lexicographical (byte) order with no duplicates.
- Maximum clock skew tolerance: `MAX_CLOCK_SKEW_S = 30` seconds.

---

## 4. Pairing & Addressing Strings (`skaddr2_` / `skinv2_`)

Textual pairing tokens use unpadded URL-safe Base64 (`RFC 4648 §5`, no `=`) over UTF-8 JSON (max decoded JSON size: `8192` bytes).

### 4.1 `skaddr2_<base64url>` (`PeerAddr`)

```json
{
  "v": 2,
  "node_id": "<64-char lowercase hex Ed25519 public key>",
  "relays": ["https://relay.example.com"],
  "addrs": ["203.0.113.10:4433"]
}
```

- `v` MUST equal `2`.
- `relays`: at most `4` URLs, each `<= 256` bytes, `https://` scheme required. By default (`allow_private_relays = false`), loopback, private, link-local, CGNAT, ULA, reserved literal IPs, and `localhost`/`.local`/`.localhost` hostnames are rejected.
- `addrs`: at most `16` `ip:port` socket addresses.

### 4.2 `skinv2_<base64url>` (`Invite`)

Extends `PeerAddr` JSON with a `"ticket"` field containing the unpadded `base64url` encoding of a valid `SKTK v2` binary ticket:

```json
{
  "v": 2,
  "node_id": "<64-char lowercase hex>",
  "relays": ["https://relay.example.com"],
  "addrs": ["203.0.113.10:4433"],
  "ticket": "<base64url-nopad(SKTK v2)>"
}
```

---

## 5. QUIC Transport & Stream #0 Handshake

- **ALPN**: `skidact/net/3` (supersedes earlier `skidact/net/2` draft).
- **Stream #0 Client Frame**:
  - `version`: `u8 = 1`
  - `tlv_count`: `u8` (`1..=16`)
  - Repeated `tlv_count` times: `[tag: u16 LE, len: u16 LE, value: [u8; len]]`
  - `TAG_TICKET = 0x8001` (critical bit `0x8000` set): carries raw `SKTK v2` bytes.
- **Stream #0 Host ACK** (2 bytes):
  - `[version: u8 = 1, code: u8]`
  - Codes: `0 = OK`, `1 = REJECTED`, `2 = EXPIRED`, `3 = UNSUPPORTED_VERSION`, `4 = UNSUPPORTED_CRITICAL_TLV`.
