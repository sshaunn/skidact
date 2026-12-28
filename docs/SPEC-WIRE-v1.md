# Skidact Wire & Persistence Format Specification (v1)

Status: Normative for `skidact-core` `1.0.0-rc.6` and `skidact-net` `1.0.0-rc.6`.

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
- **Bounds**: `MAX_HANDSHAKE_TLVS = 16`, `MAX_HANDSHAKE_BYTES = MAX_TICKET_BYTES + 4096 = 8192`, `CRITICAL_TAG_BIT = 0x8000`.
- **Stream #0 Client Hello**:
  - `version`: `u8 = 1`
  - `tlv_count`: `u8` (`1..=16`)
  - Repeated `tlv_count` times: `[tag: u16 LE, len: u16 LE, value: [u8; len]]`
  - `TAG_TICKET = 0x8001` (critical bit `0x8000` set): carries raw `SKTK v2` bytes (`1..=4096` bytes).
  - Duplicate tags and frames exceeding `MAX_HANDSHAKE_BYTES` are rejected (`ACK_REJECTED`).
  - Unknown tags with `CRITICAL_TAG_BIT` (`0x8000`) set are rejected (`ACK_UNSUPPORTED_CRITICAL_TLV`); unknown optional tags (`(tag & 0x8000) == 0`) are skipped.
- **Stream #0 Host ACK**:
  - `[version: u8 = 1, code: u8, tlv_count: u8 (0..=16), TLVs...]`
  - Repeated `tlv_count` times: `[tag: u16 LE, len: u16 LE, value: [u8; len]]`
  - v1 hosts send `tlv_count = 0` (3-byte ACK).
  - Clients enforce the same `CRITICAL_TAG_BIT = 0x8000` rule, duplicate-tag check, `MAX_HANDSHAKE_TLVS`, and `MAX_HANDSHAKE_BYTES` bound: unknown critical TLVs MUST be rejected as protocol errors; unknown optional TLVs MUST be skipped.
  - Codes: `0 = OK`, `1 = REJECTED`, `2 = EXPIRED`, `3 = UNSUPPORTED_VERSION`, `4 = UNSUPPORTED_CRITICAL_TLV`.

---

## 6. Bidirectional RPC Frames

Every RPC call uses one QUIC bidirectional stream (`<FIN>`-terminated on both sides).

### 6.1 Request Frame (`client -> host`)

| Offset | Size | Field | Description |
| --- | --- | --- | --- |
| `0` | `1` | `version` | `0x01` |
| `1` | `1` | `flags` | `0x00` (v1; non-zero MUST be rejected with `PROTOCOL_ERROR`) |
| `2` | `2` | `service_len` | `u16` LE (`1..=68`) |
| `4` | `service_len` | `service` | UTF-8 topic/service name (`A-Z`, `a-z`, `0-9`, `.`, `-`, `_`) |
| `4 + service_len` | `4` | `payload_len` | `u32` LE (`0..=max_rpc_bytes`, default `1_048_576`, configurable `64 KiB..=16 MiB`) |
| `8 + service_len` | `payload_len` | `payload` | Raw request body |

### 6.2 Response Frame (`host -> client`)

| Offset | Size | Field | Description |
| --- | --- | --- | --- |
| `0` | `1` | `version` | `0x01` |
| `1` | `1` | `status` | Response status code (`0..=5`) |
| `2` | `1` | `flags` | `0x00` (v1; non-zero MUST be rejected as protocol error) |
| `3` | `4` | `payload_len` | `u32` LE (`0..=max_rpc_bytes`, default `1_048_576`, configurable `64 KiB..=16 MiB`) |
| `7` | `payload_len` | `payload` | Raw response body or UTF-8 error detail |

Response `status` codes:

- `0`: `OK` — Handler succeeded; `payload` is the response body.
- `1`: `APP_ERROR` — Application handler returned an error (`RpcCallErrorKind::Rejected`).
- `2`: `AUTH_EXPIRED` — Inbound ticket expired or clock anomaly (`RpcCallErrorKind::AuthRejected(Expired)`).
- `3`: `AUTH_REVOKED` — Inbound ticket revoked (`RpcCallErrorKind::AuthRejected(RevokedOrReplayed)`).
- `4`: `UNAUTHORIZED_SERVICE` — Service not permitted by ticket (`RpcCallErrorKind::AuthRejected(PolicyDenied)`).
- `5`: `PROTOCOL_ERROR` — Malformed request frame (`RpcCallErrorKind::ProtocolError`).

---

## 7. Unidirectional Stream Frames

Each unidirectional message uses one QUIC unidirectional stream terminated with `<FIN>`.

| Offset | Size | Field | Description |
| --- | --- | --- | --- |
| `0` | `1` | `version` | `0x01` |
| `1` | `1` | `flags` | `0x00` (v1; non-zero MUST be rejected with `BAD_REQUEST` `400`) |
| `2` | `2` | `topic_len` | `u16` LE (`1..=68`) |
| `4` | `topic_len` | `topic` | UTF-8 topic name (`A-Z`, `a-z`, `0-9`, `.`, `-`, `_`) |
| `4 + topic_len` | `8` | `seq` | `u64` LE per-session monotonic sender sequence number |
| `12 + topic_len` | `4` | `payload_len` | `u32` LE (bounded by `max_uni_bytes` and `max_uni_queue_bytes`; oversized rejected with `PAYLOAD_TOO_LARGE` `413` before payload read) |
| `16 + topic_len` | `payload_len` | `payload` | Raw frame body |

---

## 8. Unreliable QUIC Datagram Frames (RFC 9221)

Each datagram is self-contained in one QUIC `DATAGRAM` frame. Frames with an unsupported `version`, non-zero `flags`, or invalid `topic` are silently dropped.

| Offset | Size | Field | Description |
| --- | --- | --- | --- |
| `0` | `1` | `version` | `0x01` |
| `1` | `1` | `flags` | `0x00` (v1; non-zero MUST be dropped) |
| `2` | `2` | `topic_len` | `u16` LE (`1..=68`) |
| `4` | `topic_len` | `topic` | UTF-8 topic name (`A-Z`, `a-z`, `0-9`, `.`, `-`, `_`) |
| `4 + topic_len` | var | `payload` | Raw datagram body (bounded by QUIC datagram MTU) |

---

## 9. QUIC Application Error Codes

Used in `CONNECTION_CLOSE`, `RESET_STREAM`, and `STOP_SENDING`:

| Code | Name | Meaning |
| --- | --- | --- |
| `0` | `CLOSE_OK` | Normal shutdown or session drop |
| `400` | `BAD_REQUEST` | Protocol or framing violation |
| `401` | `EXPIRED` | Capability ticket expired or clock anomaly |
| `403` | `REVOKED` | Capability ticket revoked, unauthorized peer, or unauthorized topic |
| `408` | `TIMEOUT_OR_CANCEL` | I/O timeout, stream timeout, or caller cancellation |
| `409` | `REPLACED` | Existing connection evicted by `replace_oldest_on_peer_limit` |
| `413` | `PAYLOAD_TOO_LARGE` | Uni-stream or datagram payload exceeds configured limit |
| `429` | `RATE_LIMITED` | Stream concurrency or receiver backpressure limit exceeded |
| `503` | `CAPACITY_EXCEEDED` | Node global or per-peer connection capacity exceeded |
