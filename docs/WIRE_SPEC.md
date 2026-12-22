# `skidact` Wire & Ticket Protocol Specification (v2)

## 1. 24-Byte Binary `FrameHeader` (Little-Endian)

Naturally aligned, 24 bytes total (`<2sBBHHIIQ`).

| Offset | Size | Field | Spec |
| --- | --- | --- | --- |
| `0..2` | 2 | `magic` | `*b"SK"` (`0x53, 0x4B`) |
| `2..3` | 1 | `version` | `1` (strict match) |
| `3..4` | 1 | `kind` | `1=Data` (`2..0x7F` reserved) |
| `4..6` | 2 | `flags` | Low byte (`0x00FF`) advisory; High byte (`0xFF00`) critical (fail-closed) |
| `6..8` | 2 | `ext_len` | Leading TLV extension bytes inside `payload_len` (invariant `ext_len <= payload_len`) |
| `8..12` | 4 | `topic_id` | Assigned topic ID (`1..=1024`) |
| `12..16` | 4 | `payload_len` | Total bytes following 24B header (`MAX_PAYLOAD_LEN = 1,048,576` = 1 MiB) |
| `16..24` | 8 | `seq` | Per-topic monotonic sequence number |

## 2. Origin TLV (`ext_len` prefix)

- `TLV_ORIGIN = 0x01`, `ORIGIN_TLV_LEN = 34` (`[type=0x01, len=32, peer_pk[32]]`).
- Stamped by `mod-net` on inbound QUIC peer frames; verified by `mod-rpc` and `mod-mcp` to prevent peer spoofing.

## 3. Canonical Binary Ticket `SKTK` v1 (Little-Endian)

Signed message = `b"skidact.ticket.v1\0" || ticket_body`:
- `magic[4] = *b"SKTK"` | `version: u8 = 1` | `flags: u8` (`bit0 = ONE_TIME`) | `reserved: [u8; 2] = [0, 0]`
- `issuer_pk[32]` | `subject_pk[32]` (peer-bound Ed25519 pubkey) | `ticket_id[16]`
- `iat_unix_s: u64` | `exp_unix_s: u64` | `pub_count: u8` (`<= 32`) | `sub_count: u8` (`<= 32`)
- `pub_patterns` (`pub_count` × `(len: u8, utf8)`, strictly ascending)
- `sub_patterns` (`sub_count` × `(len: u8, utf8)`, strictly ascending)
- `sig[64]` (Ed25519 signature verified via `verify_strict`)

## 4. Golden Hex Vector (`FrameHeader`)

- **`Data` frame** (`kind=1`, `flags=0x0001`, `ext_len=0`, `topic_id=7`, `payload_len=5`, `seq=42`):
  `534b 0101 0100 0000 07000000 05000000 2a00000000000000`
