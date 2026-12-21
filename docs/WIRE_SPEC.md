# `skidact` Wire & Ticket Protocol Specification (v1)

## 1. 24-Byte Binary `FrameHeader` (Little-Endian)

Python struct format: `<2sBBHHIIQ` (naturally aligned, 24 bytes total).

| Offset | Size | Field | Spec |
| --- | --- | --- | --- |
| `0..2` | 2 | `magic` | `*b"SK"` (`0x53, 0x4B`) |
| `2..3` | 1 | `version` | `1` (strict match in v0.1.0) |
| `3..4` | 1 | `kind` | `1=Data, 2=Auth, 3=BindPub, 4=Sub, 5=Unsub, 6=Ack, 7=Err, 8=Ping, 9=Pong, 10=Lagged` (`11..0x7F` reserved) |
| `4..6` | 2 | `flags` | Low byte (`0x00FF`) advisory (e.g. `0x0001 = FLAG_UNRELIABLE_OK`); High byte (`0xFF00`) critical (fail-closed in v1) |
| `6..8` | 2 | `ext_len` | Leading TLV extension bytes inside `payload_len` (`0` in v1; invariant `ext_len <= payload_len`) |
| `8..12` | 4 | `topic_id` | Broker-assigned capability ID (`1..=1024`; `0` for non-topic control frames) |
| `12..16` | 4 | `payload_len` | Total bytes following 24B header (`MAX_PAYLOAD_LEN = 1,048,576` = 1 MiB) |
| `16..24` | 8 | `seq` | Broker-assigned per-topic monotonic seq on `Data` (clients send `0`; RPC correlation lives in payload); `req_id` echoed on `Ack`/`Err` |

## 2. Control Frame Payloads (Little-Endian)

- `Auth (2)`: raw canonical `SKTK` binary ticket (`<= 4096` bytes).
- `BindPub (3)`: `topic_len: u8` (1..=64) + UTF-8 ASCII `[a-z0-9._-]` topic bytes.
- `Sub (4)`: `topic_len: u8` (1..=64) + topic bytes + `since_ms: u64` (`0` = `Latest`, `> 0` = `Since(Duration::from_millis(since_ms))`).
- `Unsub (5)`: empty payload; `hdr.topic_id` identifies the subscription to cancel.
- `Ack (6)`: echoes `hdr.seq = req_id`, `hdr.topic_id = assigned_id` (0 if none), empty payload.
- `Err (7)`: echoes `hdr.seq = req_id`, `code: u16` + `msg_len: u16` + UTF-8 message.
- `Ping (8)` / `Pong (9)`: opaque payload (`<= 64` B) echoed back with matching `seq`.
- `Lagged (10)`: `hdr.topic_id`, `dropped_count: u64` (8 bytes).

## 3. Canonical Binary Ticket `SKTK` v1 (Little-Endian)

Signed message = `b"skidact.ticket.v1\0" || ticket_body`:
- `magic[4] = *b"SKTK"` | `version: u8 = 1` | `flags: u8` (`bit0 = ONE_TIME`) | `reserved: [u8; 2] = [0, 0]`
- `issuer_pk[32]` | `subject_pk[32]` (`[0; 32]` in v0.1.0 UDS bearer mode) | `ticket_id[16]`
- `iat_unix_s: u64` | `exp_unix_s: u64` | `pub_count: u8` (`<= 32`) | `sub_count: u8` (`<= 32`)
- `pub_patterns` (`pub_count` × `(len: u8, utf8)`, strictly ascending)
- `sub_patterns` (`sub_count` × `(len: u8, utf8)`, strictly ascending)
- `sig[64]` (Ed25519 signature verified via `verify_strict`)

## 4. Golden Hex Vectors (`FrameHeader`)

1. **`Data` frame** (`kind=1`, `flags=0x0001`, `ext_len=0`, `topic_id=7`, `payload_len=5`, `seq=42`):
   `534b 0101 0100 0000 07000000 05000000 2a00000000000000`
2. **`Sub` frame** (`kind=4`, `flags=0`, `ext_len=0`, `topic_id=0`, `payload_len=14`, `seq=9`):
   `534b 0104 0000 0000 00000000 0e000000 0900000000000000`
