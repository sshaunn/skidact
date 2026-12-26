# Skidact Canonical JSON v1 & Action Digest Specification

Status: Normative for `skidact-core` `1.0.0-rc.3` (`feature = "canonical"`).

`Skidact Canonical JSON v1` is a strict profile of **RFC 8785 (JCS)** designed for deterministic cross-language hashing and capability binding.

---

## 1. Input Limits & Strict Rejection Rules

| Constant | Value | Description |
| --- | --- | --- |
| `MAX_JSON_BYTES` | `1_048_576` (`1 MiB`) | Maximum raw UTF-8 input byte length |
| `MAX_JSON_DEPTH` | `32` | Maximum nesting depth of arrays/objects |
| `MAX_SAFE_INT` | `9_007_199_254_740_991` (`2^53 - 1`) | Maximum absolute integer/number magnitude |

The parser MUST reject (never silently coerce or drop):

1. **Oversized inputs**: `raw.len() > MAX_JSON_BYTES` (`InputTooLarge`).
2. **Excessive nesting**: depth `> MAX_JSON_DEPTH` (`DepthExceeded`).
3. **Duplicate object keys**: any object containing two keys with the same decoded string value (`DuplicateKey`).
4. **Trailing bytes**: any non-whitespace byte after the root JSON value (`InvalidJson`).
5. **Malformed syntax / strings**: leading zeros on numbers (e.g. `01`), unescaped ASCII control characters (`0x00..=0x1F`), or invalid UTF-16 surrogate escape sequences (`InvalidJson`).
6. **Non-finite or unsafe numbers**: `NaN`, `Infinity`, or any number with `|n| > MAX_SAFE_INT` (`UnsafeNumber`).

---

## 2. Canonical Serialization Rules

1. **Whitespace**: No insignificant whitespace between tokens (`:` and `,` have no surrounding spaces).
2. **Object Key Ordering (RFC 8785 §3.2.3)**:
   Object members are sorted by key in ascending **UTF-16 code-unit** lexicographical order (note: for supplementary Unicode characters `U+10000..=U+10FFFF`, UTF-16 surrogate pair code units sort before `U+E000..=U+FFFF`).
3. **Strings**:
   - Control characters `0x00..=0x1F` use `\b`, `\f`, `\n`, `\r`, `\t`, or lowercase `\u00xx`.
   - `"` and `\` are escaped as `\"` and `\\`.
   - All other valid Unicode characters (including `/`) are emitted unescaped in UTF-8.
4. **Numbers (RFC 8785 §3.2.2.3)**:
   - `-0`, `-0.0`, and `0.0` normalize to `"0"`.
   - Integer-valued finite floats within `[-MAX_SAFE_INT, MAX_SAFE_INT]` (e.g. `1.0`, `1e2`, `1e15`) normalize to their canonical integer decimal representation (`"1"`, `"100"`, `"1000000000000000"`).
   - Non-integer finite floats serialize per ECMAScript `Number.prototype.toString()` (shortest round-trip decimal; fixed notation for `-6 < exp <= 21`, exponential `e+` / `e-` otherwise).

---

## 3. Domain-Separated BLAKE3 Digests

### 3.1 `schema_hash` (32 bytes)

```text
canon_schema = canonicalize_json_str(input_schema_json)
schema_hash  = BLAKE3("skidact.schema.v1\0" || canon_schema_utf8)
```

### 3.2 `action_digest` (32 bytes) and `action_topic`

All variable-length strings are length-prefixed with `u32` little-endian byte length:

```text
action_digest = BLAKE3(
    "skidact.action.v1\0"
    || peer_node_id (32 bytes)
    || len_u32_le(tool) || tool_utf8
    || schema_hash (32 bytes)
    || len_u32_le(canon_args) || canon_args_utf8
    || len_u32_le(approval_id) || approval_id_utf8
)
action_topic = "a." || lowercase_hex(action_digest)
```

`action_topic` is always 66 ASCII bytes (`"a."` + 64 hex chars), fitting within `MAX_TOPIC_LEN = 68` for `SKTK v2`.
