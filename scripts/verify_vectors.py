#!/usr/bin/env python3
"""Zero-dependency stdlib verifier for Skidact compat/v1.0/vectors.json."""

from __future__ import annotations

import base64
import json
import math
import pathlib
import re
import struct
import sys

MAX_SAFE_INT = (1 << 53) - 1
MAX_JSON_BYTES = 1024 * 1024
MAX_JSON_DEPTH = 32

# Castagnoli CRC32C reflected polynomial 0x82F63B78.
def crc32c(data: bytes) -> int:
    crc = 0xFFFF_FFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ 0x82F6_3B78
            else:
                crc >>= 1
    return crc ^ 0xFFFF_FFFF


def format_es_number(n: float) -> str:
    if n == 0.0:
        return "0"
    sign = ""
    if n < 0.0:
        sign = "-"
        n = -n
    if float(int(n)) == n and n <= MAX_SAFE_INT:
        return f"{sign}{int(n)}"
    raw = repr(n)
    if "e" in raw or "E" in raw:
        mant, exp_str = raw.lower().split("e")
        exp_val = int(exp_str)
        digits = mant.replace(".", "")
        dot_pos = mant.find(".")
        if dot_pos == -1:
            dot_pos = len(mant)
        exp = dot_pos + exp_val
    else:
        dot_pos = raw.find(".")
        if dot_pos == -1:
            dot_pos = len(raw)
        digits = raw.replace(".", "")
        first_nz = next((i for i, ch in enumerate(digits) if ch != "0"), 0)
        last_nz = len(digits) - 1
        while last_nz > first_nz and digits[last_nz] == "0":
            last_nz -= 1
        exp = dot_pos - first_nz
        digits = digits[first_nz : last_nz + 1]

    digits = digits.rstrip("0") or "0"
    k = len(digits)
    if k <= exp <= 21:
        body = digits + ("0" * (exp - k))
    elif 0 < exp <= 21:
        body = f"{digits[:exp]}.{digits[exp:]}"
    elif -6 < exp <= 0:
        body = f"0.{'0' * (-exp)}{digits}"
    else:
        head = digits[0] if k == 1 else f"{digits[0]}.{digits[1:]}"
        e = exp - 1
        e_sign = "+" if e >= 0 else "-"
        body = f"{head}e{e_sign}{abs(e)}"
    return f"{sign}{body}"


def escape_json_str(s: str) -> str:
    out = ['"']
    for ch in s:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif code == 0x08:
            out.append("\\b")
        elif code == 0x0C:
            out.append("\\f")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def utf16_key(s: str) -> bytes:
    return s.encode("utf-16-be")


def canonicalize_value(val: object, depth: int = 0) -> str:
    if depth > MAX_JSON_DEPTH:
        raise ValueError("DepthExceeded")
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, int):
        if abs(val) > MAX_SAFE_INT:
            raise ValueError("UnsafeNumber")
        return str(val)
    if isinstance(val, float):
        if not math.isfinite(val) or abs(val) > MAX_SAFE_INT:
            raise ValueError("UnsafeNumber")
        return format_es_number(val)
    if isinstance(val, str):
        return escape_json_str(val)
    if isinstance(val, list):
        if depth + 1 > MAX_JSON_DEPTH:
            raise ValueError("DepthExceeded")
        return "[" + ",".join(canonicalize_value(x, depth + 1) for x in val) + "]"
    if isinstance(val, dict):
        if depth + 1 > MAX_JSON_DEPTH:
            raise ValueError("DepthExceeded")
        items = sorted(val.items(), key=lambda kv: utf16_key(kv[0]))
        return (
            "{"
            + ",".join(
                f"{escape_json_str(k)}:{canonicalize_value(v, depth + 1)}"
                for k, v in items
            )
            + "}"
        )
    raise ValueError("InvalidJson")


def strict_canonicalize(raw: str) -> str:
    if len(raw.encode("utf-8")) > MAX_JSON_BYTES:
        raise ValueError("InputTooLarge")

    def no_dup_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
        obj: dict[str, object] = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError("DuplicateKey")
            obj[k] = v
        return obj

    # Reject leading zeros like `01` or `-01` outside strings.
    stripped = re.sub(r'"(?:\\.|[^"\\])*"', '""', raw)
    if re.search(r'(?:^|[,:\[\s])-?0[0-9]', stripped):
        raise ValueError("InvalidJson")

    try:
        parsed = json.loads(raw, object_pairs_hook=no_dup_pairs)
    except ValueError as exc:
        if str(exc) == "DuplicateKey":
            raise
        raise ValueError("InvalidJson") from exc
    return canonicalize_value(parsed, 0)


def verify_vectors(compat_dir: pathlib.Path) -> None:
    vectors_path = compat_dir / "vectors.json"
    data = json.loads(vectors_path.read_text(encoding="utf-8"))

    # 1. Canonical JSON valid & invalid vectors
    for item in data["canonical_json"]["valid"]:
        got = strict_canonicalize(item["input"])
        assert got == item["expected"], (
            f"canonical mismatch for {item['input']!r}: got {got!r}, expected {item['expected']!r}"
        )

    for item in data["canonical_json"]["invalid"]:
        try:
            got = strict_canonicalize(item["input"])
        except ValueError as exc:
            assert str(exc) == item["error"], (
                f"error mismatch for {item['input']!r}: got {exc}, expected {item['error']}"
            )
        else:
            raise AssertionError(
                f"expected {item['error']} for {item['input']!r}, got {got!r}"
            )

    # 2. Schema hash & action digest hex format checks
    sh_hex = data["blake3_schema_hash"]["expected_hex"]
    assert re.fullmatch(r"[0-9a-f]{64}", sh_hex), f"invalid hex: {sh_hex}"

    ad = data["blake3_action_digest"]
    assert re.fullmatch(r"[0-9a-f]{64}", ad["peer_hex"])
    assert re.fullmatch(r"[0-9a-f]{64}", ad["schema_hash_hex"])
    assert re.fullmatch(r"[0-9a-f]{64}", ad["expected_hex"])
    assert ad["expected_topic"] == f"a.{ad['expected_hex']}"

    # 2b. SKTK v2 binary layout check
    tk = data["sktk_v2"]
    tk_bytes = bytes.fromhex(tk["raw_hex"])
    assert tk_bytes[:4] == tk["magic"].encode("ascii")
    assert tk_bytes[4] == tk["version"] == 2
    assert tk_bytes[5] == tk["flags"]
    assert tk_bytes[6:8] == b"\x00\x00"
    assert tk_bytes[8:40].hex() == tk["issuer_pub_hex"]
    assert tk_bytes[40:72].hex() == tk["subject_pub_hex"]
    assert tk_bytes[72:88].hex() == tk["ticket_id_hex"]
    issued_at, expires_at, topic_count = struct.unpack("<QQB", tk_bytes[88:105])
    assert issued_at == tk["issued_at"]
    assert expires_at == tk["expires_at"]
    assert topic_count == len(tk["topics"])
    off = 105
    for topic in tk["topics"]:
        tlen = tk_bytes[off]
        off += 1
        assert tk_bytes[off : off + tlen].decode("utf-8") == topic
        off += tlen
    assert len(tk_bytes) - off == 64, "SKTK v2 must end with 64-byte Ed25519 signature"

    # 3. Binary fixtures & CRC32C checks
    fixtures = data["fixtures"]
    v0 = (compat_dir / fixtures["node_v0_key"]["file"]).read_bytes()
    assert len(v0) == fixtures["node_v0_key"]["len"]

    v1 = (compat_dir / fixtures["node_v1_key"]["file"]).read_bytes()
    assert len(v1) == fixtures["node_v1_key"]["len"]
    assert v1[:4] == fixtures["node_v1_key"]["magic"].encode("ascii")
    assert v1[4] == fixtures["node_v1_key"]["version"]
    assert v1[5] == fixtures["node_v1_key"]["alg"]
    expected_crc = struct.unpack("<I", v1[38:42])[0]
    assert crc32c(v1[:38]) == expected_crc, "node_v1.key CRC32C mismatch"

    wal = (compat_dir / fixtures["revocation_v1_wal"]["file"]).read_bytes()
    assert len(wal) == fixtures["revocation_v1_wal"]["len"]
    assert wal[:4] == fixtures["revocation_v1_wal"]["magic"].encode("ascii")
    assert wal[4] == fixtures["revocation_v1_wal"]["version"]
    assert wal[5:8] == b"\x00\x00\x00"
    hdr_crc = struct.unpack("<I", wal[16:20])[0]
    assert crc32c(wal[:16]) == hdr_crc, "WAL header CRC32C mismatch"
    rec_count = fixtures["revocation_v1_wal"]["record_count"]
    for i in range(rec_count):
        rec = wal[20 + i * 36 : 20 + (i + 1) * 36]
        rec_crc = struct.unpack("<I", rec[32:36])[0]
        assert crc32c(rec[:32]) == rec_crc, f"WAL record {i} CRC32C mismatch"

    # 4. skaddr2_ base64url-nopad format check
    skaddr2 = data["formats"]["skaddr2_sample"]
    assert skaddr2.startswith("skaddr2_")
    b64_part = skaddr2[len("skaddr2_") :]
    assert "=" not in b64_part, "base64url must be unpadded"
    padded = b64_part + ("=" * ((4 - len(b64_part) % 4) % 4))
    addr_obj = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
    assert addr_obj["v"] == 2
    assert re.fullmatch(r"[0-9a-f]{64}", addr_obj["node_id"])
    assert isinstance(addr_obj["relays"], list) and len(addr_obj["relays"]) <= 4
    assert isinstance(addr_obj["addrs"], list) and len(addr_obj["addrs"]) <= 16

    # 5. skinv2_ base64url-nopad format check
    skinv2 = data["formats"]["skinv2_sample"]
    assert skinv2.startswith("skinv2_")
    inv_b64 = skinv2[len("skinv2_") :]
    assert "=" not in inv_b64, "base64url must be unpadded"
    inv_padded = inv_b64 + ("=" * ((4 - len(inv_b64) % 4) % 4))
    inv_obj = json.loads(base64.urlsafe_b64decode(inv_padded).decode("utf-8"))
    assert inv_obj["v"] == 2
    assert re.fullmatch(r"[0-9a-f]{64}", inv_obj["node_id"])
    assert isinstance(inv_obj["relays"], list) and len(inv_obj["relays"]) <= 4
    assert isinstance(inv_obj["addrs"], list) and len(inv_obj["addrs"]) <= 16
    tk_b64 = inv_obj["ticket"]
    assert "=" not in tk_b64, "ticket base64url must be unpadded"
    tk_padded = tk_b64 + ("=" * ((4 - len(tk_b64) % 4) % 4))
    assert base64.urlsafe_b64decode(tk_padded) == tk_bytes

    print("verify_vectors.py: all checks passed")


if __name__ == "__main__":
    root = pathlib.Path(__file__).resolve().parent.parent
    verify_vectors(root / "compat" / "v1.0")
    sys.exit(0)
