use core::fmt;
use std::cmp::Ordering;

use data_encoding::BASE32_NOPAD;
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::Deserializer;
use serde_json::{Map, Number, Value};
use skidact_auth::NodeId;

pub const MAX_SAFE_INT: i64 = (1i64 << 53) - 1;
pub const MAX_JSON_DEPTH: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JcsError {
    InvalidJson(String),
    DuplicateKey(String),
    UnsafeNumber,
    DepthExceeded,
}

impl fmt::Display for JcsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for JcsError {}

struct StrictVisitor {
    depth: usize,
}

impl<'de> de::DeserializeSeed<'de> for StrictVisitor {
    type Value = Value;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("strict RFC 8785 compatible JSON value")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Value, E> {
        if !(-MAX_SAFE_INT..=MAX_SAFE_INT).contains(&v) {
            return Err(E::custom("unsafe integer"));
        }
        Ok(Value::Number(Number::from(v)))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Value, E> {
        if v > MAX_SAFE_INT as u64 {
            return Err(E::custom("unsafe integer"));
        }
        Ok(Value::Number(Number::from(v)))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        let num = Number::from_f64(v).ok_or_else(|| E::custom("non-finite float"))?;
        Ok(Value::Number(num))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_string()))
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }

    fn visit_none<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        if self.depth >= MAX_JSON_DEPTH {
            return Err(de::Error::custom("depth exceeded"));
        }
        let mut out = Vec::new();
        while let Some(item) = seq.next_element_seed(StrictVisitor {
            depth: self.depth + 1,
        })? {
            out.push(item);
        }
        Ok(Value::Array(out))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        if self.depth >= MAX_JSON_DEPTH {
            return Err(de::Error::custom("depth exceeded"));
        }
        let mut out = Map::new();
        while let Some(k) = map.next_key::<String>()? {
            if out.contains_key(&k) {
                return Err(de::Error::custom(format!("duplicate key: {k}")));
            }
            let v = map.next_value_seed(StrictVisitor {
                depth: self.depth + 1,
            })?;
            out.insert(k, v);
        }
        Ok(Value::Object(out))
    }
}

/// Parses JSON while rejecting duplicate object keys, unsafe integers (`|i| > 2^53-1`),
/// non-finite floats, trailing bytes, and nesting deeper than `MAX_JSON_DEPTH`.
pub fn parse_strict_jcs_json(raw: &str) -> Result<Value, JcsError> {
    let mut de = serde_json::Deserializer::from_str(raw);
    let val =
        de::DeserializeSeed::deserialize(StrictVisitor { depth: 0 }, &mut de).map_err(|e| {
            let msg = e.to_string();
            if let Some(rest) = msg.strip_prefix("duplicate key: ") {
                JcsError::DuplicateKey(rest.to_string())
            } else if msg.contains("unsafe integer") || msg.contains("non-finite") {
                JcsError::UnsafeNumber
            } else if msg.contains("depth exceeded") {
                JcsError::DepthExceeded
            } else {
                JcsError::InvalidJson(msg)
            }
        })?;
    de.end().map_err(|e| JcsError::InvalidJson(e.to_string()))?;
    Ok(val)
}

/// Canonicalizes a `serde_json::Value` per RFC 8785 (JCS).
pub fn canonicalize_jcs(v: &Value) -> Result<String, JcsError> {
    let mut out = String::new();
    write_jcs(v, 0, &mut out)?;
    Ok(out)
}

fn write_jcs(v: &Value, depth: usize, out: &mut String) -> Result<(), JcsError> {
    if depth > MAX_JSON_DEPTH {
        return Err(JcsError::DepthExceeded);
    }
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => write_jcs_number(n, out)?,
        Value::String(s) => write_jcs_string(s, out),
        Value::Array(arr) => {
            out.push('[');
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_jcs(item, depth + 1, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_unstable_by(|a, b| cmp_utf16(a.0, b.0));
            out.push('{');
            for (i, (k, val)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_jcs_string(k, out);
                out.push(':');
                write_jcs(val, depth + 1, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn cmp_utf16(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

fn write_jcs_number(n: &Number, out: &mut String) -> Result<(), JcsError> {
    if let Some(i) = n.as_i64() {
        if !(-MAX_SAFE_INT..=MAX_SAFE_INT).contains(&i) {
            return Err(JcsError::UnsafeNumber);
        }
        out.push_str(&i.to_string());
        return Ok(());
    }
    if let Some(u) = n.as_u64() {
        if u > MAX_SAFE_INT as u64 {
            return Err(JcsError::UnsafeNumber);
        }
        out.push_str(&u.to_string());
        return Ok(());
    }
    let f = n.as_f64().ok_or(JcsError::UnsafeNumber)?;
    if !f.is_finite() {
        return Err(JcsError::UnsafeNumber);
    }
    if f == 0.0 {
        out.push('0');
        return Ok(());
    }
    let abs = f.abs();
    if f.fract() == 0.0 && abs <= MAX_SAFE_INT as f64 {
        out.push_str(&(f as i64).to_string());
        return Ok(());
    }
    let mut buf = ryu::Buffer::new();
    let raw = buf.format_finite(f);
    let formatted = format_ecma_ryu(raw, abs);
    out.push_str(&formatted);
    Ok(())
}

fn format_ecma_ryu(raw: &str, abs: f64) -> String {
    if (1e-6..1e21).contains(&abs) {
        if let Some((mantissa, exp_s)) = raw.split_once('e') {
            if let Ok(exp) = exp_s.parse::<i32>() {
                let neg = mantissa.starts_with('-');
                let unsigned = mantissa.strip_prefix('-').unwrap_or(mantissa);
                let digits = unsigned.replace('.', "");
                let dot_pos = unsigned.find('.').map_or(digits.len() as i32, |i| i as i32) + exp;
                let mut res = String::new();
                if neg {
                    res.push('-');
                }
                if dot_pos <= 0 {
                    res.push_str("0.");
                    for _ in 0..(-dot_pos) {
                        res.push('0');
                    }
                    res.push_str(&digits);
                } else if (dot_pos as usize) >= digits.len() {
                    res.push_str(&digits);
                    for _ in 0..(dot_pos as usize - digits.len()) {
                        res.push('0');
                    }
                } else if let Some((hi, lo)) = digits.split_at_checked(dot_pos as usize) {
                    res.push_str(hi);
                    res.push('.');
                    res.push_str(lo);
                }
                return res;
            }
        }
        return raw.strip_suffix(".0").unwrap_or(raw).to_string();
    }
    if let Some((m, e)) = raw.split_once('e') {
        if !e.starts_with('-') && !e.starts_with('+') {
            return format!("{m}e+{e}");
        }
    }
    raw.to_string()
}

fn write_jcs_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0C' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Strips ANSI CSI/OSC sequences, C0/DEL/C1 controls (preserving `\n` and `\t`),
/// and Unicode BiDi override characters to prevent visual approval spoofing.
pub fn sanitize_display(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for nc in chars.by_ref() {
                        if ('\x40'..='\x7e').contains(&nc) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    let _ = chars.next();
                    while let Some(nc) = chars.next() {
                        if nc == '\x07' || (nc == '\x1b' && chars.peek() == Some(&'\\')) {
                            if nc == '\x1b' {
                                let _ = chars.next();
                            }
                            break;
                        }
                    }
                }
                _ => {}
            }
            continue;
        }
        let u = c as u32;
        let is_bidi = matches!(u, 0x202A..=0x202E | 0x2066..=0x2069 | 0x200E..=0x200F | 0x061C);
        let is_ctrl = (u < 0x20 && c != '\n' && c != '\t') || matches!(u, 0x7F..=0x9F);
        if !is_bidi && !is_ctrl {
            out.push(c);
        }
    }
    out
}

pub fn schema_hash(input_schema: &Value) -> Result<[u8; 32], JcsError> {
    let canon = canonicalize_jcs(input_schema)?;
    Ok(*blake3::hash(canon.as_bytes()).as_bytes())
}

pub fn action_digest(
    peer: &NodeId,
    tool: &str,
    schema_hash: &[u8; 32],
    jcs_args: &str,
    approval_id: &str,
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"skidact.action.v1\0");
    h.update(&peer.0);
    h.update(tool.as_bytes());
    h.update(&[0]);
    h.update(schema_hash);
    h.update(&[0]);
    h.update(jcs_args.as_bytes());
    h.update(&[0]);
    h.update(approval_id.as_bytes());
    *h.finalize().as_bytes()
}

pub fn lease_digest(
    peer: &NodeId,
    schema_hash: &[u8; 32],
    max_uses: u32,
    lease_exp: u64,
    approval_id: &str,
    exact_topics: &[String],
) -> [u8; 32] {
    let mut sorted: Vec<&str> = exact_topics.iter().map(String::as_str).collect();
    sorted.sort_unstable();
    let mut h = blake3::Hasher::new();
    h.update(b"skidact.lease.v1\0");
    h.update(&peer.0);
    h.update(schema_hash);
    h.update(&max_uses.to_le_bytes());
    h.update(&lease_exp.to_le_bytes());
    h.update(approval_id.as_bytes());
    h.update(&[0]);
    for t in sorted {
        h.update(t.as_bytes());
        h.update(&[0]);
    }
    *h.finalize().as_bytes()
}

fn encode_b32_topic(prefix: &str, digest: &[u8; 32]) -> String {
    let b32 = BASE32_NOPAD.encode(digest).to_ascii_lowercase();
    format!("{prefix}.{b32}")
}

pub fn action_topic(digest: &[u8; 32]) -> String {
    encode_b32_topic("a", digest)
}

pub fn lease_topic(digest: &[u8; 32]) -> String {
    encode_b32_topic("l", digest)
}
