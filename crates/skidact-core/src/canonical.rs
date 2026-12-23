//! Pure canonical JSON validation/serialization and BLAKE3 action digests.

use core::fmt;

use serde_json::{Map, Number, Value};

use crate::auth::{encode_hex, NodeId};

pub const MAX_SAFE_INT: i64 = (1i64 << 53) - 1;
pub const MAX_JSON_DEPTH: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StrictJsonError {
    InvalidJson(String),
    DuplicateKey(String),
    UnsafeNumber,
    DepthExceeded,
}

impl fmt::Display for StrictJsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for StrictJsonError {}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(raw: &'a str) -> Self {
        Self {
            bytes: raw.as_bytes(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next_byte(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn expect_bytes(&mut self, expected: &[u8]) -> Result<(), StrictJsonError> {
        let end = self.pos.saturating_add(expected.len());
        if self.bytes.get(self.pos..end) == Some(expected) {
            self.pos = end;
            Ok(())
        } else {
            Err(StrictJsonError::InvalidJson("unexpected token".into()))
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<Value, StrictJsonError> {
        self.skip_ws();
        match self.peek() {
            Some(b'n') => {
                self.expect_bytes(b"null")?;
                Ok(Value::Null)
            }
            Some(b't') => {
                self.expect_bytes(b"true")?;
                Ok(Value::Bool(true))
            }
            Some(b'f') => {
                self.expect_bytes(b"false")?;
                Ok(Value::Bool(false))
            }
            Some(b'"') => self.parse_string().map(Value::String),
            Some(b'[') => self.parse_array(depth),
            Some(b'{') => self.parse_object(depth),
            Some(b'-' | b'0'..=b'9') => self.parse_number().map(Value::Number),
            _ => Err(StrictJsonError::InvalidJson("unexpected character".into())),
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, StrictJsonError> {
        let mut val = 0u16;
        for _ in 0..4 {
            let b = self
                .next_byte()
                .ok_or_else(|| StrictJsonError::InvalidJson("truncated unicode escape".into()))?;
            let d = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => return Err(StrictJsonError::InvalidJson("invalid hex escape".into())),
            };
            val = (val << 4) | d;
        }
        Ok(val)
    }

    fn parse_string(&mut self) -> Result<String, StrictJsonError> {
        if self.next_byte() != Some(b'"') {
            return Err(StrictJsonError::InvalidJson("expected '\"'".into()));
        }
        let mut out = String::new();
        loop {
            let b = self
                .next_byte()
                .ok_or_else(|| StrictJsonError::InvalidJson("unterminated string".into()))?;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self.next_byte().ok_or_else(|| {
                        StrictJsonError::InvalidJson("unterminated escape".into())
                    })?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                self.expect_bytes(b"\\u")?;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(StrictJsonError::InvalidJson(
                                        "invalid surrogate pair".into(),
                                    ));
                                }
                                let cp = 0x10000
                                    + ((u32::from(code) - 0xD800) << 10)
                                    + (u32::from(low) - 0xDC00);
                                let ch = char::from_u32(cp).ok_or_else(|| {
                                    StrictJsonError::InvalidJson("invalid codepoint".into())
                                })?;
                                out.push(ch);
                            } else {
                                let ch = char::from_u32(u32::from(code)).ok_or_else(|| {
                                    StrictJsonError::InvalidJson("invalid codepoint".into())
                                })?;
                                out.push(ch);
                            }
                        }
                        _ => return Err(StrictJsonError::InvalidJson("invalid escape".into())),
                    }
                }
                0x00..=0x1F => {
                    return Err(StrictJsonError::InvalidJson(
                        "unescaped control character".into(),
                    ))
                }
                _ if b < 0x80 => out.push(char::from(b)),
                _ => {
                    let start = self.pos - 1;
                    let rest = self
                        .bytes
                        .get(start..)
                        .ok_or_else(|| StrictJsonError::InvalidJson("invalid utf8".into()))?;
                    let s = std::str::from_utf8(rest)
                        .ok()
                        .or_else(|| {
                            // Find the end of the single UTF-8 char (up to 4 bytes).
                            (2..=4)
                                .filter_map(|len| rest.get(..len))
                                .find_map(|slice| std::str::from_utf8(slice).ok())
                        })
                        .ok_or_else(|| StrictJsonError::InvalidJson("invalid utf8".into()))?;
                    let ch = s
                        .chars()
                        .next()
                        .ok_or_else(|| StrictJsonError::InvalidJson("invalid utf8".into()))?;
                    self.pos = start + ch.len_utf8();
                    out.push(ch);
                }
            }
        }
    }

    fn parse_number(&mut self) -> Result<Number, StrictJsonError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(StrictJsonError::InvalidJson("leading zero".into()));
                }
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(StrictJsonError::InvalidJson("invalid number".into())),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(StrictJsonError::InvalidJson("invalid fraction".into()));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(StrictJsonError::InvalidJson("invalid exponent".into()));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let slice = self
            .bytes
            .get(start..self.pos)
            .ok_or_else(|| StrictJsonError::InvalidJson("number slice".into()))?;
        let text = std::str::from_utf8(slice)
            .map_err(|_| StrictJsonError::InvalidJson("invalid utf8".into()))?;
        if is_float {
            let f: f64 = text.parse().map_err(|_| StrictJsonError::UnsafeNumber)?;
            if !f.is_finite() || f.abs() > MAX_SAFE_INT as f64 {
                return Err(StrictJsonError::UnsafeNumber);
            }
            Number::from_f64(f).ok_or(StrictJsonError::UnsafeNumber)
        } else {
            let i: i64 = text.parse().map_err(|_| StrictJsonError::UnsafeNumber)?;
            if !(-MAX_SAFE_INT..=MAX_SAFE_INT).contains(&i) {
                return Err(StrictJsonError::UnsafeNumber);
            }
            Ok(Number::from(i))
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<Value, StrictJsonError> {
        if depth >= MAX_JSON_DEPTH {
            return Err(StrictJsonError::DepthExceeded);
        }
        self.pos += 1;
        self.skip_ws();
        let mut out = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Value::Array(out));
        }
        loop {
            out.push(self.parse_value(depth + 1)?);
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => continue,
                Some(b']') => return Ok(Value::Array(out)),
                _ => return Err(StrictJsonError::InvalidJson("expected ',' or ']'".into())),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<Value, StrictJsonError> {
        if depth >= MAX_JSON_DEPTH {
            return Err(StrictJsonError::DepthExceeded);
        }
        self.pos += 1;
        self.skip_ws();
        let mut out = Map::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Value::Object(out));
        }
        loop {
            self.skip_ws();
            let k = self.parse_string()?;
            if out.contains_key(&k) {
                return Err(StrictJsonError::DuplicateKey(k));
            }
            self.skip_ws();
            if self.next_byte() != Some(b':') {
                return Err(StrictJsonError::InvalidJson("expected ':'".into()));
            }
            let v = self.parse_value(depth + 1)?;
            out.insert(k, v);
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => continue,
                Some(b'}') => return Ok(Value::Object(out)),
                _ => return Err(StrictJsonError::InvalidJson("expected ',' or '}'".into())),
            }
        }
    }
}

/// Parses JSON while rejecting duplicate object keys, unsafe integers/floats (`|n| > 2^53-1`),
/// trailing bytes, and nesting deeper than `MAX_JSON_DEPTH`.
pub fn parse_strict_json(raw: &str) -> Result<Value, StrictJsonError> {
    let mut parser = Parser::new(raw);
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(StrictJsonError::InvalidJson("trailing bytes".into()));
    }
    Ok(val)
}

fn validate_value(v: &Value, depth: usize) -> Result<(), StrictJsonError> {
    if depth > MAX_JSON_DEPTH {
        return Err(StrictJsonError::DepthExceeded);
    }
    match v {
        Value::Null | Value::Bool(_) | Value::String(_) => Ok(()),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                if !(-MAX_SAFE_INT..=MAX_SAFE_INT).contains(&i) {
                    return Err(StrictJsonError::UnsafeNumber);
                }
            } else if let Some(u) = n.as_u64() {
                if u > MAX_SAFE_INT as u64 {
                    return Err(StrictJsonError::UnsafeNumber);
                }
            } else {
                let f = n.as_f64().ok_or(StrictJsonError::UnsafeNumber)?;
                if !f.is_finite() || f.abs() > MAX_SAFE_INT as f64 {
                    return Err(StrictJsonError::UnsafeNumber);
                }
            }
            Ok(())
        }
        Value::Array(arr) => arr.iter().try_for_each(|x| validate_value(x, depth + 1)),
        Value::Object(map) => map.values().try_for_each(|x| validate_value(x, depth + 1)),
    }
}

/// Deterministic compact JSON (`serde_json::Map` uses `BTreeMap` key ordering).
pub fn canonicalize_json(v: &Value) -> Result<String, StrictJsonError> {
    validate_value(v, 0)?;
    serde_json::to_string(v).map_err(|e| StrictJsonError::InvalidJson(e.to_string()))
}

pub fn schema_hash(input_schema: &Value) -> Result<[u8; 32], StrictJsonError> {
    let canon = canonicalize_json(input_schema)?;
    Ok(*blake3::hash(canon.as_bytes()).as_bytes())
}

pub fn action_digest(
    peer: &NodeId,
    tool: &str,
    schema_hash: &[u8; 32],
    canon_args: &str,
    approval_id: &str,
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"skidact.action.v1\0");
    h.update(&peer.0);
    h.update(tool.as_bytes());
    h.update(&[0]);
    h.update(schema_hash);
    h.update(&[0]);
    h.update(canon_args.as_bytes());
    h.update(&[0]);
    h.update(approval_id.as_bytes());
    *h.finalize().as_bytes()
}

pub fn action_topic(digest: &[u8; 32]) -> String {
    format!("a.{}", encode_hex(digest))
}
