//! Pure canonical JSON validation/serialization and BLAKE3 action digests.

mod parser;

use core::fmt;

use serde_json::{Map, Number, Value};

use crate::auth::{encode_hex, NodeId};
use parser::Parser;

pub const MAX_SAFE_INT: i64 = (1i64 << 53) - 1;
pub const MAX_JSON_DEPTH: usize = 32;

#[non_exhaustive]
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

/// Parses JSON while rejecting duplicate object keys, unsafe integers/floats (`|n| > 2^53-1`),
/// trailing bytes, and nesting deeper than `MAX_JSON_DEPTH`.
pub fn parse_strict_json(raw: &str) -> Result<Value, StrictJsonError> {
    let mut parser = Parser::new(raw);
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if !parser.is_eof() {
        return Err(StrictJsonError::InvalidJson("trailing bytes".into()));
    }
    Ok(val)
}

fn validate_value(v: &Value, depth: usize, has_neg_zero: &mut bool) -> Result<(), StrictJsonError> {
    match v {
        Value::Null | Value::Bool(_) | Value::String(_) => {
            if depth > MAX_JSON_DEPTH {
                return Err(StrictJsonError::DepthExceeded);
            }
            Ok(())
        }
        Value::Number(n) => {
            if depth > MAX_JSON_DEPTH {
                return Err(StrictJsonError::DepthExceeded);
            }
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
                if f == 0.0 && f.is_sign_negative() {
                    *has_neg_zero = true;
                }
            }
            Ok(())
        }
        Value::Array(arr) => {
            if depth >= MAX_JSON_DEPTH {
                return Err(StrictJsonError::DepthExceeded);
            }
            arr.iter()
                .try_for_each(|x| validate_value(x, depth + 1, has_neg_zero))
        }
        Value::Object(map) => {
            if depth >= MAX_JSON_DEPTH {
                return Err(StrictJsonError::DepthExceeded);
            }
            map.values()
                .try_for_each(|x| validate_value(x, depth + 1, has_neg_zero))
        }
    }
}

fn normalize_neg_zero(v: &Value) -> Value {
    match v {
        Value::Number(n) if n.as_f64().is_some_and(|f| f == 0.0 && f.is_sign_negative()) => {
            Value::Number(Number::from(0))
        }
        Value::Array(arr) => Value::Array(arr.iter().map(normalize_neg_zero).collect()),
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, val) in map {
                out.insert(k.clone(), normalize_neg_zero(val));
            }
            Value::Object(out)
        }
        _ => v.clone(),
    }
}

/// Deterministic compact JSON (`serde_json::Map` uses `BTreeMap` key ordering).
pub fn canonicalize_json(v: &Value) -> Result<String, StrictJsonError> {
    let mut has_neg_zero = false;
    validate_value(v, 0, &mut has_neg_zero)?;
    if has_neg_zero {
        let normalized = normalize_neg_zero(v);
        serde_json::to_string(&normalized).map_err(|e| StrictJsonError::InvalidJson(e.to_string()))
    } else {
        serde_json::to_string(v).map_err(|e| StrictJsonError::InvalidJson(e.to_string()))
    }
}

pub fn schema_hash(input_schema: &Value) -> Result<[u8; 32], StrictJsonError> {
    let canon = canonicalize_json(input_schema)?;
    Ok(*blake3::hash(canon.as_bytes()).as_bytes())
}

fn update_len_prefixed(h: &mut blake3::Hasher, s: &str) {
    h.update(&(s.len() as u32).to_le_bytes());
    h.update(s.as_bytes());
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
    update_len_prefixed(&mut h, tool);
    h.update(schema_hash);
    update_len_prefixed(&mut h, canon_args);
    update_len_prefixed(&mut h, approval_id);
    *h.finalize().as_bytes()
}

pub fn action_topic(digest: &[u8; 32]) -> String {
    format!("a.{}", encode_hex(digest))
}
