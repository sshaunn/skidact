use core::fmt;

use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::Deserializer;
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
        f.write_str("strict JSON value")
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
        if !v.is_finite() || v.abs() > MAX_SAFE_INT as f64 {
            return Err(E::custom("unsafe float"));
        }
        let num = Number::from_f64(v).ok_or_else(|| E::custom("unsafe float"))?;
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

/// Parses JSON while rejecting duplicate object keys, unsafe integers/floats (`|n| > 2^53-1`),
/// trailing bytes, and nesting deeper than `MAX_JSON_DEPTH`.
pub fn parse_strict_json(raw: &str) -> Result<Value, StrictJsonError> {
    let mut de = serde_json::Deserializer::from_str(raw);
    let val =
        de::DeserializeSeed::deserialize(StrictVisitor { depth: 0 }, &mut de).map_err(|e| {
            let msg = e.to_string();
            if let Some(rest) = msg.strip_prefix("duplicate key: ") {
                StrictJsonError::DuplicateKey(rest.to_string())
            } else if msg.contains("unsafe integer") || msg.contains("unsafe float") {
                StrictJsonError::UnsafeNumber
            } else if msg.contains("depth exceeded") {
                StrictJsonError::DepthExceeded
            } else {
                StrictJsonError::InvalidJson(msg)
            }
        })?;
    de.end()
        .map_err(|e| StrictJsonError::InvalidJson(e.to_string()))?;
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
