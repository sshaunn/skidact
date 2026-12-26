use core::fmt;

use serde::de::{Error as DeError, SeqAccess, Visitor};
use serde::{Deserializer, Serializer};
use skidact_core::SharedBytes;

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_char(idx: u32) -> char {
    char::from(B64.get((idx & 0x3f) as usize).copied().unwrap_or(b'A'))
}

fn encode_base64(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk.first().copied().unwrap_or(0);
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(b64_char(n >> 18));
        out.push(b64_char(n >> 12));
        out.push(if chunk.len() > 1 {
            b64_char(n >> 6)
        } else {
            '='
        });
        out.push(if chunk.len() > 2 { b64_char(n) } else { '=' });
    }
    out
}

fn decode_b64_char(b: u8) -> Option<u32> {
    match b {
        b'A'..=b'Z' => Some(u32::from(b - b'A')),
        b'a'..=b'z' => Some(u32::from(b - b'a' + 26)),
        b'0'..=b'9' => Some(u32::from(b - b'0' + 52)),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn decode_base64(s: &str) -> Result<Vec<u8>, &'static str> {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if !bytes.len().is_multiple_of(4) {
        return Err("invalid base64 length");
    }
    let (chunks, _) = bytes.as_chunks::<4>();
    let mut out = Vec::with_capacity(chunks.len() * 3);
    for (idx, &[c0, c1, c2, c3]) in chunks.iter().enumerate() {
        let is_last = idx + 1 == chunks.len();
        let pad = if is_last && c2 == b'=' && c3 == b'=' {
            2
        } else if is_last && c3 == b'=' {
            1
        } else {
            0
        };
        let v0 = decode_b64_char(c0).ok_or("invalid base64 byte")?;
        let v1 = decode_b64_char(c1).ok_or("invalid base64 byte")?;
        let v2 = if pad == 2 {
            0
        } else {
            decode_b64_char(c2).ok_or("invalid base64 byte")?
        };
        let v3 = if pad >= 1 {
            0
        } else {
            decode_b64_char(c3).ok_or("invalid base64 byte")?
        };
        let n = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        out.push(((n >> 16) & 0xff) as u8);
        if pad < 2 {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if pad == 0 {
            out.push((n & 0xff) as u8);
        }
    }
    Ok(out)
}

pub(crate) fn serialize<S: Serializer>(val: &SharedBytes, s: S) -> Result<S::Ok, S::Error> {
    if s.is_human_readable() {
        s.serialize_str(&encode_base64(val.as_slice()))
    } else {
        s.serialize_bytes(val.as_slice())
    }
}

struct BytesVisitor;

impl<'de> Visitor<'de> for BytesVisitor {
    type Value = SharedBytes;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a base64 string or byte sequence")
    }

    fn visit_str<E: DeError>(self, v: &str) -> Result<Self::Value, E> {
        decode_base64(v)
            .map(SharedBytes::from)
            .map_err(DeError::custom)
    }

    fn visit_bytes<E: DeError>(self, v: &[u8]) -> Result<Self::Value, E> {
        Ok(SharedBytes::from(v.to_vec()))
    }

    fn visit_byte_buf<E: DeError>(self, v: Vec<u8>) -> Result<Self::Value, E> {
        Ok(SharedBytes::from(v))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0));
        while let Some(b) = seq.next_element::<u8>()? {
            out.push(b);
        }
        Ok(SharedBytes::from(out))
    }
}

pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<SharedBytes, D::Error> {
    d.deserialize_any(BytesVisitor)
}

#[cfg(feature = "clipboard")]
pub(crate) mod option {
    use core::fmt;

    use serde::de::{Error as DeError, Visitor};
    use serde::{Deserializer, Serialize, Serializer};
    use skidact_core::SharedBytes;

    struct Wrap<'a>(&'a SharedBytes);

    impl Serialize for Wrap<'_> {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            super::serialize(self.0, s)
        }
    }

    pub(crate) fn serialize<S: Serializer>(
        val: &Option<SharedBytes>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        match val {
            Some(b) => s.serialize_some(&Wrap(b)),
            None => s.serialize_none(),
        }
    }

    struct OptVisitor;

    impl<'de> Visitor<'de> for OptVisitor {
        type Value = Option<SharedBytes>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("null, a base64 string, or a byte sequence")
        }

        fn visit_none<E: DeError>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E: DeError>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
            super::deserialize(d).map(Some)
        }
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<SharedBytes>, D::Error> {
        d.deserialize_option(OptVisitor)
    }
}

#[cfg(test)]
mod tests {
    use serde::{Deserialize, Serialize};
    use skidact_core::SharedBytes;

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct Holder {
        #[serde(with = "super")]
        data: SharedBytes,
    }

    #[cfg(feature = "clipboard")]
    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct OptHolder {
        #[serde(with = "super::option")]
        data: Option<SharedBytes>,
    }

    #[test]
    fn json_base64_and_seq_roundtrip() {
        for raw in [&b""[..], b"a", b"ab", b"abc", b"hello world\x00\xff"] {
            let h = Holder {
                data: SharedBytes::from(raw.to_vec()),
            };
            let json = serde_json::to_string(&h).expect("serialize");
            assert!(json.contains('"'));
            let back: Holder = serde_json::from_str(&json).expect("deserialize b64");
            assert_eq!(back, h);
        }
        let from_seq: Holder = serde_json::from_str(r#"{"data":[1,2,3,255]}"#).expect("seq");
        assert_eq!(from_seq.data.as_slice(), &[1, 2, 3, 255]);
        assert!(serde_json::from_str::<Holder>(r#"{"data":"!!!"}"#).is_err());
    }

    #[cfg(feature = "clipboard")]
    #[test]
    fn option_some_and_none_roundtrip() {
        let some = OptHolder {
            data: Some(SharedBytes::from_static(b"png\x89")),
        };
        let json_some = serde_json::to_string(&some).expect("serialize some");
        assert_eq!(
            serde_json::from_str::<OptHolder>(&json_some).expect("deser some"),
            some
        );
        let none = OptHolder { data: None };
        let json_none = serde_json::to_string(&none).expect("serialize none");
        assert_eq!(json_none, r#"{"data":null}"#);
        assert_eq!(
            serde_json::from_str::<OptHolder>(&json_none).expect("deser none"),
            none
        );
    }
}
