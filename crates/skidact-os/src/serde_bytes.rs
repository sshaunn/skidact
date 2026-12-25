use serde::{Deserialize, Deserializer, Serialize, Serializer};
use skidact_core::SharedBytes;

pub(crate) fn serialize<S: Serializer>(val: &SharedBytes, s: S) -> Result<S::Ok, S::Error> {
    val.as_slice().serialize(s)
}

pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<SharedBytes, D::Error> {
    Vec::<u8>::deserialize(d).map(SharedBytes::from)
}
