#![no_std]

//! Zero-dependency `no_std` wire protocol primitives for `skidact`.

mod header;
mod topic;

pub use header::{
    decode_bind_pub, decode_err, decode_lagged, decode_sub_req, encode_bind_pub, encode_err,
    encode_lagged, encode_origin_tlv, encode_sub_req, parse_origin_tlv, FrameHeader, FrameKind,
    TopicId, WireError, CRITICAL_FLAGS_MASK, FLAG_UNRELIABLE_OK, HEADER_LEN, MAGIC,
    MAX_PAYLOAD_LEN, MAX_PING_PAYLOAD_LEN, ORIGIN_TLV_LEN, TLV_ORIGIN_NODE_ID, WIRE_VERSION,
};
pub use topic::{topic_matches, validate_pattern, validate_topic_name, MAX_TOPIC_LEN};
