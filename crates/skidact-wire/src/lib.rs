#![no_std]

//! Zero-dependency `no_std` wire protocol primitives for `skidact`.

mod header;
mod topic;

pub use header::{
    encode_origin_tlv, parse_origin_tlv, FrameHeader, FrameKind, TopicId, WireError,
    CRITICAL_FLAGS_MASK, HEADER_LEN, MAGIC, MAX_PAYLOAD_LEN, ORIGIN_TLV_LEN, TLV_ORIGIN_NODE_ID,
    WIRE_VERSION,
};
pub use topic::{topic_matches, validate_pattern, validate_topic_name, MAX_TOPIC_LEN};
