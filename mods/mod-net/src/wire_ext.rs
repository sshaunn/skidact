use bytes::{BufMut, Bytes, BytesMut};
use skidact_auth::NodeId;
use skidact_wire::{validate_topic_name, FrameHeader, TopicId, HEADER_LEN};

use crate::NetError;

pub const TLV_ORIGIN_NODE_ID: u8 = 0x01;
pub const ORIGIN_TLV_LEN: u16 = 34;

/// Prepends `[type=1, len=32, origin_node_id[32]]` before `user_payload`.
pub fn pack_origin_tlv(origin: &NodeId, user_payload: &[u8]) -> Bytes {
    let mut buf = BytesMut::with_capacity(ORIGIN_TLV_LEN as usize + user_payload.len());
    buf.put_u8(TLV_ORIGIN_NODE_ID);
    buf.put_u8(32);
    buf.put_slice(&origin.0);
    buf.put_slice(user_payload);
    buf.freeze()
}

/// Validates leading `ext_len` TLV slice and returns `(Option<origin>, user_payload)`.
pub fn extract_origin_tlv(
    ext_len: u16,
    payload: &Bytes,
) -> Result<(Option<NodeId>, Bytes), NetError> {
    let ext = usize::from(ext_len);
    if ext > payload.len() {
        return Err(NetError::Protocol("ext_len exceeds payload".into()));
    }
    if ext == 0 {
        return Ok((None, payload.clone()));
    }
    let tlv = payload
        .get(..ext)
        .ok_or_else(|| NetError::Protocol("bad ext slice".into()))?;
    let mut pos = 0usize;
    let mut origin = None;
    while pos < tlv.len() {
        let ty = *tlv
            .get(pos)
            .ok_or_else(|| NetError::Protocol("truncated tlv".into()))?;
        let len = usize::from(
            *tlv.get(pos + 1)
                .ok_or_else(|| NetError::Protocol("truncated tlv len".into()))?,
        );
        pos += 2;
        let val = tlv
            .get(pos..pos + len)
            .ok_or_else(|| NetError::Protocol("truncated tlv val".into()))?;
        pos += len;
        if ty == TLV_ORIGIN_NODE_ID {
            let arr: [u8; 32] = val
                .try_into()
                .map_err(|_| NetError::Protocol("bad origin len".into()))?;
            origin = Some(NodeId(arr));
        }
    }
    Ok((origin, payload.slice(ext..)))
}

/// Encodes `[(TopicId, topic_name)]` as `[count: u16 LE] + [tid: u32 LE, len: u8, utf8]...`.
pub fn encode_topic_map(topics: &[(TopicId, String)]) -> Result<Vec<u8>, NetError> {
    let count =
        u16::try_from(topics.len()).map_err(|_| NetError::Protocol("too many topics".into()))?;
    let mut out = Vec::with_capacity(2 + topics.len() * 16);
    out.extend_from_slice(&count.to_le_bytes());
    for (tid, name) in topics {
        if !validate_topic_name(name) {
            return Err(NetError::Protocol("invalid topic name".into()));
        }
        out.extend_from_slice(&tid.0.to_le_bytes());
        out.push(name.len() as u8);
        out.extend_from_slice(name.as_bytes());
    }
    Ok(out)
}

/// Decodes `[(TopicId, String)]` from topic-map handshake payload.
pub fn decode_topic_map(buf: &[u8]) -> Result<Vec<(TopicId, String)>, NetError> {
    let cnt_bytes: [u8; 2] = buf
        .get(..2)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| NetError::Protocol("bad map".into()))?;
    let count = usize::from(u16::from_le_bytes(cnt_bytes));
    let mut off = 2usize;
    let mut out = Vec::with_capacity(count.min(256));
    for _ in 0..count {
        let tid_b: [u8; 4] = buf
            .get(off..off + 4)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| NetError::Protocol("bad map tid".into()))?;
        let len = usize::from(
            *buf.get(off + 4)
                .ok_or_else(|| NetError::Protocol("bad map len".into()))?,
        );
        off += 5;
        let raw = buf
            .get(off..off + len)
            .ok_or_else(|| NetError::Protocol("bad map topic".into()))?;
        off += len;
        let name =
            core::str::from_utf8(raw).map_err(|_| NetError::Protocol("non-utf8 topic".into()))?;
        if !validate_topic_name(name) {
            return Err(NetError::Protocol("invalid topic".into()));
        }
        out.push((TopicId(u32::from_le_bytes(tid_b)), name.to_string()));
    }
    if off != buf.len() {
        return Err(NetError::Protocol("trailing map bytes".into()));
    }
    Ok(out)
}

/// Packs `[24B header][payload]` into a single `Bytes` buffer for QUIC datagrams.
pub fn encode_datagram_frame(hdr: &FrameHeader, payload: &[u8]) -> Result<Bytes, NetError> {
    let mut h = [0u8; HEADER_LEN];
    hdr.encode(&mut h)?;
    let mut buf = BytesMut::with_capacity(HEADER_LEN + payload.len());
    buf.put_slice(&h);
    buf.put_slice(payload);
    Ok(buf.freeze())
}

/// Zero-copy decode of a QUIC datagram `[24B header][payload]`.
pub fn decode_datagram_frame(raw: Bytes) -> Result<(FrameHeader, Bytes), NetError> {
    let hdr = FrameHeader::decode(&raw)?;
    let plen = hdr.payload_len as usize;
    if raw.len() != HEADER_LEN + plen {
        return Err(NetError::Protocol("datagram len mismatch".into()));
    }
    Ok((hdr, raw.slice(HEADER_LEN..)))
}
