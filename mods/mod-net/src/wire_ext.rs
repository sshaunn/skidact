use bytes::{BufMut, Bytes, BytesMut};
use skidact_auth::NodeId;
use skidact_wire::{validate_topic_name, FrameHeader, TopicId, HEADER_LEN, MAX_PAYLOAD_LEN};

use crate::NetError;

pub const TLV_ORIGIN_NODE_ID: u8 = 0x01;
pub const ORIGIN_TLV_LEN: u16 = 34;
pub const PERM_PUB: u8 = 0x01;
pub const PERM_SUB: u8 = 0x02;
const MAX_HELLO_BYTES: usize = 64 * 1024;

/// Handshake payload exchanged on Bi-Stream #0 (`ticket` + `[(tid, perms, topic)]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeHello {
    pub ticket: Vec<u8>,
    pub topics: Vec<(TopicId, u8, String)>,
}

/// Prepends `[type=1, len=32, origin_node_id[32]]` before `payload` (preserving any existing `ext` bytes).
pub fn pack_origin_tlv(
    origin: &NodeId,
    existing_ext_len: u16,
    payload: &[u8],
) -> Result<(u16, Bytes), NetError> {
    let new_ext = existing_ext_len
        .checked_add(ORIGIN_TLV_LEN)
        .ok_or_else(|| NetError::Protocol("ext_len overflow".into()))?;
    let total = ORIGIN_TLV_LEN as usize + payload.len();
    if total > MAX_PAYLOAD_LEN as usize {
        return Err(NetError::Protocol("payload exceeds MAX_PAYLOAD_LEN".into()));
    }
    let mut buf = BytesMut::with_capacity(total);
    buf.put_u8(TLV_ORIGIN_NODE_ID);
    buf.put_u8(32);
    buf.put_slice(&origin.0);
    buf.put_slice(payload);
    Ok((new_ext, buf.freeze()))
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
    let (mut pos, mut origin) = (0usize, None);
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
        if ty == TLV_ORIGIN_NODE_ID && origin.is_none() {
            let arr: [u8; 32] = val
                .try_into()
                .map_err(|_| NetError::Protocol("bad origin len".into()))?;
            origin = Some(NodeId(arr));
        }
    }
    Ok((origin, payload.slice(ext..)))
}

/// Encodes `BridgeHello`: `[tlen: u16 LE][ticket][count: u16 LE] + [tid: u32 LE, perms: u8, len: u8, utf8]...`.
pub fn encode_hello(hello: &BridgeHello) -> Result<Vec<u8>, NetError> {
    let tlen = u16::try_from(hello.ticket.len())
        .map_err(|_| NetError::Protocol("ticket too large".into()))?;
    let cnt = u16::try_from(hello.topics.len())
        .map_err(|_| NetError::Protocol("too many topics".into()))?;
    let mut out = Vec::with_capacity(4 + hello.ticket.len() + hello.topics.len() * 16);
    out.extend_from_slice(&tlen.to_le_bytes());
    out.extend_from_slice(&hello.ticket);
    out.extend_from_slice(&cnt.to_le_bytes());
    for (tid, perms, name) in &hello.topics {
        if !validate_topic_name(name) {
            return Err(NetError::Protocol("invalid topic name".into()));
        }
        out.extend_from_slice(&tid.0.to_le_bytes());
        out.push(*perms);
        out.push(name.len() as u8);
        out.extend_from_slice(name.as_bytes());
    }
    if out.len() > MAX_HELLO_BYTES {
        return Err(NetError::Protocol("hello too large".into()));
    }
    Ok(out)
}

/// Decodes `BridgeHello` from handshake stream.
pub fn decode_hello(buf: &[u8]) -> Result<BridgeHello, NetError> {
    if buf.len() > MAX_HELLO_BYTES {
        return Err(NetError::Protocol("hello too large".into()));
    }
    let tlen_b: [u8; 2] = buf
        .get(..2)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| NetError::Protocol("bad hello".into()))?;
    let tlen = usize::from(u16::from_le_bytes(tlen_b));
    let mut off = 2usize;
    let ticket = buf
        .get(off..off + tlen)
        .ok_or_else(|| NetError::Protocol("bad hello ticket".into()))?
        .to_vec();
    off += tlen;
    let cnt_b: [u8; 2] = buf
        .get(off..off + 2)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| NetError::Protocol("bad hello cnt".into()))?;
    off += 2;
    let count = usize::from(u16::from_le_bytes(cnt_b));
    let mut topics = Vec::with_capacity(count.min(256));
    for _ in 0..count {
        let tid_b: [u8; 4] = buf
            .get(off..off + 4)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| NetError::Protocol("bad tid".into()))?;
        let perms = *buf
            .get(off + 4)
            .ok_or_else(|| NetError::Protocol("bad perms".into()))?;
        let len = usize::from(
            *buf.get(off + 5)
                .ok_or_else(|| NetError::Protocol("bad topic len".into()))?,
        );
        off += 6;
        let raw = buf
            .get(off..off + len)
            .ok_or_else(|| NetError::Protocol("bad topic".into()))?;
        off += len;
        let name =
            core::str::from_utf8(raw).map_err(|_| NetError::Protocol("non-utf8 topic".into()))?;
        if !validate_topic_name(name) {
            return Err(NetError::Protocol("invalid topic".into()));
        }
        topics.push((TopicId(u32::from_le_bytes(tid_b)), perms, name.to_string()));
    }
    if off != buf.len() {
        return Err(NetError::Protocol("trailing hello bytes".into()));
    }
    Ok(BridgeHello { ticket, topics })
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
