use core::fmt;

use crate::topic::validate_topic_name;

pub const MAGIC: [u8; 2] = *b"SK";
pub const WIRE_VERSION: u8 = 1;
pub const HEADER_LEN: usize = 24;
pub const MAX_PAYLOAD_LEN: u32 = 1_048_576;
pub const MAX_PING_PAYLOAD_LEN: usize = 64;
pub const TLV_ORIGIN_NODE_ID: u8 = 0x01;
pub const ORIGIN_TLV_LEN: u16 = 34;
pub const FLAG_UNRELIABLE_OK: u16 = 0x0001;
pub const CRITICAL_FLAGS_MASK: u16 = 0xFF00;

/// Wire frame kinds. Numeric IDs are frozen in `docs/WIRE_SPEC.md`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameKind {
    Data = 1,
    Auth = 2,
    BindPub = 3,
    Sub = 4,
    Unsub = 5,
    Ack = 6,
    Err = 7,
    Ping = 8,
    Pong = 9,
    Lagged = 10,
}

impl FrameKind {
    pub const fn from_u8(v: u8) -> Result<Self, WireError> {
        match v {
            1 => Ok(Self::Data),
            2 => Ok(Self::Auth),
            3 => Ok(Self::BindPub),
            4 => Ok(Self::Sub),
            5 => Ok(Self::Unsub),
            6 => Ok(Self::Ack),
            7 => Ok(Self::Err),
            8 => Ok(Self::Ping),
            9 => Ok(Self::Pong),
            10 => Ok(Self::Lagged),
            _ => Err(WireError::InvalidKind(v)),
        }
    }
}

/// Broker-assigned monotonic capability topic identifier (`0` reserved for control).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TopicId(pub u32);

impl TopicId {
    pub const CONTROL: Self = Self(0);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    Truncated,
    BadMagic,
    UnsupportedVersion(u8),
    InvalidKind(u8),
    UnknownCriticalFlags(u16),
    PayloadTooLarge(u32),
    InvalidExtLen,
    InvalidControlPayload,
    InvalidTopic,
    BufferTooSmall,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

/// Fixed 24-byte Little-Endian wire header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub kind: FrameKind,
    pub flags: u16,
    pub ext_len: u16,
    pub topic_id: TopicId,
    pub payload_len: u32,
    pub seq: u64,
}

impl FrameHeader {
    pub const fn ctrl(kind: FrameKind, topic_id: TopicId, seq: u64, payload_len: u32) -> Self {
        Self {
            kind,
            flags: 0,
            ext_len: 0,
            topic_id,
            payload_len,
            seq,
        }
    }

    fn validate(&self) -> Result<(), WireError> {
        if self.flags & CRITICAL_FLAGS_MASK != 0 {
            return Err(WireError::UnknownCriticalFlags(self.flags));
        }
        if self.payload_len > MAX_PAYLOAD_LEN {
            return Err(WireError::PayloadTooLarge(self.payload_len));
        }
        if u32::from(self.ext_len) > self.payload_len {
            return Err(WireError::InvalidExtLen);
        }
        Ok(())
    }

    pub fn encode(&self, out: &mut [u8; HEADER_LEN]) -> Result<(), WireError> {
        self.validate()?;
        out[0..2].copy_from_slice(&MAGIC);
        out[2..4].copy_from_slice(&[WIRE_VERSION, self.kind as u8]);
        out[4..6].copy_from_slice(&self.flags.to_le_bytes());
        out[6..8].copy_from_slice(&self.ext_len.to_le_bytes());
        out[8..12].copy_from_slice(&self.topic_id.0.to_le_bytes());
        out[12..16].copy_from_slice(&self.payload_len.to_le_bytes());
        out[16..24].copy_from_slice(&self.seq.to_le_bytes());
        Ok(())
    }

    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        let h: &[u8; HEADER_LEN] = buf
            .get(..HEADER_LEN)
            .and_then(|s| s.try_into().ok())
            .ok_or(WireError::Truncated)?;
        if [h[0], h[1]] != MAGIC {
            return Err(WireError::BadMagic);
        }
        if h[2] != WIRE_VERSION {
            return Err(WireError::UnsupportedVersion(h[2]));
        }
        let hdr = Self {
            kind: FrameKind::from_u8(h[3])?,
            flags: u16::from_le_bytes([h[4], h[5]]),
            ext_len: u16::from_le_bytes([h[6], h[7]]),
            topic_id: TopicId(u32::from_le_bytes([h[8], h[9], h[10], h[11]])),
            payload_len: u32::from_le_bytes([h[12], h[13], h[14], h[15]]),
            seq: u64::from_le_bytes([h[16], h[17], h[18], h[19], h[20], h[21], h[22], h[23]]),
        };
        hdr.validate()?;
        Ok(hdr)
    }
}

fn encode_topic_tail(topic: &str, tail: &[u8], out: &mut [u8]) -> Result<usize, WireError> {
    if !validate_topic_name(topic) {
        return Err(WireError::InvalidTopic);
    }
    let b = topic.as_bytes();
    let total = 1 + b.len() + tail.len();
    let dst = out.get_mut(..total).ok_or(WireError::BufferTooSmall)?;
    if let Some((first, rest)) = dst.split_first_mut() {
        *first = b.len() as u8;
        if let Some((t_dst, tail_dst)) = rest.split_at_mut_checked(b.len()) {
            t_dst.copy_from_slice(b);
            tail_dst.copy_from_slice(tail);
        }
    }
    Ok(total)
}

fn decode_topic_tail(buf: &[u8], tail_len: usize) -> Result<(&str, &[u8]), WireError> {
    let &len = buf.first().ok_or(WireError::InvalidControlPayload)?;
    let t_end = 1usize + usize::from(len);
    if buf.len() != t_end + tail_len {
        return Err(WireError::InvalidControlPayload);
    }
    let raw = buf.get(1..t_end).ok_or(WireError::InvalidControlPayload)?;
    let s = core::str::from_utf8(raw).map_err(|_| WireError::InvalidTopic)?;
    if !validate_topic_name(s) {
        return Err(WireError::InvalidTopic);
    }
    Ok((s, buf.get(t_end..).ok_or(WireError::InvalidControlPayload)?))
}

pub fn encode_bind_pub(topic: &str, out: &mut [u8]) -> Result<usize, WireError> {
    encode_topic_tail(topic, &[], out)
}
pub fn decode_bind_pub(buf: &[u8]) -> Result<&str, WireError> {
    Ok(decode_topic_tail(buf, 0)?.0)
}
pub fn encode_sub_req(topic: &str, since_ms: u64, out: &mut [u8]) -> Result<usize, WireError> {
    encode_topic_tail(topic, &since_ms.to_le_bytes(), out)
}
pub fn decode_sub_req(buf: &[u8]) -> Result<(&str, u64), WireError> {
    let (s, tail) = decode_topic_tail(buf, 8)?;
    let arr: [u8; 8] = tail
        .try_into()
        .map_err(|_| WireError::InvalidControlPayload)?;
    Ok((s, u64::from_le_bytes(arr)))
}
pub const fn encode_lagged(dropped: u64) -> [u8; 8] {
    dropped.to_le_bytes()
}
pub fn decode_lagged(buf: &[u8]) -> Result<u64, WireError> {
    let arr: [u8; 8] = buf
        .try_into()
        .map_err(|_| WireError::InvalidControlPayload)?;
    Ok(u64::from_le_bytes(arr))
}
pub fn encode_err(code: u16, msg: &str, out: &mut [u8]) -> Result<usize, WireError> {
    let b = msg.as_bytes();
    let msg_len = u16::try_from(b.len()).map_err(|_| WireError::BufferTooSmall)?;
    let total = 4 + b.len();
    let dst = out.get_mut(..total).ok_or(WireError::BufferTooSmall)?;
    if let Some((hdr, msg_dst)) = dst.split_at_mut_checked(4) {
        if let Some((c, l)) = hdr.split_at_mut_checked(2) {
            c.copy_from_slice(&code.to_le_bytes());
            l.copy_from_slice(&msg_len.to_le_bytes());
        }
        msg_dst.copy_from_slice(b);
    }
    Ok(total)
}
pub fn decode_err(buf: &[u8]) -> Result<(u16, &str), WireError> {
    let h: [u8; 4] = buf
        .get(..4)
        .and_then(|s| s.try_into().ok())
        .ok_or(WireError::InvalidControlPayload)?;
    let msg_len = usize::from(u16::from_le_bytes([h[2], h[3]]));
    if buf.len() != 4 + msg_len {
        return Err(WireError::InvalidControlPayload);
    }
    let msg = core::str::from_utf8(buf.get(4..).ok_or(WireError::InvalidControlPayload)?)
        .map_err(|_| WireError::InvalidControlPayload)?;
    Ok((u16::from_le_bytes([h[0], h[1]]), msg))
}

/// Encodes `[type=0x01, len=32, node_id[32]]` into `out`.
pub fn encode_origin_tlv(node_id: &[u8; 32], out: &mut [u8; 34]) {
    if let Some((hdr, body)) = out.split_at_mut_checked(2) {
        if let Some((ty, len)) = hdr.split_at_mut_checked(1) {
            ty.copy_from_slice(&[TLV_ORIGIN_NODE_ID]);
            len.copy_from_slice(&[32]);
        }
        body.copy_from_slice(node_id);
    }
}

/// Validates leading `ext_len` TLV slice, rejecting truncated or duplicate `TLV_ORIGIN_NODE_ID`.
pub fn parse_origin_tlv(
    ext_len: u16,
    payload: &[u8],
) -> Result<(Option<[u8; 32]>, &[u8]), WireError> {
    let ext = usize::from(ext_len);
    let mut cur = payload.get(..ext).ok_or(WireError::InvalidExtLen)?;
    let user_payload = payload.get(ext..).ok_or(WireError::InvalidExtLen)?;
    let mut origin: Option<[u8; 32]> = None;
    while !cur.is_empty() {
        let ty = *cur.first().ok_or(WireError::InvalidExtLen)?;
        let len = usize::from(*cur.get(1).ok_or(WireError::InvalidExtLen)?);
        let val = cur.get(2..2 + len).ok_or(WireError::InvalidExtLen)?;
        cur = cur.get(2 + len..).ok_or(WireError::InvalidExtLen)?;
        if ty == TLV_ORIGIN_NODE_ID {
            if origin.is_some() {
                return Err(WireError::InvalidExtLen);
            }
            let arr: [u8; 32] = val.try_into().map_err(|_| WireError::InvalidExtLen)?;
            origin = Some(arr);
        }
    }
    Ok((origin, user_payload))
}
