use core::fmt;

use crate::topic::validate_topic_name;

/// Protocol magic bytes (`"SK"`).
pub const MAGIC: [u8; 2] = *b"SK";
/// Frozen v1 wire protocol version.
pub const WIRE_VERSION: u8 = 1;
/// Fixed 24-byte header size.
pub const HEADER_LEN: usize = 24;
/// Hard per-frame payload limit (1 MiB) enforced before allocation.
pub const MAX_PAYLOAD_LEN: u32 = 1_048_576;
/// Advisory flag: frame may be sent over unreliable datagrams in v0.2+.
pub const FLAG_UNRELIABLE_OK: u16 = 0x0001;
/// High-byte critical flags must be 0 in v1 (fail-closed).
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
    /// Parses a raw wire byte into a `FrameKind`.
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
    /// Reserved topic ID for non-topic control frames.
    pub const CONTROL: Self = Self(0);
}

/// Wire framing & control payload errors.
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
    /// Encodes the header into a 24-byte Little-Endian array after validating invariants.
    pub fn encode(&self, out: &mut [u8; HEADER_LEN]) -> Result<(), WireError> {
        if self.flags & CRITICAL_FLAGS_MASK != 0 {
            return Err(WireError::UnknownCriticalFlags(self.flags));
        }
        if self.payload_len > MAX_PAYLOAD_LEN {
            return Err(WireError::PayloadTooLarge(self.payload_len));
        }
        if u32::from(self.ext_len) > self.payload_len {
            return Err(WireError::InvalidExtLen);
        }
        out[0] = MAGIC[0];
        out[1] = MAGIC[1];
        out[2] = WIRE_VERSION;
        out[3] = self.kind as u8;
        out[4..6].copy_from_slice(&self.flags.to_le_bytes());
        out[6..8].copy_from_slice(&self.ext_len.to_le_bytes());
        out[8..12].copy_from_slice(&self.topic_id.0.to_le_bytes());
        out[12..16].copy_from_slice(&self.payload_len.to_le_bytes());
        out[16..24].copy_from_slice(&self.seq.to_le_bytes());
        Ok(())
    }

    /// Decodes a 24-byte Little-Endian header without panicking or allocating.
    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        let h: &[u8; HEADER_LEN] = buf
            .get(..HEADER_LEN)
            .and_then(|s| s.try_into().ok())
            .ok_or(WireError::Truncated)?;
        if h[0] != MAGIC[0] || h[1] != MAGIC[1] {
            return Err(WireError::BadMagic);
        }
        if h[2] != WIRE_VERSION {
            return Err(WireError::UnsupportedVersion(h[2]));
        }
        let kind = FrameKind::from_u8(h[3])?;
        let flags = u16::from_le_bytes([h[4], h[5]]);
        if flags & CRITICAL_FLAGS_MASK != 0 {
            return Err(WireError::UnknownCriticalFlags(flags));
        }
        let ext_len = u16::from_le_bytes([h[6], h[7]]);
        let topic_id = TopicId(u32::from_le_bytes([h[8], h[9], h[10], h[11]]));
        let payload_len = u32::from_le_bytes([h[12], h[13], h[14], h[15]]);
        if payload_len > MAX_PAYLOAD_LEN {
            return Err(WireError::PayloadTooLarge(payload_len));
        }
        if u32::from(ext_len) > payload_len {
            return Err(WireError::InvalidExtLen);
        }
        let seq = u64::from_le_bytes([h[16], h[17], h[18], h[19], h[20], h[21], h[22], h[23]]);
        Ok(Self {
            kind,
            flags,
            ext_len,
            topic_id,
            payload_len,
            seq,
        })
    }
}

/// Encodes a `BindPub` payload: `topic_len: u8 || topic_bytes`.
pub fn encode_bind_pub(topic: &str, out: &mut [u8]) -> Result<usize, WireError> {
    if !validate_topic_name(topic) {
        return Err(WireError::InvalidTopic);
    }
    let b = topic.as_bytes();
    let total = 1 + b.len();
    let dst = out.get_mut(..total).ok_or(WireError::BufferTooSmall)?;
    if let Some((first, rest)) = dst.split_first_mut() {
        *first = b.len() as u8;
        rest.copy_from_slice(b);
    }
    Ok(total)
}

/// Decodes a `BindPub` payload into a validated topic name.
pub fn decode_bind_pub(buf: &[u8]) -> Result<&str, WireError> {
    let &len = buf.first().ok_or(WireError::InvalidControlPayload)?;
    let total = 1usize + usize::from(len);
    if buf.len() != total {
        return Err(WireError::InvalidControlPayload);
    }
    let raw = buf.get(1..total).ok_or(WireError::InvalidControlPayload)?;
    let s = core::str::from_utf8(raw).map_err(|_| WireError::InvalidTopic)?;
    if !validate_topic_name(s) {
        return Err(WireError::InvalidTopic);
    }
    Ok(s)
}

/// Encodes a `Sub` payload: `topic_len: u8 || topic_bytes || since_ms: u64`.
pub fn encode_sub_req(topic: &str, since_ms: u64, out: &mut [u8]) -> Result<usize, WireError> {
    if !validate_topic_name(topic) {
        return Err(WireError::InvalidTopic);
    }
    let b = topic.as_bytes();
    let total = 1 + b.len() + 8;
    let dst = out.get_mut(..total).ok_or(WireError::BufferTooSmall)?;
    if let Some((first, rest)) = dst.split_first_mut() {
        *first = b.len() as u8;
        if let Some((topic_dst, ts_dst)) = rest.split_at_mut_checked(b.len()) {
            topic_dst.copy_from_slice(b);
            ts_dst.copy_from_slice(&since_ms.to_le_bytes());
        }
    }
    Ok(total)
}

/// Decodes a `Sub` payload into `(topic, since_ms)`.
pub fn decode_sub_req(buf: &[u8]) -> Result<(&str, u64), WireError> {
    let &len = buf.first().ok_or(WireError::InvalidControlPayload)?;
    let t_end = 1usize + usize::from(len);
    if buf.len() != t_end + 8 {
        return Err(WireError::InvalidControlPayload);
    }
    let raw = buf.get(1..t_end).ok_or(WireError::InvalidControlPayload)?;
    let s = core::str::from_utf8(raw).map_err(|_| WireError::InvalidTopic)?;
    if !validate_topic_name(s) {
        return Err(WireError::InvalidTopic);
    }
    let ts: [u8; 8] = buf
        .get(t_end..t_end + 8)
        .and_then(|x| x.try_into().ok())
        .ok_or(WireError::InvalidControlPayload)?;
    Ok((s, u64::from_le_bytes(ts)))
}

/// Encodes a `Lagged` payload (`dropped_count: u64`).
pub const fn encode_lagged(dropped: u64) -> [u8; 8] {
    dropped.to_le_bytes()
}

/// Decodes a `Lagged` payload (`dropped_count: u64`).
pub fn decode_lagged(buf: &[u8]) -> Result<u64, WireError> {
    let arr: [u8; 8] = buf
        .try_into()
        .map_err(|_| WireError::InvalidControlPayload)?;
    Ok(u64::from_le_bytes(arr))
}

/// Encodes an `Err` payload: `code: u16 || msg_len: u16 || msg_utf8`.
pub fn encode_err(code: u16, msg: &str, out: &mut [u8]) -> Result<usize, WireError> {
    let b = msg.as_bytes();
    let msg_len = u16::try_from(b.len()).map_err(|_| WireError::BufferTooSmall)?;
    let total = 4 + b.len();
    let dst = out.get_mut(..total).ok_or(WireError::BufferTooSmall)?;
    if let Some((hdr_dst, msg_dst)) = dst.split_at_mut_checked(4) {
        if let Some((code_dst, len_dst)) = hdr_dst.split_at_mut_checked(2) {
            code_dst.copy_from_slice(&code.to_le_bytes());
            len_dst.copy_from_slice(&msg_len.to_le_bytes());
        }
        msg_dst.copy_from_slice(b);
    }
    Ok(total)
}

/// Decodes an `Err` payload into `(code, msg)`.
pub fn decode_err(buf: &[u8]) -> Result<(u16, &str), WireError> {
    let head: [u8; 4] = buf
        .get(..4)
        .and_then(|s| s.try_into().ok())
        .ok_or(WireError::InvalidControlPayload)?;
    let code = u16::from_le_bytes([head[0], head[1]]);
    let msg_len = usize::from(u16::from_le_bytes([head[2], head[3]]));
    if buf.len() != 4 + msg_len {
        return Err(WireError::InvalidControlPayload);
    }
    let raw = buf.get(4..).ok_or(WireError::InvalidControlPayload)?;
    let msg = core::str::from_utf8(raw).map_err(|_| WireError::InvalidControlPayload)?;
    Ok((code, msg))
}
