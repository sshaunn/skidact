use core::fmt;

pub const MAGIC: [u8; 2] = *b"SK";
pub const WIRE_VERSION: u8 = 1;
pub const HEADER_LEN: usize = 24;
pub const MAX_PAYLOAD_LEN: u32 = 1_048_576;
pub const TLV_ORIGIN_NODE_ID: u8 = 0x01;
pub const ORIGIN_TLV_LEN: u16 = 34;
pub const CRITICAL_FLAGS_MASK: u16 = 0xFF00;

/// Wire frame kinds. Numeric IDs are frozen in `docs/WIRE_SPEC.md`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameKind {
    Data = 1,
}

impl FrameKind {
    pub const fn from_u8(v: u8) -> Result<Self, WireError> {
        match v {
            1 => Ok(Self::Data),
            _ => Err(WireError::InvalidKind(v)),
        }
    }
}

/// Topic identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TopicId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    Truncated,
    BadMagic,
    UnsupportedVersion(u8),
    InvalidKind(u8),
    UnknownCriticalFlags(u16),
    PayloadTooLarge(u32),
    InvalidExtLen,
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
