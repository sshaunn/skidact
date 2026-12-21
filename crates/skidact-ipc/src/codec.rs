use std::io::IoSlice;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use skidact_wire::{FrameHeader, HEADER_LEN};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

use crate::IpcError;

const INITIAL_BUF_CAP: usize = 64 * 1024;

/// Reusable zero-copy frame reader with jumbo-slab shrink-back.
pub struct FrameReader {
    buf: BytesMut,
}

impl Default for FrameReader {
    fn default() -> Self {
        Self::new()
    }
}

impl FrameReader {
    pub fn new() -> Self {
        Self {
            buf: BytesMut::with_capacity(INITIAL_BUF_CAP),
        }
    }

    fn try_take_frame(&mut self) -> Result<Option<(FrameHeader, Bytes)>, IpcError> {
        if self.buf.len() < HEADER_LEN {
            return Ok(None);
        }
        let hdr = FrameHeader::decode(&self.buf)?;
        let plen = hdr.payload_len as usize;
        if self.buf.len() < HEADER_LEN + plen {
            if self.buf.capacity() < HEADER_LEN + plen {
                self.buf.reserve(HEADER_LEN + plen - self.buf.len());
            }
            return Ok(None);
        }
        let _ = self.buf.split_to(HEADER_LEN);
        let payload = self.buf.split_to(plen).freeze();
        if self.buf.is_empty() && self.buf.capacity() > INITIAL_BUF_CAP {
            self.buf = BytesMut::with_capacity(INITIAL_BUF_CAP);
        }
        Ok(Some((hdr, payload)))
    }

    pub async fn read_frame<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
        partial_timeout: Duration,
    ) -> Result<Option<(FrameHeader, Bytes)>, IpcError> {
        if let Some(frame) = self.try_take_frame()? {
            return Ok(Some(frame));
        }
        if self.buf.is_empty() && reader.read_buf(&mut self.buf).await? == 0 {
            return Ok(None);
        }
        if let Some(frame) = self.try_take_frame()? {
            return Ok(Some(frame));
        }
        timeout(partial_timeout, async {
            loop {
                if reader.read_buf(&mut self.buf).await? == 0 {
                    return Err(IpcError::Protocol("eof in frame".into()));
                }
                if let Some(frame) = self.try_take_frame()? {
                    return Ok(Some(frame));
                }
            }
        })
        .await
        .map_err(|_| IpcError::Timeout)?
    }
}

/// Writes `[hdr; 24]` + `payload` via `write_vectored` with zero payload copy.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    hdr: &FrameHeader,
    payload: &[u8],
) -> Result<(), IpcError> {
    let mut raw = [0u8; HEADER_LEN];
    hdr.encode(&mut raw)?;
    let (mut h_off, mut p_off) = (0usize, 0usize);
    while h_off < HEADER_LEN {
        let s1 = raw.get(h_off..).unwrap_or(&[]);
        let s2 = payload.get(p_off..).unwrap_or(&[]);
        let n = if s2.is_empty() {
            writer.write(s1).await?
        } else {
            writer
                .write_vectored(&[IoSlice::new(s1), IoSlice::new(s2)])
                .await?
        };
        if n == 0 {
            return Err(IpcError::Protocol("eof on write".into()));
        }
        let adv_h = n.min(HEADER_LEN - h_off);
        h_off += adv_h;
        p_off += n - adv_h;
    }
    while p_off < payload.len() {
        let n = writer.write(payload.get(p_off..).unwrap_or(&[])).await?;
        if n == 0 {
            return Err(IpcError::Protocol("eof on write".into()));
        }
        p_off += n;
    }
    Ok(())
}
