use iroh::endpoint::{RecvStream, SendStream, WriteError};
use skidact_core::SharedBytes;
use skidact_core::auth::{MAX_TOPIC_LEN, validate_topic_name};

use crate::bytes_bridge::to_bytes;

pub(crate) const UNI_WIRE_VERSION: u8 = 1;
const READ_CHUNK_BYTES: usize = 32 * 1024;
const INITIAL_PAYLOAD_CAP: usize = 8192;

pub(crate) struct UniHeader {
    pub(crate) topic: String,
    pub(crate) seq: u64,
    pub(crate) payload_len: usize,
}

pub(crate) enum UniHeaderError {
    TooLarge,
    Invalid,
    Io,
}

pub(crate) enum UniWriteError {
    Stopped(u32),
    Closed,
    Other(String),
}

fn map_write_err(err: WriteError) -> UniWriteError {
    match err {
        WriteError::Stopped(code) => {
            UniWriteError::Stopped(u32::try_from(code.into_inner()).unwrap_or(u32::MAX))
        }
        WriteError::ClosedStream | WriteError::ConnectionLost(_) => UniWriteError::Closed,
        other => UniWriteError::Other(other.to_string()),
    }
}

/// Writes one v1 LE uni-stream frame:
/// `[ver: u8 = 1][topic_len: u16][topic][seq: u64][payload_len: u32][payload]<FIN>`.
pub(crate) async fn write_uni_frame(
    send: &mut SendStream,
    topic: &str,
    seq: u64,
    payload: SharedBytes,
) -> Result<(), UniWriteError> {
    let topic_b = topic.as_bytes();
    let topic_len =
        u16::try_from(topic_b.len()).map_err(|_| UniWriteError::Other("topic too long".into()))?;
    let payload_len = u32::try_from(payload.len())
        .map_err(|_| UniWriteError::Other("payload too large".into()))?;

    let mut hdr = Vec::with_capacity(1 + 2 + topic_b.len() + 8 + 4);
    hdr.push(UNI_WIRE_VERSION);
    hdr.extend_from_slice(&topic_len.to_le_bytes());
    hdr.extend_from_slice(topic_b);
    hdr.extend_from_slice(&seq.to_le_bytes());
    hdr.extend_from_slice(&payload_len.to_le_bytes());

    send.write_all(&hdr).await.map_err(map_write_err)?;
    if !payload.is_empty() {
        send.write_chunk(to_bytes(payload))
            .await
            .map_err(map_write_err)?;
    }
    send.finish().map_err(|_| UniWriteError::Closed)?;
    Ok(())
}

/// Reads and validates the v1 LE uni-stream header before any payload allocation.
pub(crate) async fn read_uni_header(
    recv: &mut RecvStream,
    max_uni_bytes: usize,
) -> Result<UniHeader, UniHeaderError> {
    let mut prefix = [0u8; 3];
    recv.read_exact(&mut prefix)
        .await
        .map_err(|_| UniHeaderError::Io)?;
    if prefix[0] != UNI_WIRE_VERSION {
        return Err(UniHeaderError::Invalid);
    }
    let topic_len = u16::from_le_bytes([prefix[1], prefix[2]]) as usize;
    if topic_len == 0 || topic_len > MAX_TOPIC_LEN {
        return Err(UniHeaderError::Invalid);
    }

    let mut topic_buf = vec![0u8; topic_len];
    recv.read_exact(&mut topic_buf)
        .await
        .map_err(|_| UniHeaderError::Io)?;
    let topic = String::from_utf8(topic_buf).map_err(|_| UniHeaderError::Invalid)?;
    if !validate_topic_name(&topic) {
        return Err(UniHeaderError::Invalid);
    }

    let mut tail = [0u8; 12];
    recv.read_exact(&mut tail)
        .await
        .map_err(|_| UniHeaderError::Io)?;
    let seq = u64::from_le_bytes([
        tail[0], tail[1], tail[2], tail[3], tail[4], tail[5], tail[6], tail[7],
    ]);
    let payload_len = u32::from_le_bytes([tail[8], tail[9], tail[10], tail[11]]) as usize;
    if payload_len > max_uni_bytes {
        return Err(UniHeaderError::TooLarge);
    }

    Ok(UniHeader {
        topic,
        seq,
        payload_len,
    })
}

/// Reads a bounded uni-stream payload in chunks of at most 32 KiB.
pub(crate) async fn read_uni_payload(
    recv: &mut RecvStream,
    payload_len: usize,
) -> Result<SharedBytes, String> {
    if payload_len == 0 {
        return Ok(SharedBytes::from_static(b""));
    }
    let mut out = Vec::with_capacity(payload_len.min(INITIAL_PAYLOAD_CAP));
    let mut chunk = vec![0u8; payload_len.min(READ_CHUNK_BYTES)];
    let mut remaining = payload_len;
    while remaining > 0 {
        let want = remaining.min(READ_CHUNK_BYTES);
        let slice = chunk
            .get_mut(..want)
            .ok_or_else(|| "chunk bounds".to_string())?;
        recv.read_exact(slice).await.map_err(|e| e.to_string())?;
        out.extend_from_slice(slice);
        remaining -= want;
    }
    Ok(SharedBytes::from(out))
}
