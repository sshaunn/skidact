use tokio::io::{AsyncBufRead, AsyncBufReadExt};

pub const MAX_JSONRPC_LINE_BYTES: usize = 256 * 1024;
pub const MAX_DRAIN_BYTES: usize = 4 * 1024 * 1024;

pub enum LineRead {
    Eof,
    Line(Vec<u8>),
    TooLong,
}

/// Bounded NDJSON line reader with oversized-line drain-to-`\n` framing resynchronization.
pub async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
) -> Result<LineRead, String> {
    buf.clear();
    loop {
        let slice = reader.fill_buf().await.map_err(|e| e.to_string())?;
        if slice.is_empty() {
            return if buf.is_empty() {
                Ok(LineRead::Eof)
            } else {
                Ok(LineRead::Line(std::mem::take(buf)))
            };
        }
        if let Some(pos) = slice.iter().position(|b| *b == b'\n') {
            let need = buf.len().saturating_add(pos + 1);
            if need > MAX_JSONRPC_LINE_BYTES {
                reader.consume(pos + 1);
                buf.clear();
                return Ok(LineRead::TooLong);
            }
            if let Some(head) = slice.get(..=pos) {
                buf.extend_from_slice(head);
            }
            reader.consume(pos + 1);
            return Ok(LineRead::Line(std::mem::take(buf)));
        }
        let adv = slice.len();
        if buf.len().saturating_add(adv) > MAX_JSONRPC_LINE_BYTES {
            let mut drained = buf.len().saturating_add(adv);
            buf.clear();
            reader.consume(adv);
            loop {
                let s = reader.fill_buf().await.map_err(|e| e.to_string())?;
                if s.is_empty() {
                    return Ok(LineRead::TooLong);
                }
                if let Some(p) = s.iter().position(|b| *b == b'\n') {
                    reader.consume(p + 1);
                    return Ok(LineRead::TooLong);
                }
                let a = s.len();
                drained = drained.saturating_add(a);
                reader.consume(a);
                if drained > MAX_DRAIN_BYTES {
                    return Err("oversized line drain limit exceeded".into());
                }
            }
        }
        buf.extend_from_slice(slice);
        reader.consume(adv);
    }
}
