use tokio::io::{AsyncBufRead, AsyncBufReadExt};

pub const MAX_JSONRPC_LINE_BYTES: usize = 256 * 1024;
const MAX_DRAIN_BYTES: usize = 4 * 1024 * 1024;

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
    let mut oversized = false;
    let mut drained = 0usize;
    loop {
        let slice = reader.fill_buf().await.map_err(|e| e.to_string())?;
        if slice.is_empty() {
            return if oversized {
                Ok(LineRead::TooLong)
            } else if buf.is_empty() {
                Ok(LineRead::Eof)
            } else {
                Ok(LineRead::Line(std::mem::take(buf)))
            };
        }
        if let Some(pos) = slice.iter().position(|b| *b == b'\n') {
            if oversized || buf.len().saturating_add(pos + 1) > MAX_JSONRPC_LINE_BYTES {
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
        if !oversized && buf.len().saturating_add(adv) <= MAX_JSONRPC_LINE_BYTES {
            buf.extend_from_slice(slice);
        } else {
            if !oversized {
                oversized = true;
                drained = buf.len();
                buf.clear();
            }
            drained = drained.saturating_add(adv);
            if drained > MAX_DRAIN_BYTES {
                reader.consume(adv);
                return Err("oversized line drain limit exceeded".into());
            }
        }
        reader.consume(adv);
    }
}
