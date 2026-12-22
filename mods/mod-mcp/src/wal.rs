use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;

const MAX_WAL_LINE_BYTES: usize = 256 * 1024;

pub(crate) fn open_wal_append(path: &Path) -> Result<File, String> {
    #[cfg(unix)]
    {
        skidact_auth::open_wal_file(path).map_err(|e| format!("open wal: {e}"))
    }
    #[cfg(not(unix))]
    {
        std::fs::OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .open(path)
            .map_err(|e| format!("open wal: {e}"))
    }
}

pub(crate) fn read_wal_lines<F>(f: &mut File, mut on_line: F) -> Result<(), String>
where
    F: FnMut(&str) -> Result<(), String>,
{
    let mut reader = BufReader::new(f);
    let mut buf = Vec::with_capacity(4096);
    loop {
        buf.clear();
        loop {
            let slice = reader.fill_buf().map_err(|e| format!("read wal: {e}"))?;
            if slice.is_empty() {
                break;
            }
            if let Some(pos) = slice.iter().position(|b| *b == b'\n') {
                if buf.len().saturating_add(pos + 1) > MAX_WAL_LINE_BYTES {
                    return Err("wal line exceeds 256 KiB limit".into());
                }
                if let Some(head) = slice.get(..=pos) {
                    buf.extend_from_slice(head);
                }
                reader.consume(pos + 1);
                break;
            }
            let adv = slice.len();
            if buf.len().saturating_add(adv) > MAX_WAL_LINE_BYTES {
                return Err("wal line exceeds 256 KiB limit".into());
            }
            buf.extend_from_slice(slice);
            reader.consume(adv);
        }
        if buf.is_empty() {
            break;
        }
        let line = core::str::from_utf8(&buf).map_err(|_| "non-utf8 wal line".to_string())?;
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            on_line(trimmed)?;
        }
    }
    Ok(())
}

pub(crate) fn append_wal_line(file: &mut File, path: &Path, line: &[u8]) -> Result<(), String> {
    file.write_all(line)
        .map_err(|e| format!("write wal: {e}"))?;
    file.write_all(b"\n")
        .map_err(|e| format!("write wal nl: {e}"))?;
    file.sync_all().map_err(|e| format!("sync wal: {e}"))?;
    #[cfg(unix)]
    skidact_auth::sync_parent_dir(path).map_err(|e| format!("sync parent: {e}"))?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}
