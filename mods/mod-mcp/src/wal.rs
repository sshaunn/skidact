use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;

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

pub(crate) fn read_wal_string(f: &mut File) -> Result<String, String> {
    let mut raw = String::new();
    f.read_to_string(&mut raw)
        .map_err(|e| format!("read wal: {e}"))?;
    Ok(raw)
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
