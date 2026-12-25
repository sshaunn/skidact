use std::collections::HashMap;
use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};

use crate::auth::crc32c::crc32c;
use crate::auth::{AuthError, AuthErrorKind, TicketId, MAX_CLOCK_SKEW_S};

const MAX_WAL_FILE_BYTES: u64 = 16 * 1024 * 1024;
pub(crate) const WAL_MAGIC: &[u8; 4] = b"SKWL";
pub(crate) const WAL_VERSION: u8 = 1;
pub(crate) const WAL_HEADER_LEN: usize = 20;
pub(crate) const WAL_RECORD_LEN: usize = 36;

#[derive(Debug)]
pub(crate) struct WalFile {
    pub(crate) path: PathBuf,
    pub(crate) file: File,
    pub(crate) wal_records: usize,
}

pub(crate) type WalEntries = HashMap<TicketId, u64>;

pub(crate) struct WalLoadResult {
    pub(crate) entries: WalEntries,
    pub(crate) persisted_high_water: u64,
    pub(crate) needs_rewrite: bool,
    pub(crate) records_read: usize,
}

pub(crate) fn encode_wal_header(high_water_unix_s: u64) -> [u8; WAL_HEADER_LEN] {
    let mut hdr = [0u8; WAL_HEADER_LEN];
    if let Some(s) = hdr.get_mut(0..4) {
        s.copy_from_slice(WAL_MAGIC);
    }
    if let Some(v) = hdr.get_mut(4) {
        *v = WAL_VERSION;
    }
    if let Some(s) = hdr.get_mut(8..16) {
        s.copy_from_slice(&high_water_unix_s.to_le_bytes());
    }
    let csum = crc32c(hdr.get(0..16).unwrap_or(&[]));
    if let Some(s) = hdr.get_mut(16..20) {
        s.copy_from_slice(&csum.to_le_bytes());
    }
    hdr
}

pub(crate) fn encode_wal_record(
    id: &[u8; 16],
    exp_unix_s: u64,
    observed_now_unix_s: u64,
) -> [u8; WAL_RECORD_LEN] {
    let mut rec = [0u8; WAL_RECORD_LEN];
    if let Some(s) = rec.get_mut(0..16) {
        s.copy_from_slice(id);
    }
    if let Some(s) = rec.get_mut(16..24) {
        s.copy_from_slice(&exp_unix_s.to_le_bytes());
    }
    if let Some(s) = rec.get_mut(24..32) {
        s.copy_from_slice(&observed_now_unix_s.to_le_bytes());
    }
    let csum = crc32c(rec.get(0..32).unwrap_or(&[]));
    if let Some(s) = rec.get_mut(32..36) {
        s.copy_from_slice(&csum.to_le_bytes());
    }
    rec
}

pub(crate) fn encode_wal_snapshot(high_water_unix_s: u64, entries: &WalEntries) -> Vec<u8> {
    let mut out = Vec::with_capacity(WAL_HEADER_LEN + entries.len() * WAL_RECORD_LEN);
    out.extend_from_slice(&encode_wal_header(high_water_unix_s));
    for (id, &exp) in entries {
        out.extend_from_slice(&encode_wal_record(id.as_bytes(), exp, high_water_unix_s));
    }
    out
}

pub(crate) fn write_wal_rec(
    wal: &mut WalFile,
    id: &TicketId,
    exp_unix_s: u64,
    observed_now_unix_s: u64,
) -> Result<(), AuthError> {
    let rec = encode_wal_record(id.as_bytes(), exp_unix_s, observed_now_unix_s);
    wal.file.write_all(&rec)?;
    wal.file.sync_all()?;
    crate::auth::sync_parent_dir(&wal.path)?;
    Ok(())
}

pub(crate) fn open_wal_rw(path: &Path) -> Result<File, AuthError> {
    crate::auth::open_wal_file(path)
}

fn bad_fmt() -> AuthError {
    AuthError::new(AuthErrorKind::BadFormat)
}

fn parse_header(hdr: &[u8; WAL_HEADER_LEN]) -> Result<u64, AuthError> {
    if hdr.get(0..4) != Some(WAL_MAGIC.as_slice()) {
        return Err(bad_fmt());
    }
    let ver = hdr.get(4).copied().ok_or_else(bad_fmt)?;
    if ver != WAL_VERSION {
        return Err(AuthError::unsupported_version_err(ver));
    }
    if hdr.get(5..8) != Some([0u8; 3].as_slice()) {
        return Err(bad_fmt());
    }
    let expected_crc = u32::from_le_bytes(
        hdr.get(16..20)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(bad_fmt)?,
    );
    let actual_crc = crc32c(hdr.get(0..16).ok_or_else(bad_fmt)?);
    if actual_crc != expected_crc {
        return Err(bad_fmt());
    }
    Ok(u64::from_le_bytes(
        hdr.get(8..16)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(bad_fmt)?,
    ))
}

fn parse_record(rec: &[u8; WAL_RECORD_LEN]) -> Result<(TicketId, u64, u64), AuthError> {
    let expected_crc = u32::from_le_bytes(
        rec.get(32..36)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(bad_fmt)?,
    );
    let actual_crc = crc32c(rec.get(0..32).ok_or_else(bad_fmt)?);
    if actual_crc != expected_crc {
        return Err(bad_fmt());
    }
    let id: [u8; 16] = rec
        .get(0..16)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(bad_fmt)?;
    let exp = u64::from_le_bytes(
        rec.get(16..24)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(bad_fmt)?,
    );
    let observed_now = u64::from_le_bytes(
        rec.get(24..32)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(bad_fmt)?,
    );
    Ok((TicketId::from_bytes(id), exp, observed_now))
}

pub(crate) fn stream_wal_records(
    file: &File,
    now_s: u64,
    capacity: usize,
) -> Result<WalLoadResult, AuthError> {
    let file_len = file.metadata()?.len();
    if file_len > MAX_WAL_FILE_BYTES {
        return Err(AuthError::new(AuthErrorKind::RevocationFull));
    }
    if file_len == 0 {
        return Ok(WalLoadResult {
            entries: HashMap::new(),
            persisted_high_water: now_s,
            needs_rewrite: true,
            records_read: 0,
        });
    }
    if file_len < WAL_HEADER_LEN as u64 {
        return Err(bad_fmt());
    }

    let mut reader = BufReader::new(file);
    let mut hdr = [0u8; WAL_HEADER_LEN];
    reader.read_exact(&mut hdr)?;
    let mut persisted_hw = parse_header(&hdr)?;

    let mut needs_rewrite = false;
    let mut raw_entries = Vec::new();
    let mut rec = [0u8; WAL_RECORD_LEN];
    let max_records = (MAX_WAL_FILE_BYTES as usize - WAL_HEADER_LEN) / WAL_RECORD_LEN;
    let mut records_read = 0usize;

    for idx in 0..=max_records {
        let mut read = 0usize;
        while read < WAL_RECORD_LEN {
            let buf = rec.get_mut(read..WAL_RECORD_LEN).ok_or_else(bad_fmt)?;
            let n = reader.read(buf)?;
            if n == 0 {
                if read == 0 {
                    records_read = idx;
                    break;
                }
                // Crash-truncated trailing partial record: compact clean WAL instead of bricking startup.
                needs_rewrite = true;
                records_read = idx;
                break;
            }
            read += n;
        }
        if read < WAL_RECORD_LEN {
            break;
        }
        if idx == max_records {
            return Err(AuthError::new(AuthErrorKind::RevocationFull));
        }
        let (id, exp, observed_now) = parse_record(&rec)?;
        persisted_hw = persisted_hw.max(observed_now);
        raw_entries.push((id, exp));
    }

    let eff_now = now_s.max(persisted_hw);
    let mut entries = HashMap::new();
    for (id, exp) in raw_entries {
        if exp.saturating_add(MAX_CLOCK_SKEW_S) <= eff_now {
            needs_rewrite = true;
            continue;
        }
        if !entries.contains_key(&id) && entries.len() >= capacity {
            return Err(AuthError::new(AuthErrorKind::RevocationFull));
        }
        entries.insert(id, exp);
    }

    Ok(WalLoadResult {
        entries,
        persisted_high_water: eff_now,
        needs_rewrite,
        records_read,
    })
}
