use std::collections::HashMap;
use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::path::PathBuf;

use crate::auth::crc32c::crc32c;
use crate::auth::revocation::is_live;
use crate::auth::{
    AuthError, AuthErrorKind, MAX_CLOCK_SKEW_S, TicketId, put_slice, take_arr, take_u8,
};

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
    put_slice(&mut hdr, 0, WAL_MAGIC);
    put_slice(&mut hdr, 4, &[WAL_VERSION]);
    put_slice(&mut hdr, 8, &high_water_unix_s.to_le_bytes());
    let csum = crc32c(hdr.get(0..16).unwrap_or(&[]));
    put_slice(&mut hdr, 16, &csum.to_le_bytes());
    hdr
}

pub(crate) fn encode_wal_record(
    id: &[u8; 16],
    exp_unix_s: u64,
    observed_now_unix_s: u64,
) -> [u8; WAL_RECORD_LEN] {
    let mut rec = [0u8; WAL_RECORD_LEN];
    put_slice(&mut rec, 0, id);
    put_slice(&mut rec, 16, &exp_unix_s.to_le_bytes());
    put_slice(&mut rec, 24, &observed_now_unix_s.to_le_bytes());
    let csum = crc32c(rec.get(0..32).unwrap_or(&[]));
    put_slice(&mut rec, 32, &csum.to_le_bytes());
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

fn bad_fmt() -> AuthError {
    AuthError::new(AuthErrorKind::BadFormat)
}

fn parse_header(hdr: &[u8; WAL_HEADER_LEN]) -> Result<u64, AuthError> {
    if take_arr::<4>(hdr, 0)? != *WAL_MAGIC {
        return Err(bad_fmt());
    }
    let ver = take_u8(hdr, 4)?;
    if ver != WAL_VERSION {
        return Err(AuthError::unsupported_version_err(ver));
    }
    if take_arr::<3>(hdr, 5)? != [0u8; 3] {
        return Err(bad_fmt());
    }
    let expected_crc = u32::from_le_bytes(take_arr(hdr, 16)?);
    let actual_crc = crc32c(hdr.get(0..16).ok_or_else(bad_fmt)?);
    if actual_crc != expected_crc {
        return Err(bad_fmt());
    }
    Ok(u64::from_le_bytes(take_arr(hdr, 8)?))
}

fn parse_record(rec: &[u8; WAL_RECORD_LEN]) -> Result<(TicketId, u64, u64), AuthError> {
    let expected_crc = u32::from_le_bytes(take_arr(rec, 32)?);
    let actual_crc = crc32c(rec.get(0..32).ok_or_else(bad_fmt)?);
    if actual_crc != expected_crc {
        return Err(bad_fmt());
    }
    Ok((
        TicketId::from_bytes(take_arr(rec, 0)?),
        u64::from_le_bytes(take_arr(rec, 16)?),
        u64::from_le_bytes(take_arr(rec, 24)?),
    ))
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
        if rec == [0u8; WAL_RECORD_LEN] {
            let mut tail = [0u8; 256];
            loop {
                let n = reader.read(&mut tail)?;
                if n == 0 {
                    break;
                }
                if tail.get(..n).is_some_and(|s| s.iter().any(|&b| b != 0)) {
                    return Err(bad_fmt());
                }
            }
            needs_rewrite = true;
            records_read = idx;
            break;
        }
        let (id, exp, observed_now) = parse_record(&rec)?;
        persisted_hw = persisted_hw.max(observed_now);
        raw_entries.push((id, exp));
    }

    let eff_now = now_s.max(persisted_hw);
    let mut entries = HashMap::new();
    for (id, exp) in raw_entries {
        if !is_live(exp, eff_now, MAX_CLOCK_SKEW_S) {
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
