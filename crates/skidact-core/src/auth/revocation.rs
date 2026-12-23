use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::auth::AuthError;

/// Maximum entries retained in the in-memory one-time replay cache.
pub const MAX_REVOCATIONS: usize = 4096;
const MAX_WAL_RECORDS: usize = 65_536;

#[derive(Debug)]
struct WalFile {
    path: PathBuf,
    file: File,
}

#[derive(Debug, Default)]
struct RevocationState {
    high_water_unix_s: u64,
    entries: Vec<([u8; 16], u64)>,
    wal: Option<WalFile>,
}

fn wall_now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn write_wal_rec(wal: &mut WalFile, id: &[u8; 16], exp: u64) -> Result<(), AuthError> {
    let mut rec = [0u8; 24];
    if let Some((a, b)) = rec.split_at_mut_checked(16) {
        a.copy_from_slice(id);
        b.copy_from_slice(&exp.to_le_bytes());
    }
    wal.file.write_all(&rec)?;
    wal.file.sync_all()?;
    #[cfg(unix)]
    crate::auth::sync_parent_dir(&wal.path)?;
    Ok(())
}

#[cfg(not(unix))]
fn write_wal_compacted(path: &Path, compacted: &[u8]) -> Result<(), AuthError> {
    let mut tmp_os = path.as_os_str().to_os_string();
    tmp_os.push(".tmp");
    let tmp_path = PathBuf::from(tmp_os);
    let mut tmp_file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp_path)?;
    tmp_file.write_all(compacted)?;
    tmp_file.sync_all()?;
    drop(tmp_file);
    std::fs::rename(&tmp_path, path)?;
    Ok(())
}

/// Bounded fail-closed replay cache with monotonic high-water mark and atomic WAL compaction.
#[derive(Debug, Default)]
pub struct RevocationSet {
    state: Mutex<RevocationState>,
}

impl RevocationSet {
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates or reloads a `0600` persistent WAL-backed replay cache (fsync-before-burn),
    /// atomically compacting expired burns on reload.
    pub fn with_wal(path: impl Into<PathBuf>) -> Result<Self, AuthError> {
        let path = path.into();
        let mut file = open_wal_rw(&path)?;
        let now_s = wall_now_s();
        let (entries, saw_expired) = stream_wal_records(&file, now_s)?;

        if saw_expired {
            let mut compacted = Vec::with_capacity(entries.len() * 24);
            for (id, exp) in &entries {
                compacted.extend_from_slice(id);
                compacted.extend_from_slice(&exp.to_le_bytes());
            }
            drop(file);
            #[cfg(unix)]
            crate::auth::write_secret_file(&path, &compacted)?;
            #[cfg(not(unix))]
            write_wal_compacted(&path, &compacted)?;
            file = open_wal_rw(&path)?;
        }

        Ok(Self {
            state: Mutex::new(RevocationState {
                high_water_unix_s: now_s,
                entries,
                wal: Some(WalFile { path, file }),
            }),
        })
    }

    pub(crate) fn high_water_unix_s(&self) -> u64 {
        self.state
            .lock()
            .map_or(u64::MAX, |guard| guard.high_water_unix_s)
    }

    /// Fail-closed: returns `true` when the lock is poisoned so replayed tickets are never accepted.
    pub fn is_revoked(&self, ticket_id: &[u8; 16]) -> bool {
        self.state.lock().map_or(true, |guard| {
            guard.entries.iter().any(|(id, _)| id == ticket_id)
        })
    }

    pub(crate) fn record_burn(
        &self,
        ticket_id: [u8; 16],
        exp_unix_s: u64,
        now_unix_s: u64,
        skew_s: u64,
    ) -> Result<(), AuthError> {
        let Ok(mut guard) = self.state.lock() else {
            return Err(AuthError::RevocationFull);
        };
        guard.high_water_unix_s = guard.high_water_unix_s.max(now_unix_s);
        let eff_now = guard.high_water_unix_s;
        guard
            .entries
            .retain(|&(_, exp)| exp.saturating_add(skew_s) > eff_now);
        if guard.entries.iter().any(|(id, _)| *id == ticket_id) {
            return Err(AuthError::RevokedOrReplayed);
        }
        if guard.entries.len() >= MAX_REVOCATIONS {
            return Err(AuthError::RevocationFull);
        }
        if let Some(ref mut wal) = guard.wal {
            write_wal_rec(wal, &ticket_id, exp_unix_s)?;
        }
        guard.entries.push((ticket_id, exp_unix_s));
        Ok(())
    }
}

fn open_wal_rw(path: &Path) -> Result<File, AuthError> {
    #[cfg(unix)]
    return crate::auth::open_wal_file(path);
    #[cfg(not(unix))]
    return Ok(std::fs::OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .open(path)?);
}

type WalEntries = Vec<([u8; 16], u64)>;

fn stream_wal_records(file: &File, now_s: u64) -> Result<(WalEntries, bool), AuthError> {
    let mut reader = BufReader::new(file);
    let mut saw_expired = false;
    let mut entries = Vec::new();
    let mut rec = [0u8; 24];
    for _ in 0..MAX_WAL_RECORDS {
        let mut read = 0usize;
        while read < 24 {
            let buf = rec.get_mut(read..24).ok_or(AuthError::BadFormat)?;
            let n = reader.read(buf)?;
            if n == 0 {
                if read == 0 {
                    return Ok((entries, saw_expired));
                }
                return Err(AuthError::BadFormat);
            }
            read += n;
        }
        let id: [u8; 16] = rec
            .get(..16)
            .and_then(|s| s.try_into().ok())
            .ok_or(AuthError::BadFormat)?;
        let exp = u64::from_le_bytes(
            rec.get(16..24)
                .and_then(|s| s.try_into().ok())
                .ok_or(AuthError::BadFormat)?,
        );
        if exp <= now_s {
            saw_expired = true;
            continue;
        }
        if entries.len() >= MAX_REVOCATIONS {
            return Err(AuthError::RevocationFull);
        }
        entries.push((id, exp));
    }
    Err(AuthError::RevocationFull)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    #[test]
    fn poisoned_mutex_fails_closed() {
        let rev = Arc::new(RevocationSet::new());
        let rev_c = Arc::clone(&rev);
        let _ = std::thread::spawn(move || {
            let _guard = rev_c.state.lock().unwrap();
            panic!("intentional poison");
        })
        .join();
        assert!(rev.is_revoked(&[0u8; 16]));
        assert_eq!(rev.high_water_unix_s(), u64::MAX);
        assert_eq!(
            rev.record_burn([1u8; 16], 200, 100, 0),
            Err(AuthError::RevocationFull)
        );
    }
}
