use std::collections::HashMap;
#[cfg(target_os = "macos")]
use std::fs::File;
#[cfg(target_os = "macos")]
use std::io::{BufReader, Read, Write};
#[cfg(target_os = "macos")]
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
#[cfg(target_os = "macos")]
use std::time::{SystemTime, UNIX_EPOCH};

use crate::auth::AuthError;

/// Maximum entries retained in the in-memory one-time replay cache.
pub const MAX_REVOCATIONS: usize = 4096;
const MAX_ALLOWED_REVOCATIONS: usize = 65_536;
#[cfg(target_os = "macos")]
const MAX_WAL_FILE_BYTES: u64 = 16 * 1024 * 1024;

#[cfg(target_os = "macos")]
#[derive(Debug)]
struct WalFile {
    path: PathBuf,
    file: File,
    wal_records: usize,
}

#[derive(Debug)]
struct RevocationState {
    capacity: usize,
    high_water_unix_s: u64,
    entries: HashMap<[u8; 16], u64>,
    #[cfg(target_os = "macos")]
    wal: Option<WalFile>,
}

impl Default for RevocationState {
    fn default() -> Self {
        Self {
            capacity: MAX_REVOCATIONS,
            high_water_unix_s: 0,
            entries: HashMap::new(),
            #[cfg(target_os = "macos")]
            wal: None,
        }
    }
}

#[cfg(target_os = "macos")]
fn wall_now_s() -> Result<u64, AuthError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| AuthError::ClockAnomaly)
}

#[cfg(target_os = "macos")]
fn encode_wal_entries(entries: &HashMap<[u8; 16], u64>) -> Vec<u8> {
    let mut compacted = Vec::with_capacity(entries.len() * 24);
    for (id, exp) in entries {
        compacted.extend_from_slice(id);
        compacted.extend_from_slice(&exp.to_le_bytes());
    }
    compacted
}

#[cfg(target_os = "macos")]
fn write_wal_rec(wal: &mut WalFile, id: &[u8; 16], exp: u64) -> Result<(), AuthError> {
    let mut rec = [0u8; 24];
    if let Some((a, b)) = rec.split_at_mut_checked(16) {
        a.copy_from_slice(id);
        b.copy_from_slice(&exp.to_le_bytes());
    }
    wal.file.write_all(&rec)?;
    wal.file.sync_all()?;
    crate::auth::sync_parent_dir(&wal.path)?;
    Ok(())
}

/// Bounded fail-closed replay cache with monotonic high-water mark and atomic WAL compaction.
#[derive(Debug, Default)]
pub struct RevocationSet {
    high_water: AtomicU64,
    state: Mutex<RevocationState>,
}

impl RevocationSet {
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an in-memory replay/revocation cache with an explicit entry capacity.
    pub fn with_capacity(capacity: usize) -> Self {
        let capacity = capacity.clamp(1, MAX_ALLOWED_REVOCATIONS);
        Self {
            high_water: AtomicU64::new(0),
            state: Mutex::new(RevocationState {
                capacity,
                ..RevocationState::default()
            }),
        }
    }

    /// Creates or reloads a `0600` persistent WAL-backed replay cache (fsync-before-burn),
    /// atomically compacting expired burns on reload.
    #[cfg(target_os = "macos")]
    pub fn with_wal(path: impl Into<PathBuf>) -> Result<Self, AuthError> {
        Self::with_wal_at(path, wall_now_s()?)
    }

    /// Creates or reloads a `0600` persistent WAL-backed replay cache with an explicit entry
    /// capacity, atomically compacting expired burns on reload.
    #[cfg(target_os = "macos")]
    pub fn with_wal_capacity(path: impl Into<PathBuf>, capacity: usize) -> Result<Self, AuthError> {
        Self::with_wal_at_capacity(path, wall_now_s()?, capacity)
    }

    /// Creates or reloads a `0600` persistent WAL-backed replay cache at an explicit wall-clock
    /// timestamp `now_unix_s`, atomically compacting expired burns on reload.
    #[cfg(target_os = "macos")]
    pub fn with_wal_at(path: impl Into<PathBuf>, now_unix_s: u64) -> Result<Self, AuthError> {
        Self::with_wal_at_capacity(path, now_unix_s, MAX_REVOCATIONS)
    }

    /// Creates or reloads a `0600` persistent WAL-backed replay cache at `now_unix_s` with an
    /// explicit entry capacity, atomically compacting expired burns on reload.
    #[cfg(target_os = "macos")]
    pub fn with_wal_at_capacity(
        path: impl Into<PathBuf>,
        now_unix_s: u64,
        capacity: usize,
    ) -> Result<Self, AuthError> {
        let capacity = capacity.clamp(1, MAX_ALLOWED_REVOCATIONS);
        let path = path.into();
        let mut file = open_wal_rw(&path)?;
        let (entries, saw_expired, records_read) = stream_wal_records(&file, now_unix_s, capacity)?;
        if entries.len() > capacity {
            return Err(AuthError::RevocationFull);
        }
        let mut wal_records = records_read;

        if saw_expired {
            let compacted = encode_wal_entries(&entries);
            drop(file);
            crate::auth::write_secret_file(&path, &compacted)?;
            file = open_wal_rw(&path)?;
            wal_records = entries.len();
        }

        Ok(Self {
            high_water: AtomicU64::new(now_unix_s),
            state: Mutex::new(RevocationState {
                capacity,
                high_water_unix_s: now_unix_s,
                entries,
                wal: Some(WalFile {
                    path,
                    file,
                    wal_records,
                }),
            }),
        })
    }

    /// Returns the monotonic high-water timestamp (seconds) observed by this replay cache.
    pub fn high_water_unix_s(&self) -> u64 {
        if self.state.is_poisoned() {
            return u64::MAX;
        }
        self.high_water.load(Ordering::Acquire)
    }

    /// Fail-closed: returns `true` when the lock is poisoned so replayed tickets are never accepted.
    pub fn is_revoked(&self, ticket_id: &[u8; 16]) -> bool {
        self.state
            .lock()
            .map_or(true, |guard| guard.entries.contains_key(ticket_id))
    }

    /// Explicitly revokes `ticket_id` until `exp_unix_s` (idempotent if already revoked).
    pub fn revoke(
        &self,
        ticket_id: [u8; 16],
        exp_unix_s: u64,
        now_unix_s: u64,
    ) -> Result<(), AuthError> {
        match self.record_burn_checked(
            ticket_id,
            exp_unix_s,
            now_unix_s,
            crate::auth::ticket::MAX_CLOCK_SKEW_S,
            false,
        ) {
            Ok(()) | Err(AuthError::RevokedOrReplayed) => Ok(()),
            Err(err) => Err(err),
        }
    }

    pub(crate) fn record_burn(
        &self,
        ticket_id: [u8; 16],
        exp_unix_s: u64,
        now_unix_s: u64,
        skew_s: u64,
    ) -> Result<(), AuthError> {
        self.record_burn_checked(ticket_id, exp_unix_s, now_unix_s, skew_s, true)
    }

    fn record_burn_checked(
        &self,
        ticket_id: [u8; 16],
        exp_unix_s: u64,
        now_unix_s: u64,
        skew_s: u64,
        enforce_unexpired: bool,
    ) -> Result<(), AuthError> {
        let Ok(mut guard) = self.state.lock() else {
            return Err(AuthError::RevocationFull);
        };
        guard.high_water_unix_s = guard.high_water_unix_s.max(now_unix_s);
        let eff_now = guard.high_water_unix_s;
        self.high_water.store(eff_now, Ordering::Release);
        if enforce_unexpired && eff_now >= exp_unix_s {
            return Err(AuthError::Expired);
        }
        guard
            .entries
            .retain(|_, &mut exp| exp.saturating_add(skew_s) > eff_now);
        if guard.entries.contains_key(&ticket_id) {
            return Err(AuthError::RevokedOrReplayed);
        }
        if guard.entries.len() >= guard.capacity {
            return Err(AuthError::RevocationFull);
        }
        #[cfg(target_os = "macos")]
        {
            let needs_compact = guard
                .wal
                .as_ref()
                .is_some_and(|w| w.wal_records >= guard.capacity.saturating_mul(2));
            let compacted = if needs_compact {
                Some(encode_wal_entries(&guard.entries))
            } else {
                None
            };
            let entries_len = guard.entries.len();
            if let Some(ref mut wal) = guard.wal {
                if let Some(bytes) = compacted {
                    let path = wal.path.clone();
                    crate::auth::write_secret_file(&path, &bytes)?;
                    wal.file = open_wal_rw(&path)?;
                    wal.wal_records = entries_len;
                }
                write_wal_rec(wal, &ticket_id, exp_unix_s)?;
                wal.wal_records += 1;
            }
        }
        guard.entries.insert(ticket_id, exp_unix_s);
        Ok(())
    }
}

#[cfg(target_os = "macos")]
fn open_wal_rw(path: &Path) -> Result<File, AuthError> {
    crate::auth::open_wal_file(path)
}

#[cfg(target_os = "macos")]
type WalEntries = HashMap<[u8; 16], u64>;

#[cfg(target_os = "macos")]
fn stream_wal_records(
    file: &File,
    now_s: u64,
    capacity: usize,
) -> Result<(WalEntries, bool, usize), AuthError> {
    if file.metadata()?.len() > MAX_WAL_FILE_BYTES {
        return Err(AuthError::RevocationFull);
    }
    let mut reader = BufReader::new(file);
    let mut needs_rewrite = false;
    let mut entries = HashMap::new();
    let mut rec = [0u8; 24];
    let max_records = (MAX_WAL_FILE_BYTES / 24) as usize;
    for records_read in 0..=max_records {
        let mut read = 0usize;
        while read < 24 {
            let buf = rec.get_mut(read..24).ok_or(AuthError::BadFormat)?;
            let n = reader.read(buf)?;
            if n == 0 {
                if read == 0 {
                    return Ok((entries, needs_rewrite, records_read));
                }
                // Crash-truncated trailing partial record: rewrite clean WAL instead of bricking startup.
                return Ok((entries, true, records_read));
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
        if exp.saturating_add(crate::auth::ticket::MAX_CLOCK_SKEW_S) <= now_s {
            needs_rewrite = true;
            continue;
        }
        if !entries.contains_key(&id) && entries.len() >= capacity {
            return Err(AuthError::RevocationFull);
        }
        entries.insert(id, exp);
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
