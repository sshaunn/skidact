use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::AuthError;

/// Maximum entries retained in the in-memory revocation / one-time replay cache.
pub const MAX_REVOCATIONS: usize = 4096;
const MAX_WAL_RECORDS: usize = 65_536;
const MIN_IAT_SENTINEL: [u8; 16] = [0xFF; 16];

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

fn write_wal_rec(wal: &mut WalFile, id: &[u8; 16], val: u64) -> Result<(), AuthError> {
    let mut rec = [0u8; 24];
    if let Some((a, b)) = rec.split_at_mut_checked(16) {
        a.copy_from_slice(id);
        b.copy_from_slice(&val.to_le_bytes());
    }
    wal.file.write_all(&rec)?;
    wal.file.sync_all()?;
    #[cfg(unix)]
    crate::fs_unix::sync_parent_dir(&wal.path)?;
    Ok(())
}

/// Bounded fail-closed replay and revocation cache with monotonic high-water mark,
/// WAL-persisted `min_iat` epoch bump, atomic tmp+rename compaction, and O(1) epoch counter.
#[derive(Debug, Default)]
pub struct RevocationSet {
    epoch: AtomicU64,
    min_iat_unix_s: AtomicU64,
    state: Mutex<RevocationState>,
}

impl RevocationSet {
    /// Creates an empty in-memory revocation set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates or reloads a `0600` persistent WAL-backed revocation set (fsync-before-burn),
    /// atomically compacting expired burns on reload.
    pub fn with_wal(path: impl Into<PathBuf>) -> Result<Self, AuthError> {
        let path = path.into();
        let mut file = open_wal_rw(&path)?;
        let now_s = wall_now_s();
        let (min_iat, entries, saw_expired) = stream_wal_records(&file, now_s)?;

        if saw_expired {
            let mut compacted = Vec::with_capacity((entries.len() + 1) * 24);
            if min_iat > 0 {
                compacted.extend_from_slice(&MIN_IAT_SENTINEL);
                compacted.extend_from_slice(&min_iat.to_le_bytes());
            }
            for (id, exp) in &entries {
                compacted.extend_from_slice(id);
                compacted.extend_from_slice(&exp.to_le_bytes());
            }
            drop(file);
            #[cfg(unix)]
            crate::fs_unix::write_secret_file(&path, &compacted)?;
            #[cfg(not(unix))]
            std::fs::write(&path, &compacted)?;
            file = open_wal_rw(&path)?;
        }

        Ok(Self {
            epoch: AtomicU64::new(0),
            min_iat_unix_s: AtomicU64::new(min_iat),
            state: Mutex::new(RevocationState {
                high_water_unix_s: now_s,
                entries,
                wal: Some(WalFile { path, file }),
            }),
        })
    }

    /// Monotonic epoch incremented on every revocation/one-time burn (~1 ns atomic load).
    pub fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    /// Minimum accepted `iat_unix_s` across all verifications.
    pub fn min_iat_unix_s(&self) -> u64 {
        self.min_iat_unix_s.load(Ordering::Acquire)
    }

    /// Returns the monotonic `high_water_unix_s` observed across burns/revocations.
    pub fn high_water_unix_s(&self) -> u64 {
        let Ok(guard) = self.state.lock() else {
            return u64::MAX;
        };
        guard.high_water_unix_s
    }

    /// Monotonically advances `min_iat_unix_s`, persists to WAL before updating RAM, and bumps `epoch`.
    pub fn bump_min_iat(&self, min_iat: u64) -> Result<(), AuthError> {
        let mut guard = self.state.lock().map_err(|_| AuthError::RevocationFull)?;
        let prev = self.min_iat_unix_s.load(Ordering::Acquire);
        if min_iat > prev {
            if let Some(ref mut wal) = guard.wal {
                write_wal_rec(wal, &MIN_IAT_SENTINEL, min_iat)?;
            }
            self.min_iat_unix_s.fetch_max(min_iat, Ordering::AcqRel);
        }
        self.epoch.fetch_add(1, Ordering::Release);
        Ok(())
    }

    /// Returns true if `ticket_id` is currently revoked/burned.
    pub fn is_revoked(&self, ticket_id: &[u8; 16]) -> bool {
        let Ok(guard) = self.state.lock() else {
            return true;
        };
        guard.entries.iter().any(|(id, _)| id == ticket_id)
    }

    /// Sweeps expired entries using monotonic `high_water_unix_s`, rejects duplicates/sentinels,
    /// fsyncs the WAL (if configured) before mutating memory, and bumps `epoch`.
    pub fn record_or_revoke_with_skew(
        &self,
        ticket_id: [u8; 16],
        exp_unix_s: u64,
        now_unix_s: u64,
        skew_s: u64,
    ) -> Result<(), AuthError> {
        if ticket_id == MIN_IAT_SENTINEL {
            return Err(AuthError::BadFormat);
        }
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
        self.epoch.fetch_add(1, Ordering::Release);
        Ok(())
    }
}

fn open_wal_rw(path: &Path) -> Result<File, AuthError> {
    #[cfg(unix)]
    return crate::fs_unix::open_wal_file(path);
    #[cfg(not(unix))]
    return Ok(std::fs::OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .open(path)?);
}

#[allow(
    clippy::type_complexity,
    reason = "internal WAL stream parse tuple (min_iat, entries, saw_expired)"
)]
fn stream_wal_records(
    file: &File,
    now_s: u64,
) -> Result<(u64, Vec<([u8; 16], u64)>, bool), AuthError> {
    let mut reader = BufReader::new(file);
    let mut min_iat = 0u64;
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
                    return Ok((min_iat, entries, saw_expired));
                }
                return Err(AuthError::BadFormat);
            }
            read += n;
        }
        let id: [u8; 16] = rec
            .get(..16)
            .and_then(|s| s.try_into().ok())
            .ok_or(AuthError::BadFormat)?;
        let val_b: [u8; 8] = rec
            .get(16..24)
            .and_then(|s| s.try_into().ok())
            .ok_or(AuthError::BadFormat)?;
        let val = u64::from_le_bytes(val_b);
        if id == MIN_IAT_SENTINEL {
            min_iat = min_iat.max(val);
            continue;
        }
        if val <= now_s {
            saw_expired = true;
            continue;
        }
        if entries.len() >= MAX_REVOCATIONS {
            return Err(AuthError::RevocationFull);
        }
        entries.push((id, val));
    }
    Err(AuthError::RevocationFull)
}
