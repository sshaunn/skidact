use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::AuthError;

/// Maximum entries retained in the in-memory revocation / one-time replay cache.
pub const MAX_REVOCATIONS: usize = 4096;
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
/// WAL-persisted `min_iat` epoch bump, expired-entry compaction on reload, and O(1) epoch counter.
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
    /// sweeping expired burns on reload so the WAL never bricks after 4,096 cumulative burns.
    pub fn with_wal(path: impl Into<PathBuf>) -> Result<Self, AuthError> {
        let path = path.into();
        #[cfg(unix)]
        let mut file = crate::fs_unix::open_wal_file(&path)?;
        #[cfg(not(unix))]
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .open(&path)?;

        let mut raw = Vec::new();
        file.read_to_end(&mut raw)?;
        if !raw.len().is_multiple_of(24) {
            return Err(AuthError::BadFormat);
        }
        let now_s = wall_now_s();
        let mut min_iat = 0u64;
        let mut saw_expired = false;
        let mut entries = Vec::with_capacity((raw.len() / 24).min(MAX_REVOCATIONS));
        for chunk in raw.as_chunks::<24>().0 {
            let id: [u8; 16] = chunk
                .get(..16)
                .and_then(|s| s.try_into().ok())
                .ok_or(AuthError::BadFormat)?;
            let val_b: [u8; 8] = chunk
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

        if saw_expired {
            file.set_len(0)?;
            file.seek(SeekFrom::Start(0))?;
            let mut compacted = Vec::with_capacity((entries.len() + 1) * 24);
            if min_iat > 0 {
                compacted.extend_from_slice(&MIN_IAT_SENTINEL);
                compacted.extend_from_slice(&min_iat.to_le_bytes());
            }
            for (id, exp) in &entries {
                compacted.extend_from_slice(id);
                compacted.extend_from_slice(&exp.to_le_bytes());
            }
            if !compacted.is_empty() {
                file.write_all(&compacted)?;
            }
            file.sync_all()?;
            #[cfg(unix)]
            crate::fs_unix::sync_parent_dir(&path)?;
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

    /// Monotonically advances `min_iat_unix_s`, persists to WAL if configured, and bumps `epoch`.
    pub fn bump_min_iat(&self, min_iat: u64) {
        let prev = self.min_iat_unix_s.fetch_max(min_iat, Ordering::AcqRel);
        if min_iat > prev {
            if let Ok(mut guard) = self.state.lock() {
                if let Some(ref mut wal) = guard.wal {
                    let _ = write_wal_rec(wal, &MIN_IAT_SENTINEL, min_iat);
                }
            }
        }
        self.epoch.fetch_add(1, Ordering::Release);
    }

    /// Returns true if `ticket_id` is currently revoked/burned.
    pub fn is_revoked(&self, ticket_id: &[u8; 16]) -> bool {
        let Ok(guard) = self.state.lock() else {
            return true;
        };
        guard.entries.iter().any(|(id, _)| id == ticket_id)
    }

    /// Sweeps expired entries using monotonic `high_water_unix_s`, rejects duplicates,
    /// fsyncs the WAL (if configured) before mutating memory, and bumps `epoch`.
    pub fn record_or_revoke_with_skew(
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
        self.epoch.fetch_add(1, Ordering::Release);
        Ok(())
    }
}
