use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(unix)]
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use crate::auth::open_wal_file;
#[cfg(unix)]
use crate::auth::wal::{WalFile, encode_wal_snapshot, stream_wal_records, write_wal_rec};
use crate::auth::{AuthError, AuthErrorKind, TicketId};

pub(crate) fn is_live(exp_unix_s: u64, eff_now_unix_s: u64, skew_s: u64) -> bool {
    exp_unix_s.saturating_add(skew_s) > eff_now_unix_s
}

/// Maximum entries retained in the in-memory one-time replay cache.
pub const MAX_REVOCATIONS: usize = 4096;
const MAX_ALLOWED_REVOCATIONS: usize = 65_536;

#[derive(Debug)]
struct RevocationState {
    capacity: usize,
    high_water_unix_s: u64,
    entries: HashMap<TicketId, u64>,
    #[cfg(unix)]
    wal: Option<WalFile>,
}

impl Default for RevocationState {
    fn default() -> Self {
        Self {
            capacity: MAX_REVOCATIONS,
            high_water_unix_s: 0,
            entries: HashMap::new(),
            #[cfg(unix)]
            wal: None,
        }
    }
}

#[cfg(unix)]
fn wall_now_s() -> Result<u64, AuthError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| AuthError::new(AuthErrorKind::ClockAnomaly))
}

/// Bounded fail-closed replay cache with monotonic high-water mark and atomic WAL compaction.
///
/// Capacity is clamped to `1..=65_536` (default [`MAX_REVOCATIONS`] = `4096`).
#[derive(Debug)]
pub struct RevocationSet {
    capacity: usize,
    high_water: AtomicU64,
    state: Mutex<RevocationState>,
}

impl Default for RevocationSet {
    fn default() -> Self {
        Self::with_capacity(MAX_REVOCATIONS)
    }
}

impl RevocationSet {
    /// Creates an in-memory replay/revocation cache with default capacity ([`MAX_REVOCATIONS`]).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an in-memory replay/revocation cache with an explicit entry capacity
    /// (clamped to `1..=65_536`).
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        let capacity = capacity.clamp(1, MAX_ALLOWED_REVOCATIONS);
        Self {
            capacity,
            high_water: AtomicU64::new(0),
            state: Mutex::new(RevocationState {
                capacity,
                ..RevocationState::default()
            }),
        }
    }

    /// Returns the configured maximum number of live entries retained by this cache
    /// (`1..=65_536`).
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Creates or reloads a `0600` persistent WAL-backed replay cache (fsync-before-burn),
    /// atomically compacting expired burns on reload.
    #[cfg(unix)]
    pub fn with_wal(path: impl Into<PathBuf>) -> Result<Self, AuthError> {
        Self::with_wal_at(path, wall_now_s()?)
    }

    /// Creates or reloads a `0600` persistent WAL-backed replay cache with an explicit entry
    /// capacity, atomically compacting expired burns on reload.
    #[cfg(unix)]
    pub fn with_wal_capacity(path: impl Into<PathBuf>, capacity: usize) -> Result<Self, AuthError> {
        Self::with_wal_at_capacity(path, wall_now_s()?, capacity)
    }

    /// Creates or reloads a `0600` persistent WAL-backed replay cache at an explicit wall-clock
    /// timestamp `now_unix_s`, atomically compacting expired burns on reload.
    #[cfg(unix)]
    pub fn with_wal_at(path: impl Into<PathBuf>, now_unix_s: u64) -> Result<Self, AuthError> {
        Self::with_wal_at_capacity(path, now_unix_s, MAX_REVOCATIONS)
    }

    /// Creates or reloads a `0600` persistent WAL-backed replay cache at `now_unix_s` with an
    /// explicit entry capacity, atomically compacting expired burns on reload.
    #[cfg(unix)]
    pub fn with_wal_at_capacity(
        path: impl Into<PathBuf>,
        now_unix_s: u64,
        capacity: usize,
    ) -> Result<Self, AuthError> {
        let capacity = capacity.clamp(1, MAX_ALLOWED_REVOCATIONS);
        let path = path.into();
        let mut file = open_wal_file(&path)?;
        let load = stream_wal_records(&file, now_unix_s, capacity)?;
        let eff_now = load.persisted_high_water;
        let entries = load.entries;
        let mut wal_records = load.records_read;

        if load.needs_rewrite {
            let compacted = encode_wal_snapshot(eff_now, &entries);
            drop(file);
            crate::auth::write_secret_file(&path, &compacted)?;
            file = open_wal_file(&path)?;
            wal_records = entries.len();
        }

        Ok(Self {
            capacity,
            high_water: AtomicU64::new(eff_now),
            state: Mutex::new(RevocationState {
                capacity,
                high_water_unix_s: eff_now,
                entries,
                wal: Some(WalFile {
                    path,
                    file,
                    wal_records,
                }),
            }),
        })
    }

    /// Returns `AuthErrorKind::UnsupportedPlatform` on non-Unix targets.
    #[cfg(not(unix))]
    pub fn with_wal(_path: impl Into<PathBuf>) -> Result<Self, AuthError> {
        Err(AuthError::new(AuthErrorKind::UnsupportedPlatform))
    }

    /// Returns `AuthErrorKind::UnsupportedPlatform` on non-Unix targets.
    #[cfg(not(unix))]
    pub fn with_wal_capacity(
        _path: impl Into<PathBuf>,
        _capacity: usize,
    ) -> Result<Self, AuthError> {
        Err(AuthError::new(AuthErrorKind::UnsupportedPlatform))
    }

    /// Returns `AuthErrorKind::UnsupportedPlatform` on non-Unix targets.
    #[cfg(not(unix))]
    pub fn with_wal_at(_path: impl Into<PathBuf>, _now_unix_s: u64) -> Result<Self, AuthError> {
        Err(AuthError::new(AuthErrorKind::UnsupportedPlatform))
    }

    /// Returns `AuthErrorKind::UnsupportedPlatform` on non-Unix targets.
    #[cfg(not(unix))]
    pub fn with_wal_at_capacity(
        _path: impl Into<PathBuf>,
        _now_unix_s: u64,
        _capacity: usize,
    ) -> Result<Self, AuthError> {
        Err(AuthError::new(AuthErrorKind::UnsupportedPlatform))
    }

    /// Returns the monotonic high-water timestamp (seconds) observed by this replay cache.
    #[must_use]
    pub fn high_water_unix_s(&self) -> u64 {
        if self.state.is_poisoned() {
            return u64::MAX;
        }
        self.high_water.load(Ordering::Acquire)
    }

    /// Fail-closed: returns `true` when the lock is poisoned so replayed tickets are never accepted.
    #[must_use]
    pub fn is_revoked(&self, ticket_id: &TicketId) -> bool {
        self.state
            .lock()
            .map_or(true, |guard| guard.entries.contains_key(ticket_id))
    }

    /// Explicitly revokes `ticket_id` until `exp_unix_s` (idempotent if already revoked).
    pub fn revoke(
        &self,
        ticket_id: TicketId,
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
            Ok(()) => Ok(()),
            Err(err) if err.kind() == AuthErrorKind::RevokedOrReplayed => Ok(()),
            Err(err) => Err(err),
        }
    }

    pub(crate) fn record_burn(
        &self,
        ticket_id: TicketId,
        exp_unix_s: u64,
        now_unix_s: u64,
        skew_s: u64,
    ) -> Result<(), AuthError> {
        self.record_burn_checked(ticket_id, exp_unix_s, now_unix_s, skew_s, true)
    }

    fn record_burn_checked(
        &self,
        ticket_id: TicketId,
        exp_unix_s: u64,
        now_unix_s: u64,
        skew_s: u64,
        enforce_unexpired: bool,
    ) -> Result<(), AuthError> {
        let Ok(mut guard) = self.state.lock() else {
            return Err(AuthError::new(AuthErrorKind::LockPoisoned));
        };
        let eff_now = guard.high_water_unix_s.max(now_unix_s);
        if enforce_unexpired && eff_now >= exp_unix_s {
            return Err(AuthError::new(AuthErrorKind::Expired));
        }
        let mut live_count = 0usize;
        for (&id, &exp) in &guard.entries {
            if is_live(exp, eff_now, skew_s) {
                if id == ticket_id {
                    return Err(AuthError::new(AuthErrorKind::RevokedOrReplayed));
                }
                live_count += 1;
            }
        }
        if live_count >= guard.capacity {
            return Err(AuthError::new(AuthErrorKind::RevocationFull));
        }

        // Persist WAL record + fsync BEFORE mutating in-memory high-water or entries.
        #[cfg(unix)]
        {
            let needs_compact = guard
                .wal
                .as_ref()
                .is_some_and(|w| w.wal_records >= guard.capacity.saturating_mul(2));
            let compacted = if needs_compact {
                let live_entries: HashMap<TicketId, u64> = guard
                    .entries
                    .iter()
                    .filter(|(_, exp)| is_live(**exp, eff_now, skew_s))
                    .map(|(&id, &exp)| (id, exp))
                    .collect();
                Some((
                    live_entries.len(),
                    encode_wal_snapshot(eff_now, &live_entries),
                ))
            } else {
                None
            };
            if let Some(ref mut wal) = guard.wal {
                if let Some((live_len, bytes)) = compacted {
                    let path = wal.path.clone();
                    crate::auth::write_secret_file(&path, &bytes)?;
                    wal.file = open_wal_file(&path)?;
                    wal.wal_records = live_len;
                }
                write_wal_rec(wal, &ticket_id, exp_unix_s, eff_now)?;
                wal.wal_records += 1;
            }
        }

        guard.high_water_unix_s = eff_now;
        self.high_water.store(eff_now, Ordering::Release);
        guard
            .entries
            .retain(|_, &mut exp| is_live(exp, eff_now, skew_s));
        guard.entries.insert(ticket_id, exp_unix_s);
        Ok(())
    }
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
        assert!(rev.is_revoked(&TicketId::from_bytes([0u8; 16])));
        assert_eq!(rev.high_water_unix_s(), u64::MAX);
        assert_eq!(
            rev.record_burn(TicketId::from_bytes([1u8; 16]), 200, 100, 0)
                .unwrap_err()
                .kind(),
            AuthErrorKind::LockPoisoned
        );
    }
}
