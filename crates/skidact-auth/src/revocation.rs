use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use crate::AuthError;

/// Maximum entries retained in the in-memory revocation / one-time replay cache.
pub const MAX_REVOCATIONS: usize = 4096;

/// Bounded fail-closed replay and revocation cache with an O(1) epoch counter.
#[derive(Debug, Default)]
pub struct RevocationSet {
    epoch: AtomicU64,
    entries: Mutex<Vec<([u8; 16], u64)>>,
}

impl RevocationSet {
    /// Creates an empty revocation set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Monotonic epoch incremented on every revocation/one-time burn (~1 ns atomic load).
    pub fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    /// Returns true if `ticket_id` is currently revoked/burned.
    pub fn is_revoked(&self, ticket_id: &[u8; 16]) -> bool {
        let Ok(guard) = self.entries.lock() else {
            return true;
        };
        guard.iter().any(|(id, _)| id == ticket_id)
    }

    /// Sweeps expired entries, rejects duplicates, fails closed if still full,
    /// inserts `(ticket_id, exp_unix_s)`, and bumps `epoch`.
    pub fn record_or_revoke(
        &self,
        ticket_id: [u8; 16],
        exp_unix_s: u64,
        now_unix_s: u64,
    ) -> Result<(), AuthError> {
        let Ok(mut guard) = self.entries.lock() else {
            return Err(AuthError::RevocationFull);
        };
        guard.retain(|&(_, exp)| exp > now_unix_s);
        if guard.iter().any(|(id, _)| *id == ticket_id) {
            return Err(AuthError::RevokedOrReplayed);
        }
        if guard.len() >= MAX_REVOCATIONS {
            return Err(AuthError::RevocationFull);
        }
        guard.push((ticket_id, exp_unix_s));
        self.epoch.fetch_add(1, Ordering::Release);
        Ok(())
    }
}
