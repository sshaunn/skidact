//! Wall-clock and monotonic-clock abstractions with a deterministic `FakeClock` for tests.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Unix epoch wall clock (seconds).
pub trait WallClock: Send + Sync {
    fn now_unix_s(&self) -> u64;
}

/// Monotonic elapsed clock (milliseconds).
pub trait MonoClock: Send + Sync {
    fn now_ms(&self) -> u64;
}

/// Production wall clock backed by `std::time::SystemTime`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemWallClock;

impl WallClock for SystemWallClock {
    fn now_unix_s(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }
}

/// Production monotonic clock backed by `std::time::Instant`.
#[derive(Debug)]
pub struct StdMonoClock {
    start: Instant,
}

impl StdMonoClock {
    pub fn new() -> Self {
        Self {
            start: Instant::now(),
        }
    }
}

impl Default for StdMonoClock {
    fn default() -> Self {
        Self::new()
    }
}

impl MonoClock for StdMonoClock {
    fn now_ms(&self) -> u64 {
        self.start.elapsed().as_millis().min(u128::from(u64::MAX)) as u64
    }
}

/// Deterministic atomic clock implementing both `WallClock` and `MonoClock`.
#[derive(Debug, Default)]
pub struct FakeClock {
    unix_s: AtomicU64,
    mono_ms: AtomicU64,
}

impl FakeClock {
    pub fn new(unix_s: u64, mono_ms: u64) -> Self {
        Self {
            unix_s: AtomicU64::new(unix_s),
            mono_ms: AtomicU64::new(mono_ms),
        }
    }

    pub fn advance_s(&self, secs: u64) {
        self.unix_s.fetch_add(secs, Ordering::SeqCst);
        self.mono_ms
            .fetch_add(secs.saturating_mul(1000), Ordering::SeqCst);
    }

    pub fn advance_ms(&self, ms: u64) {
        self.mono_ms.fetch_add(ms, Ordering::SeqCst);
        self.unix_s.fetch_add(ms / 1000, Ordering::SeqCst);
    }

    pub fn set_unix_s(&self, secs: u64) {
        self.unix_s.store(secs, Ordering::SeqCst);
    }

    pub fn set_ms(&self, ms: u64) {
        self.mono_ms.store(ms, Ordering::SeqCst);
    }
}

impl WallClock for FakeClock {
    fn now_unix_s(&self) -> u64 {
        self.unix_s.load(Ordering::SeqCst)
    }
}

impl MonoClock for FakeClock {
    fn now_ms(&self) -> u64 {
        self.mono_ms.load(Ordering::SeqCst)
    }
}
