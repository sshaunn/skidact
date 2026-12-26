//! Monotonic-clock abstraction with a deterministic `FakeClock` for tests.

use std::sync::Arc;
#[cfg(any(test, feature = "test-util"))]
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

/// Monotonic elapsed clock (milliseconds).
pub trait MonoClock: Send + Sync {
    fn now_ms(&self) -> u64;
}

impl<T: MonoClock + ?Sized> MonoClock for Arc<T> {
    fn now_ms(&self) -> u64 {
        (**self).now_ms()
    }
}

impl<T: MonoClock + ?Sized> MonoClock for Box<T> {
    fn now_ms(&self) -> u64 {
        (**self).now_ms()
    }
}

impl<T: MonoClock + ?Sized> MonoClock for &T {
    fn now_ms(&self) -> u64 {
        (**self).now_ms()
    }
}

/// Production monotonic clock backed by `std::time::Instant`.
#[derive(Debug, Clone, Copy)]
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

/// Deterministic atomic clock implementing `MonoClock` (available under `feature = "test-util"`).
#[cfg(any(test, feature = "test-util"))]
#[derive(Debug, Default)]
pub struct FakeClock {
    unix_s: AtomicU64,
    rem_ms: AtomicU64,
    mono_ms: AtomicU64,
}

#[cfg(any(test, feature = "test-util"))]
impl FakeClock {
    pub fn new(unix_s: u64, mono_ms: u64) -> Self {
        Self {
            unix_s: AtomicU64::new(unix_s),
            rem_ms: AtomicU64::new(0),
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
        let mut cur = self.rem_ms.load(Ordering::SeqCst);
        loop {
            let total = u128::from(cur) + u128::from(ms);
            let carry = (total / 1000).min(u128::from(u64::MAX)) as u64;
            let next_rem = (total % 1000) as u64;
            match self.rem_ms.compare_exchange_weak(
                cur,
                next_rem,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => {
                    if carry > 0 {
                        self.unix_s.fetch_add(carry, Ordering::SeqCst);
                    }
                    break;
                }
                Err(actual) => cur = actual,
            }
        }
    }

    pub fn set_unix_s(&self, secs: u64) {
        self.unix_s.store(secs, Ordering::SeqCst);
        self.rem_ms.store(0, Ordering::SeqCst);
    }

    pub fn set_ms(&self, ms: u64) {
        self.mono_ms.store(ms, Ordering::SeqCst);
    }

    pub fn now_unix_s(&self) -> u64 {
        self.unix_s.load(Ordering::SeqCst)
    }
}

#[cfg(any(test, feature = "test-util"))]
impl MonoClock for FakeClock {
    fn now_ms(&self) -> u64 {
        self.mono_ms.load(Ordering::SeqCst)
    }
}
