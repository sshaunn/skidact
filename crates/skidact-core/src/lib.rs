#![forbid(unsafe_code)]
#![cfg_attr(not(test), forbid(clippy::expect_used))]
//! Pure zero-trust identity, capability tickets, replay cache, approval gate, and clocks.

pub mod auth;
#[cfg(feature = "canonical")]
pub mod canonical;
pub mod clock;
pub mod gate;
