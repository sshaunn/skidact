#![forbid(unsafe_code)]
//! Pure zero-trust identity, capability tickets, replay cache, approval gate, and clocks.

pub mod auth;
#[cfg(feature = "canonical")]
pub mod canonical;
pub mod clock;
pub mod gate;
