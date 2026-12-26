#![forbid(unsafe_code)]
#![cfg_attr(not(test), forbid(clippy::expect_used))]
//! Pure zero-trust identity, capability tickets, replay cache, approval gate, and clocks.

pub mod auth;
pub mod bytes;
#[cfg(feature = "canonical")]
pub mod canonical;
pub mod clock;
mod error_fmt;
pub mod gate;
pub mod secret;

pub use bytes::SharedBytes;
pub use secret::{SecretBytes, SecretString};
