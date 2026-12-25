#![forbid(unsafe_code)]
#![cfg_attr(not(test), forbid(clippy::expect_used))]

pub mod error;

#[cfg(feature = "doctor")]
pub mod doctor;

#[cfg(feature = "ax")]
pub mod ax;

#[cfg(feature = "foreground-input")]
pub mod input;

#[cfg(feature = "capture")]
pub mod capture;

#[cfg(feature = "clipboard")]
pub mod clipboard;

#[cfg(feature = "mock")]
pub mod mock;
