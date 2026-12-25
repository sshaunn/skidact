#![forbid(unsafe_code)]
#![cfg_attr(not(test), forbid(clippy::expect_used))]

pub mod error;
pub mod platform;

#[cfg(all(feature = "serde", any(feature = "capture", feature = "clipboard")))]
mod serde_bytes;

#[cfg(any(not(target_os = "macos"), test))]
pub(crate) mod stub;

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

#[cfg(any(feature = "mock", feature = "test-util"))]
pub mod mock;
