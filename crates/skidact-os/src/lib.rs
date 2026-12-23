#![forbid(unsafe_code)]

pub mod error;

#[cfg(feature = "doctor")]
pub mod doctor;

#[cfg(feature = "ax")]
pub mod ax;

#[cfg(feature = "foreground-input")]
pub mod input;

#[cfg(feature = "mock")]
pub mod mock;
