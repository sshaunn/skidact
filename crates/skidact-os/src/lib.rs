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

#[cfg(feature = "mock")]
pub mod mock;

/// Logical 2D rectangle in screen points.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

impl Rect {
    /// Converts logical point dimensions into physical pixel dimensions using `scale_factor_milli`.
    #[must_use]
    pub fn to_physical_px(&self, scale_factor_milli: u32) -> (u32, u32) {
        let scale = u64::from(scale_factor_milli.max(1));
        let w = (u64::from(self.width) * scale + 500) / 1000;
        let h = (u64::from(self.height) * scale + 500) / 1000;
        (
            u32::try_from(w).unwrap_or(u32::MAX),
            u32::try_from(h).unwrap_or(u32::MAX),
        )
    }
}
