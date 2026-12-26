#![forbid(unsafe_code)]
#![cfg_attr(not(test), forbid(clippy::expect_used))]

pub mod error;
pub mod platform;

#[cfg(all(feature = "serde", any(feature = "capture", feature = "clipboard")))]
mod serde_bytes;

#[cfg(any(not(any(target_os = "macos", target_os = "linux")), test))]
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

/// Physical pixel dimensions converted from logical screen points.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct PhysicalSize {
    width: u32,
    height: u32,
}

impl PhysicalSize {
    #[must_use]
    pub const fn new(width: u32, height: u32) -> Self {
        Self { width, height }
    }

    #[must_use]
    pub const fn width(&self) -> u32 {
        self.width
    }

    #[must_use]
    pub const fn height(&self) -> u32 {
        self.height
    }
}

/// Logical 2D rectangle in screen points.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Rect {
    x: i32,
    y: i32,
    width: u32,
    height: u32,
}

impl Rect {
    #[must_use]
    pub const fn new(x: i32, y: i32, width: u32, height: u32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    #[must_use]
    pub const fn x(&self) -> i32 {
        self.x
    }

    #[must_use]
    pub const fn y(&self) -> i32 {
        self.y
    }

    #[must_use]
    pub const fn width(&self) -> u32 {
        self.width
    }

    #[must_use]
    pub const fn height(&self) -> u32 {
        self.height
    }

    /// Converts logical point dimensions into physical pixel dimensions using `scale_factor_milli`.
    #[must_use]
    pub fn to_physical_px(&self, scale_factor_milli: u32) -> PhysicalSize {
        let scale = u64::from(scale_factor_milli.max(1));
        let w = (u64::from(self.width) * scale + 500) / 1000;
        let h = (u64::from(self.height) * scale + 500) / 1000;
        PhysicalSize::new(
            u32::try_from(w).unwrap_or(u32::MAX),
            u32::try_from(h).unwrap_or(u32::MAX),
        )
    }
}

/// Cross-platform window identifier pairing owning process ID and OS window handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct WindowId {
    pid: i32,
    os_window_id: u64,
}

impl WindowId {
    #[must_use]
    pub const fn new(pid: i32, os_window_id: u64) -> Self {
        Self { pid, os_window_id }
    }

    #[must_use]
    pub const fn pid(&self) -> i32 {
        self.pid
    }

    #[must_use]
    pub const fn os_window_id(&self) -> u64 {
        self.os_window_id
    }
}
