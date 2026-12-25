#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
mod macos_display;

use core::fmt;

use skidact_core::SharedBytes;

#[cfg(not(target_os = "macos"))]
pub use crate::stub::StubScreenCapture as NativeScreenCapture;
#[cfg(target_os = "macos")]
pub use macos::NativeScreenCapture;

use crate::error::OsError;

/// Default maximum capture width in pixels.
pub const DEFAULT_MAX_CAPTURE_WIDTH: u32 = 4096;
/// Default maximum capture height in pixels.
pub const DEFAULT_MAX_CAPTURE_HEIGHT: u32 = 4096;
/// Default maximum captured frame buffer size in bytes (64 MiB).
pub const DEFAULT_MAX_CAPTURE_BYTES: usize = 64 * 1024 * 1024;
/// Default capture timeout in milliseconds.
pub const DEFAULT_CAPTURE_TIMEOUT_MS: u64 = 5_000;

/// Opaque platform-agnostic display identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct DisplayId(u64);

impl DisplayId {
    #[must_use]
    pub const fn from_raw(id: u64) -> Self {
        Self(id)
    }

    #[must_use]
    pub const fn as_raw(&self) -> u64 {
        self.0
    }
}

impl fmt::Display for DisplayId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Logical display bounds in screen points.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct DisplayBounds {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

impl DisplayBounds {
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

/// Metadata describing a physical or virtual display.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct DisplayInfo {
    pub id: DisplayId,
    pub bounds_points: DisplayBounds,
    pub width_px: u32,
    pub height_px: u32,
    pub scale_factor_milli: u32,
    pub refresh_hz: Option<u32>,
    pub is_primary: bool,
}

impl DisplayInfo {
    #[must_use]
    pub fn scale_factor(&self) -> f64 {
        f64::from(self.scale_factor_milli) / 1000.0
    }
}

/// Target surface for a screen capture operation.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum CaptureTarget {
    Display(DisplayId),
    Window { pid: i32, os_window_id: u64 },
}

#[cfg(feature = "ax")]
impl From<crate::ax::WindowId> for CaptureTarget {
    fn from(w: crate::ax::WindowId) -> Self {
        Self::Window {
            pid: w.pid(),
            os_window_id: w.os_window_id(),
        }
    }
}

/// Pixel layout of a captured frame buffer.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum PixelFormat {
    Rgba8,
    Bgra8,
}

/// Color space of a captured frame buffer.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum ColorSpace {
    Srgb,
    DisplayP3,
    Unknown,
}

/// Bounded options controlling screen capture output and timeouts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct CaptureOptions {
    pub pixel_format: PixelFormat,
    pub color_space: ColorSpace,
    pub include_cursor: bool,
    pub source_rect: Option<DisplayBounds>,
    pub max_width: u32,
    pub max_height: u32,
    pub max_bytes: usize,
    pub timeout_ms: u64,
}

impl Default for CaptureOptions {
    fn default() -> Self {
        Self {
            pixel_format: PixelFormat::Rgba8,
            color_space: ColorSpace::Srgb,
            include_cursor: false,
            source_rect: None,
            max_width: DEFAULT_MAX_CAPTURE_WIDTH,
            max_height: DEFAULT_MAX_CAPTURE_HEIGHT,
            max_bytes: DEFAULT_MAX_CAPTURE_BYTES,
            timeout_ms: DEFAULT_CAPTURE_TIMEOUT_MS,
        }
    }
}

impl CaptureOptions {
    /// Clamps dimensions, buffer limits, and timeouts to safe bounds.
    #[must_use]
    pub fn clamp(self) -> Self {
        Self {
            pixel_format: self.pixel_format,
            color_space: self.color_space,
            include_cursor: self.include_cursor,
            source_rect: self.source_rect,
            max_width: self.max_width.clamp(1, 8192),
            max_height: self.max_height.clamp(1, 8192),
            max_bytes: self.max_bytes.clamp(4, 128 * 1024 * 1024),
            timeout_ms: self.timeout_ms.clamp(50, 60_000),
        }
    }
}

/// Compact raw pixel buffer produced by a screen capture.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct RawFrame {
    pub width: u32,
    pub height: u32,
    pub bytes_per_row: u32,
    pub pixel_format: PixelFormat,
    pub color_space: ColorSpace,
    pub content_rect_points: Option<DisplayBounds>,
    pub scale_factor_milli: u32,
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_bytes"))]
    pub data: SharedBytes,
}

impl RawFrame {
    #[must_use]
    pub fn scale_factor(&self) -> f64 {
        f64::from(self.scale_factor_milli) / 1000.0
    }
}

/// Cross-platform screen capture interface.
pub trait ScreenCapture: Send + Sync {
    fn is_permitted(&self) -> bool;
    fn active_displays(&self) -> Result<Vec<DisplayInfo>, OsError>;
    fn list_displays(&self) -> Result<Vec<DisplayInfo>, OsError>;
    fn capture(&self, target: CaptureTarget, options: CaptureOptions) -> Result<RawFrame, OsError>;
}
