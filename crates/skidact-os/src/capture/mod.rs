#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
mod macos_display;

#[cfg(target_os = "macos")]
pub use macos::NativeScreenCapture;

use serde::{Deserialize, Serialize};

use crate::error::OsError;

/// Default maximum capture width in pixels.
pub const DEFAULT_MAX_CAPTURE_WIDTH: u32 = 4096;
/// Default maximum capture height in pixels.
pub const DEFAULT_MAX_CAPTURE_HEIGHT: u32 = 4096;
/// Default maximum captured frame buffer size in bytes (64 MiB).
pub const DEFAULT_MAX_CAPTURE_BYTES: usize = 64 * 1024 * 1024;
/// Default capture timeout in milliseconds.
pub const DEFAULT_CAPTURE_TIMEOUT_MS: u64 = 5_000;

/// Platform-agnostic display identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DisplayId(pub u32);

/// Logical display bounds in screen points.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayBounds {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

/// Metadata describing a physical or virtual display.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayInfo {
    pub id: DisplayId,
    pub bounds_points: DisplayBounds,
    pub width_px: u32,
    pub height_px: u32,
    pub scale_factor_milli: u32,
    pub refresh_hz: Option<u32>,
    pub is_primary: bool,
}

/// Target surface for a screen capture operation.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CaptureTarget {
    Display(DisplayId),
    Window { pid: i32, os_window_id: u64 },
}

#[cfg(feature = "ax")]
impl From<crate::ax::WindowId> for CaptureTarget {
    fn from(w: crate::ax::WindowId) -> Self {
        Self::Window {
            pid: w.pid,
            os_window_id: w.os_window_id,
        }
    }
}

/// Pixel layout of a captured frame buffer.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PixelFormat {
    Rgba8,
    Bgra8,
}

/// Color space of a captured frame buffer.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ColorSpace {
    Srgb,
    DisplayP3,
    Unknown,
}

/// Bounded options controlling screen capture output and timeouts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawFrame {
    pub width: u32,
    pub height: u32,
    pub bytes_per_row: u32,
    pub pixel_format: PixelFormat,
    pub color_space: ColorSpace,
    pub content_rect_points: Option<DisplayBounds>,
    pub scale_factor_milli: u32,
    pub data: Vec<u8>,
}

/// Cross-platform screen capture interface.
pub trait ScreenCapture: Send + Sync {
    fn is_permitted(&self) -> bool;
    fn active_displays(&self) -> Result<Vec<DisplayInfo>, OsError>;
    fn list_displays(&self) -> Result<Vec<DisplayInfo>, OsError>;
    fn capture(&self, target: CaptureTarget, options: CaptureOptions) -> Result<RawFrame, OsError>;
}
