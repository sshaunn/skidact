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

pub type DisplayBounds = crate::Rect;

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

#[cfg(any(target_os = "macos", feature = "mock"))]
pub(crate) struct CapturePlan {
    pub cap_w: u32,
    pub cap_h: u32,
    #[cfg(target_os = "macos")]
    pub scaled_down: bool,
    #[cfg(target_os = "macos")]
    pub validated_crop: Option<DisplayBounds>,
    pub content_rect: DisplayBounds,
    pub scale_factor_milli: u32,
    #[cfg(feature = "mock")]
    pub bytes_per_row: u32,
    #[cfg(feature = "mock")]
    pub total_bytes: usize,
}

#[cfg(any(target_os = "macos", feature = "mock"))]
pub(crate) fn plan_capture_frame(
    origin_x: i32,
    origin_y: i32,
    full_w_pt: u32,
    full_h_pt: u32,
    scale: f64,
    opts: &CaptureOptions,
) -> Result<CapturePlan, OsError> {
    let (local_rect, validated_crop) = if let Some(src) = opts.source_rect {
        if src.x < 0 || src.y < 0 || src.width == 0 || src.height == 0 {
            return Err(OsError::InvalidInput(
                "invalid source_rect dimensions".into(),
            ));
        }
        let end_x = u32::try_from(src.x)
            .ok()
            .and_then(|x| x.checked_add(src.width))
            .ok_or_else(|| OsError::InvalidInput("source_rect x overflow".into()))?;
        let end_y = u32::try_from(src.y)
            .ok()
            .and_then(|y| y.checked_add(src.height))
            .ok_or_else(|| OsError::InvalidInput("source_rect y overflow".into()))?;
        if end_x > full_w_pt || end_y > full_h_pt {
            return Err(OsError::InvalidInput(format!(
                "source_rect ({},{} {}x{}) exceeds target {}x{}",
                src.x, src.y, src.width, src.height, full_w_pt, full_h_pt
            )));
        }
        (src, Some(src))
    } else {
        (
            DisplayBounds {
                x: 0,
                y: 0,
                width: full_w_pt,
                height: full_h_pt,
            },
            None,
        )
    };
    let content_rect = DisplayBounds {
        x: origin_x.saturating_add(local_rect.x),
        y: origin_y.saturating_add(local_rect.y),
        width: local_rect.width,
        height: local_rect.height,
    };
    let raw_w = (f64::from(local_rect.width) * scale).round().max(1.0) as u32;
    let raw_h = (f64::from(local_rect.height) * scale).round().max(1.0) as u32;
    let k = ((opts.max_width as f64) / (raw_w as f64))
        .min((opts.max_height as f64) / (raw_h as f64))
        .min(1.0);
    let cap_w = ((raw_w as f64) * k).round().max(1.0) as u32;
    let cap_h = ((raw_h as f64) * k).round().max(1.0) as u32;
    let bytes_per_row = cap_w
        .checked_mul(4)
        .ok_or_else(|| OsError::ActionFailed("bytes_per_row overflow".into()))?;
    let total_bytes = (bytes_per_row as usize)
        .checked_mul(cap_h as usize)
        .ok_or_else(|| OsError::ActionFailed("frame size overflow".into()))?;
    if total_bytes > opts.max_bytes {
        return Err(OsError::InvalidInput(format!(
            "capture size {total_bytes} exceeds max_bytes {}",
            opts.max_bytes
        )));
    }
    #[cfg(not(target_os = "macos"))]
    let _ = validated_crop;
    Ok(CapturePlan {
        cap_w,
        cap_h,
        #[cfg(target_os = "macos")]
        scaled_down: k < 1.0,
        #[cfg(target_os = "macos")]
        validated_crop,
        content_rect,
        scale_factor_milli: (scale * 1000.0).round().max(1000.0) as u32,
        #[cfg(feature = "mock")]
        bytes_per_row,
        #[cfg(feature = "mock")]
        total_bytes,
    })
}

/// Cross-platform screen capture interface.
pub trait ScreenCapture: Send + Sync {
    fn is_permitted(&self) -> bool;
    fn active_displays(&self) -> Result<Vec<DisplayInfo>, OsError>;
    fn list_displays(&self) -> Result<Vec<DisplayInfo>, OsError> {
        if !self.is_permitted() {
            return Err(OsError::PermissionDenied(
                crate::error::PermissionKind::ScreenCapture,
            ));
        }
        self.active_displays()
    }
    fn capture(&self, target: CaptureTarget, options: CaptureOptions) -> Result<RawFrame, OsError>;
}
