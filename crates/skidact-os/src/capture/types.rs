use crate::{CoordinateSpace, DisplayId, WindowId};

pub type DisplayBounds = crate::Rect;

/// Metadata describing a physical or virtual display.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct DisplayInfo {
    id: DisplayId,
    bounds: DisplayBounds,
    width_px: u32,
    height_px: u32,
    scale_factor_milli: u32,
    refresh_hz: Option<u32>,
    is_primary: bool,
    #[cfg_attr(feature = "serde", serde(default = "CoordinateSpace::virtual_logical"))]
    coordinate_space: CoordinateSpace,
}

impl DisplayInfo {
    #[must_use]
    pub const fn new(
        id: DisplayId,
        bounds: DisplayBounds,
        width_px: u32,
        height_px: u32,
        scale_factor_milli: u32,
        refresh_hz: Option<u32>,
        is_primary: bool,
    ) -> Self {
        Self {
            id,
            bounds,
            width_px,
            height_px,
            scale_factor_milli,
            refresh_hz,
            is_primary,
            coordinate_space: CoordinateSpace::virtual_logical(),
        }
    }

    #[must_use]
    pub fn with_coordinate_space(mut self, coordinate_space: CoordinateSpace) -> Self {
        self.coordinate_space = coordinate_space;
        self
    }

    #[must_use]
    pub const fn id(&self) -> &DisplayId {
        &self.id
    }

    #[must_use]
    pub const fn bounds(&self) -> DisplayBounds {
        self.bounds
    }

    #[must_use]
    pub const fn coordinate_space(&self) -> &CoordinateSpace {
        &self.coordinate_space
    }

    #[must_use]
    pub const fn width_px(&self) -> u32 {
        self.width_px
    }

    #[must_use]
    pub const fn height_px(&self) -> u32 {
        self.height_px
    }

    #[must_use]
    pub const fn scale_factor_milli(&self) -> u32 {
        self.scale_factor_milli
    }

    #[must_use]
    pub const fn refresh_hz(&self) -> Option<u32> {
        self.refresh_hz
    }

    #[must_use]
    pub const fn is_primary(&self) -> bool {
        self.is_primary
    }

    #[must_use]
    pub fn scale_factor(&self) -> f64 {
        f64::from(self.scale_factor_milli) / 1000.0
    }
}

/// Target surface for a screen capture operation.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum CaptureTarget {
    Display(DisplayId),
    Window(WindowId),
}

impl From<WindowId> for CaptureTarget {
    fn from(w: WindowId) -> Self {
        Self::Window(w)
    }
}

impl From<DisplayId> for CaptureTarget {
    fn from(d: DisplayId) -> Self {
        Self::Display(d)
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

/// Default maximum capture width in pixels.
pub const DEFAULT_MAX_CAPTURE_WIDTH: u32 = 4096;
/// Default maximum capture height in pixels.
pub const DEFAULT_MAX_CAPTURE_HEIGHT: u32 = 4096;
/// Default maximum captured frame buffer size in bytes (64 MiB).
pub const DEFAULT_MAX_CAPTURE_BYTES: usize = 64 * 1024 * 1024;
/// Default capture timeout in milliseconds.
pub const DEFAULT_CAPTURE_TIMEOUT_MS: u64 = 5_000;

/// Bounded options controlling screen capture output and timeouts.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct CaptureOptions {
    pixel_format: PixelFormat,
    color_space: ColorSpace,
    include_cursor: bool,
    source_rect: Option<DisplayBounds>,
    max_width: u32,
    max_height: u32,
    max_bytes: usize,
    timeout_ms: u64,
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
    #[must_use]
    pub const fn with_pixel_format(mut self, pixel_format: PixelFormat) -> Self {
        self.pixel_format = pixel_format;
        self
    }

    #[must_use]
    pub const fn with_color_space(mut self, color_space: ColorSpace) -> Self {
        self.color_space = color_space;
        self
    }

    #[must_use]
    pub const fn with_include_cursor(mut self, include_cursor: bool) -> Self {
        self.include_cursor = include_cursor;
        self
    }

    #[must_use]
    pub const fn with_source_rect(mut self, source_rect: Option<DisplayBounds>) -> Self {
        self.source_rect = source_rect;
        self
    }

    #[must_use]
    pub const fn with_max_width(mut self, max_width: u32) -> Self {
        self.max_width = max_width;
        self
    }

    #[must_use]
    pub const fn with_max_height(mut self, max_height: u32) -> Self {
        self.max_height = max_height;
        self
    }

    #[must_use]
    pub const fn with_max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_bytes = max_bytes;
        self
    }

    #[must_use]
    pub const fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = timeout_ms;
        self
    }

    #[must_use]
    pub const fn pixel_format(&self) -> PixelFormat {
        self.pixel_format
    }

    #[must_use]
    pub const fn color_space(&self) -> ColorSpace {
        self.color_space
    }

    #[must_use]
    pub const fn include_cursor(&self) -> bool {
        self.include_cursor
    }

    #[must_use]
    pub const fn source_rect(&self) -> Option<DisplayBounds> {
        self.source_rect
    }

    #[must_use]
    pub const fn max_width(&self) -> u32 {
        self.max_width
    }

    #[must_use]
    pub const fn max_height(&self) -> u32 {
        self.max_height
    }

    #[must_use]
    pub const fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    #[must_use]
    pub const fn timeout_ms(&self) -> u64 {
        self.timeout_ms
    }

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
