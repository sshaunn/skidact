use skidact_core::SharedBytes;

use crate::CoordinateSpace;
use crate::capture::types::{ColorSpace, DisplayBounds, PixelFormat};

/// Compact raw pixel buffer produced by a screen capture.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct RawFrame {
    width: u32,
    height: u32,
    bytes_per_row: u32,
    pixel_format: PixelFormat,
    color_space: ColorSpace,
    content_rect_points: Option<DisplayBounds>,
    scale_factor_milli: u32,
    #[cfg_attr(feature = "serde", serde(default = "CoordinateSpace::virtual_logical"))]
    coordinate_space: CoordinateSpace,
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_bytes"))]
    data: SharedBytes,
}

impl RawFrame {
    #[must_use]
    pub const fn new(
        width: u32,
        height: u32,
        bytes_per_row: u32,
        pixel_format: PixelFormat,
        color_space: ColorSpace,
        data: SharedBytes,
    ) -> Self {
        Self {
            width,
            height,
            bytes_per_row,
            pixel_format,
            color_space,
            content_rect_points: None,
            scale_factor_milli: 1000,
            coordinate_space: CoordinateSpace::virtual_logical(),
            data,
        }
    }

    #[must_use]
    pub fn with_coordinate_space(mut self, coordinate_space: CoordinateSpace) -> Self {
        self.coordinate_space = coordinate_space;
        self
    }

    #[must_use]
    pub const fn coordinate_space(&self) -> &CoordinateSpace {
        &self.coordinate_space
    }

    #[must_use]
    pub const fn with_content_rect_points(
        mut self,
        content_rect_points: Option<DisplayBounds>,
    ) -> Self {
        self.content_rect_points = content_rect_points;
        self
    }

    #[must_use]
    pub const fn with_scale_factor_milli(mut self, scale_factor_milli: u32) -> Self {
        self.scale_factor_milli = scale_factor_milli;
        self
    }

    #[must_use]
    pub const fn width(&self) -> u32 {
        self.width
    }

    #[must_use]
    pub const fn height(&self) -> u32 {
        self.height
    }

    #[must_use]
    pub const fn bytes_per_row(&self) -> u32 {
        self.bytes_per_row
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
    pub const fn content_rect_points(&self) -> Option<DisplayBounds> {
        self.content_rect_points
    }

    #[must_use]
    pub const fn scale_factor_milli(&self) -> u32 {
        self.scale_factor_milli
    }

    #[must_use]
    pub fn scale_factor(&self) -> f64 {
        f64::from(self.scale_factor_milli) / 1000.0
    }

    #[must_use]
    pub const fn data(&self) -> &SharedBytes {
        &self.data
    }

    #[must_use]
    pub fn into_data(self) -> SharedBytes {
        self.data
    }
}
