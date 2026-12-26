mod frame;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
mod macos_display;
mod types;

use std::sync::Arc;

pub use crate::WindowId;
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub use crate::stub::StubScreenCapture as NativeScreenCapture;
pub use frame::RawFrame;
#[cfg(target_os = "linux")]
pub use linux::NativeScreenCapture;
#[cfg(target_os = "macos")]
pub use macos::NativeScreenCapture;
pub use types::{
    CaptureOptions, CaptureTarget, ColorSpace, DEFAULT_CAPTURE_TIMEOUT_MS,
    DEFAULT_MAX_CAPTURE_BYTES, DEFAULT_MAX_CAPTURE_HEIGHT, DEFAULT_MAX_CAPTURE_WIDTH,
    DisplayBounds, DisplayId, DisplayInfo, PixelFormat,
};

use crate::error::{OsError, PermissionKind};

#[cfg(any(target_os = "macos", target_os = "linux", feature = "mock"))]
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

#[cfg(any(target_os = "macos", target_os = "linux", feature = "mock"))]
pub(crate) fn plan_capture_frame(
    origin_x: i32,
    origin_y: i32,
    full_w_pt: u32,
    full_h_pt: u32,
    scale: f64,
    opts: &CaptureOptions,
) -> Result<CapturePlan, OsError> {
    let (local_rect, validated_crop) = if let Some(src) = opts.source_rect() {
        if src.x() < 0 || src.y() < 0 || src.width() == 0 || src.height() == 0 {
            return Err(OsError::invalid_input("invalid source_rect dimensions"));
        }
        let end_x = u32::try_from(src.x())
            .ok()
            .and_then(|x| x.checked_add(src.width()))
            .ok_or_else(|| OsError::invalid_input("source_rect x overflow"))?;
        let end_y = u32::try_from(src.y())
            .ok()
            .and_then(|y| y.checked_add(src.height()))
            .ok_or_else(|| OsError::invalid_input("source_rect y overflow"))?;
        if end_x > full_w_pt || end_y > full_h_pt {
            return Err(OsError::invalid_input(format!(
                "source_rect ({},{} {}x{}) exceeds target {}x{}",
                src.x(),
                src.y(),
                src.width(),
                src.height(),
                full_w_pt,
                full_h_pt
            )));
        }
        (src, Some(src))
    } else {
        (DisplayBounds::new(0, 0, full_w_pt, full_h_pt), None)
    };
    let content_rect = DisplayBounds::new(
        origin_x.saturating_add(local_rect.x()),
        origin_y.saturating_add(local_rect.y()),
        local_rect.width(),
        local_rect.height(),
    );
    let raw_w = (f64::from(local_rect.width()) * scale).round().max(1.0) as u32;
    let raw_h = (f64::from(local_rect.height()) * scale).round().max(1.0) as u32;
    let k = ((opts.max_width() as f64) / (raw_w as f64))
        .min((opts.max_height() as f64) / (raw_h as f64))
        .min(1.0);
    let cap_w = ((raw_w as f64) * k).round().max(1.0) as u32;
    let cap_h = ((raw_h as f64) * k).round().max(1.0) as u32;
    let bytes_per_row = cap_w
        .checked_mul(4)
        .ok_or_else(|| OsError::action_failed("bytes_per_row overflow"))?;
    let total_bytes = (bytes_per_row as usize)
        .checked_mul(cap_h as usize)
        .ok_or_else(|| OsError::action_failed("frame size overflow"))?;
    if total_bytes > opts.max_bytes() {
        return Err(OsError::invalid_input(format!(
            "capture size {total_bytes} exceeds max_bytes {}",
            opts.max_bytes()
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
            return Err(OsError::permission_denied(PermissionKind::ScreenCapture));
        }
        self.active_displays()
    }
    fn capture(&self, target: CaptureTarget, options: CaptureOptions) -> Result<RawFrame, OsError>;
}

impl<T: ScreenCapture + ?Sized> ScreenCapture for &T {
    fn is_permitted(&self) -> bool {
        (**self).is_permitted()
    }
    fn active_displays(&self) -> Result<Vec<DisplayInfo>, OsError> {
        (**self).active_displays()
    }
    fn list_displays(&self) -> Result<Vec<DisplayInfo>, OsError> {
        (**self).list_displays()
    }
    fn capture(&self, target: CaptureTarget, options: CaptureOptions) -> Result<RawFrame, OsError> {
        (**self).capture(target, options)
    }
}

impl<T: ScreenCapture + ?Sized> ScreenCapture for Box<T> {
    fn is_permitted(&self) -> bool {
        (**self).is_permitted()
    }
    fn active_displays(&self) -> Result<Vec<DisplayInfo>, OsError> {
        (**self).active_displays()
    }
    fn list_displays(&self) -> Result<Vec<DisplayInfo>, OsError> {
        (**self).list_displays()
    }
    fn capture(&self, target: CaptureTarget, options: CaptureOptions) -> Result<RawFrame, OsError> {
        (**self).capture(target, options)
    }
}

impl<T: ScreenCapture + ?Sized> ScreenCapture for Arc<T> {
    fn is_permitted(&self) -> bool {
        (**self).is_permitted()
    }
    fn active_displays(&self) -> Result<Vec<DisplayInfo>, OsError> {
        (**self).active_displays()
    }
    fn list_displays(&self) -> Result<Vec<DisplayInfo>, OsError> {
        (**self).list_displays()
    }
    fn capture(&self, target: CaptureTarget, options: CaptureOptions) -> Result<RawFrame, OsError> {
        (**self).capture(target, options)
    }
}
