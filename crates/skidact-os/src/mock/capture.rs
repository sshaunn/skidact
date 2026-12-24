use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crate::capture::{
    CaptureOptions, CaptureTarget, DisplayBounds, DisplayId, DisplayInfo, RawFrame, ScreenCapture,
};
use crate::error::{OsError, PermissionKind};

#[derive(Debug)]
struct MockCaptureState {
    permitted: bool,
    displays: Vec<DisplayInfo>,
    windows: HashMap<(i32, u64), (u32, u32)>,
    fault: Option<OsError>,
    fill_byte: u8,
}

/// Deterministic in-memory [`ScreenCapture`] backend for tests and benchmarks.
#[derive(Debug, Clone)]
pub struct MockCapture {
    state: Arc<Mutex<MockCaptureState>>,
}

impl Default for MockCapture {
    fn default() -> Self {
        Self::new()
    }
}

impl MockCapture {
    pub fn new() -> Self {
        let default_display = DisplayInfo {
            id: DisplayId(1),
            bounds_points: DisplayBounds {
                x: 0,
                y: 0,
                width: 1920,
                height: 1080,
            },
            width_px: 1920,
            height_px: 1080,
            scale_factor_milli: 1000,
            refresh_hz: Some(60),
            is_primary: true,
        };
        Self {
            state: Arc::new(Mutex::new(MockCaptureState {
                permitted: true,
                displays: vec![default_display],
                windows: HashMap::new(),
                fault: None,
                fill_byte: 0xAA,
            })),
        }
    }

    pub fn set_permitted(&self, permitted: bool) {
        if let Ok(mut g) = self.state.lock() {
            g.permitted = permitted;
        }
    }

    pub fn set_displays(&self, displays: Vec<DisplayInfo>) {
        if let Ok(mut g) = self.state.lock() {
            g.displays = displays;
        }
    }

    pub fn add_window(&self, pid: i32, os_window_id: u64, width: u32, height: u32) {
        if let Ok(mut g) = self.state.lock() {
            g.windows.insert((pid, os_window_id), (width, height));
        }
    }

    pub fn set_fault(&self, fault: Option<OsError>) {
        if let Ok(mut g) = self.state.lock() {
            g.fault = fault;
        }
    }

    pub fn set_fill_byte(&self, fill_byte: u8) {
        if let Ok(mut g) = self.state.lock() {
            g.fill_byte = fill_byte;
        }
    }
}

impl ScreenCapture for MockCapture {
    fn is_permitted(&self) -> bool {
        self.state.lock().is_ok_and(|g| g.permitted)
    }

    fn active_displays(&self) -> Result<Vec<DisplayInfo>, OsError> {
        let g = self
            .state
            .lock()
            .map_err(|_| OsError::ActionFailed("mock capture mutex poisoned".into()))?;
        Ok(g.displays.clone())
    }

    fn list_displays(&self) -> Result<Vec<DisplayInfo>, OsError> {
        let g = self
            .state
            .lock()
            .map_err(|_| OsError::ActionFailed("mock capture mutex poisoned".into()))?;
        if !g.permitted {
            return Err(OsError::PermissionDenied(PermissionKind::ScreenCapture));
        }
        Ok(g.displays.clone())
    }

    fn capture(&self, target: CaptureTarget, options: CaptureOptions) -> Result<RawFrame, OsError> {
        let g = self
            .state
            .lock()
            .map_err(|_| OsError::ActionFailed("mock capture mutex poisoned".into()))?;
        if !g.permitted {
            return Err(OsError::PermissionDenied(PermissionKind::ScreenCapture));
        }
        if let Some(err) = &g.fault {
            return Err(err.clone());
        }

        let opts = options.clamp();
        let (raw_w, raw_h, scale_factor_milli) = match target {
            CaptureTarget::Display(did) => g
                .displays
                .iter()
                .find(|d| d.id == did)
                .map(|d| (d.width_px, d.height_px, d.scale_factor_milli))
                .ok_or_else(|| OsError::InvalidInput(format!("display {} not found", did.0)))?,
            CaptureTarget::Window { pid, os_window_id } => g
                .windows
                .get(&(pid, os_window_id))
                .copied()
                .map(|(w, h)| (w, h, 1000))
                .ok_or(OsError::WindowNotFound)?,
        };
        let (eff_w, eff_h, content_rect_points) = if let Some(src) = opts.source_rect {
            (src.width.max(1), src.height.max(1), Some(src))
        } else {
            (
                raw_w,
                raw_h,
                Some(DisplayBounds {
                    x: 0,
                    y: 0,
                    width: raw_w,
                    height: raw_h,
                }),
            )
        };

        let scale_w = (opts.max_width as f64) / (eff_w.max(1) as f64);
        let scale_h = (opts.max_height as f64) / (eff_h.max(1) as f64);
        let k = scale_w.min(scale_h).min(1.0);
        let width = ((eff_w.max(1) as f64) * k).round().max(1.0) as u32;
        let height = ((eff_h.max(1) as f64) * k).round().max(1.0) as u32;

        let bytes_per_row = width
            .checked_mul(4)
            .ok_or_else(|| OsError::ActionFailed("bytes_per_row overflow".into()))?;
        let total_bytes = (bytes_per_row as usize)
            .checked_mul(height as usize)
            .ok_or_else(|| OsError::ActionFailed("frame size overflow".into()))?;
        if total_bytes > opts.max_bytes {
            return Err(OsError::InvalidInput(format!(
                "frame size {total_bytes} exceeds max_bytes {}",
                opts.max_bytes
            )));
        }

        Ok(RawFrame {
            width,
            height,
            bytes_per_row,
            pixel_format: opts.pixel_format,
            color_space: opts.color_space,
            content_rect_points,
            scale_factor_milli,
            data: vec![g.fill_byte; total_bytes],
        })
    }
}
