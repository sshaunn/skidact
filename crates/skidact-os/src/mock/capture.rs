use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use crate::capture::{
    CaptureOptions, CaptureTarget, DisplayBounds, DisplayId, DisplayInfo, RawFrame, ScreenCapture,
    plan_capture_frame,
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
            id: DisplayId::from_raw(1),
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

    fn lock(&self) -> Result<MutexGuard<'_, MockCaptureState>, OsError> {
        self.state
            .lock()
            .map_err(|_| OsError::ActionFailed("mock capture mutex poisoned".into()))
    }
}

impl ScreenCapture for MockCapture {
    fn is_permitted(&self) -> bool {
        self.state.lock().is_ok_and(|g| g.permitted)
    }

    fn active_displays(&self) -> Result<Vec<DisplayInfo>, OsError> {
        Ok(self.lock()?.displays.clone())
    }

    fn capture(&self, target: CaptureTarget, options: CaptureOptions) -> Result<RawFrame, OsError> {
        let g = self.lock()?;
        if !g.permitted {
            return Err(OsError::PermissionDenied(PermissionKind::ScreenCapture));
        }
        if let Some(err) = &g.fault {
            return Err(err.clone());
        }

        let opts = options.clamp();
        let (origin_x, origin_y, full_w_pt, full_h_pt, scale_factor_milli) = match target {
            CaptureTarget::Display(did) => g
                .displays
                .iter()
                .find(|d| d.id == did)
                .map(|d| {
                    (
                        d.bounds_points.x,
                        d.bounds_points.y,
                        d.bounds_points.width.max(1),
                        d.bounds_points.height.max(1),
                        d.scale_factor_milli.max(1000),
                    )
                })
                .ok_or_else(|| OsError::InvalidInput(format!("display {did} not found")))?,
            CaptureTarget::Window { pid, os_window_id } => g
                .windows
                .get(&(pid, os_window_id))
                .copied()
                .map(|(w, h)| (0, 0, w.max(1), h.max(1), 1000))
                .ok_or(OsError::WindowNotFound)?,
        };
        let plan = plan_capture_frame(
            origin_x,
            origin_y,
            full_w_pt,
            full_h_pt,
            f64::from(scale_factor_milli) / 1000.0,
            &opts,
        )?;

        Ok(RawFrame {
            width: plan.cap_w,
            height: plan.cap_h,
            bytes_per_row: plan.bytes_per_row,
            pixel_format: opts.pixel_format,
            color_space: opts.color_space,
            content_rect_points: Some(plan.content_rect),
            scale_factor_milli: plan.scale_factor_milli,
            data: skidact_core::SharedBytes::from(vec![g.fill_byte; plan.total_bytes]),
        })
    }
}
