use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use crate::capture::{
    CaptureOptions, CaptureTarget, DisplayBounds, DisplayId, DisplayInfo, RawFrame, ScreenCapture,
    plan_capture_frame,
};
use crate::error::{OsError, OsErrorKind, PermissionKind};

#[derive(Debug)]
struct MockCaptureState {
    permitted: bool,
    displays: Vec<DisplayInfo>,
    windows: HashMap<(i32, u64), (u32, u32)>,
    fault: Option<(OsErrorKind, String)>,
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
    #[must_use]
    pub fn new() -> Self {
        let default_display = DisplayInfo::new(
            DisplayId::from_raw(1),
            DisplayBounds::new(0, 0, 1920, 1080),
            1920,
            1080,
            1000,
            Some(60),
            true,
        );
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
            g.fault = fault.map(|e| (e.kind(), e.to_string()));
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
            .map_err(|_| OsError::action_failed("mock capture mutex poisoned"))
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
            return Err(OsError::permission_denied(PermissionKind::ScreenCapture));
        }
        if let Some((kind, ref msg)) = g.fault {
            return Err(OsError::with_message(kind, msg.clone()));
        }

        let opts = options.clamp();
        let (origin_x, origin_y, full_w_pt, full_h_pt, scale_factor_milli) = match target {
            CaptureTarget::Display(did) => g
                .displays
                .iter()
                .find(|d| d.id() == did)
                .map(|d| {
                    let b = d.bounds_points();
                    (
                        b.x(),
                        b.y(),
                        b.width().max(1),
                        b.height().max(1),
                        d.scale_factor_milli().max(1000),
                    )
                })
                .ok_or_else(|| OsError::invalid_input(format!("display {did} not found")))?,
            CaptureTarget::Window(wid) => g
                .windows
                .get(&(wid.pid(), wid.os_window_id()))
                .copied()
                .map(|(w, h)| (0, 0, w.max(1), h.max(1), 1000))
                .ok_or_else(OsError::window_not_found)?,
        };
        let plan = plan_capture_frame(
            origin_x,
            origin_y,
            full_w_pt,
            full_h_pt,
            f64::from(scale_factor_milli) / 1000.0,
            &opts,
        )?;

        Ok(RawFrame::new(
            plan.cap_w,
            plan.cap_h,
            plan.bytes_per_row,
            opts.pixel_format(),
            opts.color_space(),
            skidact_core::SharedBytes::from(vec![g.fill_byte; plan.total_bytes]),
        )
        .with_content_rect_points(Some(plan.content_rect))
        .with_scale_factor_milli(plan.scale_factor_milli))
    }
}
