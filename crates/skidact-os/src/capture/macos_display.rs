use core_graphics::display::CGDisplay;

use crate::capture::{DisplayBounds, DisplayId, DisplayInfo};
use crate::error::OsError;

/// Queries active displays and their geometry via CoreGraphics without requiring ScreenCapture TCC.
pub(crate) fn fast_active_displays() -> Result<Vec<DisplayInfo>, OsError> {
    let ids = CGDisplay::active_displays()
        .map_err(|code| OsError::ActionFailed(format!("CGDisplay::active_displays: {code}")))?;
    let mut out = Vec::with_capacity(ids.len());
    for raw_id in ids {
        let disp = CGDisplay::new(raw_id);
        let bounds = disp.bounds();
        let width_pt = bounds.size.width.max(0.0).round() as u32;
        let height_pt = bounds.size.height.max(0.0).round() as u32;
        let mode = disp.display_mode();
        let (width_px, height_px, refresh_hz) = match mode {
            Some(ref m) => (
                u32::try_from(m.pixel_width()).unwrap_or(width_pt),
                u32::try_from(m.pixel_height()).unwrap_or(height_pt),
                Some(m.refresh_rate().round() as u32).filter(|&hz| hz > 0),
            ),
            None => (
                u32::try_from(disp.pixels_wide()).unwrap_or(width_pt),
                u32::try_from(disp.pixels_high()).unwrap_or(height_pt),
                None,
            ),
        };
        let scale_factor_milli = if width_pt > 0 {
            ((f64::from(width_px) / f64::from(width_pt)) * 1000.0)
                .round()
                .max(1000.0) as u32
        } else {
            1000
        };
        out.push(DisplayInfo {
            id: DisplayId(raw_id),
            bounds_points: DisplayBounds {
                x: bounds.origin.x.round() as i32,
                y: bounds.origin.y.round() as i32,
                width: width_pt,
                height: height_pt,
            },
            width_px,
            height_px,
            scale_factor_milli,
            refresh_hz,
            is_primary: disp.is_main(),
        });
    }
    Ok(out)
}
