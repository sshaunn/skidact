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
        let quarter_turn = (disp.rotation().round() as i32).rem_euclid(180) == 90;
        let (raw_w_px, raw_h_px, scale, refresh_hz) = match mode {
            Some(ref m) => {
                let mw = (m.width() as f64).max(1.0);
                let mpw = m.pixel_width() as f64;
                (
                    u32::try_from(m.pixel_width()).unwrap_or(width_pt),
                    u32::try_from(m.pixel_height()).unwrap_or(height_pt),
                    (mpw / mw).max(1.0),
                    Some(m.refresh_rate().round() as u32).filter(|&hz| hz > 0),
                )
            }
            None => {
                let pw = u32::try_from(disp.pixels_wide()).unwrap_or(width_pt);
                let ph = u32::try_from(disp.pixels_high()).unwrap_or(height_pt);
                let s = if width_pt > 0 {
                    (f64::from(pw) / f64::from(width_pt)).max(1.0)
                } else {
                    1.0
                };
                (pw, ph, s, None)
            }
        };
        let (width_px, height_px) = if quarter_turn {
            (raw_h_px, raw_w_px)
        } else {
            (raw_w_px, raw_h_px)
        };
        let scale_factor_milli = (scale * 1000.0).round().max(1000.0) as u32;
        out.push(DisplayInfo {
            id: DisplayId::from_raw(u64::from(raw_id)),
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
