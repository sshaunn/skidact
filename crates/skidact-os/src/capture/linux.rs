use skidact_core::SharedBytes;
use x11rb::connection::Connection as _;
use x11rb::protocol::randr::{self, ConnectionExt as _};
use x11rb::protocol::xproto::{ConnectionExt as _, ImageFormat};
use x11rb::rust_connection::RustConnection;

use crate::capture::{
    CaptureOptions, CaptureTarget, ColorSpace, DisplayBounds, DisplayId, DisplayInfo, PixelFormat,
    RawFrame, ScreenCapture, plan_capture_frame,
};
use crate::error::{OsError, PermissionKind};

#[derive(Debug, Default, Clone, Copy)]
pub struct NativeScreenCapture;

impl NativeScreenCapture {
    #[must_use]
    pub fn new() -> Self {
        Self
    }

    fn connect() -> Result<(RustConnection, usize), OsError> {
        x11rb::connect(None).map_err(|_| OsError::permission_denied(PermissionKind::ScreenCapture))
    }
}

impl ScreenCapture for NativeScreenCapture {
    fn is_permitted(&self) -> bool {
        x11rb::connect(None).is_ok()
    }

    fn active_displays(&self) -> Result<Vec<DisplayInfo>, OsError> {
        let (conn, screen_num) = Self::connect()?;
        let screen = conn
            .setup()
            .roots
            .get(screen_num)
            .ok_or_else(|| OsError::action_failed("missing x11 screen"))?;
        let root = screen.root;
        let primary_out = conn
            .randr_get_output_primary(root)
            .ok()
            .and_then(|c| c.reply().ok())
            .map(|r| r.output);

        let mut displays = Vec::new();
        if let Some(res) = conn
            .randr_get_screen_resources_current(root)
            .ok()
            .and_then(|c| c.reply().ok())
        {
            for &output in &res.outputs {
                let Some(info) = conn
                    .randr_get_output_info(output, res.config_timestamp)
                    .ok()
                    .and_then(|c| c.reply().ok())
                else {
                    continue;
                };
                if info.connection != randr::Connection::CONNECTED || info.crtc == 0 {
                    continue;
                }
                let Some(crtc) = conn
                    .randr_get_crtc_info(info.crtc, res.config_timestamp)
                    .ok()
                    .and_then(|c| c.reply().ok())
                else {
                    continue;
                };
                if crtc.width == 0 || crtc.height == 0 {
                    continue;
                }
                let refresh_hz = res.modes.iter().find(|m| m.id == crtc.mode).and_then(|m| {
                    let denom = u64::from(m.htotal).saturating_mul(u64::from(m.vtotal));
                    if denom == 0 {
                        None
                    } else {
                        u32::try_from((u64::from(m.dot_clock) + denom / 2) / denom).ok()
                    }
                });
                let is_primary = primary_out == Some(output) || displays.is_empty();
                let w = u32::from(crtc.width);
                let h = u32::from(crtc.height);
                displays.push(DisplayInfo::new(
                    DisplayId::from_raw(u64::from(output)),
                    DisplayBounds::new(i32::from(crtc.x), i32::from(crtc.y), w, h),
                    w,
                    h,
                    1000,
                    refresh_hz,
                    is_primary,
                ));
            }
        }

        if displays.is_empty() {
            let w = u32::from(screen.width_in_pixels);
            let h = u32::from(screen.height_in_pixels);
            displays.push(DisplayInfo::new(
                DisplayId::from_raw(u64::from(root)),
                DisplayBounds::new(0, 0, w, h),
                w,
                h,
                1000,
                None,
                true,
            ));
        }

        Ok(displays)
    }

    fn capture(&self, target: CaptureTarget, options: CaptureOptions) -> Result<RawFrame, OsError> {
        let (conn, screen_num) = Self::connect()?;
        let root = conn
            .setup()
            .roots
            .get(screen_num)
            .ok_or_else(|| OsError::action_failed("missing x11 screen"))?
            .root;

        let (drawable, local_x, local_y, plan) = match target {
            CaptureTarget::Display(did) => {
                let displays = self.active_displays()?;
                let disp = displays
                    .into_iter()
                    .find(|d| d.id() == did)
                    .ok_or_else(|| OsError::invalid_input("unknown display id"))?;
                let b = disp.bounds_points();
                let plan = plan_capture_frame(b.x(), b.y(), b.width(), b.height(), 1.0, &options)?;
                (root, plan.content_rect.x(), plan.content_rect.y(), plan)
            }
            CaptureTarget::Window(wid) => {
                let win = u32::try_from(wid.os_window_id())
                    .ok()
                    .filter(|&w| w != 0)
                    .ok_or_else(OsError::window_not_found)?;
                let geom = conn
                    .get_geometry(win)
                    .map_err(|_| OsError::window_not_found())?
                    .reply()
                    .map_err(|_| OsError::window_not_found())?;
                let tr = conn
                    .translate_coordinates(win, root, 0, 0)
                    .map_err(|_| OsError::window_not_found())?
                    .reply()
                    .map_err(|_| OsError::window_not_found())?;
                let plan = plan_capture_frame(
                    i32::from(tr.dst_x),
                    i32::from(tr.dst_y),
                    u32::from(geom.width),
                    u32::from(geom.height),
                    1.0,
                    &options,
                )?;
                let lx = options.source_rect().map_or(0, |r| r.x());
                let ly = options.source_rect().map_or(0, |r| r.y());
                (win, lx, ly, plan)
            }
        };

        let src_w = plan.content_rect.width();
        let src_h = plan.content_rect.height();
        let img = conn
            .get_image(
                ImageFormat::Z_PIXMAP,
                drawable,
                i16::try_from(local_x).map_err(|_| OsError::invalid_input("x overflow"))?,
                i16::try_from(local_y).map_err(|_| OsError::invalid_input("y overflow"))?,
                u16::try_from(src_w).map_err(|_| OsError::invalid_input("width overflow"))?,
                u16::try_from(src_h).map_err(|_| OsError::invalid_input("height overflow"))?,
                !0,
            )?
            .reply()?;

        let buf = convert_zpixmap(
            &img.data,
            img.depth,
            src_w,
            src_h,
            plan.cap_w,
            plan.cap_h,
            options.pixel_format(),
        )?;
        let bytes_per_row = plan
            .cap_w
            .checked_mul(4)
            .ok_or_else(|| OsError::action_failed("bytes_per_row overflow"))?;

        Ok(RawFrame::new(
            plan.cap_w,
            plan.cap_h,
            bytes_per_row,
            options.pixel_format(),
            ColorSpace::Srgb,
            SharedBytes::from(buf),
        )
        .with_content_rect_points(Some(plan.content_rect))
        .with_scale_factor_milli(plan.scale_factor_milli))
    }
}

fn convert_zpixmap(
    raw: &[u8],
    depth: u8,
    src_w: u32,
    src_h: u32,
    dst_w: u32,
    dst_h: u32,
    fmt: PixelFormat,
) -> Result<Vec<u8>, OsError> {
    let expected = (src_w as usize)
        .saturating_mul(src_h as usize)
        .saturating_mul(4);
    if raw.len() < expected {
        return Err(OsError::action_failed("truncated X11 ZPixmap image"));
    }
    let out_len = (dst_w as usize)
        .saturating_mul(dst_h as usize)
        .saturating_mul(4);
    let mut out = vec![0u8; out_len];
    let opaque = depth == 24;

    for dy in 0..dst_h {
        let sy = (u64::from(dy) * u64::from(src_h)) / u64::from(dst_h.max(1));
        for dx in 0..dst_w {
            let sx = (u64::from(dx) * u64::from(src_w)) / u64::from(dst_w.max(1));
            let s_off = ((sy as usize) * (src_w as usize) + (sx as usize)) * 4;
            let d_off = ((dy as usize) * (dst_w as usize) + (dx as usize)) * 4;
            let b = raw.get(s_off).copied().unwrap_or(0);
            let g = raw.get(s_off + 1).copied().unwrap_or(0);
            let r = raw.get(s_off + 2).copied().unwrap_or(0);
            let a = if opaque {
                255
            } else {
                raw.get(s_off + 3).copied().unwrap_or(255)
            };
            let (c0, c1, c2, c3) = match fmt {
                PixelFormat::Bgra8 => (b, g, r, a),
                PixelFormat::Rgba8 => (r, g, b, a),
            };
            if let Some(dst) = out.get_mut(d_off..d_off + 4) {
                dst.copy_from_slice(&[c0, c1, c2, c3]);
            }
        }
    }
    Ok(out)
}
