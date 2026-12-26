mod linux_pixel;

use std::fmt;
use std::sync::{Arc, Mutex};

use skidact_core::SharedBytes;
use x11rb::connection::Connection as _;
use x11rb::protocol::randr::{self, ConnectionExt as _};
use x11rb::protocol::xproto::{AtomEnum, ConnectionExt as _, ImageFormat, Screen};
use x11rb::rust_connection::RustConnection;

use crate::capture::linux_pixel::{PixelLayout, convert_zpixmap};
use crate::capture::{
    CaptureOptions, CaptureTarget, ColorSpace, DisplayBounds, DisplayId, DisplayInfo, RawFrame,
    ScreenCapture, plan_capture_frame,
};
use crate::error::{OsError, OsErrorKind};

struct PooledX11 {
    conn: RustConnection,
    screen_num: usize,
}

#[derive(Default, Clone)]
pub struct NativeScreenCapture {
    state: Arc<Mutex<Option<PooledX11>>>,
}

impl fmt::Debug for NativeScreenCapture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeScreenCapture")
            .finish_non_exhaustive()
    }
}

impl NativeScreenCapture {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn connect() -> Result<PooledX11, OsError> {
        let (conn, screen_num) =
            x11rb::connect(None).map_err(|_| OsError::unsupported_platform())?;
        let xwayland = conn
            .query_extension(b"XWAYLAND")
            .ok()
            .and_then(|c| c.reply().ok())
            .is_some_and(|r| r.present);
        if xwayland {
            return Err(OsError::unsupported_platform());
        }
        Ok(PooledX11 { conn, screen_num })
    }

    fn with_conn<T>(
        &self,
        mut f: impl FnMut(&RustConnection, usize) -> Result<T, OsError>,
    ) -> Result<T, OsError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| OsError::action_failed("capture connection lock poisoned"))?;
        if guard.is_none() {
            *guard = Some(Self::connect()?);
        }
        if let Some(ref pooled) = *guard {
            match f(&pooled.conn, pooled.screen_num) {
                Ok(v) => return Ok(v),
                Err(e) if e.kind() == OsErrorKind::ActionFailed => {
                    *guard = None;
                }
                Err(e) => return Err(e),
            }
        }
        let pooled = Self::connect()?;
        let res = f(&pooled.conn, pooled.screen_num);
        *guard = Some(pooled);
        res
    }
}

impl ScreenCapture for NativeScreenCapture {
    fn is_permitted(&self) -> bool {
        self.with_conn(|_, _| Ok(())).is_ok()
    }

    fn active_displays(&self) -> Result<Vec<DisplayInfo>, OsError> {
        self.with_conn(|conn, screen_num| {
            let screen = conn
                .setup()
                .roots
                .get(screen_num)
                .ok_or_else(|| OsError::action_failed("missing x11 screen"))?;
            let root = screen.root;
            let scale_milli = read_scale_factor_milli(conn, root);
            let primary_out = conn
                .randr_get_output_primary(root)
                .ok()
                .and_then(|c| c.reply().ok())
                .map(|r| r.output);

            let mut entries = collect_randr_displays(conn, root, primary_out, scale_milli);
            if let Some(first) = entries.first_mut()
                && !entries.iter().any(|d| d.is_primary())
            {
                *first = DisplayInfo::new(
                    first.id(),
                    first.bounds_points(),
                    first.width_px(),
                    first.height_px(),
                    first.scale_factor_milli(),
                    first.refresh_hz(),
                    true,
                );
            }

            if entries.is_empty() {
                let w = u32::from(screen.width_in_pixels);
                let h = u32::from(screen.height_in_pixels);
                entries.push(DisplayInfo::new(
                    DisplayId::from_raw(u64::from(root)),
                    DisplayBounds::new(0, 0, w, h),
                    w,
                    h,
                    scale_milli,
                    None,
                    true,
                ));
            }
            Ok(entries)
        })
    }

    fn capture(&self, target: CaptureTarget, options: CaptureOptions) -> Result<RawFrame, OsError> {
        let displays = match target {
            CaptureTarget::Display(_) => Some(self.active_displays()?),
            CaptureTarget::Window(_) => None,
        };
        self.with_conn(|conn, screen_num| {
            let screen = conn
                .setup()
                .roots
                .get(screen_num)
                .ok_or_else(|| OsError::action_failed("missing x11 screen"))?;
            let root = screen.root;

            let (drawable, local_x, local_y, plan, scale_milli) = match target {
                CaptureTarget::Display(did) => {
                    let disp = displays
                        .as_ref()
                        .and_then(|ds| ds.iter().find(|d| d.id() == did))
                        .ok_or_else(|| OsError::invalid_input("unknown display id"))?;
                    let b = disp.bounds_points();
                    let plan =
                        plan_capture_frame(b.x(), b.y(), b.width(), b.height(), 1.0, &options)?;
                    (
                        root,
                        plan.content_rect.x(),
                        plan.content_rect.y(),
                        plan,
                        disp.scale_factor_milli(),
                    )
                }
                CaptureTarget::Window(wid) => {
                    let (win, lx, ly, plan) = plan_window_capture(conn, screen, wid, &options)?;
                    (win, lx, ly, plan, read_scale_factor_milli(conn, root))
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

            let layout = PixelLayout::from_x11(conn, screen, img.depth, img.visual);
            let buf = convert_zpixmap(
                &img.data,
                &layout,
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
            .with_scale_factor_milli(scale_milli))
        })
    }
}

fn collect_randr_displays(
    conn: &RustConnection,
    root: u32,
    primary_out: Option<u32>,
    scale_milli: u32,
) -> Vec<DisplayInfo> {
    let mut displays = Vec::new();
    let Some(res) = conn
        .randr_get_screen_resources_current(root)
        .ok()
        .and_then(|c| c.reply().ok())
    else {
        return displays;
    };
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
            (u64::from(m.dot_clock) + denom / 2)
                .checked_div(denom)
                .and_then(|v| u32::try_from(v).ok())
        });
        let w = u32::from(crtc.width);
        let h = u32::from(crtc.height);
        displays.push(DisplayInfo::new(
            DisplayId::from_raw(u64::from(output)),
            DisplayBounds::new(i32::from(crtc.x), i32::from(crtc.y), w, h),
            w,
            h,
            scale_milli,
            refresh_hz,
            primary_out == Some(output),
        ));
    }
    displays
}

fn plan_window_capture(
    conn: &RustConnection,
    screen: &Screen,
    wid: crate::WindowId,
    options: &CaptureOptions,
) -> Result<(u32, i32, i32, crate::capture::CapturePlan), OsError> {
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
        .translate_coordinates(win, screen.root, 0, 0)
        .map_err(|_| OsError::window_not_found())?
        .reply()
        .map_err(|_| OsError::window_not_found())?;

    let wx0 = i32::from(tr.dst_x);
    let wy0 = i32::from(tr.dst_y);
    let wx1 = wx0.saturating_add(i32::from(geom.width));
    let wy1 = wy0.saturating_add(i32::from(geom.height));
    let vis_x0 = wx0.max(0);
    let vis_y0 = wy0.max(0);
    let vis_x1 = wx1.min(i32::from(screen.width_in_pixels));
    let vis_y1 = wy1.min(i32::from(screen.height_in_pixels));
    if vis_x1 <= vis_x0 || vis_y1 <= vis_y0 {
        return Err(OsError::invalid_input("window is completely offscreen"));
    }

    let clamped_w = u32::try_from(vis_x1 - vis_x0).unwrap_or(1);
    let clamped_h = u32::try_from(vis_y1 - vis_y0).unwrap_or(1);
    let plan = plan_capture_frame(vis_x0, vis_y0, clamped_w, clamped_h, 1.0, options)?;
    let lx = (vis_x0 - wx0).saturating_add(options.source_rect().map_or(0, |r| r.x()));
    let ly = (vis_y0 - wy0).saturating_add(options.source_rect().map_or(0, |r| r.y()));
    Ok((win, lx, ly, plan))
}

fn read_scale_factor_milli(conn: &RustConnection, root: u32) -> u32 {
    let Ok(cookie) = conn.get_property(
        false,
        root,
        AtomEnum::RESOURCE_MANAGER,
        AtomEnum::STRING,
        0,
        64 * 1024,
    ) else {
        return 1000;
    };
    let Ok(reply) = cookie.reply() else {
        return 1000;
    };
    let Ok(text) = std::str::from_utf8(&reply.value) else {
        return 1000;
    };
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Xft.dpi:")
            && let Ok(dpi) = rest.trim().parse::<f64>()
            && dpi.is_finite()
            && dpi > 0.0
        {
            let milli = (dpi / 96.0 * 1000.0).round();
            return (milli as u32).clamp(500, 8000);
        }
    }
    1000
}
