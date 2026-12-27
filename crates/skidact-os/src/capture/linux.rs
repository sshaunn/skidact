use std::fmt;
use std::sync::Arc;

use skidact_core::SharedBytes;
use x11rb::protocol::randr::{self, ConnectionExt as _};
use x11rb::protocol::xproto::{AtomEnum, ConnectionExt as _, ImageFormat, MapState, Screen};
use x11rb::rust_connection::RustConnection;

use crate::CoordinateSpace;
use crate::capture::linux_pixel::{PixelLayout, convert_zpixmap};
use crate::capture::{
    CaptureOptions, CaptureTarget, ColorSpace, DisplayBounds, DisplayInfo, RawFrame, ScreenCapture,
    plan_capture_frame,
};
use crate::error::OsError;
use crate::platform::linux_x11::{X11CallError, X11Pool, is_xwayland, window_bounds_x11};

struct PooledX11 {
    conn: RustConnection,
    screen_num: usize,
}

#[derive(Clone)]
pub struct NativeScreenCapture {
    pool: Arc<X11Pool<PooledX11>>,
}

impl Default for NativeScreenCapture {
    fn default() -> Self {
        Self::new()
    }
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
        Self {
            pool: Arc::new(X11Pool::new(Self::connect, "capture connection")),
        }
    }

    fn connect() -> Result<PooledX11, OsError> {
        let (conn, screen_num, root) = crate::platform::linux_x11::connect_x11_root()
            .map_err(|_| OsError::unsupported_platform())?;
        if is_xwayland(&conn, root) {
            return Err(OsError::unsupported_platform());
        }
        Ok(PooledX11 { conn, screen_num })
    }
}

impl ScreenCapture for NativeScreenCapture {
    fn is_permitted(&self) -> bool {
        self.pool.with_conn_retry_disconnect(|_| Ok(())).is_ok()
    }

    fn active_displays(&self) -> Result<Vec<DisplayInfo>, OsError> {
        self.pool.with_conn_retry_disconnect(|pooled| {
            let conn = &pooled.conn;
            let screen = x11_screen(conn, pooled.screen_num)?;
            let root = screen.root;
            let scale_milli = read_scale_factor_milli(conn, root);
            let primary_out = conn
                .randr_get_output_primary(root)
                .ok()
                .and_then(|c| c.reply().ok())
                .map(|r| r.output);

            let mut entries = collect_randr_displays(conn, root, primary_out, scale_milli);
            if !entries.iter().any(|d| d.is_primary())
                && let Some(first) = entries.first_mut()
            {
                *first = DisplayInfo::new(
                    first.id().clone(),
                    first.bounds(),
                    first.width_px(),
                    first.height_px(),
                    first.scale_factor_milli(),
                    first.refresh_hz(),
                    true,
                )
                .with_coordinate_space(CoordinateSpace::virtual_physical());
            }

            if entries.is_empty() {
                let w = u32::from(screen.width_in_pixels);
                let h = u32::from(screen.height_in_pixels);
                entries.push(
                    DisplayInfo::new(
                        crate::platform::linux::display_id(root),
                        DisplayBounds::new(0, 0, w, h),
                        w,
                        h,
                        scale_milli,
                        None,
                        true,
                    )
                    .with_coordinate_space(CoordinateSpace::virtual_physical()),
                );
            }
            Ok(entries)
        })
    }

    fn capture(&self, target: CaptureTarget, options: CaptureOptions) -> Result<RawFrame, OsError> {
        let opts = options.clamp();
        let displays = match target {
            CaptureTarget::Display(_) => Some(self.active_displays()?),
            CaptureTarget::Window(_) => None,
        };
        self.pool.with_conn_retry_disconnect(|pooled| {
            let conn = &pooled.conn;
            let screen = x11_screen(conn, pooled.screen_num)?;
            let root = screen.root;

            let (drawable, local_x, local_y, plan, scale_milli) = match &target {
                CaptureTarget::Display(did) => {
                    let disp = displays
                        .as_ref()
                        .and_then(|ds| ds.iter().find(|d| d.id() == did))
                        .ok_or_else(|| OsError::invalid_input("unknown display id"))?;
                    let b = disp.bounds();
                    let plan = plan_capture_frame(b.x(), b.y(), b.width(), b.height(), 1.0, &opts)?;
                    (
                        root,
                        plan.content_rect.x(),
                        plan.content_rect.y(),
                        plan,
                        disp.scale_factor_milli(),
                    )
                }
                CaptureTarget::Window(wid) => {
                    let (win, lx, ly, plan) = plan_window_capture(conn, screen, wid, &opts)?;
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
                opts.pixel_format(),
            )?;

            Ok(RawFrame::new(
                plan.cap_w,
                plan.cap_h,
                plan.bytes_per_row,
                opts.pixel_format(),
                ColorSpace::Srgb,
                SharedBytes::from(buf),
            )
            .with_content_rect_points(Some(plan.content_rect))
            .with_scale_factor_milli(scale_milli)
            .with_coordinate_space(CoordinateSpace::virtual_physical()))
        })
    }
}

fn x11_screen(conn: &RustConnection, screen_num: usize) -> Result<&Screen, OsError> {
    x11rb::connection::Connection::setup(conn)
        .roots
        .get(screen_num)
        .ok_or_else(|| OsError::action_failed("missing x11 screen"))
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
        displays.push(
            DisplayInfo::new(
                crate::platform::linux::display_id(output),
                DisplayBounds::new(i32::from(crtc.x), i32::from(crtc.y), w, h),
                w,
                h,
                scale_milli,
                refresh_hz,
                primary_out == Some(output),
            )
            .with_coordinate_space(CoordinateSpace::virtual_physical()),
        );
    }
    displays
}

fn map_win_reply<T>(res: Result<T, x11rb::errors::ReplyError>) -> Result<T, X11CallError> {
    res.map_err(|e| match e {
        x11rb::errors::ReplyError::ConnectionError(c) => X11CallError::Conn(c),
        x11rb::errors::ReplyError::X11Error(_) => X11CallError::Os(OsError::window_not_found()),
    })
}

fn plan_window_capture(
    conn: &RustConnection,
    screen: &Screen,
    wid: &crate::WindowId,
    options: &CaptureOptions,
) -> Result<(u32, i32, i32, crate::capture::CapturePlan), X11CallError> {
    let win = crate::platform::linux::x11_window_id(wid)
        .filter(|&w| w != 0)
        .ok_or_else(OsError::window_not_found)?;
    let attrs = map_win_reply(conn.get_window_attributes(win)?.reply())?;
    if attrs.map_state != MapState::VIEWABLE {
        return Err(OsError::window_not_found().into());
    }
    let b = window_bounds_x11(conn, screen.root, win)?;

    let wx0 = b.x();
    let wy0 = b.y();
    let wx1 = wx0.saturating_add(i32::try_from(b.width()).unwrap_or(i32::MAX));
    let wy1 = wy0.saturating_add(i32::try_from(b.height()).unwrap_or(i32::MAX));
    let vis_x0 = wx0.max(0);
    let vis_y0 = wy0.max(0);
    let vis_x1 = wx1.min(i32::from(screen.width_in_pixels));
    let vis_y1 = wy1.min(i32::from(screen.height_in_pixels));
    if vis_x1 <= vis_x0 || vis_y1 <= vis_y0 {
        return Err(OsError::invalid_input("window is completely offscreen").into());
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
