use std::sync::{Arc, Mutex};
use std::time::Duration;

use cidre::{arc, blocks, cg, dispatch, ns, sc};

use crate::capture::{
    CaptureOptions, CaptureTarget, ColorSpace, DisplayBounds, DisplayId, DisplayInfo, PixelFormat,
    RawFrame, ScreenCapture,
};
use crate::error::{OsError, PermissionKind};

/// Native macOS screen capture implementation backed by ScreenCaptureKit.
#[derive(Debug, Default, Clone, Copy)]
pub struct NativeScreenCapture;

impl NativeScreenCapture {
    pub fn new() -> Self {
        Self
    }
}

type ChSlot<T> = Arc<Mutex<Option<Result<arc::R<T>, String>>>>;

fn await_result_ch<T, F>(timeout_ms: u64, op_name: &str, invoke: F) -> Result<arc::R<T>, OsError>
where
    T: arc::Retain + 'static,
    F: FnOnce(&mut blocks::ResultCh<T>),
{
    let sema = dispatch::Semaphore::new(0);
    let sema_cb = sema.retained();
    let slot: ChSlot<T> = Arc::new(Mutex::new(None));
    let slot_cb = Arc::clone(&slot);
    let op = op_name.to_string();

    let mut block = blocks::ResultCh::<T>::new2(move |val: Option<&T>, err: Option<&ns::Error>| {
        let outcome = match (val, err) {
            (Some(v), _) => Ok(v.retained()),
            (None, Some(e)) => Err(format!("{op}: {}", e.localized_desc())),
            (None, None) => Err(format!("{op}: empty completion result")),
        };
        if let Ok(mut guard) = slot_cb.lock() {
            *guard = Some(outcome);
        }
        sema_cb.signal();
    });

    invoke(&mut block);

    let wait_rc = sema.wait(dispatch::Time::with_delta(Duration::from_millis(
        timeout_ms,
    )));
    if wait_rc != 0 {
        return Err(OsError::Timeout);
    }

    let outcome = slot
        .lock()
        .map_err(|_| OsError::ActionFailed(format!("{op_name}: result lock poisoned")))?
        .take()
        .ok_or_else(|| OsError::ActionFailed(format!("{op_name}: missing completion result")))?;

    outcome.map_err(OsError::ActionFailed)
}

fn fetch_shareable_content(timeout_ms: u64) -> Result<arc::R<sc::ShareableContent>, OsError> {
    await_result_ch(timeout_ms, "shareable_content", |block| {
        sc::ShareableContent::current_with_ch_block(block);
    })
}

fn build_filter(
    content: &sc::ShareableContent,
    target: CaptureTarget,
) -> Result<arc::R<sc::ContentFilter>, OsError> {
    match target {
        CaptureTarget::Display(did) => {
            let displays = content.displays();
            let display = displays
                .iter()
                .find(|d| d.display_id().0 == did.0)
                .ok_or_else(|| OsError::InvalidInput(format!("display {} not found", did.0)))?;
            Ok(sc::ContentFilter::with_display_excluding_windows(
                display,
                &ns::Array::new(),
            ))
        }
        CaptureTarget::Window { pid, os_window_id } => {
            let windows = content.windows();
            let win = windows
                .iter()
                .find(|w| {
                    u64::from(w.id()) == os_window_id
                        && w.owning_app().is_some_and(|app| app.process_id() == pid)
                })
                .ok_or(OsError::WindowNotFound)?;
            Ok(sc::ContentFilter::with_desktop_independent_window(win))
        }
    }
}

fn compute_capture_dimensions(
    filter: &sc::ContentFilter,
    opts: &CaptureOptions,
) -> (u32, u32, bool, DisplayBounds, u32) {
    let info = sc::ShareableContent::info_for_filter(filter);
    let rect = info.content_rect();
    let scale = f64::from(info.point_pixel_scale().max(1.0));
    let scale_factor_milli = (scale * 1000.0).round().max(1000.0) as u32;
    let target_rect = opts.source_rect.unwrap_or(DisplayBounds {
        x: rect.origin.x.round() as i32,
        y: rect.origin.y.round() as i32,
        width: rect.size.width.max(1.0).round() as u32,
        height: rect.size.height.max(1.0).round() as u32,
    });
    let raw_w = (f64::from(target_rect.width.max(1)) * scale)
        .round()
        .max(1.0) as u32;
    let raw_h = (f64::from(target_rect.height.max(1)) * scale)
        .round()
        .max(1.0) as u32;

    let scale_w = (opts.max_width as f64) / (raw_w as f64);
    let scale_h = (opts.max_height as f64) / (raw_h as f64);
    let k = scale_w.min(scale_h).min(1.0);
    let cap_w = ((raw_w as f64) * k).round().max(1.0) as u32;
    let cap_h = ((raw_h as f64) * k).round().max(1.0) as u32;
    (cap_w, cap_h, k < 1.0, target_rect, scale_factor_milli)
}

fn resolve_cg_color_space(cs: ColorSpace) -> Result<arc::R<cg::ColorSpace>, OsError> {
    let name = match cs {
        ColorSpace::Srgb | ColorSpace::Unknown => cg::color_space::names::srgb(),
        ColorSpace::DisplayP3 => cg::color_space::names::display_p3(),
    };
    cg::ColorSpace::with_name(name)
        .ok_or_else(|| OsError::ActionFailed("failed to create CGColorSpace".into()))
}

fn bitmap_info_for(format: PixelFormat) -> cg::BitmapInfo {
    match format {
        PixelFormat::Rgba8 => {
            cg::BitmapInfo::with_alpha(cg::ImageAlphaInfo::PremultipliedLast)
                | cg::BitmapInfo::BYTE_ORDER_32_BIG
        }
        PixelFormat::Bgra8 => {
            cg::BitmapInfo::with_alpha(cg::ImageAlphaInfo::PremultipliedFirst)
                | cg::BitmapInfo::BYTE_ORDER_32_LITTLE
        }
    }
}

fn rasterize_cg_image(
    image: &cg::Image,
    opts: &CaptureOptions,
    content_rect: DisplayBounds,
    scale_factor_milli: u32,
) -> Result<RawFrame, OsError> {
    let raw_w = u32::try_from(image.width())
        .map_err(|_| OsError::ActionFailed("captured image width overflow".into()))?;
    let raw_h = u32::try_from(image.height())
        .map_err(|_| OsError::ActionFailed("captured image height overflow".into()))?;
    if raw_w == 0 || raw_h == 0 {
        return Err(OsError::ActionFailed("captured image is empty".into()));
    }
    if raw_w > opts.max_width || raw_h > opts.max_height {
        return Err(OsError::InvalidInput(format!(
            "captured image {}x{} exceeds max {}x{}",
            raw_w, raw_h, opts.max_width, opts.max_height
        )));
    }

    let bytes_per_row = raw_w
        .checked_mul(4)
        .ok_or_else(|| OsError::ActionFailed("bytes_per_row overflow".into()))?;
    let total_bytes = (bytes_per_row as usize)
        .checked_mul(raw_h as usize)
        .ok_or_else(|| OsError::ActionFailed("frame byte size overflow".into()))?;
    if total_bytes > opts.max_bytes {
        return Err(OsError::InvalidInput(format!(
            "frame size {total_bytes} exceeds max_bytes {}",
            opts.max_bytes
        )));
    }

    let mut data = vec![0u8; total_bytes];
    let cg_space = resolve_cg_color_space(opts.color_space)?;
    let bitmap_info = bitmap_info_for(opts.pixel_format);

    let mut ctx = cg::Context::new_bitmap(
        data.as_mut_ptr().cast(),
        raw_w as usize,
        raw_h as usize,
        8,
        bytes_per_row as usize,
        &cg_space,
        bitmap_info,
    )
    .ok_or_else(|| OsError::ActionFailed("CGBitmapContextCreate failed".into()))?;

    ctx.draw_image(
        cg::Rect::new(0.0, 0.0, f64::from(raw_w), f64::from(raw_h)),
        image,
    );
    drop(ctx);

    Ok(RawFrame {
        width: raw_w,
        height: raw_h,
        bytes_per_row,
        pixel_format: opts.pixel_format,
        color_space: opts.color_space,
        content_rect_points: Some(content_rect),
        scale_factor_milli,
        data,
    })
}

impl ScreenCapture for NativeScreenCapture {
    fn is_permitted(&self) -> bool {
        cg::screen_capture_access::preflight()
    }

    fn list_displays(&self) -> Result<Vec<DisplayInfo>, OsError> {
        if !self.is_permitted() {
            return Err(OsError::PermissionDenied(PermissionKind::ScreenCapture));
        }

        let content = fetch_shareable_content(crate::capture::DEFAULT_CAPTURE_TIMEOUT_MS)?;
        let main_id = cg::DirectDisplayId::main().0;
        let displays = content.displays();
        let mut out = Vec::with_capacity(displays.len());

        let empty_windows = ns::Array::new();
        for d in displays.iter() {
            let id = DisplayId(d.display_id().0);
            let frame = d.frame();
            let filter = sc::ContentFilter::with_display_excluding_windows(d, &empty_windows);
            let info = sc::ShareableContent::info_for_filter(&filter);
            let rect = info.content_rect();
            let scale = f64::from(info.point_pixel_scale().max(1.0));
            let width_pt = rect.size.width.max(0.0).round() as u32;
            let height_pt = rect.size.height.max(0.0).round() as u32;
            let width_px = (rect.size.width.max(0.0) * scale).round().max(0.0) as u32;
            let height_px = (rect.size.height.max(0.0) * scale).round().max(0.0) as u32;
            let scale_factor_milli = (scale * 1000.0).round().max(1000.0) as u32;
            let refresh_hz = core_graphics::display::CGDisplay::new(id.0)
                .display_mode()
                .map(|m| m.refresh_rate().round() as u32)
                .filter(|&hz| hz > 0);
            out.push(DisplayInfo {
                id,
                bounds_points: DisplayBounds {
                    x: frame.origin.x.round() as i32,
                    y: frame.origin.y.round() as i32,
                    width: width_pt,
                    height: height_pt,
                },
                width_px,
                height_px,
                scale_factor_milli,
                refresh_hz,
                is_primary: id.0 == main_id,
            });
        }
        Ok(out)
    }

    fn capture(&self, target: CaptureTarget, options: CaptureOptions) -> Result<RawFrame, OsError> {
        if !self.is_permitted() {
            return Err(OsError::PermissionDenied(PermissionKind::ScreenCapture));
        }

        let opts = options.clamp();
        let content = fetch_shareable_content(opts.timeout_ms)?;
        let filter = build_filter(&content, target)?;
        let (cap_w, cap_h, scaled_down, content_rect, scale_factor_milli) =
            compute_capture_dimensions(&filter, &opts);

        let mut cfg = sc::StreamCfg::new();
        cfg.set_width(cap_w as usize);
        cfg.set_height(cap_h as usize);
        cfg.set_scales_to_fit(scaled_down);
        cfg.set_shows_cursor(opts.include_cursor);
        cfg.set_should_be_opaque(true);
        cfg.set_capture_resolution(sc::CaptureResolution::Best);
        if let Some(src) = opts.source_rect {
            cfg.set_src_rect(cg::Rect::new(
                f64::from(src.x),
                f64::from(src.y),
                f64::from(src.width.max(1)),
                f64::from(src.height.max(1)),
            ));
        }

        let image = await_result_ch(opts.timeout_ms, "capture_image", |block| {
            sc::ScreenshotManager::capture_image_ch(&filter, &cfg, Some(block));
        })?;

        rasterize_cg_image(&image, &opts, content_rect, scale_factor_milli)
    }
}
