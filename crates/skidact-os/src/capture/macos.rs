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
) -> Result<(arc::R<sc::ContentFilter>, i32, i32), OsError> {
    match target {
        CaptureTarget::Display(did) => {
            let displays = content.displays();
            let raw_did = u32::try_from(did.as_raw())
                .map_err(|_| OsError::InvalidInput(format!("display {did} not found")))?;
            let display = displays
                .iter()
                .find(|d| d.display_id().0 == raw_did)
                .ok_or_else(|| OsError::InvalidInput(format!("display {did} not found")))?;
            let frame = display.frame();
            let filter =
                sc::ContentFilter::with_display_excluding_windows(display, &ns::Array::new());
            Ok((
                filter,
                frame.origin.x.round() as i32,
                frame.origin.y.round() as i32,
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
            let frame = win.frame();
            let filter = sc::ContentFilter::with_desktop_independent_window(win);
            Ok((
                filter,
                frame.origin.x.round() as i32,
                frame.origin.y.round() as i32,
            ))
        }
    }
}

struct CaptureDims {
    cap_w: u32,
    cap_h: u32,
    scaled_down: bool,
    validated_crop: Option<DisplayBounds>,
    content_rect: DisplayBounds,
    scale_factor_milli: u32,
}

fn compute_capture_dimensions(
    filter: &sc::ContentFilter,
    origin_x: i32,
    origin_y: i32,
    opts: &CaptureOptions,
) -> Result<CaptureDims, OsError> {
    let info = sc::ShareableContent::info_for_filter(filter);
    let rect = info.content_rect();
    let scale = f64::from(info.point_pixel_scale().max(1.0));
    let scale_factor_milli = (scale * 1000.0).round().max(1000.0) as u32;
    let full_w = rect.size.width.max(1.0).round() as u32;
    let full_h = rect.size.height.max(1.0).round() as u32;
    let (local_rect, validated_crop) = if let Some(src) = opts.source_rect {
        if src.x < 0 || src.y < 0 || src.width == 0 || src.height == 0 {
            return Err(OsError::InvalidInput(
                "invalid source_rect dimensions".into(),
            ));
        }
        let end_x = u32::try_from(src.x)
            .ok()
            .and_then(|x| x.checked_add(src.width))
            .ok_or_else(|| OsError::InvalidInput("source_rect x overflow".into()))?;
        let end_y = u32::try_from(src.y)
            .ok()
            .and_then(|y| y.checked_add(src.height))
            .ok_or_else(|| OsError::InvalidInput("source_rect y overflow".into()))?;
        if end_x > full_w || end_y > full_h {
            return Err(OsError::InvalidInput(format!(
                "source_rect ({},{} {}x{}) exceeds target {}x{}",
                src.x, src.y, src.width, src.height, full_w, full_h
            )));
        }
        (src, Some(src))
    } else {
        (
            DisplayBounds {
                x: 0,
                y: 0,
                width: full_w,
                height: full_h,
            },
            None,
        )
    };
    let global_rect = DisplayBounds {
        x: origin_x.saturating_add(local_rect.x),
        y: origin_y.saturating_add(local_rect.y),
        width: local_rect.width,
        height: local_rect.height,
    };
    let raw_w = (f64::from(local_rect.width) * scale).round().max(1.0) as u32;
    let raw_h = (f64::from(local_rect.height) * scale).round().max(1.0) as u32;

    let scale_w = (opts.max_width as f64) / (raw_w as f64);
    let scale_h = (opts.max_height as f64) / (raw_h as f64);
    let k = scale_w.min(scale_h).min(1.0);
    let cap_w = ((raw_w as f64) * k).round().max(1.0) as u32;
    let cap_h = ((raw_h as f64) * k).round().max(1.0) as u32;
    Ok(CaptureDims {
        cap_w,
        cap_h,
        scaled_down: k < 1.0,
        validated_crop,
        content_rect: global_rect,
        scale_factor_milli,
    })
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
        data: skidact_core::SharedBytes::from(data),
    })
}

impl ScreenCapture for NativeScreenCapture {
    fn is_permitted(&self) -> bool {
        cg::screen_capture_access::preflight()
    }

    fn active_displays(&self) -> Result<Vec<DisplayInfo>, OsError> {
        crate::capture::macos_display::fast_active_displays()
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
            let raw_id = d.display_id().0;
            let id = DisplayId::from_raw(u64::from(raw_id));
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
            let refresh_hz = core_graphics::display::CGDisplay::new(raw_id)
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
                is_primary: raw_id == main_id,
            });
        }
        Ok(out)
    }

    fn capture(&self, target: CaptureTarget, options: CaptureOptions) -> Result<RawFrame, OsError> {
        if !self.is_permitted() {
            return Err(OsError::PermissionDenied(PermissionKind::ScreenCapture));
        }

        let opts = options.clamp();
        let deadline = std::time::Instant::now() + Duration::from_millis(opts.timeout_ms);
        let content = fetch_shareable_content(opts.timeout_ms)?;
        let (filter, origin_x, origin_y) = build_filter(&content, target)?;
        let dims = compute_capture_dimensions(&filter, origin_x, origin_y, &opts)?;
        let est_bytes = (dims.cap_w as usize)
            .saturating_mul(dims.cap_h as usize)
            .saturating_mul(4);
        if est_bytes > opts.max_bytes {
            return Err(OsError::InvalidInput(format!(
                "capture size {est_bytes} exceeds max_bytes {}",
                opts.max_bytes
            )));
        }

        let mut cfg = sc::StreamCfg::new();
        cfg.set_width(dims.cap_w as usize);
        cfg.set_height(dims.cap_h as usize);
        cfg.set_scales_to_fit(dims.scaled_down);
        cfg.set_shows_cursor(opts.include_cursor);
        cfg.set_should_be_opaque(true);
        cfg.set_capture_resolution(sc::CaptureResolution::Best);
        if let Some(src) = dims.validated_crop {
            cfg.set_src_rect(cg::Rect::new(
                f64::from(src.x),
                f64::from(src.y),
                f64::from(src.width),
                f64::from(src.height),
            ));
        }

        let rem_ms = deadline
            .saturating_duration_since(std::time::Instant::now())
            .as_millis()
            .max(1) as u64;
        let image = await_result_ch(rem_ms, "capture_image", |block| {
            sc::ScreenshotManager::capture_image_ch(&filter, &cfg, Some(block));
        })?;

        rasterize_cg_image(&image, &opts, dims.content_rect, dims.scale_factor_milli)
    }
}
