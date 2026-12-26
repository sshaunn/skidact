use std::sync::{Arc, Mutex};
use std::time::Duration;

use cidre::{arc, blocks, cg, dispatch, ns, sc};

use crate::capture::{
    CaptureOptions, CapturePlan, CaptureTarget, ColorSpace, DisplayBounds, DisplayInfo,
    PixelFormat, RawFrame, ScreenCapture, plan_capture_frame,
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
        return Err(OsError::timeout());
    }

    let outcome = slot
        .lock()
        .map_err(|_| OsError::action_failed(format!("{op_name}: result lock poisoned")))?
        .take()
        .ok_or_else(|| OsError::action_failed(format!("{op_name}: missing completion result")))?;

    outcome.map_err(OsError::action_failed)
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
                .map_err(|_| OsError::invalid_input(format!("display {did} not found")))?;
            let display = displays
                .iter()
                .find(|d| d.display_id().0 == raw_did)
                .ok_or_else(|| OsError::invalid_input(format!("display {did} not found")))?;
            let frame = display.frame();
            let filter =
                sc::ContentFilter::with_display_excluding_windows(display, &ns::Array::new());
            Ok((
                filter,
                frame.origin.x.round() as i32,
                frame.origin.y.round() as i32,
            ))
        }
        CaptureTarget::Window(wid) => {
            let windows = content.windows();
            let win = windows
                .iter()
                .find(|w| {
                    u64::from(w.id()) == wid.os_window_id()
                        && w.owning_app()
                            .is_some_and(|app| app.process_id() == wid.pid())
                })
                .ok_or_else(OsError::window_not_found)?;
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

fn compute_capture_plan(
    filter: &sc::ContentFilter,
    origin_x: i32,
    origin_y: i32,
    opts: &CaptureOptions,
) -> Result<CapturePlan, OsError> {
    let info = sc::ShareableContent::info_for_filter(filter);
    let rect = info.content_rect();
    let scale = f64::from(info.point_pixel_scale().max(1.0));
    let full_w = rect.size.width.max(1.0).round() as u32;
    let full_h = rect.size.height.max(1.0).round() as u32;
    plan_capture_frame(origin_x, origin_y, full_w, full_h, scale, opts)
}

fn resolve_cg_color_space(cs: ColorSpace) -> Result<arc::R<cg::ColorSpace>, OsError> {
    let name = match cs {
        ColorSpace::Srgb | ColorSpace::Unknown => cg::color_space::names::srgb(),
        ColorSpace::DisplayP3 => cg::color_space::names::display_p3(),
    };
    cg::ColorSpace::with_name(name)
        .ok_or_else(|| OsError::action_failed("failed to create CGColorSpace"))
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
        .map_err(|_| OsError::action_failed("captured image width overflow"))?;
    let raw_h = u32::try_from(image.height())
        .map_err(|_| OsError::action_failed("captured image height overflow"))?;
    if raw_w == 0 || raw_h == 0 {
        return Err(OsError::action_failed("captured image is empty"));
    }
    if raw_w > opts.max_width() || raw_h > opts.max_height() {
        return Err(OsError::invalid_input(format!(
            "captured image {}x{} exceeds max {}x{}",
            raw_w,
            raw_h,
            opts.max_width(),
            opts.max_height()
        )));
    }

    let bytes_per_row = raw_w
        .checked_mul(4)
        .ok_or_else(|| OsError::action_failed("bytes_per_row overflow"))?;
    let total_bytes = (bytes_per_row as usize)
        .checked_mul(raw_h as usize)
        .ok_or_else(|| OsError::action_failed("frame byte size overflow"))?;
    if total_bytes > opts.max_bytes() {
        return Err(OsError::invalid_input(format!(
            "frame size {total_bytes} exceeds max_bytes {}",
            opts.max_bytes()
        )));
    }

    let mut data = vec![0u8; total_bytes];
    let cg_space = resolve_cg_color_space(opts.color_space())?;
    let bitmap_info = bitmap_info_for(opts.pixel_format());

    let mut ctx = cg::Context::new_bitmap(
        data.as_mut_ptr().cast(),
        raw_w as usize,
        raw_h as usize,
        8,
        bytes_per_row as usize,
        &cg_space,
        bitmap_info,
    )
    .ok_or_else(|| OsError::action_failed("CGBitmapContextCreate failed"))?;

    ctx.draw_image(
        cg::Rect::new(0.0, 0.0, f64::from(raw_w), f64::from(raw_h)),
        image,
    );
    drop(ctx);

    Ok(RawFrame::new(
        raw_w,
        raw_h,
        bytes_per_row,
        opts.pixel_format(),
        opts.color_space(),
        skidact_core::SharedBytes::from(data),
    )
    .with_content_rect_points(Some(content_rect))
    .with_scale_factor_milli(scale_factor_milli))
}

impl ScreenCapture for NativeScreenCapture {
    fn is_permitted(&self) -> bool {
        cg::screen_capture_access::preflight()
    }

    fn active_displays(&self) -> Result<Vec<DisplayInfo>, OsError> {
        crate::capture::macos_display::fast_active_displays()
    }

    fn capture(&self, target: CaptureTarget, options: CaptureOptions) -> Result<RawFrame, OsError> {
        if !self.is_permitted() {
            return Err(OsError::permission_denied(PermissionKind::ScreenCapture));
        }

        let opts = options.clamp();
        let deadline = std::time::Instant::now() + Duration::from_millis(opts.timeout_ms());
        let content = fetch_shareable_content(opts.timeout_ms())?;
        let (filter, origin_x, origin_y) = build_filter(&content, target)?;
        let plan = compute_capture_plan(&filter, origin_x, origin_y, &opts)?;

        let mut cfg = sc::StreamCfg::new();
        cfg.set_width(plan.cap_w as usize);
        cfg.set_height(plan.cap_h as usize);
        cfg.set_scales_to_fit(plan.scaled_down);
        cfg.set_shows_cursor(opts.include_cursor());
        cfg.set_should_be_opaque(true);
        cfg.set_capture_resolution(sc::CaptureResolution::Best);
        if let Some(src) = plan.validated_crop {
            cfg.set_src_rect(cg::Rect::new(
                f64::from(src.x()),
                f64::from(src.y()),
                f64::from(src.width()),
                f64::from(src.height()),
            ));
        }

        let rem_ms = deadline
            .saturating_duration_since(std::time::Instant::now())
            .as_millis()
            .max(1) as u64;
        let image = await_result_ch(rem_ms, "capture_image", |block| {
            sc::ScreenshotManager::capture_image_ch(&filter, &cfg, Some(block));
        })?;

        rasterize_cg_image(&image, &opts, plan.content_rect, plan.scale_factor_milli)
    }
}
