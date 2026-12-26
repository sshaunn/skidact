//! Cross-platform unsupported-OS stubs returning `Err(OsError::UnsupportedPlatform)`.

#[cfg(any(
    feature = "ax",
    feature = "capture",
    feature = "clipboard",
    feature = "foreground-input"
))]
use crate::error::OsError::{self, UnsupportedPlatform as Unsup};

#[cfg(feature = "doctor")]
use crate::doctor::{DoctorReport, OsDoctor, PermissionStatus};

#[cfg(feature = "doctor")]
#[derive(Debug, Default, Clone, Copy)]
pub struct StubOsDoctor;

#[cfg(feature = "doctor")]
impl OsDoctor for StubOsDoctor {
    fn check(&self) -> DoctorReport {
        DoctorReport {
            accessibility: PermissionStatus::NotApplicable,
            screen_capture: PermissionStatus::NotApplicable,
            input_post: PermissionStatus::NotApplicable,
            input_listen: PermissionStatus::NotApplicable,
        }
    }
}

#[cfg(feature = "ax")]
use crate::ax::{
    AxAction, AxBounds, AxConfig, AxFilter, AxSnapshot, BackgroundAx, ElementHandle, WindowId,
    WindowInfo,
};

#[cfg(feature = "ax")]
#[derive(Debug, Default, Clone, Copy)]
pub struct StubAx;

#[cfg(feature = "ax")]
impl StubAx {
    pub fn new() -> Result<Self, OsError> {
        Err(Unsup)
    }
    pub fn with_config(_cfg: AxConfig) -> Result<Self, OsError> {
        Err(Unsup)
    }
    pub fn shutdown(&self) {}
}

#[cfg(feature = "ax")]
impl BackgroundAx for StubAx {
    fn is_trusted(&self) -> bool {
        false
    }
    fn list_windows(&self, _pid: Option<i32>) -> Result<Vec<WindowInfo>, OsError> {
        Err(Unsup)
    }
    fn snapshot(&self, _w: WindowId, _b: AxBounds) -> Result<AxSnapshot, OsError> {
        Err(Unsup)
    }
    fn snapshot_subtree(&self, _h: &ElementHandle, _b: AxBounds) -> Result<AxSnapshot, OsError> {
        Err(Unsup)
    }
    fn snapshot_filtered(
        &self,
        _w: WindowId,
        _b: AxBounds,
        _f: &AxFilter,
    ) -> Result<AxSnapshot, OsError> {
        Err(Unsup)
    }
    fn perform(&self, _h: &ElementHandle, _a: AxAction) -> Result<(), OsError> {
        Err(Unsup)
    }
    fn focused_app_pid(&self) -> Result<Option<i32>, OsError> {
        Err(Unsup)
    }
}

#[cfg(feature = "capture")]
use crate::capture::{CaptureOptions, CaptureTarget, DisplayInfo, RawFrame, ScreenCapture};

#[cfg(feature = "capture")]
#[derive(Debug, Default, Clone, Copy)]
pub struct StubScreenCapture;

#[cfg(feature = "capture")]
impl StubScreenCapture {
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

#[cfg(feature = "capture")]
impl ScreenCapture for StubScreenCapture {
    fn is_permitted(&self) -> bool {
        false
    }
    fn active_displays(&self) -> Result<Vec<DisplayInfo>, OsError> {
        Err(Unsup)
    }
    fn list_displays(&self) -> Result<Vec<DisplayInfo>, OsError> {
        Err(Unsup)
    }
    fn capture(&self, _t: CaptureTarget, _o: CaptureOptions) -> Result<RawFrame, OsError> {
        Err(Unsup)
    }
}

#[cfg(feature = "clipboard")]
use crate::clipboard::{
    Clipboard, ClipboardEntry, ClipboardRevision, ClipboardSnapshot, ClipboardWriteOptions,
};

#[cfg(feature = "clipboard")]
#[derive(Debug, Default, Clone, Copy)]
pub struct StubClipboard;

#[cfg(feature = "clipboard")]
impl StubClipboard {
    #[must_use]
    pub fn general() -> Self {
        Self
    }
}

#[cfg(feature = "clipboard")]
impl Clipboard for StubClipboard {
    fn revision(&self) -> Result<ClipboardRevision, OsError> {
        Err(Unsup)
    }
    fn available_formats(&self) -> Result<(ClipboardRevision, Vec<String>), OsError> {
        Err(Unsup)
    }
    fn read_text_with_revision(&self) -> Result<(ClipboardRevision, Option<String>), OsError> {
        Err(Unsup)
    }
    fn read_format_with_revision(
        &self,
        _mime: &str,
    ) -> Result<(ClipboardRevision, Option<skidact_core::SharedBytes>), OsError> {
        Err(Unsup)
    }
    fn write_text(
        &self,
        _t: &str,
        _o: ClipboardWriteOptions,
    ) -> Result<ClipboardRevision, OsError> {
        Err(Unsup)
    }
    fn write_entries_with_options(
        &self,
        _e: &[ClipboardEntry],
        _o: ClipboardWriteOptions,
    ) -> Result<ClipboardRevision, OsError> {
        Err(Unsup)
    }
    fn clear(&self) -> Result<ClipboardRevision, OsError> {
        Err(Unsup)
    }
    fn snapshot(&self, _max: usize) -> Result<ClipboardSnapshot, OsError> {
        Err(Unsup)
    }
    fn restore_if_revision(
        &self,
        _s: &ClipboardSnapshot,
        _rev: ClipboardRevision,
    ) -> Result<bool, OsError> {
        Err(Unsup)
    }
}

#[cfg(feature = "foreground-input")]
use crate::input::{ForegroundFocusConsent, ForegroundInputBackend, KeyCode, MouseButton};

#[cfg(feature = "foreground-input")]
#[derive(Debug, Default, Clone, Copy)]
pub struct StubInputBackend;

#[cfg(feature = "foreground-input")]
impl StubInputBackend {
    #[must_use]
    pub fn new(_consent: &ForegroundFocusConsent) -> Self {
        Self
    }
}

#[cfg(feature = "foreground-input")]
impl ForegroundInputBackend for StubInputBackend {
    fn is_permitted(&self) -> bool {
        false
    }
    fn key_down(&self, _k: KeyCode) -> Result<(), OsError> {
        Err(Unsup)
    }
    fn key_up(&self, _k: KeyCode) -> Result<(), OsError> {
        Err(Unsup)
    }
    fn mouse_move(&self, _x: f64, _y: f64) -> Result<(), OsError> {
        Err(Unsup)
    }
    fn mouse_move_relative(&self, _dx: i32, _dy: i32) -> Result<(), OsError> {
        Err(Unsup)
    }
    fn mouse_down(&self, _b: MouseButton, _x: f64, _y: f64) -> Result<(), OsError> {
        Err(Unsup)
    }
    fn mouse_up(&self, _b: MouseButton, _x: f64, _y: f64) -> Result<(), OsError> {
        Err(Unsup)
    }
    fn scroll(&self, _dx: i32, _dy: i32) -> Result<(), OsError> {
        Err(Unsup)
    }
    fn type_text(&self, _t: &str) -> Result<(), OsError> {
        Err(Unsup)
    }
    fn cursor_position(&self) -> Result<(f64, f64), OsError> {
        Err(Unsup)
    }
}

#[cfg(test)]
mod tests {
    use crate::error::OsError::UnsupportedPlatform as Unsup;

    #[test]
    fn stubs_return_unsupported_platform() {
        #[cfg(feature = "doctor")]
        {
            use crate::doctor::{OsDoctor, PermissionStatus};
            let rep = super::StubOsDoctor.check();
            assert_eq!(rep.accessibility, PermissionStatus::NotApplicable);
            assert!(!rep.can_ax());
        }
        #[cfg(feature = "ax")]
        {
            use crate::ax::{
                AxAction, AxBounds, AxConfig, AxFilter, BackgroundAx, ElementHandle, WindowId,
            };
            assert!(super::StubAx::new().is_err());
            assert!(super::StubAx::with_config(AxConfig::default()).is_err());
            let ax = super::StubAx;
            ax.shutdown();
            assert!(!ax.is_trusted());
            assert_eq!(ax.list_windows(None), Err(Unsup));
            assert_eq!(
                ax.snapshot(WindowId::new(1, 1), AxBounds::default()),
                Err(Unsup)
            );
            assert_eq!(
                ax.snapshot_subtree(&ElementHandle::new("h"), AxBounds::default()),
                Err(Unsup)
            );
            assert_eq!(
                ax.snapshot_filtered(
                    WindowId::new(1, 1),
                    AxBounds::default(),
                    &AxFilter::default()
                ),
                Err(Unsup)
            );
            assert_eq!(
                ax.perform(&ElementHandle::new("h"), AxAction::Press),
                Err(Unsup)
            );
            assert_eq!(ax.focused_app_pid(), Err(Unsup));
        }
        #[cfg(feature = "capture")]
        {
            use crate::capture::{CaptureOptions, CaptureTarget, DisplayId, ScreenCapture};
            let cap = super::StubScreenCapture::new();
            assert!(!cap.is_permitted());
            assert_eq!(cap.active_displays(), Err(Unsup));
            assert_eq!(cap.list_displays(), Err(Unsup));
            assert_eq!(
                cap.capture(
                    CaptureTarget::Display(DisplayId::from_raw(1)),
                    CaptureOptions::default()
                ),
                Err(Unsup)
            );
        }
        #[cfg(feature = "clipboard")]
        {
            use crate::clipboard::{
                Clipboard, ClipboardRevision, ClipboardSnapshot, ClipboardWriteOptions,
            };
            let cb = super::StubClipboard::general();
            assert_eq!(cb.revision(), Err(Unsup));
            assert_eq!(cb.available_formats(), Err(Unsup));
            assert_eq!(cb.read_text_with_revision(), Err(Unsup));
            assert_eq!(cb.read_format_with_revision("text/plain"), Err(Unsup));
            assert_eq!(
                cb.write_text("hi", ClipboardWriteOptions::default()),
                Err(Unsup)
            );
            assert_eq!(
                cb.write_entries_with_options(&[], ClipboardWriteOptions::default()),
                Err(Unsup)
            );
            assert_eq!(cb.clear(), Err(Unsup));
            assert_eq!(cb.snapshot(1024), Err(Unsup));
            let snap = ClipboardSnapshot {
                revision: ClipboardRevision::from_raw(0),
                entries: vec![],
                complete: true,
            };
            assert_eq!(cb.restore_if_unchanged(&snap), Err(Unsup));
        }
        #[cfg(feature = "foreground-input")]
        {
            use crate::input::{
                ForegroundFocusConsent, ForegroundInputBackend, KeyCode, MouseButton,
            };
            let consent = ForegroundFocusConsent::acknowledge_focus_steal();
            let inp = super::StubInputBackend::new(&consent);
            assert!(!inp.is_permitted());
            assert_eq!(inp.key_down(KeyCode::A), Err(Unsup));
            assert_eq!(inp.key_up(KeyCode::A), Err(Unsup));
            assert_eq!(inp.mouse_move(0.0, 0.0), Err(Unsup));
            assert_eq!(inp.mouse_move_relative(1, 1), Err(Unsup));
            assert_eq!(inp.mouse_down(MouseButton::Left, 0.0, 0.0), Err(Unsup));
            assert_eq!(inp.mouse_up(MouseButton::Left, 0.0, 0.0), Err(Unsup));
            assert_eq!(inp.scroll(0, 1), Err(Unsup));
            assert_eq!(inp.type_text("x"), Err(Unsup));
            assert_eq!(inp.cursor_position(), Err(Unsup));
        }
        let _ = Unsup;
    }
}
