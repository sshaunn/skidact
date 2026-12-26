//! Cross-platform unsupported-OS stubs returning `Err(OsErrorKind::UnsupportedPlatform)`.

#[cfg(any(
    feature = "ax",
    feature = "capture",
    feature = "clipboard",
    feature = "foreground-input"
))]
use crate::error::OsError;

#[cfg(any(
    feature = "ax",
    feature = "capture",
    feature = "clipboard",
    feature = "foreground-input"
))]
fn unsup<T>() -> Result<T, OsError> {
    Err(OsError::unsupported_platform())
}

#[cfg(feature = "doctor")]
use crate::doctor::{DoctorReport, OsDoctor, PermissionStatus};

#[cfg(feature = "doctor")]
#[derive(Debug, Default, Clone, Copy)]
pub struct StubOsDoctor;

#[cfg(feature = "doctor")]
impl OsDoctor for StubOsDoctor {
    fn check(&self) -> DoctorReport {
        DoctorReport::new(
            PermissionStatus::NotApplicable,
            PermissionStatus::NotApplicable,
            PermissionStatus::NotApplicable,
            PermissionStatus::NotApplicable,
        )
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
        unsup()
    }
    pub fn with_config(_cfg: AxConfig) -> Result<Self, OsError> {
        unsup()
    }
    pub fn shutdown(&self) {}
}

#[cfg(feature = "ax")]
impl BackgroundAx for StubAx {
    fn is_trusted(&self) -> bool {
        false
    }
    fn list_windows(&self, _pid: Option<i32>) -> Result<Vec<WindowInfo>, OsError> {
        unsup()
    }
    fn snapshot(&self, _w: WindowId, _b: AxBounds) -> Result<AxSnapshot, OsError> {
        unsup()
    }
    fn snapshot_subtree(&self, _h: &ElementHandle, _b: AxBounds) -> Result<AxSnapshot, OsError> {
        unsup()
    }
    fn snapshot_filtered(
        &self,
        _w: WindowId,
        _b: AxBounds,
        _f: &AxFilter,
    ) -> Result<AxSnapshot, OsError> {
        unsup()
    }
    fn perform(&self, _h: &ElementHandle, _a: AxAction) -> Result<(), OsError> {
        unsup()
    }
    fn focused_app_pid(&self) -> Result<Option<i32>, OsError> {
        unsup()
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
        unsup()
    }
    fn list_displays(&self) -> Result<Vec<DisplayInfo>, OsError> {
        unsup()
    }
    fn capture(&self, _t: CaptureTarget, _o: CaptureOptions) -> Result<RawFrame, OsError> {
        unsup()
    }
}

#[cfg(feature = "clipboard")]
use crate::clipboard::{
    Clipboard, ClipboardEntry, ClipboardFormats, ClipboardRead, ClipboardRevision,
    ClipboardSnapshot, ClipboardText, ClipboardWriteOptions,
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
        unsup()
    }
    fn available_formats(&self) -> Result<ClipboardFormats, OsError> {
        unsup()
    }
    fn read_text_with_revision(&self) -> Result<ClipboardText, OsError> {
        unsup()
    }
    fn read_format_with_revision(&self, _mime: &str) -> Result<ClipboardRead, OsError> {
        unsup()
    }
    fn write_text(
        &self,
        _t: &str,
        _o: ClipboardWriteOptions,
    ) -> Result<ClipboardRevision, OsError> {
        unsup()
    }
    fn write_entries_with_options(
        &self,
        _e: &[ClipboardEntry],
        _o: ClipboardWriteOptions,
    ) -> Result<ClipboardRevision, OsError> {
        unsup()
    }
    fn clear(&self) -> Result<ClipboardRevision, OsError> {
        unsup()
    }
    fn snapshot(&self, _max: usize) -> Result<ClipboardSnapshot, OsError> {
        unsup()
    }
    fn restore_if_revision(
        &self,
        _s: &ClipboardSnapshot,
        _rev: ClipboardRevision,
    ) -> Result<bool, OsError> {
        unsup()
    }
}

#[cfg(feature = "foreground-input")]
use crate::input::{CursorPosition, ForegroundFocusConsent, ForegroundInputBackend, InputEvent};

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
    fn send_event(&self, _event: InputEvent) -> Result<(), OsError> {
        unsup()
    }
    fn cursor_position(&self) -> Result<CursorPosition, OsError> {
        unsup()
    }
}

#[cfg(test)]
mod tests {
    #[cfg(any(
        feature = "ax",
        feature = "capture",
        feature = "clipboard",
        feature = "foreground-input"
    ))]
    use crate::error::OsErrorKind;

    #[test]
    fn stubs_return_unsupported_platform() {
        #[cfg(feature = "doctor")]
        {
            use crate::doctor::{OsDoctor, PermissionStatus};
            let rep = super::StubOsDoctor.check();
            assert_eq!(rep.accessibility(), PermissionStatus::NotApplicable);
            assert!(!rep.can_ax());
        }
        #[cfg(feature = "ax")]
        {
            use crate::ax::{
                AxAction, AxBounds, AxConfig, AxFilter, BackgroundAx, ElementHandle, WindowId,
            };
            assert_eq!(
                super::StubAx::new().unwrap_err().kind(),
                OsErrorKind::UnsupportedPlatform
            );
            assert_eq!(
                super::StubAx::with_config(AxConfig::default())
                    .unwrap_err()
                    .kind(),
                OsErrorKind::UnsupportedPlatform
            );
            let ax = super::StubAx;
            ax.shutdown();
            assert!(!ax.is_trusted());
            assert_eq!(
                ax.list_windows(None).unwrap_err().kind(),
                OsErrorKind::UnsupportedPlatform
            );
            assert_eq!(
                ax.snapshot(WindowId::new(1, 1), AxBounds::default())
                    .unwrap_err()
                    .kind(),
                OsErrorKind::UnsupportedPlatform
            );
            assert_eq!(
                ax.snapshot_subtree(&ElementHandle::new("h"), AxBounds::default())
                    .unwrap_err()
                    .kind(),
                OsErrorKind::UnsupportedPlatform
            );
            assert_eq!(
                ax.snapshot_filtered(
                    WindowId::new(1, 1),
                    AxBounds::default(),
                    &AxFilter::default()
                )
                .unwrap_err()
                .kind(),
                OsErrorKind::UnsupportedPlatform
            );
            assert_eq!(
                ax.perform(&ElementHandle::new("h"), AxAction::Press)
                    .unwrap_err()
                    .kind(),
                OsErrorKind::UnsupportedPlatform
            );
            assert_eq!(
                ax.focused_app_pid().unwrap_err().kind(),
                OsErrorKind::UnsupportedPlatform
            );
        }
        #[cfg(feature = "capture")]
        {
            use crate::capture::{CaptureOptions, CaptureTarget, DisplayId, ScreenCapture};
            let cap = super::StubScreenCapture::new();
            assert!(!cap.is_permitted());
            assert_eq!(
                cap.active_displays().unwrap_err().kind(),
                OsErrorKind::UnsupportedPlatform
            );
            assert_eq!(
                cap.list_displays().unwrap_err().kind(),
                OsErrorKind::UnsupportedPlatform
            );
            assert_eq!(
                cap.capture(
                    CaptureTarget::Display(DisplayId::from_raw(1)),
                    CaptureOptions::default()
                )
                .unwrap_err()
                .kind(),
                OsErrorKind::UnsupportedPlatform
            );
        }
        #[cfg(feature = "clipboard")]
        {
            use crate::clipboard::{
                Clipboard, ClipboardRevision, ClipboardSnapshot, ClipboardWriteOptions,
            };
            let cb = super::StubClipboard::general();
            assert_eq!(
                cb.revision().unwrap_err().kind(),
                OsErrorKind::UnsupportedPlatform
            );
            assert_eq!(
                cb.available_formats().unwrap_err().kind(),
                OsErrorKind::UnsupportedPlatform
            );
            assert_eq!(
                cb.read_text_with_revision().unwrap_err().kind(),
                OsErrorKind::UnsupportedPlatform
            );
            assert_eq!(
                cb.read_format_with_revision("text/plain")
                    .unwrap_err()
                    .kind(),
                OsErrorKind::UnsupportedPlatform
            );
            assert_eq!(
                cb.write_text("hi", ClipboardWriteOptions::default())
                    .unwrap_err()
                    .kind(),
                OsErrorKind::UnsupportedPlatform
            );
            assert_eq!(
                cb.write_entries_with_options(&[], ClipboardWriteOptions::default())
                    .unwrap_err()
                    .kind(),
                OsErrorKind::UnsupportedPlatform
            );
            assert_eq!(
                cb.clear().unwrap_err().kind(),
                OsErrorKind::UnsupportedPlatform
            );
            assert_eq!(
                cb.snapshot(1024).unwrap_err().kind(),
                OsErrorKind::UnsupportedPlatform
            );
            let snap = ClipboardSnapshot::new(ClipboardRevision::from_raw(0), vec![], true);
            assert_eq!(
                cb.restore_if_unchanged(&snap).unwrap_err().kind(),
                OsErrorKind::UnsupportedPlatform
            );
        }
        #[cfg(feature = "foreground-input")]
        {
            use crate::input::{
                ForegroundFocusConsent, ForegroundInputBackend, InputEvent, KeyCode,
            };
            let consent = ForegroundFocusConsent::acknowledge_focus_steal();
            let inp = super::StubInputBackend::new(&consent);
            assert!(!inp.is_permitted());
            assert_eq!(
                inp.send_event(InputEvent::KeyDown(KeyCode::A))
                    .unwrap_err()
                    .kind(),
                OsErrorKind::UnsupportedPlatform
            );
            assert_eq!(
                inp.cursor_position().unwrap_err().kind(),
                OsErrorKind::UnsupportedPlatform
            );
        }
    }
}
