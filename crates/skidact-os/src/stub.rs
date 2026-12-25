//! Cross-platform unsupported-OS stubs returning `Err(OsError::UnsupportedPlatform)`.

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
#[derive(Debug, Default, Clone, Copy)]
pub struct StubAx;

#[cfg(feature = "ax")]
impl StubAx {
    pub fn new() -> Result<Self, crate::error::OsError> {
        Err(crate::error::OsError::UnsupportedPlatform)
    }

    pub fn with_config(_cfg: crate::ax::AxConfig) -> Result<Self, crate::error::OsError> {
        Err(crate::error::OsError::UnsupportedPlatform)
    }

    pub fn shutdown(&self) {}
}

#[cfg(feature = "ax")]
impl crate::ax::BackgroundAx for StubAx {
    fn is_trusted(&self) -> bool {
        false
    }

    fn list_windows(
        &self,
        _pid_filter: Option<i32>,
    ) -> Result<Vec<crate::ax::WindowInfo>, crate::error::OsError> {
        Err(crate::error::OsError::UnsupportedPlatform)
    }

    fn snapshot(
        &self,
        _window: crate::ax::WindowId,
        _bounds: crate::ax::AxBounds,
    ) -> Result<crate::ax::AxSnapshot, crate::error::OsError> {
        Err(crate::error::OsError::UnsupportedPlatform)
    }

    fn snapshot_subtree(
        &self,
        _handle: &crate::ax::ElementHandle,
        _bounds: crate::ax::AxBounds,
    ) -> Result<crate::ax::AxSnapshot, crate::error::OsError> {
        Err(crate::error::OsError::UnsupportedPlatform)
    }

    fn snapshot_filtered(
        &self,
        _window: crate::ax::WindowId,
        _bounds: crate::ax::AxBounds,
        _filter: &crate::ax::AxFilter,
    ) -> Result<crate::ax::AxSnapshot, crate::error::OsError> {
        Err(crate::error::OsError::UnsupportedPlatform)
    }

    fn perform(
        &self,
        _handle: &crate::ax::ElementHandle,
        _action: crate::ax::AxAction,
    ) -> Result<(), crate::error::OsError> {
        Err(crate::error::OsError::UnsupportedPlatform)
    }

    fn focused_app_pid(&self) -> Result<Option<i32>, crate::error::OsError> {
        Err(crate::error::OsError::UnsupportedPlatform)
    }
}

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
impl crate::capture::ScreenCapture for StubScreenCapture {
    fn is_permitted(&self) -> bool {
        false
    }

    fn active_displays(&self) -> Result<Vec<crate::capture::DisplayInfo>, crate::error::OsError> {
        Err(crate::error::OsError::UnsupportedPlatform)
    }

    fn list_displays(&self) -> Result<Vec<crate::capture::DisplayInfo>, crate::error::OsError> {
        Err(crate::error::OsError::UnsupportedPlatform)
    }

    fn capture(
        &self,
        _target: crate::capture::CaptureTarget,
        _options: crate::capture::CaptureOptions,
    ) -> Result<crate::capture::RawFrame, crate::error::OsError> {
        Err(crate::error::OsError::UnsupportedPlatform)
    }
}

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
impl crate::clipboard::Clipboard for StubClipboard {
    fn revision(&self) -> Result<crate::clipboard::ClipboardRevision, crate::error::OsError> {
        Err(crate::error::OsError::UnsupportedPlatform)
    }

    fn available_formats(
        &self,
    ) -> Result<(crate::clipboard::ClipboardRevision, Vec<String>), crate::error::OsError> {
        Err(crate::error::OsError::UnsupportedPlatform)
    }

    fn read_text_with_revision(
        &self,
    ) -> Result<(crate::clipboard::ClipboardRevision, Option<String>), crate::error::OsError> {
        Err(crate::error::OsError::UnsupportedPlatform)
    }

    fn read_format_with_revision(
        &self,
        _mime: &str,
    ) -> Result<
        (
            crate::clipboard::ClipboardRevision,
            Option<skidact_core::SharedBytes>,
        ),
        crate::error::OsError,
    > {
        Err(crate::error::OsError::UnsupportedPlatform)
    }

    fn write_text(
        &self,
        _text: &str,
        _options: crate::clipboard::ClipboardWriteOptions,
    ) -> Result<crate::clipboard::ClipboardRevision, crate::error::OsError> {
        Err(crate::error::OsError::UnsupportedPlatform)
    }

    fn write_entries_with_options(
        &self,
        _entries: &[crate::clipboard::ClipboardEntry],
        _options: crate::clipboard::ClipboardWriteOptions,
    ) -> Result<crate::clipboard::ClipboardRevision, crate::error::OsError> {
        Err(crate::error::OsError::UnsupportedPlatform)
    }

    fn clear(&self) -> Result<crate::clipboard::ClipboardRevision, crate::error::OsError> {
        Err(crate::error::OsError::UnsupportedPlatform)
    }

    fn snapshot(
        &self,
        _max_total_bytes: usize,
    ) -> Result<crate::clipboard::ClipboardSnapshot, crate::error::OsError> {
        Err(crate::error::OsError::UnsupportedPlatform)
    }

    fn restore_if_revision(
        &self,
        _snapshot: &crate::clipboard::ClipboardSnapshot,
        _expected_revision: crate::clipboard::ClipboardRevision,
    ) -> Result<bool, crate::error::OsError> {
        Err(crate::error::OsError::UnsupportedPlatform)
    }
}

#[cfg(feature = "foreground-input")]
#[derive(Debug, Default, Clone, Copy)]
pub struct StubInputBackend;

#[cfg(feature = "foreground-input")]
impl StubInputBackend {
    #[must_use]
    pub fn new(_consent: &crate::input::ForegroundFocusConsent) -> Self {
        Self
    }
}

#[cfg(feature = "foreground-input")]
impl crate::input::ForegroundInputBackend for StubInputBackend {
    fn is_permitted(&self) -> bool {
        false
    }

    fn key_down(&self, _key: crate::input::KeyCode) -> Result<(), crate::error::OsError> {
        Err(crate::error::OsError::UnsupportedPlatform)
    }

    fn key_up(&self, _key: crate::input::KeyCode) -> Result<(), crate::error::OsError> {
        Err(crate::error::OsError::UnsupportedPlatform)
    }

    fn mouse_move(&self, _x: f64, _y: f64) -> Result<(), crate::error::OsError> {
        Err(crate::error::OsError::UnsupportedPlatform)
    }

    fn mouse_move_relative(&self, _dx: i32, _dy: i32) -> Result<(), crate::error::OsError> {
        Err(crate::error::OsError::UnsupportedPlatform)
    }

    fn mouse_down(
        &self,
        _button: crate::input::MouseButton,
        _x: f64,
        _y: f64,
    ) -> Result<(), crate::error::OsError> {
        Err(crate::error::OsError::UnsupportedPlatform)
    }

    fn mouse_up(
        &self,
        _button: crate::input::MouseButton,
        _x: f64,
        _y: f64,
    ) -> Result<(), crate::error::OsError> {
        Err(crate::error::OsError::UnsupportedPlatform)
    }

    fn scroll(&self, _dx: i32, _dy: i32) -> Result<(), crate::error::OsError> {
        Err(crate::error::OsError::UnsupportedPlatform)
    }

    fn type_text(&self, _text: &str) -> Result<(), crate::error::OsError> {
        Err(crate::error::OsError::UnsupportedPlatform)
    }

    fn cursor_position(&self) -> Result<(f64, f64), crate::error::OsError> {
        Err(crate::error::OsError::UnsupportedPlatform)
    }
}

#[cfg(test)]
mod tests {
    use crate::error::OsError;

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
            assert_eq!(ax.list_windows(None), Err(OsError::UnsupportedPlatform));
            assert_eq!(
                ax.snapshot(WindowId::new(1, 1), AxBounds::default()),
                Err(OsError::UnsupportedPlatform)
            );
            assert_eq!(
                ax.snapshot_subtree(&ElementHandle::new("h"), AxBounds::default()),
                Err(OsError::UnsupportedPlatform)
            );
            assert_eq!(
                ax.snapshot_filtered(
                    WindowId::new(1, 1),
                    AxBounds::default(),
                    &AxFilter::default()
                ),
                Err(OsError::UnsupportedPlatform)
            );
            assert_eq!(
                ax.perform(&ElementHandle::new("h"), AxAction::Press),
                Err(OsError::UnsupportedPlatform)
            );
            assert_eq!(ax.focused_app_pid(), Err(OsError::UnsupportedPlatform));
        }
        #[cfg(feature = "capture")]
        {
            use crate::capture::{CaptureOptions, CaptureTarget, DisplayId, ScreenCapture};
            let cap = super::StubScreenCapture::new();
            assert!(!cap.is_permitted());
            assert_eq!(cap.active_displays(), Err(OsError::UnsupportedPlatform));
            assert_eq!(cap.list_displays(), Err(OsError::UnsupportedPlatform));
            assert_eq!(
                cap.capture(
                    CaptureTarget::Display(DisplayId::from_raw(1)),
                    CaptureOptions::default()
                ),
                Err(OsError::UnsupportedPlatform)
            );
        }
        #[cfg(feature = "clipboard")]
        {
            use crate::clipboard::{
                Clipboard, ClipboardRevision, ClipboardSnapshot, ClipboardWriteOptions,
            };
            let cb = super::StubClipboard::general();
            assert_eq!(cb.revision(), Err(OsError::UnsupportedPlatform));
            assert_eq!(cb.available_formats(), Err(OsError::UnsupportedPlatform));
            assert_eq!(
                cb.read_text_with_revision(),
                Err(OsError::UnsupportedPlatform)
            );
            assert_eq!(
                cb.read_format_with_revision("text/plain"),
                Err(OsError::UnsupportedPlatform)
            );
            assert_eq!(
                cb.write_text("hi", ClipboardWriteOptions::default()),
                Err(OsError::UnsupportedPlatform)
            );
            assert_eq!(
                cb.write_entries_with_options(&[], ClipboardWriteOptions::default()),
                Err(OsError::UnsupportedPlatform)
            );
            assert_eq!(cb.clear(), Err(OsError::UnsupportedPlatform));
            assert_eq!(cb.snapshot(1024), Err(OsError::UnsupportedPlatform));
            let snap = ClipboardSnapshot {
                revision: ClipboardRevision::from_raw(0),
                entries: vec![],
                complete: true,
            };
            assert_eq!(
                cb.restore_if_unchanged(&snap),
                Err(OsError::UnsupportedPlatform)
            );
        }
        #[cfg(feature = "foreground-input")]
        {
            use crate::input::{
                ForegroundFocusConsent, ForegroundInputBackend, KeyCode, MouseButton,
            };
            let consent = ForegroundFocusConsent::acknowledge_focus_steal();
            let inp = super::StubInputBackend::new(&consent);
            assert!(!inp.is_permitted());
            assert_eq!(inp.key_down(KeyCode::A), Err(OsError::UnsupportedPlatform));
            assert_eq!(inp.key_up(KeyCode::A), Err(OsError::UnsupportedPlatform));
            assert_eq!(inp.mouse_move(0.0, 0.0), Err(OsError::UnsupportedPlatform));
            assert_eq!(
                inp.mouse_move_relative(1, 1),
                Err(OsError::UnsupportedPlatform)
            );
            assert_eq!(
                inp.mouse_down(MouseButton::Left, 0.0, 0.0),
                Err(OsError::UnsupportedPlatform)
            );
            assert_eq!(
                inp.mouse_up(MouseButton::Left, 0.0, 0.0),
                Err(OsError::UnsupportedPlatform)
            );
            assert_eq!(inp.scroll(0, 1), Err(OsError::UnsupportedPlatform));
            assert_eq!(inp.type_text("x"), Err(OsError::UnsupportedPlatform));
            assert_eq!(inp.cursor_position(), Err(OsError::UnsupportedPlatform));
        }
        let _ = OsError::UnsupportedPlatform;
    }
}
