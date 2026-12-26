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

#[cfg(any(
    feature = "ax",
    feature = "capture",
    feature = "clipboard",
    feature = "foreground-input"
))]
macro_rules! stub_unsup {
    ($(fn $name:ident(&self $(, $arg:ident : $ty:ty)* $(,)?) -> Result<$ret:ty, OsError>;)*) => {
        $(
            fn $name(&self $(, $arg: $ty)*) -> Result<$ret, OsError> {
                $(let _ = $arg;)*
                unsup()
            }
        )*
    };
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
    stub_unsup! {
        fn list_windows(&self, _pid: Option<i32>) -> Result<Vec<WindowInfo>, OsError>;
        fn snapshot(&self, _w: WindowId, _b: AxBounds) -> Result<AxSnapshot, OsError>;
        fn snapshot_subtree(&self, _h: &ElementHandle, _b: AxBounds) -> Result<AxSnapshot, OsError>;
        fn snapshot_filtered(&self, _w: WindowId, _b: AxBounds, _f: &AxFilter) -> Result<AxSnapshot, OsError>;
        fn perform(&self, _h: &ElementHandle, _a: AxAction) -> Result<(), OsError>;
        fn focused_app_pid(&self) -> Result<Option<i32>, OsError>;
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
    stub_unsup! {
        fn active_displays(&self) -> Result<Vec<DisplayInfo>, OsError>;
        fn list_displays(&self) -> Result<Vec<DisplayInfo>, OsError>;
        fn capture(&self, _t: CaptureTarget, _o: CaptureOptions) -> Result<RawFrame, OsError>;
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
    stub_unsup! {
        fn revision(&self) -> Result<ClipboardRevision, OsError>;
        fn available_formats(&self) -> Result<ClipboardFormats, OsError>;
        fn read_text_with_revision(&self) -> Result<ClipboardText, OsError>;
        fn read_format_with_revision(&self, _mime: &str) -> Result<ClipboardRead, OsError>;
        fn write_text(&self, _t: &str, _o: ClipboardWriteOptions) -> Result<ClipboardRevision, OsError>;
        fn write_entries_with_options(&self, _e: &[ClipboardEntry], _o: ClipboardWriteOptions) -> Result<ClipboardRevision, OsError>;
        fn clear(&self) -> Result<ClipboardRevision, OsError>;
        fn snapshot(&self, _max: usize) -> Result<ClipboardSnapshot, OsError>;
        fn restore_if_revision(&self, _s: &ClipboardSnapshot, _rev: ClipboardRevision) -> Result<bool, OsError>;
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
    stub_unsup! {
        fn send_event(&self, _event: InputEvent) -> Result<(), OsError>;
        fn cursor_position(&self) -> Result<CursorPosition, OsError>;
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

    #[cfg(any(
        feature = "ax",
        feature = "capture",
        feature = "clipboard",
        feature = "foreground-input"
    ))]
    macro_rules! assert_unsup {
        ($($expr:expr),+ $(,)?) => {
            $(assert_eq!($expr.unwrap_err().kind(), OsErrorKind::UnsupportedPlatform);)+
        };
    }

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
            let ax = super::StubAx;
            ax.shutdown();
            assert!(!ax.is_trusted());
            assert_unsup!(
                super::StubAx::new(),
                super::StubAx::with_config(AxConfig::default()),
                ax.list_windows(None),
                ax.snapshot(WindowId::new(1, 1), AxBounds::default()),
                ax.snapshot_subtree(&ElementHandle::new("h"), AxBounds::default()),
                ax.snapshot_filtered(
                    WindowId::new(1, 1),
                    AxBounds::default(),
                    &AxFilter::default()
                ),
                ax.perform(&ElementHandle::new("h"), AxAction::Press),
                ax.focused_app_pid(),
            );
        }
        #[cfg(feature = "capture")]
        {
            use crate::capture::{CaptureOptions, CaptureTarget, DisplayId, ScreenCapture};
            let cap = super::StubScreenCapture::new();
            assert!(!cap.is_permitted());
            assert_unsup!(
                cap.active_displays(),
                cap.list_displays(),
                cap.capture(
                    CaptureTarget::Display(DisplayId::from_raw(1)),
                    CaptureOptions::default()
                ),
            );
        }
        #[cfg(feature = "clipboard")]
        {
            use crate::clipboard::{
                Clipboard, ClipboardRevision, ClipboardSnapshot, ClipboardWriteOptions,
            };
            let cb = super::StubClipboard::general();
            let snap = ClipboardSnapshot::new(ClipboardRevision::from_raw(0), vec![], true);
            assert_unsup!(
                cb.revision(),
                cb.available_formats(),
                cb.read_text_with_revision(),
                cb.read_format_with_revision("text/plain"),
                cb.write_text("hi", ClipboardWriteOptions::default()),
                cb.write_entries_with_options(&[], ClipboardWriteOptions::default()),
                cb.clear(),
                cb.snapshot(1024),
                cb.restore_if_unchanged(&snap),
            );
        }
        #[cfg(feature = "foreground-input")]
        {
            use crate::input::{
                ForegroundFocusConsent, ForegroundInputBackend, InputEvent, KeyCode,
            };
            let inp =
                super::StubInputBackend::new(&ForegroundFocusConsent::acknowledge_focus_steal());
            assert!(!inp.is_permitted());
            assert_unsup!(
                inp.send_event(InputEvent::KeyDown(KeyCode::A)),
                inp.cursor_position(),
            );
        }
    }
}
