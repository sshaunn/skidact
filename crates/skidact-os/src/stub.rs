//! Cross-platform unsupported-OS stubs returning `Err(OsErrorKind::UnsupportedPlatform)`.

#[cfg(any(
    feature = "ax",
    feature = "capture",
    feature = "clipboard",
    feature = "foreground-input"
))]
macro_rules! stub_unsup {
    () => {};
    (bool $bfn:ident = $bval:expr; $($rest:tt)*) => {
        fn $bfn(&self) -> bool { $bval }
        stub_unsup! { $($rest)* }
    };
    (fn $name:ident(&self $(, $arg:ident : $ty:ty)* $(,)?) -> Result<$ret:ty, OsError>; $($rest:tt)*) => {
        fn $name(&self $(, $arg: $ty)*) -> Result<$ret, crate::error::OsError> {
            $(let _ = $arg;)*
            Err(crate::error::OsError::unsupported_platform())
        }
        stub_unsup! { $($rest)* }
    };
    ($(#[$m:meta] pub struct $name:ident; fn $ctor:ident($($arg:ident : $ty:ty),*);)*) => {
        $(#[$m] #[derive(Debug, Clone)] pub struct $name;
          #[$m] impl $name { #[must_use] pub fn $ctor($($arg: $ty),*) -> Self { Self } })*
    };
}

#[cfg(feature = "doctor")]
use crate::doctor::{DoctorReport, OsDoctor, PermissionStatus};
#[cfg(feature = "doctor")]
#[derive(Debug, Default, Clone)]
pub struct StubOsDoctor;
#[cfg(feature = "doctor")]
impl OsDoctor for StubOsDoctor {
    fn check(&self) -> DoctorReport {
        use PermissionStatus::NotApplicable as NA;
        DoctorReport::new(NA, NA, NA, NA)
    }
}

#[cfg(feature = "ax")]
use crate::ax::{
    AxAction, AxBounds, AxConfig, AxFilter, AxSnapshot, BackgroundAx, ElementHandle, WindowId,
    WindowInfo,
};
#[cfg(feature = "ax")]
#[derive(Debug, Default, Clone)]
pub struct StubAx;
#[cfg(feature = "ax")]
impl StubAx {
    pub fn new() -> Result<Self, crate::error::OsError> {
        Err(crate::error::OsError::unsupported_platform())
    }
    pub fn with_config(_c: AxConfig) -> Result<Self, crate::error::OsError> {
        Err(crate::error::OsError::unsupported_platform())
    }
    pub fn shutdown(&self) {}
}
#[cfg(feature = "ax")]
impl BackgroundAx for StubAx {
    stub_unsup! {
        bool is_trusted = false;
        fn list_windows(&self, _pid: Option<u32>) -> Result<Vec<WindowInfo>, OsError>;
        fn snapshot(&self, _w: &WindowId, _b: AxBounds) -> Result<AxSnapshot, OsError>;
        fn snapshot_subtree(&self, _h: &ElementHandle, _b: AxBounds) -> Result<AxSnapshot, OsError>;
        fn snapshot_filtered(&self, _w: &WindowId, _b: AxBounds, _f: &AxFilter) -> Result<AxSnapshot, OsError>;
        fn perform(&self, _h: &ElementHandle, _a: AxAction) -> Result<(), OsError>;
        fn focused_app_pid(&self) -> Result<Option<u32>, OsError>;
    }
}

#[cfg(feature = "capture")]
use crate::capture::{CaptureOptions, CaptureTarget, DisplayInfo, RawFrame, ScreenCapture};
#[cfg(feature = "clipboard")]
use crate::clipboard::{
    Clipboard, ClipboardEntry, ClipboardFormats, ClipboardRead, ClipboardRevision,
    ClipboardSnapshot, ClipboardText, ClipboardWriteOptions,
};
#[cfg(feature = "foreground-input")]
use crate::input::{CursorPosition, ForegroundFocusConsent, ForegroundInputBackend, InputEvent};

#[cfg(any(
    feature = "capture",
    feature = "clipboard",
    feature = "foreground-input"
))]
stub_unsup! {
    #[cfg(feature = "capture")] pub struct StubScreenCapture; fn new();
    #[cfg(feature = "clipboard")] pub struct StubClipboard; fn general();
    #[cfg(feature = "foreground-input")] pub struct StubInputBackend; fn new(_c: &ForegroundFocusConsent);
}

#[cfg(feature = "capture")]
impl Default for StubScreenCapture {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "clipboard")]
impl Default for StubClipboard {
    fn default() -> Self {
        Self::general()
    }
}

#[cfg(feature = "capture")]
impl ScreenCapture for StubScreenCapture {
    stub_unsup! {
        bool is_permitted = false;
        fn active_displays(&self) -> Result<Vec<DisplayInfo>, OsError>;
        fn capture(&self, _t: CaptureTarget, _o: CaptureOptions) -> Result<RawFrame, OsError>;
    }
}
#[cfg(feature = "clipboard")]
impl StubClipboard {
    pub fn shutdown(&self) {}
}
#[cfg(feature = "clipboard")]
impl Clipboard for StubClipboard {
    stub_unsup! {
        fn revision(&self) -> Result<ClipboardRevision, OsError>;
        fn available_formats(&self) -> Result<ClipboardFormats, OsError>;
        fn read_text_with_revision(&self) -> Result<ClipboardText, OsError>;
        fn read_format_with_revision(&self, _m: &str) -> Result<ClipboardRead, OsError>;
        fn write_entries_with_options(&self, _e: &[ClipboardEntry], _o: ClipboardWriteOptions) -> Result<ClipboardRevision, OsError>;
        fn clear(&self) -> Result<ClipboardRevision, OsError>;
        fn snapshot(&self, _m: usize) -> Result<ClipboardSnapshot, OsError>;
        fn restore_if_revision(&self, _s: &ClipboardSnapshot, _r: ClipboardRevision) -> Result<bool, OsError>;
    }
}
#[cfg(feature = "foreground-input")]
impl ForegroundInputBackend for StubInputBackend {
    stub_unsup! {
        bool is_permitted = false;
        fn send_event(&self, _e: InputEvent) -> Result<(), OsError>;
        fn cursor_position(&self) -> Result<CursorPosition, OsError>;
    }
}

#[cfg(test)]
mod tests {
    macro_rules! smoke { ($($t:tt)*) => { $($t)* }; }
    #[test]
    fn stub_smoke() {
        smoke! {
            #[cfg(feature = "doctor")] assert!(!crate::doctor::OsDoctor::check(&super::StubOsDoctor).can_ax());
            #[cfg(feature = "ax")] {
                use crate::ax::{AxAction, AxBounds, AxConfig, AxFilter, BackgroundAx, ElementHandle, WindowId};
                let (a, w, h) = (super::StubAx, "mock:1".parse::<WindowId>().unwrap(), ElementHandle::new("h"));
                a.shutdown(); assert!(!a.is_trusted());
                for r in [super::StubAx::new().is_err(), super::StubAx::with_config(AxConfig::default()).is_err(), a.list_windows(None).is_err(), a.snapshot(&w, AxBounds::default()).is_err(), a.snapshot_subtree(&h, AxBounds::default()).is_err(), a.snapshot_filtered(&w, AxBounds::default(), &AxFilter::default()).is_err(), a.perform(&h, AxAction::Press).is_err(), a.focused_app_pid().is_err()] { assert!(r); }
            }
            #[cfg(feature = "capture")] {
                use crate::capture::{CaptureOptions, CaptureTarget, DisplayId, ScreenCapture};
                let c = super::StubScreenCapture::new(); assert!(!c.is_permitted());
                for r in [c.active_displays().is_err(), c.capture(CaptureTarget::Display("mock:1".parse::<DisplayId>().unwrap()), CaptureOptions::default()).is_err()] { assert!(r); }
            }
            #[cfg(feature = "clipboard")] {
                use crate::clipboard::{Clipboard, ClipboardRevision, ClipboardSnapshot, ClipboardWriteOptions};
                let (c, s) = (super::StubClipboard::general(), ClipboardSnapshot::new(ClipboardRevision::from_raw(0), vec![], true));
                c.shutdown();
                for r in [c.revision().is_err(), c.available_formats().is_err(), c.read_text_with_revision().is_err(), c.read_format_with_revision("x").is_err(), c.write_text("x", ClipboardWriteOptions::default()).is_err(), c.write_entries_with_options(&[], ClipboardWriteOptions::default()).is_err(), c.clear().is_err(), c.snapshot(1).is_err(), c.restore_if_unchanged(&s).is_err()] { assert!(r); }
            }
            #[cfg(feature = "foreground-input")] {
                use crate::input::{ForegroundFocusConsent, ForegroundInputBackend, InputEvent, KeyCode};
                let i = super::StubInputBackend::new(&ForegroundFocusConsent::acknowledge_focus_steal()); assert!(!i.is_permitted());
                assert!(i.cursor_position().is_err() && i.send_event(InputEvent::KeyDown(KeyCode::A)).is_err());
            }
        }
    }
}
