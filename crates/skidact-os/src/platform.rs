//! Platform-specific native backend re-exports.

#[cfg(target_os = "macos")]
pub mod macos {
    #[cfg(feature = "doctor")]
    pub use crate::doctor::NativeOsDoctor;

    #[cfg(feature = "ax")]
    pub use crate::ax::NativeAx;

    #[cfg(feature = "foreground-input")]
    pub use crate::input::MacOsInputBackend;

    #[cfg(feature = "capture")]
    pub use crate::capture::NativeScreenCapture;

    #[cfg(feature = "clipboard")]
    pub use crate::clipboard::MacOsClipboard;
}
