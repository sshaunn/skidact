//! Platform-specific native backend re-exports.

#[cfg(target_os = "macos")]
pub mod macos {
    #[cfg(feature = "doctor")]
    pub use crate::doctor::NativeOsDoctor;

    #[cfg(feature = "ax")]
    pub use crate::ax::NativeAx;

    #[cfg(feature = "foreground-input")]
    pub use crate::input::macos::MacOsInputBackend;

    #[cfg(feature = "capture")]
    pub use crate::capture::NativeScreenCapture;

    #[cfg(feature = "clipboard")]
    pub use crate::clipboard::macos::MacOsClipboard;

    #[cfg(feature = "clipboard")]
    pub mod mime {
        pub use crate::clipboard::mime::{mime_to_uti, uti_to_mime};
    }
}

#[cfg(target_os = "linux")]
pub mod linux {
    #[cfg(feature = "doctor")]
    pub use crate::doctor::NativeOsDoctor;

    #[cfg(feature = "ax")]
    pub use crate::ax::NativeAx;

    #[cfg(feature = "foreground-input")]
    pub use crate::input::linux::LinuxInputBackend;

    #[cfg(feature = "capture")]
    pub use crate::capture::NativeScreenCapture;

    #[cfg(feature = "clipboard")]
    pub use crate::clipboard::linux::LinuxClipboard;
}
