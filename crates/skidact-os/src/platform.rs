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

#[cfg(all(target_os = "linux", any(feature = "doctor", feature = "ax")))]
pub(crate) fn connect_atspi() -> Result<zbus::blocking::Connection, crate::error::OsError> {
    let session =
        zbus::blocking::Connection::session().map_err(|_| crate::error::OsError::not_trusted())?;
    let proxy =
        zbus::blocking::Proxy::new(&session, "org.a11y.Bus", "/org/a11y/bus", "org.a11y.Bus")
            .map_err(|_| crate::error::OsError::not_trusted())?;
    let addr: String = proxy
        .call("GetAddress", &())
        .map_err(|_| crate::error::OsError::not_trusted())?;
    if addr.is_empty() {
        return Err(crate::error::OsError::not_trusted());
    }
    zbus::blocking::connection::Builder::address(addr.as_str())
        .and_then(zbus::blocking::connection::Builder::build)
        .map_err(|_| crate::error::OsError::not_trusted())
}
