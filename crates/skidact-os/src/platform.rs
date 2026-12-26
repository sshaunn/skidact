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

#[cfg(all(
    target_os = "linux",
    any(
        feature = "ax",
        feature = "capture",
        feature = "clipboard",
        feature = "foreground-input",
        feature = "doctor"
    )
))]
pub(crate) mod linux_x11 {
    use x11rb::connection::Connection as _;
    use x11rb::rust_connection::RustConnection;

    use crate::error::OsError;

    pub(crate) fn connect_x11_root() -> Result<(RustConnection, usize, u32), OsError> {
        let (conn, screen_num) = x11rb::connect(None)
            .map_err(|e| OsError::action_failed(format!("x11 connect: {e}")))?;
        let root = conn
            .setup()
            .roots
            .get(screen_num)
            .ok_or_else(|| OsError::action_failed("missing x11 screen"))?
            .root;
        Ok((conn, screen_num, root))
    }

    #[cfg(any(feature = "ax", feature = "clipboard"))]
    pub(crate) fn intern_atom(conn: &RustConnection, name: &[u8]) -> Result<u32, OsError> {
        use x11rb::protocol::xproto::ConnectionExt as _;
        Ok(conn.intern_atom(false, name)?.reply()?.atom)
    }

    #[cfg(any(feature = "capture", feature = "foreground-input", feature = "doctor"))]
    pub(crate) fn query_ext(conn: &RustConnection, name: &[u8]) -> bool {
        use x11rb::protocol::xproto::ConnectionExt as _;
        conn.query_extension(name)
            .ok()
            .and_then(|c| c.reply().ok())
            .is_some_and(|r| r.present)
    }
}
