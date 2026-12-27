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

    #[must_use]
    pub fn window_id(pid: i32, wid: u32) -> crate::WindowId {
        crate::WindowId::from_token(format!("cg:{pid}:{wid}"))
    }

    #[must_use]
    pub fn cg_window_id(id: &crate::WindowId) -> Option<(i32, u32)> {
        id.parse_cg()
    }

    #[must_use]
    pub fn display_id(id: u32) -> crate::DisplayId {
        crate::DisplayId::from_token(format!("cg:{id}"))
    }

    #[must_use]
    pub fn cg_display_id(id: &crate::DisplayId) -> Option<u32> {
        id.parse_cg()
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

    #[must_use]
    pub fn window_id(pid: i32, xid: u32) -> crate::WindowId {
        crate::WindowId::from_token(format!("x11:{pid}:{xid}"))
    }

    #[must_use]
    pub fn x11_window_id(id: &crate::WindowId) -> Option<u32> {
        id.parse_x11().map(|(_, xid)| xid)
    }

    #[must_use]
    pub fn atspi_window_id(bus: &str, path: &str) -> crate::WindowId {
        crate::WindowId::from_token(format!("atspi:{bus}:{path}"))
    }

    #[must_use]
    pub fn display_id(id: u32) -> crate::DisplayId {
        crate::DisplayId::from_token(format!("x11:{id}"))
    }

    #[must_use]
    pub fn x11_display_id(id: &crate::DisplayId) -> Option<u32> {
        id.parse_x11()
    }
}

#[cfg(all(target_os = "linux", any(feature = "doctor", feature = "ax")))]
pub(crate) fn connect_atspi() -> Result<zbus::blocking::Connection, crate::error::OsError> {
    use std::time::Duration;
    const TIMEOUT: Duration = Duration::from_millis(500);
    let session = zbus::blocking::connection::Builder::session()
        .map(|b| b.method_timeout(TIMEOUT))
        .and_then(zbus::blocking::connection::Builder::build)
        .map_err(|_| crate::error::OsError::not_trusted())?;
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
        .map(|b| b.method_timeout(TIMEOUT))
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
        Ok(conn
            .intern_atom(false, name)
            .map_err(OsError::from_x11_conn)?
            .reply()
            .map_err(OsError::from_x11_reply)?
            .atom)
    }

    #[cfg(any(feature = "capture", feature = "foreground-input", feature = "doctor"))]
    pub(crate) fn query_ext(conn: &RustConnection, name: &[u8]) -> bool {
        use x11rb::protocol::xproto::ConnectionExt as _;
        conn.query_extension(name)
            .ok()
            .and_then(|c| c.reply().ok())
            .is_some_and(|r| r.present)
    }

    #[cfg(any(feature = "capture", feature = "doctor"))]
    pub(crate) fn is_xwayland(conn: &RustConnection, root: u32) -> bool {
        use x11rb::protocol::randr::ConnectionExt as _;
        if query_ext(conn, b"XWAYLAND") {
            return true;
        }
        conn.randr_get_screen_resources_current(root)
            .ok()
            .and_then(|c| c.reply().ok())
            .is_some_and(|res| {
                res.outputs.into_iter().any(|output| {
                    conn.randr_get_output_info(output, res.config_timestamp)
                        .ok()
                        .and_then(|c| c.reply().ok())
                        .is_some_and(|info| info.name.starts_with(b"XWAYLAND"))
                })
            })
    }

    #[cfg(feature = "ax")]
    pub(crate) fn window_bounds(
        conn: &RustConnection,
        root: u32,
        win: u32,
    ) -> Result<crate::Rect, OsError> {
        use x11rb::errors::ReplyError;
        use x11rb::protocol::xproto::ConnectionExt as _;
        let map_reply = |e: ReplyError| match e {
            ReplyError::ConnectionError(c) => OsError::from_x11_conn(c),
            ReplyError::X11Error(_) => OsError::window_not_found(),
        };
        let geom = conn
            .get_geometry(win)
            .map_err(OsError::from_x11_conn)?
            .reply()
            .map_err(map_reply)?;
        let tr = conn
            .translate_coordinates(win, root, 0, 0)
            .map_err(OsError::from_x11_conn)?
            .reply()
            .map_err(map_reply)?;
        Ok(crate::Rect::new(
            i32::from(tr.dst_x),
            i32::from(tr.dst_y),
            u32::from(geom.width),
            u32::from(geom.height),
        ))
    }

    #[cfg(feature = "capture")]
    pub(crate) fn window_bounds_x11(
        conn: &RustConnection,
        root: u32,
        win: u32,
    ) -> Result<crate::Rect, X11CallError> {
        use x11rb::errors::ReplyError;
        use x11rb::protocol::xproto::ConnectionExt as _;
        let map_reply = |e: ReplyError| match e {
            ReplyError::ConnectionError(c) => X11CallError::Conn(c),
            ReplyError::X11Error(_) => X11CallError::Os(OsError::window_not_found()),
        };
        let geom = conn.get_geometry(win)?.reply().map_err(map_reply)?;
        let tr = conn
            .translate_coordinates(win, root, 0, 0)?
            .reply()
            .map_err(map_reply)?;
        Ok(crate::Rect::new(
            i32::from(tr.dst_x),
            i32::from(tr.dst_y),
            u32::from(geom.width),
            u32::from(geom.height),
        ))
    }

    #[cfg(any(feature = "capture", feature = "foreground-input"))]
    pub(crate) enum X11CallError {
        Conn(x11rb::errors::ConnectionError),
        Reply(x11rb::errors::ReplyError),
        Os(OsError),
    }

    #[cfg(any(feature = "capture", feature = "foreground-input"))]
    impl From<x11rb::errors::ConnectionError> for X11CallError {
        fn from(e: x11rb::errors::ConnectionError) -> Self {
            Self::Conn(e)
        }
    }

    #[cfg(any(feature = "capture", feature = "foreground-input"))]
    impl From<x11rb::errors::ReplyError> for X11CallError {
        fn from(e: x11rb::errors::ReplyError) -> Self {
            Self::Reply(e)
        }
    }

    #[cfg(any(feature = "capture", feature = "foreground-input"))]
    impl From<OsError> for X11CallError {
        fn from(e: OsError) -> Self {
            Self::Os(e)
        }
    }

    #[cfg(any(feature = "capture", feature = "foreground-input"))]
    impl X11CallError {
        fn into_os_error(self) -> OsError {
            match self {
                Self::Conn(e) => OsError::from_x11_conn(e),
                Self::Reply(e) => OsError::from_x11_reply(e),
                Self::Os(e) => e,
            }
        }
    }

    #[cfg(any(feature = "capture", feature = "foreground-input"))]
    pub(crate) struct X11Pool<T> {
        state: std::sync::Mutex<Option<T>>,
        connect: fn() -> Result<T, OsError>,
        lock_label: &'static str,
    }

    #[cfg(any(feature = "capture", feature = "foreground-input"))]
    impl<T> X11Pool<T> {
        pub(crate) const fn new(
            connect: fn() -> Result<T, OsError>,
            lock_label: &'static str,
        ) -> Self {
            Self {
                state: std::sync::Mutex::new(None),
                connect,
                lock_label,
            }
        }

        fn lock_pool(&self) -> Result<std::sync::MutexGuard<'_, Option<T>>, OsError> {
            self.state
                .lock()
                .map_err(|_| OsError::action_failed(format!("{} lock poisoned", self.lock_label)))
        }

        fn with_conn_inner<R>(
            &self,
            retry_on_disconnect: bool,
            mut f: impl FnMut(&T) -> Result<R, X11CallError>,
        ) -> Result<R, OsError> {
            let mut guard = self.lock_pool()?;
            if guard.is_none() {
                *guard = Some((self.connect)()?);
            }
            if let Some(ref pooled) = *guard {
                match f(pooled) {
                    Ok(v) => return Ok(v),
                    Err(X11CallError::Conn(e)) => {
                        *guard = None;
                        if !retry_on_disconnect {
                            return Err(OsError::from_x11_conn(e));
                        }
                    }
                    Err(e) => return Err(e.into_os_error()),
                }
            }
            let pooled = (self.connect)()?;
            let res = f(&pooled).map_err(X11CallError::into_os_error);
            *guard = Some(pooled);
            res
        }

        /// Runs `f` on a pooled X11 connection, retrying once ONLY if `f` fails with `ConnectionError`.
        /// Never retries on `ReplyError` or `OsError`.
        #[cfg(feature = "capture")]
        pub(crate) fn with_conn_retry_disconnect<R>(
            &self,
            f: impl FnMut(&T) -> Result<R, X11CallError>,
        ) -> Result<R, OsError> {
            self.with_conn_inner(true, f)
        }

        /// Runs `f` once on a pooled X11 connection; clears the pooled connection on `ConnectionError`
        /// without ever replaying `f`.
        #[cfg(feature = "foreground-input")]
        pub(crate) fn with_conn_once<R>(
            &self,
            mut f: impl FnMut(&T) -> Result<R, X11CallError>,
        ) -> Result<R, OsError> {
            self.with_conn_inner(false, |c| f(c))
        }
    }
}
