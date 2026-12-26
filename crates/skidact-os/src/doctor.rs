use std::sync::Arc;

#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum PermissionStatus {
    Granted,
    Denied,
    NotApplicable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct DoctorReport {
    accessibility: PermissionStatus,
    screen_capture: PermissionStatus,
    input_post: PermissionStatus,
    input_listen: PermissionStatus,
}

impl DoctorReport {
    #[must_use]
    pub const fn new(
        accessibility: PermissionStatus,
        screen_capture: PermissionStatus,
        input_post: PermissionStatus,
        input_listen: PermissionStatus,
    ) -> Self {
        Self {
            accessibility,
            screen_capture,
            input_post,
            input_listen,
        }
    }

    #[must_use]
    pub const fn accessibility(&self) -> PermissionStatus {
        self.accessibility
    }

    #[must_use]
    pub const fn screen_capture(&self) -> PermissionStatus {
        self.screen_capture
    }

    #[must_use]
    pub const fn input_post(&self) -> PermissionStatus {
        self.input_post
    }

    #[must_use]
    pub const fn input_listen(&self) -> PermissionStatus {
        self.input_listen
    }

    #[must_use]
    pub fn can_ax(&self) -> bool {
        self.accessibility == PermissionStatus::Granted
    }

    #[must_use]
    pub fn can_input(&self) -> bool {
        self.input_post == PermissionStatus::Granted
    }

    #[must_use]
    pub fn can_capture(&self) -> bool {
        self.screen_capture == PermissionStatus::Granted
    }
}

pub trait OsDoctor: Send + Sync {
    fn check(&self) -> DoctorReport;
}

impl<T: OsDoctor + ?Sized> OsDoctor for &T {
    fn check(&self) -> DoctorReport {
        (**self).check()
    }
}

impl<T: OsDoctor + ?Sized> OsDoctor for Box<T> {
    fn check(&self) -> DoctorReport {
        (**self).check()
    }
}

impl<T: OsDoctor + ?Sized> OsDoctor for Arc<T> {
    fn check(&self) -> DoctorReport {
        (**self).check()
    }
}

#[cfg(target_os = "macos")]
#[derive(Debug, Default, Clone, Copy)]
pub struct NativeOsDoctor;

#[cfg(target_os = "macos")]
impl OsDoctor for NativeOsDoctor {
    fn check(&self) -> DoctorReport {
        let status = |ok: bool| {
            if ok {
                PermissionStatus::Granted
            } else {
                PermissionStatus::Denied
            }
        };
        DoctorReport::new(
            status(cidre::ax::is_process_trusted()),
            status(cidre::cg::screen_capture_access::preflight()),
            status(cidre::cg::event::access::post_preflight()),
            status(cidre::cg::event::access::listen_preflight()),
        )
    }
}

/// Linux OS capability probe using AT-SPI2 D-Bus and X11 wire-protocol queries.
///
/// Probes:
/// - `accessibility`: connects to `org.a11y.Bus` and opens the AT-SPI2 bus.
/// - `screen_capture` / `input_post`: connects to X11 and queries the `XTEST`
///   and `XWAYLAND` extensions plus RandR `XWAYLAND*` output names.
/// - On pure Wayland (no X11/XWayland server), `screen_capture` and
///   `input_post` report [`PermissionStatus::NotApplicable`].
/// - If X11 is reachable but `XTEST` is missing, `input_post` reports
///   [`PermissionStatus::Denied`].
///
/// # XWayland caveats
///
/// Under XWayland (`XWAYLAND` extension or `XWAYLAND*` RandR outputs present),
/// X11 `GetImage` capture and `XTEST` input injection only see and target
/// XWayland client windows; native Wayland surfaces may appear blank in root
/// captures and may ignore synthetic `XTEST` events depending on compositor
/// policy.
#[cfg(target_os = "linux")]
#[derive(Debug, Default, Clone, Copy)]
pub struct NativeOsDoctor;

#[cfg(target_os = "linux")]
struct X11Probe {
    xtest_present: bool,
    _is_xwayland: bool,
}

#[cfg(target_os = "linux")]
impl OsDoctor for NativeOsDoctor {
    fn check(&self) -> DoctorReport {
        let ax_ok = probe_atspi_bus();
        let status = |ok: bool| {
            if ok {
                PermissionStatus::Granted
            } else {
                PermissionStatus::Denied
            }
        };
        match probe_x11() {
            Some(x11) => DoctorReport::new(
                status(ax_ok),
                PermissionStatus::Granted,
                status(x11.xtest_present),
                PermissionStatus::NotApplicable,
            ),
            None => DoctorReport::new(
                status(ax_ok),
                PermissionStatus::NotApplicable,
                PermissionStatus::NotApplicable,
                PermissionStatus::NotApplicable,
            ),
        }
    }
}

#[cfg(target_os = "linux")]
fn probe_atspi_bus() -> bool {
    crate::platform::connect_atspi().is_ok()
}

#[cfg(target_os = "linux")]
fn probe_x11() -> Option<X11Probe> {
    use x11rb::connection::Connection as _;
    use x11rb::protocol::randr::ConnectionExt as _;
    use x11rb::protocol::xproto::ConnectionExt as _;

    let (conn, screen_num) = x11rb::connect(None).ok()?;
    let xtest_present = conn
        .query_extension(b"XTEST")
        .ok()
        .and_then(|c| c.reply().ok())
        .is_some_and(|r| r.present);
    let xwayland_ext = conn
        .query_extension(b"XWAYLAND")
        .ok()
        .and_then(|c| c.reply().ok())
        .is_some_and(|r| r.present);
    let xwayland_randr = conn
        .setup()
        .roots
        .get(screen_num)
        .and_then(|s| conn.randr_get_screen_resources_current(s.root).ok())
        .and_then(|c| c.reply().ok())
        .is_some_and(|res| {
            res.outputs.into_iter().any(|output| {
                conn.randr_get_output_info(output, res.config_timestamp)
                    .ok()
                    .and_then(|c| c.reply().ok())
                    .is_some_and(|info| info.name.starts_with(b"XWAYLAND"))
            })
        });
    Some(X11Probe {
        xtest_present,
        _is_xwayland: xwayland_ext || xwayland_randr,
    })
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub use crate::stub::StubOsDoctor as NativeOsDoctor;
