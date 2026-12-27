pub trait OsDoctor: Send + Sync {
    fn check(&self) -> DoctorReport;
}

crate::delegate_ptr_impls!(OsDoctor {
    fn check(&self) -> DoctorReport;
});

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

#[cfg(any(target_os = "linux", test))]
struct X11Probe {
    xtest_present: bool,
    is_xwayland: bool,
}

#[cfg(any(target_os = "linux", test))]
fn report_from_probes(ax_ok: bool, x11: Option<X11Probe>) -> DoctorReport {
    let status = |ok: bool| {
        if ok {
            PermissionStatus::Granted
        } else {
            PermissionStatus::Denied
        }
    };
    match x11 {
        Some(x11) => DoctorReport::new(
            status(ax_ok),
            if x11.is_xwayland {
                PermissionStatus::NotApplicable
            } else {
                PermissionStatus::Granted
            },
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

#[cfg(target_os = "linux")]
impl OsDoctor for NativeOsDoctor {
    fn check(&self) -> DoctorReport {
        report_from_probes(probe_atspi_bus(), probe_x11())
    }
}

#[cfg(target_os = "linux")]
fn probe_atspi_bus() -> bool {
    crate::platform::connect_atspi().is_ok()
}

#[cfg(target_os = "linux")]
fn probe_x11() -> Option<X11Probe> {
    use crate::platform::linux_x11::{connect_x11_root, query_ext};
    use x11rb::protocol::randr::ConnectionExt as _;

    let (conn, _, root) = connect_x11_root().ok()?;
    let xtest_present = query_ext(&conn, b"XTEST");
    let xwayland_ext = query_ext(&conn, b"XWAYLAND");
    let xwayland_randr = conn
        .randr_get_screen_resources_current(root)
        .ok()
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
        is_xwayland: xwayland_ext || xwayland_randr,
    })
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub use crate::stub::StubOsDoctor as NativeOsDoctor;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    struct FixedDoctor(DoctorReport);
    impl OsDoctor for FixedDoctor {
        fn check(&self) -> DoctorReport {
            self.0.clone()
        }
    }

    #[test]
    fn xwayland_reports_screen_capture_not_applicable() {
        let xwayland = report_from_probes(
            true,
            Some(X11Probe {
                xtest_present: true,
                is_xwayland: true,
            }),
        );
        assert_eq!(xwayland.screen_capture(), PermissionStatus::NotApplicable);
        assert_eq!(xwayland.input_post(), PermissionStatus::Granted);

        let native_x11 = report_from_probes(
            true,
            Some(X11Probe {
                xtest_present: true,
                is_xwayland: false,
            }),
        );
        assert_eq!(native_x11.screen_capture(), PermissionStatus::Granted);

        let wayland = report_from_probes(false, None);
        assert_eq!(wayland.accessibility(), PermissionStatus::Denied);
        assert_eq!(wayland.screen_capture(), PermissionStatus::NotApplicable);
        assert_eq!(wayland.input_post(), PermissionStatus::NotApplicable);
    }

    #[test]
    fn os_doctor_delegate_ptr_impls() {
        let d = FixedDoctor(DoctorReport::new(
            PermissionStatus::Granted,
            PermissionStatus::NotApplicable,
            PermissionStatus::Denied,
            PermissionStatus::NotApplicable,
        ));
        let r: &FixedDoctor = &d;
        let b: Box<FixedDoctor> = Box::new(FixedDoctor(d.0.clone()));
        let a: Arc<FixedDoctor> = Arc::new(FixedDoctor(d.0.clone()));
        assert_eq!(OsDoctor::check(&r), d.0);
        assert_eq!(OsDoctor::check(&b), d.0);
        assert_eq!(OsDoctor::check(&a), d.0);
    }
}
