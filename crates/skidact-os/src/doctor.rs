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

#[cfg(not(target_os = "macos"))]
pub use crate::stub::StubOsDoctor as NativeOsDoctor;
