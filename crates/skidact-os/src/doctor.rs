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
    pub accessibility: PermissionStatus,
    pub screen_capture: PermissionStatus,
    pub input_post: PermissionStatus,
    pub input_listen: PermissionStatus,
}

impl DoctorReport {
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
        DoctorReport {
            accessibility: status(cidre::ax::is_process_trusted()),
            screen_capture: status(cidre::cg::screen_capture_access::preflight()),
            input_post: status(cidre::cg::event::access::post_preflight()),
            input_listen: status(cidre::cg::event::access::listen_preflight()),
        }
    }
}

#[cfg(not(target_os = "macos"))]
pub use crate::stub::StubOsDoctor as NativeOsDoctor;
