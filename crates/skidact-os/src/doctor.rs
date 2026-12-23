use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PermissionStatus {
    Granted,
    Denied,
    NotApplicable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    pub accessibility: PermissionStatus,
    pub screen_capture: PermissionStatus,
    pub input_post: PermissionStatus,
    pub input_listen: PermissionStatus,
}

impl DoctorReport {
    pub fn can_ax(&self) -> bool {
        self.accessibility == PermissionStatus::Granted
    }

    pub fn can_input(&self) -> bool {
        self.input_post == PermissionStatus::Granted
    }
}

pub trait OsDoctor: Send + Sync {
    fn check(&self) -> DoctorReport;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct NativeOsDoctor;

impl OsDoctor for NativeOsDoctor {
    fn check(&self) -> DoctorReport {
        #[cfg(target_os = "macos")]
        {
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
        #[cfg(not(target_os = "macos"))]
        {
            DoctorReport {
                accessibility: PermissionStatus::NotApplicable,
                screen_capture: PermissionStatus::NotApplicable,
                input_post: PermissionStatus::NotApplicable,
                input_listen: PermissionStatus::NotApplicable,
            }
        }
    }
}
