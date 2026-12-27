use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use crate::ax::linux_actions::handle_perform;
use crate::ax::linux_walk::{LinuxWorkerState, handle_snapshot, handle_snapshot_subtree};
use crate::ax::linux_win::{focused_app_pid_impl, list_windows_impl};
use crate::ax::worker::AxBackend;
use crate::ax::{AxAction, AxBounds, AxConfig, AxFilter, AxSnapshot, WindowId, WindowInfo};
use crate::error::OsError;

pub(crate) struct LinuxAxBackend {
    state: LinuxWorkerState,
}

impl AxBackend for LinuxAxBackend {
    const CHECK_TRUST_ON_CALL: bool = false;

    fn is_trusted() -> bool {
        crate::platform::connect_atspi().is_ok()
    }

    fn init(config: AxConfig, cancel: Arc<AtomicBool>) -> Self {
        Self {
            state: LinuxWorkerState::new(config, cancel),
        }
    }

    fn list_windows(&mut self, pid_filter: Option<i32>) -> Result<Vec<WindowInfo>, OsError> {
        list_windows_impl(pid_filter)
    }

    fn snapshot(
        &mut self,
        window: WindowId,
        bounds: AxBounds,
        filter: Option<&AxFilter>,
        call_cancel: &AtomicBool,
    ) -> Result<AxSnapshot, OsError> {
        handle_snapshot(&mut self.state, window, bounds, filter, call_cancel)
    }

    fn snapshot_subtree(
        &mut self,
        handle: &str,
        bounds: AxBounds,
        call_cancel: &AtomicBool,
    ) -> Result<AxSnapshot, OsError> {
        handle_snapshot_subtree(&mut self.state, handle, bounds, call_cancel)
    }

    fn perform(&mut self, handle: &str, action: AxAction) -> Result<(), OsError> {
        handle_perform(&mut self.state, handle, action)
    }

    fn focused_app_pid(&mut self) -> Result<Option<i32>, OsError> {
        focused_app_pid_impl()
    }
}
