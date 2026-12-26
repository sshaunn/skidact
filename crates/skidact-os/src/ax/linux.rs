use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use crate::ax::AxConfig;
use crate::ax::linux_actions::handle_perform;
use crate::ax::linux_walk::{WorkerState, handle_snapshot, handle_snapshot_subtree};
use crate::ax::linux_win::{focused_app_pid_impl, list_windows_impl};
use crate::ax::worker::{AxBackend, AxCmd};

pub(crate) struct LinuxAxBackend {
    state: WorkerState,
}

impl AxBackend for LinuxAxBackend {
    const CHECK_TRUST_ON_CALL: bool = false;

    fn is_trusted() -> bool {
        crate::platform::connect_atspi().is_ok()
    }

    fn init(config: AxConfig, cancel: Arc<AtomicBool>) -> Self {
        Self {
            state: WorkerState::new(config, cancel),
        }
    }

    fn dispatch(&mut self, cmd: AxCmd, call_cancel: &AtomicBool) {
        match cmd {
            AxCmd::ListWindows { pid_filter, reply } => {
                let _ = reply.send(list_windows_impl(pid_filter));
            }
            AxCmd::Snapshot {
                window,
                bounds,
                filter,
                reply,
            } => {
                let _ = reply.send(handle_snapshot(
                    &mut self.state,
                    window,
                    bounds,
                    filter.as_ref(),
                    call_cancel,
                ));
            }
            AxCmd::SnapshotSubtree {
                handle,
                bounds,
                reply,
            } => {
                let _ = reply.send(handle_snapshot_subtree(
                    &mut self.state,
                    &handle,
                    bounds,
                    call_cancel,
                ));
            }
            AxCmd::Perform {
                handle,
                action,
                reply,
            } => {
                let _ = reply.send(handle_perform(&mut self.state, &handle, action));
            }
            AxCmd::FocusedAppPid { reply } => {
                let _ = reply.send(focused_app_pid_impl());
            }
        }
    }
}
