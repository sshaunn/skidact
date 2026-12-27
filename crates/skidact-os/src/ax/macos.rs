use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use cidre::ax;

use crate::ax::macos_actions::handle_perform;
use crate::ax::macos_walk::{HandleEntry, handle_snapshot, handle_snapshot_subtree};
use crate::ax::macos_win::cg_list_windows;
use crate::ax::worker::AxBackend;
use crate::ax::{
    AxAction, AxBounds, AxConfig, AxFilter, AxSnapshot, AxWorkerState, WindowId, WindowInfo,
};
use crate::error::OsError;

pub(crate) struct MacOsAxBackend {
    state: AxWorkerState<HandleEntry>,
}

impl AxBackend for MacOsAxBackend {
    fn is_trusted() -> bool {
        ax::is_process_trusted()
    }

    fn init(config: AxConfig, cancel: Arc<AtomicBool>) -> Self {
        Self {
            state: AxWorkerState::new(config, cancel),
        }
    }

    fn list_windows(&mut self, pid_filter: Option<i32>) -> Result<Vec<WindowInfo>, OsError> {
        cg_list_windows(pid_filter)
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
        handle_perform(&self.state, handle, action)
    }

    fn focused_app_pid(&mut self) -> Result<Option<i32>, OsError> {
        handle_focused_app_pid()
    }
}

fn handle_focused_app_pid() -> Result<Option<i32>, OsError> {
    let sys = ax::UiElement::sys_wide();
    let _ = sys.set_messaging_timeout_secs(0.5);
    let app_res = match sys.focused_app() {
        Err(err) if err == ax::err::CANNOT_COMPLETE => {
            // Ensure WindowServer connection is initialized on cold CLI processes before retrying.
            let _ = cidre::cg::WindowList::info(cidre::cg::WindowListOpt::ON_SCREEN_ONLY, 0);
            sys.focused_app()
        }
        other => other,
    };
    match app_res {
        Ok(app) => app
            .pid()
            .map(Some)
            .map_err(|e| OsError::action_failed(format!("focused_app pid: {e:?}"))),
        Err(err) if err == ax::err::NO_VALUE => Ok(None),
        Err(err) => Err(OsError::action_failed(format!("focused_app: {err:?}"))),
    }
}
