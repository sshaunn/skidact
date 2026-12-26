use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use cidre::ax;

use crate::ax::AxConfig;
use crate::ax::handle_store::HandleStore;
use crate::ax::macos_actions::handle_perform;
use crate::ax::macos_walk::{WorkerState, handle_snapshot, handle_snapshot_subtree};
use crate::ax::macos_win::cg_list_windows;
use crate::ax::worker::{AxBackend, AxCmd};
use crate::error::OsError;

pub(crate) struct MacOsAxBackend {
    state: WorkerState,
}

impl AxBackend for MacOsAxBackend {
    fn is_trusted() -> bool {
        ax::is_process_trusted()
    }

    fn init(config: AxConfig, cancel: Arc<AtomicBool>) -> Self {
        Self {
            state: WorkerState {
                epoch: 0,
                config,
                cancel,
                handles: HandleStore::new(),
            },
        }
    }

    fn dispatch(&mut self, cmd: AxCmd, call_cancel: &AtomicBool) {
        let trusted = ax::is_process_trusted();
        match cmd {
            AxCmd::ListWindows { pid_filter, reply } => {
                let _ = reply.send(if trusted {
                    cg_list_windows(pid_filter)
                } else {
                    Err(OsError::not_trusted())
                });
            }
            AxCmd::Snapshot {
                window,
                bounds,
                filter,
                reply,
            } => {
                let _ = reply.send(if trusted {
                    handle_snapshot(
                        &mut self.state,
                        window,
                        bounds,
                        filter.as_ref(),
                        call_cancel,
                    )
                } else {
                    Err(OsError::not_trusted())
                });
            }
            AxCmd::SnapshotSubtree {
                handle,
                bounds,
                reply,
            } => {
                let _ = reply.send(if trusted {
                    handle_snapshot_subtree(&mut self.state, &handle, bounds, call_cancel)
                } else {
                    Err(OsError::not_trusted())
                });
            }
            AxCmd::Perform {
                handle,
                action,
                reply,
            } => {
                let _ = reply.send(if trusted {
                    handle_perform(&self.state, &handle, action)
                } else {
                    Err(OsError::not_trusted())
                });
            }
            AxCmd::FocusedAppPid { reply } => {
                let _ = reply.send(if trusted {
                    handle_focused_app_pid()
                } else {
                    Err(OsError::not_trusted())
                });
            }
        }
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
