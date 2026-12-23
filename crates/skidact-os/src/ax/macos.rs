#[cfg(target_os = "macos")]
mod imp {
    use std::collections::HashMap;
    use std::sync::{mpsc, Mutex};

    use cidre::{arc, ax, cf};

    use crate::ax::macos_win::{
        cg_list_windows, read_label, read_role, read_str_attr, resolve_ax_window,
    };
    use crate::ax::sanitize::sanitize_text;
    use crate::ax::{
        AxAction, AxBounds, AxNode, AxSnapshot, BackgroundAx, WindowId, WindowInfo, MAX_HANDLES,
    };
    use crate::error::OsError;

    struct HandleEntry {
        elem: arc::R<ax::UiElement>,
        expected_role: String,
        expected_title: Option<String>,
        max_text_bytes: usize,
    }

    struct WorkerState {
        epoch: u64,
        handles: HashMap<String, HandleEntry>,
    }

    enum AxCmd {
        ListWindows {
            pid_filter: Option<i32>,
            reply: mpsc::SyncSender<Result<Vec<WindowInfo>, OsError>>,
        },
        Snapshot {
            window: WindowId,
            bounds: AxBounds,
            reply: mpsc::SyncSender<Result<AxSnapshot, OsError>>,
        },
        Perform {
            handle: String,
            action: AxAction,
            reply: mpsc::SyncSender<Result<(), OsError>>,
        },
        FocusedAppPid {
            reply: mpsc::SyncSender<Result<Option<i32>, OsError>>,
        },
    }

    pub struct NativeAx {
        tx: Mutex<mpsc::Sender<AxCmd>>,
    }

    impl NativeAx {
        pub fn new() -> Result<Self, OsError> {
            let (tx, rx) = mpsc::channel::<AxCmd>();
            std::thread::Builder::new()
                .name("skidact-ax-worker".to_string())
                .spawn(move || worker_loop(rx))
                .map_err(|e| OsError::ActionFailed(format!("spawn ax worker: {e}")))?;
            Ok(Self { tx: Mutex::new(tx) })
        }

        fn call<T>(
            &self,
            build: impl FnOnce(mpsc::SyncSender<Result<T, OsError>>) -> AxCmd,
        ) -> Result<T, OsError> {
            if !ax::is_process_trusted() {
                return Err(OsError::NotTrusted);
            }
            let (reply_tx, reply_rx) = mpsc::sync_channel(1);
            {
                let guard = self
                    .tx
                    .lock()
                    .map_err(|_| OsError::ActionFailed("ax worker lock poisoned".into()))?;
                guard
                    .send(build(reply_tx))
                    .map_err(|_| OsError::ActionFailed("ax worker channel closed".into()))?;
            }
            reply_rx
                .recv()
                .map_err(|_| OsError::ActionFailed("ax worker dropped reply".into()))?
        }
    }

    impl BackgroundAx for NativeAx {
        fn is_trusted(&self) -> bool {
            ax::is_process_trusted()
        }

        fn list_windows(&self, pid_filter: Option<i32>) -> Result<Vec<WindowInfo>, OsError> {
            self.call(|reply| AxCmd::ListWindows { pid_filter, reply })
        }

        fn snapshot(&self, window: WindowId, bounds: AxBounds) -> Result<AxSnapshot, OsError> {
            self.call(|reply| AxCmd::Snapshot {
                window,
                bounds,
                reply,
            })
        }

        fn perform(&self, handle: &str, action: AxAction) -> Result<(), OsError> {
            let handle = handle.to_string();
            self.call(|reply| AxCmd::Perform {
                handle,
                action,
                reply,
            })
        }

        fn focused_app_pid(&self) -> Result<Option<i32>, OsError> {
            self.call(|reply| AxCmd::FocusedAppPid { reply })
        }
    }

    fn worker_loop(rx: mpsc::Receiver<AxCmd>) {
        let mut state = WorkerState {
            epoch: 0,
            handles: HashMap::new(),
        };
        while let Ok(cmd) = rx.recv() {
            match cmd {
                AxCmd::ListWindows { pid_filter, reply } => {
                    let res = if !ax::is_process_trusted() {
                        Err(OsError::NotTrusted)
                    } else {
                        cg_list_windows(pid_filter)
                    };
                    let _ = reply.send(res);
                }
                AxCmd::Snapshot {
                    window,
                    bounds,
                    reply,
                } => {
                    let _ = reply.send(handle_snapshot(&mut state, window, bounds));
                }
                AxCmd::Perform {
                    handle,
                    action,
                    reply,
                } => {
                    let _ = reply.send(handle_perform(&state, &handle, action));
                }
                AxCmd::FocusedAppPid { reply } => {
                    let _ = reply.send(handle_focused_app_pid());
                }
            }
        }
    }

    fn handle_focused_app_pid() -> Result<Option<i32>, OsError> {
        if !ax::is_process_trusted() {
            return Err(OsError::NotTrusted);
        }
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
                .map_err(|e| OsError::ActionFailed(format!("focused_app pid: {e:?}"))),
            Err(err) if err == ax::err::NO_VALUE => Ok(None),
            Err(err) => Err(OsError::ActionFailed(format!("focused_app: {err:?}"))),
        }
    }

    fn handle_snapshot(
        state: &mut WorkerState,
        window: WindowId,
        bounds: AxBounds,
    ) -> Result<AxSnapshot, OsError> {
        if !ax::is_process_trusted() {
            return Err(OsError::NotTrusted);
        }
        let bounds = bounds.clamp();
        let win_elem = resolve_ax_window(window)?;
        state.epoch = state.epoch.saturating_add(1);
        let epoch = state.epoch;
        state.handles.clear();

        let mut next_id = 0usize;
        let mut truncated = false;
        let mut new_handles = HashMap::new();
        let root = walk_node(
            &win_elem,
            1,
            bounds,
            epoch,
            &mut next_id,
            &mut new_handles,
            &mut truncated,
        );
        state.handles = new_handles;
        Ok(AxSnapshot {
            window,
            epoch,
            truncated,
            root,
        })
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "bounded recursive AX tree snapshot"
    )]
    fn walk_node(
        elem: &ax::UiElement,
        depth: usize,
        bounds: AxBounds,
        epoch: u64,
        next_id: &mut usize,
        table: &mut HashMap<String, HandleEntry>,
        truncated: &mut bool,
    ) -> AxNode {
        let _ = elem.set_messaging_timeout_secs(0.5);
        let role = read_role(elem);
        let title = read_label(elem).map(|s| sanitize_text(&role, &s, bounds.max_text_bytes));
        let value = read_str_attr(elem, ax::attr::value())
            .map(|s| sanitize_text(&role, &s, bounds.max_text_bytes));
        let actions = elem
            .actions()
            .map(|arr| arr.iter().map(|a| a.to_string()).collect())
            .unwrap_or_default();

        let id = *next_id;
        *next_id = next_id.saturating_add(1);
        let handle = format!("e{epoch}:n{id}");
        if table.len() < MAX_HANDLES {
            table.insert(
                handle.clone(),
                HandleEntry {
                    elem: elem.retained(),
                    expected_role: role.clone(),
                    expected_title: title.clone(),
                    max_text_bytes: bounds.max_text_bytes,
                },
            );
        }

        let mut children = Vec::new();
        if depth < bounds.max_depth {
            if let Ok(arr) = elem.children() {
                for ch in arr.iter() {
                    if *next_id >= bounds.max_nodes || table.len() >= MAX_HANDLES {
                        *truncated = true;
                        break;
                    }
                    children.push(walk_node(
                        ch,
                        depth + 1,
                        bounds,
                        epoch,
                        next_id,
                        table,
                        truncated,
                    ));
                }
            }
        } else if elem.children().is_ok_and(|a| !a.is_empty()) {
            *truncated = true;
        }

        AxNode {
            handle,
            role,
            title,
            value,
            actions,
            children,
        }
    }

    fn handle_perform(state: &WorkerState, handle: &str, action: AxAction) -> Result<(), OsError> {
        if !ax::is_process_trusted() {
            return Err(OsError::NotTrusted);
        }
        let ent = state.handles.get(handle).ok_or(OsError::StaleHandle)?;
        let mut elem = ent.elem.retained();
        let _ = elem.set_messaging_timeout_secs(0.5);
        if read_role(&elem) != ent.expected_role {
            return Err(OsError::StaleHandle);
        }
        if let Some(exp_t) = &ent.expected_title {
            let cur_t = read_label(&elem)
                .map(|s| sanitize_text(&ent.expected_role, &s, ent.max_text_bytes));
            if cur_t.as_deref() != Some(exp_t.as_str()) {
                return Err(OsError::StaleHandle);
            }
        }
        match action {
            AxAction::Press => elem
                .perform_action(ax::action::press())
                .map_err(|e| OsError::ActionFailed(format!("{e:?}"))),
            AxAction::SetValue(val) => {
                let cf_val = cf::String::from_str(&val);
                elem.set_attr(ax::attr::value(), &cf_val)
                    .map_err(|e| OsError::ActionFailed(format!("{e:?}")))
            }
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod imp {
    use crate::ax::{AxAction, AxBounds, AxSnapshot, BackgroundAx, WindowId, WindowInfo};
    use crate::error::OsError;

    #[derive(Debug, Default)]
    pub struct NativeAx;

    impl NativeAx {
        pub fn new() -> Result<Self, OsError> {
            Ok(Self)
        }
    }

    impl BackgroundAx for NativeAx {
        fn is_trusted(&self) -> bool {
            false
        }

        fn list_windows(&self, _pid_filter: Option<i32>) -> Result<Vec<WindowInfo>, OsError> {
            Err(OsError::UnsupportedPlatform)
        }

        fn snapshot(&self, _window: WindowId, _bounds: AxBounds) -> Result<AxSnapshot, OsError> {
            Err(OsError::UnsupportedPlatform)
        }

        fn perform(&self, _handle: &str, _action: AxAction) -> Result<(), OsError> {
            Err(OsError::UnsupportedPlatform)
        }

        fn focused_app_pid(&self) -> Result<Option<i32>, OsError> {
            Err(OsError::UnsupportedPlatform)
        }
    }
}

pub use imp::NativeAx;
