use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::{mpsc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use cidre::{arc, ax, cf};

use crate::ax::macos_win::{
    cg_list_windows, read_label, read_role, read_str_attr, resolve_ax_window,
};
use crate::ax::sanitize::sanitize_text;
use crate::ax::{
    AxAction, AxBounds, AxNode, AxSnapshot, BackgroundAx, WindowId, WindowInfo, MAX_HANDLES,
};
use crate::error::OsError;

const WORKER_QUEUE_CAP: usize = 32;
const WORKER_REPLY_TIMEOUT: Duration = Duration::from_secs(5);
const WALK_DEADLINE: Duration = Duration::from_secs(2);

struct HandleEntry {
    elem: arc::R<ax::UiElement>,
    expected_role: String,
    expected_raw_title: Option<String>,
}

struct WindowHandles {
    window: WindowId,
    handles: HashMap<String, HandleEntry>,
}

struct WorkerState {
    epoch: u64,
    windows: VecDeque<WindowHandles>,
}

impl WorkerState {
    fn total_handles(&self) -> usize {
        self.windows.iter().map(|w| w.handles.len()).sum()
    }

    fn insert_window(&mut self, window: WindowId, handles: HashMap<String, HandleEntry>) {
        self.windows.retain(|w| w.window != window);
        while !self.windows.is_empty() && self.total_handles() + handles.len() > MAX_HANDLES {
            self.windows.pop_front();
        }
        self.windows.push_back(WindowHandles { window, handles });
    }

    fn get_handle(&self, handle: &str) -> Option<&HandleEntry> {
        self.windows
            .iter()
            .rev()
            .find_map(|w| w.handles.get(handle))
    }
}

struct WalkCtx {
    bounds: AxBounds,
    epoch: u64,
    deadline: Instant,
    next_id: usize,
    table: HashMap<String, HandleEntry>,
    truncated: bool,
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
    tx: Mutex<Option<mpsc::SyncSender<AxCmd>>>,
    worker: Option<JoinHandle<()>>,
}

impl fmt::Debug for NativeAx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeAx").finish_non_exhaustive()
    }
}

impl NativeAx {
    pub fn new() -> Result<Self, OsError> {
        let (tx, rx) = mpsc::sync_channel::<AxCmd>(WORKER_QUEUE_CAP);
        let worker = std::thread::Builder::new()
            .name("skidact-ax-worker".to_string())
            .spawn(move || worker_loop(rx))
            .map_err(|e| OsError::ActionFailed(format!("spawn ax worker: {e}")))?;
        Ok(Self {
            tx: Mutex::new(Some(tx)),
            worker: Some(worker),
        })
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
            let tx = guard
                .as_ref()
                .ok_or_else(|| OsError::ActionFailed("ax worker shutting down".into()))?;
            tx.try_send(build(reply_tx)).map_err(|e| match e {
                mpsc::TrySendError::Full(_) => OsError::ActionFailed("ax worker queue full".into()),
                mpsc::TrySendError::Disconnected(_) => {
                    OsError::ActionFailed("ax worker channel closed".into())
                }
            })?;
        }
        reply_rx
            .recv_timeout(WORKER_REPLY_TIMEOUT)
            .map_err(|e| match e {
                mpsc::RecvTimeoutError::Timeout => {
                    OsError::ActionFailed("ax worker timed out".into())
                }
                mpsc::RecvTimeoutError::Disconnected => {
                    OsError::ActionFailed("ax worker dropped reply".into())
                }
            })?
    }
}

impl Drop for NativeAx {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.tx.lock() {
            guard.take();
        }
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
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
        windows: VecDeque::new(),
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

    let mut ctx = WalkCtx {
        bounds,
        epoch,
        deadline: Instant::now() + WALK_DEADLINE,
        next_id: 0,
        table: HashMap::new(),
        truncated: false,
    };
    let root = walk_ax(&win_elem, 1, &mut ctx);
    state.insert_window(window, ctx.table);
    Ok(AxSnapshot {
        window,
        epoch,
        truncated: ctx.truncated,
        root,
    })
}

fn walk_ax(elem: &ax::UiElement, depth: usize, ctx: &mut WalkCtx) -> AxNode {
    let _ = elem.set_messaging_timeout_secs(0.5);
    let role = read_role(elem);
    let raw_title = read_label(elem);
    let title = raw_title
        .as_deref()
        .map(|s| sanitize_text(&role, s, ctx.bounds.max_text_bytes));
    let value = read_str_attr(elem, ax::attr::value())
        .map(|s| sanitize_text(&role, &s, ctx.bounds.max_text_bytes));
    let actions = elem
        .actions()
        .map(|arr| arr.iter().map(|a| a.to_string()).collect())
        .unwrap_or_default();

    let id = ctx.next_id;
    ctx.next_id = ctx.next_id.saturating_add(1);
    let handle = format!("e{}:n{id}", ctx.epoch);
    if ctx.table.len() < MAX_HANDLES {
        ctx.table.insert(
            handle.clone(),
            HandleEntry {
                elem: elem.retained(),
                expected_role: role.clone(),
                expected_raw_title: raw_title,
            },
        );
    }

    let mut children = Vec::new();
    if depth < ctx.bounds.max_depth {
        if let Ok(arr) = elem.children() {
            for ch in arr.iter() {
                if ctx.next_id >= ctx.bounds.max_nodes
                    || ctx.table.len() >= MAX_HANDLES
                    || Instant::now() >= ctx.deadline
                {
                    ctx.truncated = true;
                    break;
                }
                children.push(walk_ax(ch, depth + 1, ctx));
            }
        }
    } else if elem.children().is_ok_and(|a| !a.is_empty()) {
        ctx.truncated = true;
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
    let ent = state.get_handle(handle).ok_or(OsError::StaleHandle)?;
    let mut elem = ent.elem.retained();
    let _ = elem.set_messaging_timeout_secs(0.5);
    if read_role(&elem) != ent.expected_role {
        return Err(OsError::StaleHandle);
    }
    if read_label(&elem) != ent.expected_raw_title {
        return Err(OsError::StaleHandle);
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
