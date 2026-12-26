use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Once, mpsc};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::ax::linux_actions::handle_perform;
use crate::ax::linux_walk::{WorkerState, connect_atspi, handle_snapshot, handle_snapshot_subtree};
use crate::ax::linux_win::{focused_app_pid_impl, list_windows_impl};
use crate::ax::{
    AxAction, AxBounds, AxConfig, AxFilter, AxSnapshot, BackgroundAx, ElementHandle, WindowId,
    WindowInfo,
};
use crate::error::OsError;

const WORKER_QUEUE_CAP: usize = 32;
const WORKER_REPLY_TIMEOUT: Duration = Duration::from_secs(5);

enum AxCmd {
    ListWindows {
        pid_filter: Option<i32>,
        reply: mpsc::SyncSender<Result<Vec<WindowInfo>, OsError>>,
    },
    Snapshot {
        window: WindowId,
        bounds: AxBounds,
        filter: Option<AxFilter>,
        reply: mpsc::SyncSender<Result<AxSnapshot, OsError>>,
    },
    SnapshotSubtree {
        handle: String,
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
    worker: Mutex<Option<JoinHandle<()>>>,
    cancel: Arc<AtomicBool>,
    shutdown_once: Once,
}

impl fmt::Debug for NativeAx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeAx").finish_non_exhaustive()
    }
}

impl NativeAx {
    pub fn new() -> Result<Self, OsError> {
        Self::with_config(AxConfig::default())
    }

    pub fn with_config(cfg: AxConfig) -> Result<Self, OsError> {
        let cfg = cfg.clamp();
        let (tx, rx) = mpsc::sync_channel::<AxCmd>(WORKER_QUEUE_CAP);
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancel);
        let worker = std::thread::Builder::new()
            .name("skidact-ax-worker".to_string())
            .spawn(move || worker_loop(rx, cfg, worker_cancel))
            .map_err(|e| OsError::action_failed(format!("spawn ax worker: {e}")))?;
        Ok(Self {
            tx: Mutex::new(Some(tx)),
            worker: Mutex::new(Some(worker)),
            cancel,
            shutdown_once: Once::new(),
        })
    }

    /// Signals any in-flight AX walk to abort and joins the worker thread.
    ///
    /// Concurrently idempotent: all callers block until the worker thread has
    /// finished joining, and subsequent calls return immediately.
    pub fn shutdown(&self) {
        self.shutdown_once.call_once(|| {
            self.cancel.store(true, Ordering::Release);
            if let Ok(mut guard) = self.tx.lock() {
                guard.take();
            }
            let handle = self.worker.lock().ok().and_then(|mut w| w.take());
            if let Some(handle) = handle {
                let _ = handle.join();
            }
        });
    }

    fn call<T>(
        &self,
        build: impl FnOnce(mpsc::SyncSender<Result<T, OsError>>) -> AxCmd,
    ) -> Result<T, OsError> {
        if !self.is_trusted() {
            return Err(OsError::not_trusted());
        }
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        {
            let guard = self
                .tx
                .lock()
                .map_err(|_| OsError::action_failed("ax worker lock poisoned"))?;
            let tx = guard
                .as_ref()
                .ok_or_else(|| OsError::action_failed("ax worker shutting down"))?;
            tx.try_send(build(reply_tx)).map_err(|e| match e {
                mpsc::TrySendError::Full(_) => OsError::action_failed("ax worker queue full"),
                mpsc::TrySendError::Disconnected(_) => {
                    OsError::action_failed("ax worker channel closed")
                }
            })?;
        }
        reply_rx
            .recv_timeout(WORKER_REPLY_TIMEOUT)
            .map_err(|e| match e {
                mpsc::RecvTimeoutError::Timeout => OsError::timeout(),
                mpsc::RecvTimeoutError::Disconnected => {
                    OsError::action_failed("ax worker dropped reply")
                }
            })?
    }
}

impl Drop for NativeAx {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Release);
        if let Ok(mut guard) = self.tx.lock() {
            guard.take();
        }
    }
}

impl BackgroundAx for NativeAx {
    fn is_trusted(&self) -> bool {
        connect_atspi().is_ok()
    }

    fn list_windows(&self, pid_filter: Option<i32>) -> Result<Vec<WindowInfo>, OsError> {
        self.call(|reply| AxCmd::ListWindows { pid_filter, reply })
    }

    fn snapshot(&self, window: WindowId, bounds: AxBounds) -> Result<AxSnapshot, OsError> {
        self.call(|reply| AxCmd::Snapshot {
            window,
            bounds,
            filter: None,
            reply,
        })
    }

    fn snapshot_subtree(
        &self,
        handle: &ElementHandle,
        bounds: AxBounds,
    ) -> Result<AxSnapshot, OsError> {
        self.call(|reply| AxCmd::SnapshotSubtree {
            handle: handle.as_str().to_string(),
            bounds,
            reply,
        })
    }

    fn snapshot_filtered(
        &self,
        window: WindowId,
        bounds: AxBounds,
        filter: &AxFilter,
    ) -> Result<AxSnapshot, OsError> {
        self.call(|reply| AxCmd::Snapshot {
            window,
            bounds,
            filter: Some(filter.clone()),
            reply,
        })
    }

    fn perform(&self, handle: &ElementHandle, action: AxAction) -> Result<(), OsError> {
        self.call(|reply| AxCmd::Perform {
            handle: handle.as_str().to_string(),
            action,
            reply,
        })
    }

    fn focused_app_pid(&self) -> Result<Option<i32>, OsError> {
        self.call(|reply| AxCmd::FocusedAppPid { reply })
    }
}

fn worker_loop(rx: mpsc::Receiver<AxCmd>, cfg: AxConfig, cancel: Arc<AtomicBool>) {
    let mut state = WorkerState::new(cfg);
    while let Ok(cmd) = rx.recv() {
        match cmd {
            AxCmd::ListWindows { pid_filter, reply } => {
                let _ = reply.send(list_windows_impl(&mut state, pid_filter));
            }
            AxCmd::Snapshot {
                window,
                bounds,
                filter,
                reply,
            } => {
                let _ = reply.send(handle_snapshot(&mut state, window, bounds, filter, &cancel));
            }
            AxCmd::SnapshotSubtree {
                handle,
                bounds,
                reply,
            } => {
                let _ = reply.send(handle_snapshot_subtree(
                    &mut state, &handle, bounds, &cancel,
                ));
            }
            AxCmd::Perform {
                handle,
                action,
                reply,
            } => {
                let _ = reply.send(handle_perform(&mut state, &handle, action));
            }
            AxCmd::FocusedAppPid { reply } => {
                let _ = reply.send(focused_app_pid_impl());
            }
        }
    }
}
