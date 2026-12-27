use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Once, mpsc};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::ax::{
    AxAction, AxBounds, AxConfig, AxFilter, AxSnapshot, BackgroundAx, ElementHandle, WindowId,
    WindowInfo,
};
use crate::error::OsError;

const WORKER_QUEUE_CAP: usize = 32;
const WORKER_REPLY_TIMEOUT: Duration = Duration::from_secs(5);

#[cfg(target_os = "macos")]
type ActiveBackend = crate::ax::macos::MacOsAxBackend;
#[cfg(target_os = "linux")]
type ActiveBackend = crate::ax::linux::LinuxAxBackend;

pub(crate) trait AxBackend: Send + 'static {
    const CHECK_TRUST_ON_CALL: bool = true;
    fn is_trusted() -> bool;
    fn init(config: AxConfig, cancel: Arc<AtomicBool>) -> Self;
    fn list_windows(&mut self, pid_filter: Option<i32>) -> Result<Vec<WindowInfo>, OsError>;
    fn snapshot(
        &mut self,
        window: WindowId,
        bounds: AxBounds,
        filter: Option<&AxFilter>,
        call_cancel: &AtomicBool,
    ) -> Result<AxSnapshot, OsError>;
    fn snapshot_subtree(
        &mut self,
        handle: &str,
        bounds: AxBounds,
        call_cancel: &AtomicBool,
    ) -> Result<AxSnapshot, OsError>;
    fn perform(&mut self, handle: &str, action: AxAction) -> Result<(), OsError>;
    fn focused_app_pid(&mut self) -> Result<Option<i32>, OsError>;
}

pub(crate) enum AxCmd {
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

struct QueuedCmd {
    cmd: AxCmd,
    call_cancel: Arc<AtomicBool>,
}

pub struct NativeAx {
    tx: Mutex<Option<mpsc::SyncSender<QueuedCmd>>>,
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
        let (tx, rx) = mpsc::sync_channel::<QueuedCmd>(WORKER_QUEUE_CAP);
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancel);
        let worker = std::thread::Builder::new()
            .name("skidact-ax-worker".to_string())
            .spawn(move || worker_loop::<ActiveBackend>(rx, cfg, worker_cancel))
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
        if ActiveBackend::CHECK_TRUST_ON_CALL && !ActiveBackend::is_trusted() {
            return Err(OsError::not_trusted());
        }
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        let call_cancel = Arc::new(AtomicBool::new(false));
        {
            let guard = self
                .tx
                .lock()
                .map_err(|_| OsError::action_failed("ax worker lock poisoned"))?;
            let tx = guard
                .as_ref()
                .ok_or_else(|| OsError::action_failed("ax worker shutting down"))?;
            let msg = QueuedCmd {
                cmd: build(reply_tx),
                call_cancel: Arc::clone(&call_cancel),
            };
            tx.try_send(msg).map_err(|e| match e {
                mpsc::TrySendError::Full(_) => OsError::action_failed("ax worker queue full"),
                mpsc::TrySendError::Disconnected(_) => {
                    OsError::action_failed("ax worker channel closed")
                }
            })?;
        }
        reply_rx
            .recv_timeout(WORKER_REPLY_TIMEOUT)
            .map_err(|e| match e {
                mpsc::RecvTimeoutError::Timeout => {
                    call_cancel.store(true, Ordering::Release);
                    OsError::timeout()
                }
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
        ActiveBackend::is_trusted()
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
        let handle = handle.as_str().to_string();
        self.call(|reply| AxCmd::SnapshotSubtree {
            handle,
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
        let filter = Some(filter.clone());
        self.call(|reply| AxCmd::Snapshot {
            window,
            bounds,
            filter,
            reply,
        })
    }

    fn perform(&self, handle: &ElementHandle, action: AxAction) -> Result<(), OsError> {
        let handle = handle.as_str().to_string();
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

fn reply_untrusted(cmd: AxCmd) {
    match cmd {
        AxCmd::ListWindows { reply, .. } => {
            let _ = reply.send(Err(OsError::not_trusted()));
        }
        AxCmd::Snapshot { reply, .. } => {
            let _ = reply.send(Err(OsError::not_trusted()));
        }
        AxCmd::SnapshotSubtree { reply, .. } => {
            let _ = reply.send(Err(OsError::not_trusted()));
        }
        AxCmd::Perform { reply, .. } => {
            let _ = reply.send(Err(OsError::not_trusted()));
        }
        AxCmd::FocusedAppPid { reply } => {
            let _ = reply.send(Err(OsError::not_trusted()));
        }
    }
}

fn worker_loop<B: AxBackend>(
    rx: mpsc::Receiver<QueuedCmd>,
    config: AxConfig,
    cancel: Arc<AtomicBool>,
) {
    let mut backend = B::init(config, Arc::clone(&cancel));
    while let Ok(QueuedCmd { cmd, call_cancel }) = rx.recv() {
        if cancel.load(Ordering::Acquire) {
            break;
        }
        if call_cancel.load(Ordering::Acquire) {
            continue;
        }
        if B::CHECK_TRUST_ON_CALL && !B::is_trusted() {
            reply_untrusted(cmd);
            continue;
        }
        match cmd {
            AxCmd::ListWindows { pid_filter, reply } => {
                let _ = reply.send(backend.list_windows(pid_filter));
            }
            AxCmd::Snapshot {
                window,
                bounds,
                filter,
                reply,
            } => {
                let _ = reply.send(backend.snapshot(window, bounds, filter.as_ref(), &call_cancel));
            }
            AxCmd::SnapshotSubtree {
                handle,
                bounds,
                reply,
            } => {
                let _ = reply.send(backend.snapshot_subtree(&handle, bounds, &call_cancel));
            }
            AxCmd::Perform {
                handle,
                action,
                reply,
            } => {
                let _ = reply.send(backend.perform(&handle, action));
            }
            AxCmd::FocusedAppPid { reply } => {
                let _ = reply.send(backend.focused_app_pid());
            }
        }
    }
}

#[cfg(test)]
#[path = "worker_tests.rs"]
mod tests;
