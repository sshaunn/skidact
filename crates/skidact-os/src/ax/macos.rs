use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Once, mpsc};
use std::thread::JoinHandle;
use std::time::Duration;

use cidre::ax;

use crate::ax::handle_store::HandleStore;
use crate::ax::macos_actions::handle_perform;
use crate::ax::macos_walk::{WorkerState, handle_snapshot, handle_snapshot_subtree};
use crate::ax::macos_win::cg_list_windows;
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
            .map_err(|e| OsError::ActionFailed(format!("spawn ax worker: {e}")))?;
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
                mpsc::RecvTimeoutError::Timeout => OsError::Timeout,
                mpsc::RecvTimeoutError::Disconnected => {
                    OsError::ActionFailed("ax worker dropped reply".into())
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
        ax::is_process_trusted()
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

fn worker_loop(rx: mpsc::Receiver<AxCmd>, config: AxConfig, cancel: Arc<AtomicBool>) {
    let mut state = WorkerState {
        epoch: 0,
        config,
        cancel,
        handles: HandleStore::new(),
    };
    while let Ok(cmd) = rx.recv() {
        let trusted = ax::is_process_trusted();
        match cmd {
            AxCmd::ListWindows { pid_filter, reply } => {
                let _ = reply.send(if trusted {
                    cg_list_windows(pid_filter)
                } else {
                    Err(OsError::NotTrusted)
                });
            }
            AxCmd::Snapshot {
                window,
                bounds,
                filter,
                reply,
            } => {
                let _ = reply.send(if trusted {
                    handle_snapshot(&mut state, window, bounds, filter.as_ref())
                } else {
                    Err(OsError::NotTrusted)
                });
            }
            AxCmd::SnapshotSubtree {
                handle,
                bounds,
                reply,
            } => {
                let _ = reply.send(if trusted {
                    handle_snapshot_subtree(&mut state, &handle, bounds)
                } else {
                    Err(OsError::NotTrusted)
                });
            }
            AxCmd::Perform {
                handle,
                action,
                reply,
            } => {
                let _ = reply.send(if trusted {
                    handle_perform(&state, &handle, action)
                } else {
                    Err(OsError::NotTrusted)
                });
            }
            AxCmd::FocusedAppPid { reply } => {
                let _ = reply.send(if trusted {
                    handle_focused_app_pid()
                } else {
                    Err(OsError::NotTrusted)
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
            .map_err(|e| OsError::ActionFailed(format!("focused_app pid: {e:?}"))),
        Err(err) if err == ax::err::NO_VALUE => Ok(None),
        Err(err) => Err(OsError::ActionFailed(format!("focused_app: {err:?}"))),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Barrier};

    use super::*;

    #[test]
    fn shutdown_is_concurrently_idempotent() {
        let ax = Arc::new(NativeAx::new().expect("spawn ax worker"));
        let threads = 8;
        let barrier = Arc::new(Barrier::new(threads));
        let mut handles = Vec::with_capacity(threads);
        for _ in 0..threads {
            let ax = Arc::clone(&ax);
            let barrier = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                ax.shutdown();
            }));
        }
        for h in handles {
            h.join().expect("shutdown caller thread");
        }
        ax.shutdown();
    }
}
