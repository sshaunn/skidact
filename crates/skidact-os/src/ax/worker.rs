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
type ActiveBackend = crate::ax::macos_walk::MacOsAxBackend;
#[cfg(target_os = "linux")]
type ActiveBackend = crate::ax::linux_walk::LinuxAxBackend;

pub(crate) trait AxBackend: Send + 'static {
    const CHECK_TRUST_ON_CALL: bool = true;
    fn is_trusted() -> bool;
    fn init(config: AxConfig, cancel: Arc<AtomicBool>) -> Self;
    fn list_windows(&mut self, pid_filter: Option<u32>) -> Result<Vec<WindowInfo>, OsError>;
    fn snapshot(
        &mut self,
        window: &WindowId,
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
    fn focused_app_pid(&mut self) -> Result<Option<u32>, OsError>;
}

type WorkerTask<B> = Box<dyn FnOnce(&mut B, &AtomicBool) + Send>;

struct QueuedCmd<B> {
    task: WorkerTask<B>,
    call_cancel: Arc<AtomicBool>,
}

pub struct NativeAx {
    tx: Mutex<Option<mpsc::SyncSender<QueuedCmd<ActiveBackend>>>>,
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
        let (tx, rx) = mpsc::sync_channel::<QueuedCmd<ActiveBackend>>(WORKER_QUEUE_CAP);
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

    fn call<T: Send + 'static>(
        &self,
        op: impl FnOnce(&mut ActiveBackend, &AtomicBool) -> Result<T, OsError> + Send + 'static,
    ) -> Result<T, OsError> {
        if ActiveBackend::CHECK_TRUST_ON_CALL && !ActiveBackend::is_trusted() {
            return Err(OsError::not_trusted());
        }
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        let call_cancel = Arc::new(AtomicBool::new(false));
        let task: WorkerTask<ActiveBackend> = Box::new(move |backend, cc| {
            let _ = reply_tx.send(op(backend, cc));
        });
        {
            let guard = self
                .tx
                .lock()
                .map_err(|_| OsError::action_failed("ax worker lock poisoned"))?;
            let tx = guard
                .as_ref()
                .ok_or_else(|| OsError::action_failed("ax worker shutting down"))?;
            let msg = QueuedCmd {
                task,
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

    fn list_windows(&self, pid_filter: Option<u32>) -> Result<Vec<WindowInfo>, OsError> {
        self.call(move |b, _| b.list_windows(pid_filter))
    }

    fn snapshot(&self, window: &WindowId, bounds: AxBounds) -> Result<AxSnapshot, OsError> {
        let window = window.clone();
        self.call(move |b, cc| b.snapshot(&window, bounds, None, cc))
    }

    fn snapshot_subtree(
        &self,
        handle: &ElementHandle,
        bounds: AxBounds,
    ) -> Result<AxSnapshot, OsError> {
        let handle = handle.as_str().to_string();
        self.call(move |b, cc| b.snapshot_subtree(&handle, bounds, cc))
    }

    fn snapshot_filtered(
        &self,
        window: &WindowId,
        bounds: AxBounds,
        filter: &AxFilter,
    ) -> Result<AxSnapshot, OsError> {
        let window = window.clone();
        let filter = filter.clone();
        self.call(move |b, cc| b.snapshot(&window, bounds, Some(&filter), cc))
    }

    fn perform(&self, handle: &ElementHandle, action: AxAction) -> Result<(), OsError> {
        let handle = handle.as_str().to_string();
        self.call(move |b, _| b.perform(&handle, action))
    }

    fn focused_app_pid(&self) -> Result<Option<u32>, OsError> {
        self.call(|b, _| b.focused_app_pid())
    }
}

fn worker_loop<B: AxBackend>(
    rx: mpsc::Receiver<QueuedCmd<B>>,
    config: AxConfig,
    cancel: Arc<AtomicBool>,
) {
    let mut backend = B::init(config, Arc::clone(&cancel));
    while let Ok(QueuedCmd { task, call_cancel }) = rx.recv() {
        if cancel.load(Ordering::Acquire) {
            break;
        }
        if call_cancel.load(Ordering::Acquire) {
            continue;
        }
        task(&mut backend, &call_cancel);
    }
}

#[cfg(test)]
#[path = "worker_tests.rs"]
mod tests;
