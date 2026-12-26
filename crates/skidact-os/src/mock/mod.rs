#[cfg(any(
    feature = "ax",
    feature = "capture",
    feature = "clipboard",
    feature = "foreground-input"
))]
macro_rules! mock_lock {
    ($ty:ty, $state:ty, $msg:expr) => {
        impl $ty {
            fn lock(&self) -> Result<std::sync::MutexGuard<'_, $state>, crate::error::OsError> {
                self.state
                    .lock()
                    .map_err(|_| crate::error::OsError::action_failed($msg))
            }
        }
    };
}

#[cfg(feature = "ax")]
mod ax;
#[cfg(feature = "ax")]
mod ax_walk;
#[cfg(feature = "capture")]
mod capture;
#[cfg(feature = "clipboard")]
mod clipboard;
#[cfg(feature = "foreground-input")]
mod input;

#[cfg(feature = "capture")]
pub use capture::MockCapture;
#[cfg(feature = "clipboard")]
pub use clipboard::MockClipboard;
#[cfg(feature = "foreground-input")]
pub use input::{MockInputBackend, RecordedInputEvent};

#[cfg(feature = "ax")]
use std::collections::HashMap;
#[cfg(any(feature = "ax", feature = "doctor"))]
use std::sync::{Arc, Mutex};

#[cfg(feature = "ax")]
use crate::ax::handle_store::HandleStore;
#[cfg(feature = "ax")]
use crate::ax::{AxConfig, AxNode, WindowId, WindowInfo};
#[cfg(feature = "doctor")]
use crate::doctor::{DoctorReport, OsDoctor, PermissionStatus};

#[cfg(feature = "ax")]
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordedAxAction {
    Press { handle: String },
    SetValue { handle: String, value: String },
    Other { handle: String, action: String },
}

#[cfg(feature = "ax")]
#[derive(Debug, Clone)]
pub(crate) struct MockHandle {
    pub window: WindowId,
    pub node: AxNode,
    pub expected_role: String,
    pub expected_raw_title: Option<String>,
    pub expected_identifier: Option<String>,
    pub live_role: String,
    pub live_title: Option<String>,
    pub live_identifier: Option<String>,
}

#[cfg(any(feature = "ax", feature = "doctor"))]
#[derive(Debug)]
pub(crate) struct MockOsState {
    #[cfg(feature = "doctor")]
    pub report: DoctorReport,
    #[cfg(feature = "ax")]
    pub trusted: bool,
    #[cfg(feature = "ax")]
    pub focused_pid: Option<i32>,
    #[cfg(feature = "ax")]
    pub windows: Vec<WindowInfo>,
    #[cfg(feature = "ax")]
    pub trees: HashMap<WindowId, AxNode>,
    #[cfg(feature = "ax")]
    pub epoch: u64,
    #[cfg(feature = "ax")]
    pub handles: HandleStore<MockHandle>,
    #[cfg(feature = "ax")]
    pub action_log: Vec<RecordedAxAction>,
    #[cfg(feature = "ax")]
    pub config: AxConfig,
    #[cfg(feature = "ax")]
    pub fail_list_windows: bool,
    #[cfg(feature = "ax")]
    pub fail_perform: bool,
}

#[derive(Debug, Clone)]
pub struct MockOs {
    #[cfg(any(feature = "ax", feature = "doctor"))]
    pub(crate) state: Arc<Mutex<MockOsState>>,
    #[cfg(not(any(feature = "ax", feature = "doctor")))]
    _private: (),
}

impl Default for MockOs {
    fn default() -> Self {
        Self::new()
    }
}

impl MockOs {
    pub fn new() -> Self {
        #[cfg(any(feature = "ax", feature = "doctor"))]
        {
            let state = MockOsState {
                #[cfg(feature = "doctor")]
                report: DoctorReport::new(
                    PermissionStatus::Granted,
                    PermissionStatus::Granted,
                    PermissionStatus::Granted,
                    PermissionStatus::Granted,
                ),
                #[cfg(feature = "ax")]
                trusted: true,
                #[cfg(feature = "ax")]
                focused_pid: None,
                #[cfg(feature = "ax")]
                windows: Vec::new(),
                #[cfg(feature = "ax")]
                trees: HashMap::new(),
                #[cfg(feature = "ax")]
                epoch: 0,
                #[cfg(feature = "ax")]
                handles: HandleStore::new(),
                #[cfg(feature = "ax")]
                action_log: Vec::new(),
                #[cfg(feature = "ax")]
                config: AxConfig::default(),
                #[cfg(feature = "ax")]
                fail_list_windows: false,
                #[cfg(feature = "ax")]
                fail_perform: false,
            };
            Self {
                state: Arc::new(Mutex::new(state)),
            }
        }
        #[cfg(not(any(feature = "ax", feature = "doctor")))]
        {
            Self { _private: () }
        }
    }

    #[cfg(feature = "ax")]
    pub fn with_ax_config(cfg: AxConfig) -> Self {
        let mock = Self::new();
        if let Ok(mut g) = mock.state.lock() {
            g.config = cfg.clamp();
        }
        mock
    }

    #[cfg(feature = "doctor")]
    pub fn set_doctor_report(&self, report: DoctorReport) {
        if let Ok(mut g) = self.state.lock() {
            g.report = report;
        }
    }

    #[cfg(feature = "ax")]
    pub fn set_trusted(&self, trusted: bool) {
        if let Ok(mut g) = self.state.lock() {
            g.trusted = trusted;
        }
    }

    #[cfg(feature = "ax")]
    pub fn set_focused_pid(&self, pid: Option<i32>) {
        if let Ok(mut g) = self.state.lock() {
            g.focused_pid = pid;
        }
    }

    #[cfg(feature = "ax")]
    pub fn set_fault_flags(&self, fail_list_windows: bool, fail_perform: bool) {
        if let Ok(mut g) = self.state.lock() {
            g.fail_list_windows = fail_list_windows;
            g.fail_perform = fail_perform;
        }
    }

    #[cfg(feature = "ax")]
    pub fn add_window(&self, info: WindowInfo, root: AxNode) {
        if let Ok(mut g) = self.state.lock() {
            let id = info.id();
            g.windows.push(info);
            g.trees.insert(id, root);
        }
    }

    #[cfg(feature = "ax")]
    pub fn mutate_live_title(&self, handle: &str, new_title: Option<String>) {
        if let Ok(mut g) = self.state.lock()
            && let Some(ent) = g.handles.get_mut(handle)
        {
            ent.live_title = new_title;
        }
    }

    #[cfg(feature = "ax")]
    pub fn action_log(&self) -> Vec<RecordedAxAction> {
        self.state
            .lock()
            .map_or_else(|_| Vec::new(), |g| g.action_log.clone())
    }
}

#[cfg(feature = "doctor")]
impl OsDoctor for MockOs {
    fn check(&self) -> DoctorReport {
        self.state.lock().map_or(
            DoctorReport::new(
                PermissionStatus::Denied,
                PermissionStatus::Denied,
                PermissionStatus::Denied,
                PermissionStatus::Denied,
            ),
            |g| g.report.clone(),
        )
    }
}
