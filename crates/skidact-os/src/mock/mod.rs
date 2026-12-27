#[cfg(any(
    feature = "ax",
    feature = "capture",
    feature = "clipboard",
    feature = "foreground-input"
))]
macro_rules! mock_lock {
    ($vis:vis $ty:ty, $state:ty, $msg:expr) => {
        impl $ty {
            fn lock(&self) -> Result<std::sync::MutexGuard<'_, $state>, crate::error::OsError> {
                self.state
                    .lock()
                    .map_err(|_| crate::error::OsError::action_failed($msg))
            }

            $vis fn set_state(&self, f: impl FnOnce(&mut $state)) {
                if let Ok(mut g) = self.state.lock() {
                    f(&mut g);
                }
            }
        }
    };
}

#[cfg(feature = "ax")]
mod ax;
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

#[must_use]
pub fn window_id(id: impl std::fmt::Display) -> crate::WindowId {
    crate::WindowId::from_token(format!("mock:{id}"))
}

#[must_use]
pub fn display_id(id: impl std::fmt::Display) -> crate::DisplayId {
    crate::DisplayId::from_token(format!("mock:{id}"))
}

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

#[cfg(feature = "ax")]
#[derive(Debug)]
pub(crate) struct MockAxState {
    pub trusted: bool,
    pub focused_pid: Option<u32>,
    pub windows: Vec<WindowInfo>,
    pub trees: HashMap<WindowId, AxNode>,
    pub epoch: u64,
    pub handles: HandleStore<MockHandle>,
    pub action_log: Vec<RecordedAxAction>,
    pub config: AxConfig,
    pub fail_list_windows: bool,
    pub fail_perform: bool,
}

#[cfg(feature = "ax")]
impl Default for MockAxState {
    fn default() -> Self {
        Self {
            trusted: true,
            focused_pid: None,
            windows: Vec::new(),
            trees: HashMap::new(),
            epoch: 0,
            handles: HandleStore::new(),
            action_log: Vec::new(),
            config: AxConfig::default(),
            fail_list_windows: false,
            fail_perform: false,
        }
    }
}

#[cfg(any(feature = "ax", feature = "doctor"))]
#[derive(Debug)]
pub(crate) struct MockOsState {
    #[cfg(feature = "doctor")]
    pub report: DoctorReport,
    #[cfg(feature = "ax")]
    pub ax: MockAxState,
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
            Self {
                state: Arc::new(Mutex::new(MockOsState {
                    #[cfg(feature = "doctor")]
                    report: DoctorReport::new(
                        PermissionStatus::Granted,
                        PermissionStatus::Granted,
                        PermissionStatus::Granted,
                        PermissionStatus::Granted,
                    ),
                    #[cfg(feature = "ax")]
                    ax: MockAxState::default(),
                })),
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
        mock.set_state(|g| g.ax.config = cfg.clamp());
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
        self.set_state(|g| g.ax.trusted = trusted);
    }

    #[cfg(feature = "ax")]
    pub fn set_focused_pid(&self, pid: Option<u32>) {
        self.set_state(|g| g.ax.focused_pid = pid);
    }

    #[cfg(feature = "ax")]
    pub fn set_fault_flags(&self, fail_list_windows: bool, fail_perform: bool) {
        self.set_state(|g| {
            g.ax.fail_list_windows = fail_list_windows;
            g.ax.fail_perform = fail_perform;
        });
    }

    #[cfg(feature = "ax")]
    pub fn add_window(&self, info: WindowInfo, root: AxNode) {
        self.set_state(|g| {
            let id = info.id().clone();
            g.ax.windows.push(info);
            g.ax.trees.insert(id, root);
        });
    }

    #[cfg(feature = "ax")]
    pub fn mutate_live_title(&self, handle: &str, new_title: Option<String>) {
        self.set_state(|g| {
            if let Some(ent) = g.ax.handles.get_mut(handle) {
                ent.live_title = new_title;
            }
        });
    }

    #[cfg(feature = "ax")]
    pub fn action_log(&self) -> Vec<RecordedAxAction> {
        self.state
            .lock()
            .map_or_else(|_| Vec::new(), |g| g.ax.action_log.clone())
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
