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
use std::collections::{HashMap, VecDeque};
#[cfg(any(feature = "ax", feature = "doctor"))]
use std::sync::{Arc, Mutex};

#[cfg(feature = "ax")]
use crate::ax::{AxConfig, AxNode, AxValue, WindowBounds, WindowId, WindowInfo};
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
pub(crate) struct MockNodeTemplate {
    pub role: String,
    pub title: Option<String>,
    pub value: Option<String>,
    pub typed_value: Option<AxValue>,
    pub bounds: Option<WindowBounds>,
    pub subrole: Option<String>,
    pub identifier: Option<String>,
    pub enabled: Option<bool>,
    pub selected: Option<bool>,
    pub placeholder: Option<String>,
    pub help: Option<String>,
    pub url: Option<String>,
    pub focused: Option<bool>,
    pub actions: Vec<String>,
    pub children: Vec<MockNodeTemplate>,
}

#[cfg(feature = "ax")]
impl MockNodeTemplate {
    pub(crate) fn new(role: impl Into<String>) -> Self {
        Self {
            role: role.into(),
            title: None,
            value: None,
            typed_value: None,
            bounds: None,
            subrole: None,
            identifier: None,
            enabled: None,
            selected: None,
            placeholder: None,
            help: None,
            url: None,
            focused: None,
            actions: Vec::new(),
            children: Vec::new(),
        }
    }
}

#[cfg(feature = "ax")]
fn template_from_node(node: &AxNode) -> MockNodeTemplate {
    let mut tpl = MockNodeTemplate::new(&node.role);
    tpl.title = node.title.clone();
    tpl.value = node.value.clone();
    tpl.typed_value = node.typed_value.clone();
    tpl.bounds = node.bounds;
    tpl.subrole = node.subrole.clone();
    tpl.identifier = node.identifier.clone();
    tpl.enabled = node.enabled;
    tpl.selected = node.selected;
    tpl.placeholder = node.placeholder.clone();
    tpl.help = node.help.clone();
    tpl.url = node.url.clone();
    tpl.focused = node.focused;
    tpl.actions = node.actions.clone();
    tpl.children = node.children.iter().map(template_from_node).collect();
    tpl
}

#[cfg(feature = "ax")]
#[derive(Debug, Clone)]
pub(crate) struct MockHandle {
    pub window: WindowId,
    pub epoch: u64,
    pub seq: usize,
    pub tpl: MockNodeTemplate,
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
    pub trees: HashMap<WindowId, MockNodeTemplate>,
    #[cfg(feature = "ax")]
    pub epoch: u64,
    #[cfg(feature = "ax")]
    pub handle_windows: VecDeque<(WindowId, HashMap<String, MockHandle>)>,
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
                report: DoctorReport {
                    accessibility: PermissionStatus::Granted,
                    screen_capture: PermissionStatus::Granted,
                    input_post: PermissionStatus::Granted,
                    input_listen: PermissionStatus::Granted,
                },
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
                handle_windows: VecDeque::new(),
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
            let id = info.id;
            g.windows.push(info);
            g.trees.insert(id, template_from_node(&root));
        }
    }

    #[cfg(feature = "ax")]
    pub fn mutate_live_title(&self, handle: &str, new_title: Option<String>) {
        if let Ok(mut g) = self.state.lock() {
            for (_, table) in g.handle_windows.iter_mut().rev() {
                if let Some(ent) = table.get_mut(handle) {
                    ent.live_title = new_title;
                    break;
                }
            }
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
            DoctorReport {
                accessibility: PermissionStatus::Denied,
                screen_capture: PermissionStatus::Denied,
                input_post: PermissionStatus::Denied,
                input_listen: PermissionStatus::Denied,
            },
            |g| g.report.clone(),
        )
    }
}
