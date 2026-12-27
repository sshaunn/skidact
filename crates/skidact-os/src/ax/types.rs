use crate::ax::role::{AxActionKind, AxRole};
#[cfg(any(target_os = "macos", target_os = "linux", feature = "test-util"))]
use crate::error::OsError;
use crate::{CoordinateSpace, WindowId};

pub const MAX_HANDLES: usize = 512;
pub const MAX_HANDLES_PER_WINDOW: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct AxConfig {
    max_handles: usize,
    max_handles_per_window: usize,
}

impl Default for AxConfig {
    fn default() -> Self {
        Self {
            max_handles: MAX_HANDLES,
            max_handles_per_window: MAX_HANDLES_PER_WINDOW,
        }
    }
}

impl AxConfig {
    #[must_use]
    pub const fn new(max_handles: usize, max_handles_per_window: usize) -> Self {
        Self {
            max_handles,
            max_handles_per_window,
        }
    }

    #[must_use]
    pub const fn with_max_handles(mut self, max_handles: usize) -> Self {
        self.max_handles = max_handles;
        self
    }

    #[must_use]
    pub const fn with_max_handles_per_window(mut self, max_handles_per_window: usize) -> Self {
        self.max_handles_per_window = max_handles_per_window;
        self
    }

    #[must_use]
    pub const fn max_handles(&self) -> usize {
        self.max_handles
    }

    #[must_use]
    pub const fn max_handles_per_window(&self) -> usize {
        self.max_handles_per_window
    }

    #[must_use]
    pub fn clamp(self) -> Self {
        let max_handles = self.max_handles.clamp(16, 4096);
        let max_handles_per_window = self.max_handles_per_window.clamp(16, max_handles);
        Self {
            max_handles,
            max_handles_per_window,
        }
    }
}

pub type WindowBounds = crate::Rect;

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct WindowInfo {
    id: WindowId,
    #[cfg_attr(feature = "serde", serde(default))]
    pid: Option<u32>,
    title: String,
    app_name: String,
    bounds: WindowBounds,
    #[cfg_attr(feature = "serde", serde(default = "CoordinateSpace::virtual_logical"))]
    coordinate_space: CoordinateSpace,
}

impl WindowInfo {
    #[must_use]
    pub fn new(
        id: WindowId,
        title: impl Into<String>,
        app_name: impl Into<String>,
        bounds: WindowBounds,
    ) -> Self {
        Self {
            id,
            pid: None,
            title: title.into(),
            app_name: app_name.into(),
            bounds,
            coordinate_space: CoordinateSpace::virtual_logical(),
        }
    }

    #[must_use]
    pub const fn with_pid(mut self, pid: Option<u32>) -> Self {
        self.pid = pid;
        self
    }

    #[must_use]
    pub fn with_coordinate_space(mut self, coordinate_space: CoordinateSpace) -> Self {
        self.coordinate_space = coordinate_space;
        self
    }

    #[must_use]
    pub const fn id(&self) -> &WindowId {
        &self.id
    }

    #[must_use]
    pub const fn pid(&self) -> Option<u32> {
        self.pid
    }

    #[must_use]
    pub fn title(&self) -> &str {
        &self.title
    }

    #[must_use]
    pub fn app_name(&self) -> &str {
        &self.app_name
    }

    #[must_use]
    pub const fn bounds(&self) -> WindowBounds {
        self.bounds
    }

    #[must_use]
    pub const fn coordinate_space(&self) -> &CoordinateSpace {
        &self.coordinate_space
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct AxBounds {
    max_depth: usize,
    max_nodes: usize,
    max_text_bytes: usize,
}

impl Default for AxBounds {
    fn default() -> Self {
        Self {
            max_depth: 8,
            max_nodes: 256,
            max_text_bytes: 512,
        }
    }
}

impl AxBounds {
    #[must_use]
    pub const fn new(max_depth: usize, max_nodes: usize, max_text_bytes: usize) -> Self {
        Self {
            max_depth,
            max_nodes,
            max_text_bytes,
        }
    }

    #[must_use]
    pub const fn with_max_depth(mut self, max_depth: usize) -> Self {
        self.max_depth = max_depth;
        self
    }

    #[must_use]
    pub const fn with_max_nodes(mut self, max_nodes: usize) -> Self {
        self.max_nodes = max_nodes;
        self
    }

    #[must_use]
    pub const fn with_max_text_bytes(mut self, max_text_bytes: usize) -> Self {
        self.max_text_bytes = max_text_bytes;
        self
    }

    #[must_use]
    pub const fn max_depth(&self) -> usize {
        self.max_depth
    }

    #[must_use]
    pub const fn max_nodes(&self) -> usize {
        self.max_nodes
    }

    #[must_use]
    pub const fn max_text_bytes(&self) -> usize {
        self.max_text_bytes
    }

    #[must_use]
    pub fn clamp(self) -> Self {
        self.clamp_with_config(&AxConfig::default())
    }

    #[must_use]
    pub fn clamp_with_config(self, cfg: &AxConfig) -> Self {
        let cfg = cfg.clone().clamp();
        Self {
            max_depth: self.max_depth.clamp(1, 32),
            max_nodes: self.max_nodes.clamp(1, cfg.max_handles_per_window()),
            max_text_bytes: self.max_text_bytes.clamp(16, 4096),
        }
    }
}

#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum AxValue {
    Text(String),
    Bool(bool),
    Int(i64),
    Float(f64),
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct AxFilter {
    #[cfg_attr(feature = "serde", serde(default))]
    roles: Vec<AxRole>,
    #[cfg_attr(feature = "serde", serde(default))]
    actions: Vec<AxActionKind>,
    #[cfg_attr(feature = "serde", serde(default))]
    interactive_only: bool,
}

impl AxFilter {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_roles(mut self, roles: impl IntoIterator<Item = AxRole>) -> Self {
        self.roles = roles.into_iter().collect();
        self
    }

    #[must_use]
    pub fn with_role(mut self, role: AxRole) -> Self {
        self.roles.push(role);
        self
    }

    #[must_use]
    pub fn with_actions(mut self, actions: impl IntoIterator<Item = AxActionKind>) -> Self {
        self.actions = actions.into_iter().collect();
        self
    }

    #[must_use]
    pub fn with_action(mut self, action: AxActionKind) -> Self {
        self.actions.push(action);
        self
    }

    #[must_use]
    pub const fn with_interactive_only(mut self, interactive_only: bool) -> Self {
        self.interactive_only = interactive_only;
        self
    }

    #[must_use]
    pub fn roles(&self) -> &[AxRole] {
        &self.roles
    }

    #[must_use]
    pub fn actions(&self) -> &[AxActionKind] {
        &self.actions
    }

    #[must_use]
    pub const fn interactive_only(&self) -> bool {
        self.interactive_only
    }
}

#[cfg(any(target_os = "macos", target_os = "linux", feature = "test-util"))]
impl AxFilter {
    pub(crate) fn is_active(&self) -> bool {
        !self.roles.is_empty() || !self.actions.is_empty() || self.interactive_only
    }

    pub(crate) fn matches(&self, role: &AxRole, actions: &[AxActionKind]) -> bool {
        let role_ok = self.roles.is_empty() || self.roles.contains(role);
        let action_ok = self.actions.is_empty() || self.actions.iter().any(|a| actions.contains(a));
        let interactive_ok = !self.interactive_only || !actions.is_empty();
        role_ok && action_ok && interactive_ok
    }
}

#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum AxAction {
    Press,
    SetValue(String),
    SetBool(bool),
    SetInt(i64),
    SetFloat(f64),
    Custom(String),
    SetPosition { x: f64, y: f64 },
    SetSize { width: f64, height: f64 },
    Increment,
    Decrement,
    Confirm,
    Cancel,
    ShowMenu,
    Pick,
    ScrollToVisible,
}

#[cfg(any(target_os = "macos", target_os = "linux", feature = "test-util"))]
impl AxAction {
    pub(crate) fn validate(&self) -> Result<(), OsError> {
        match self {
            Self::SetFloat(f) if !f.is_finite() => {
                Err(OsError::invalid_input("SetFloat requires a finite number"))
            }
            Self::SetPosition { x, y } if !x.is_finite() || !y.is_finite() => Err(
                OsError::invalid_input("SetPosition requires finite coordinates"),
            ),
            Self::SetSize { width, height }
                if !width.is_finite() || !height.is_finite() || *width < 0.0 || *height < 0.0 =>
            {
                Err(OsError::invalid_input(
                    "SetSize requires finite non-negative dimensions",
                ))
            }
            Self::Custom(name)
                if name.trim().is_empty()
                    || name.trim().eq_ignore_ascii_case(concat!("ax", "raise")) =>
            {
                Err(OsError::invalid_input(
                    "invalid or disallowed custom AX action",
                ))
            }
            _ => Ok(()),
        }
    }
}
