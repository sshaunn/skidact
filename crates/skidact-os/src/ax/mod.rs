#[cfg(any(target_os = "macos", feature = "mock"))]
pub(crate) mod handle_store;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
mod macos_actions;
#[cfg(target_os = "macos")]
mod macos_walk;
#[cfg(target_os = "macos")]
mod macos_win;
mod role;
mod sanitize;

use crate::error::OsError;

#[cfg(not(target_os = "macos"))]
pub use crate::stub::StubAx as NativeAx;
#[cfg(target_os = "macos")]
pub use macos::NativeAx;
pub use role::{AxRole, ElementHandle};
pub use sanitize::sanitize_text;

pub const MAX_HANDLES: usize = 512;
pub const MAX_HANDLES_PER_WINDOW: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct AxConfig {
    pub max_handles: usize,
    pub max_handles_per_window: usize,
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
    pub fn clamp(self) -> Self {
        let max_handles = self.max_handles.clamp(16, 4096);
        let max_handles_per_window = self.max_handles_per_window.clamp(16, max_handles);
        Self {
            max_handles,
            max_handles_per_window,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct WindowId {
    pid: i32,
    os_window_id: u64,
}

impl WindowId {
    #[must_use]
    pub const fn new(pid: i32, os_window_id: u64) -> Self {
        Self { pid, os_window_id }
    }

    #[must_use]
    pub const fn pid(&self) -> i32 {
        self.pid
    }

    #[must_use]
    pub const fn os_window_id(&self) -> u64 {
        self.os_window_id
    }
}

pub type WindowBounds = crate::Rect;

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct WindowInfo {
    pub id: WindowId,
    pub title: String,
    pub app_name: String,
    pub bounds: WindowBounds,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct AxBounds {
    pub max_depth: usize,
    pub max_nodes: usize,
    pub max_text_bytes: usize,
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
    pub fn clamp(self) -> Self {
        self.clamp_with_config(AxConfig::default())
    }

    pub fn clamp_with_config(self, cfg: AxConfig) -> Self {
        let cfg = cfg.clamp();
        Self {
            max_depth: self.max_depth.clamp(1, 32),
            max_nodes: self.max_nodes.clamp(1, cfg.max_handles_per_window),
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
    pub roles: Vec<String>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub interactive_only: bool,
}

#[derive(Debug, Clone, PartialEq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct AxNode {
    pub handle: ElementHandle,
    pub role: String,
    #[cfg_attr(feature = "serde", serde(default))]
    pub canonical_role: AxRole,
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub title: Option<String>,
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub value: Option<String>,
    #[cfg_attr(
        feature = "serde",
        serde(skip_serializing_if = "Option::is_none", default)
    )]
    pub typed_value: Option<AxValue>,
    #[cfg_attr(
        feature = "serde",
        serde(skip_serializing_if = "Option::is_none", default)
    )]
    pub bounds: Option<WindowBounds>,
    #[cfg_attr(
        feature = "serde",
        serde(skip_serializing_if = "Option::is_none", default)
    )]
    pub subrole: Option<String>,
    #[cfg_attr(
        feature = "serde",
        serde(skip_serializing_if = "Option::is_none", default)
    )]
    pub identifier: Option<String>,
    #[cfg_attr(
        feature = "serde",
        serde(skip_serializing_if = "Option::is_none", default)
    )]
    pub enabled: Option<bool>,
    #[cfg_attr(
        feature = "serde",
        serde(skip_serializing_if = "Option::is_none", default)
    )]
    pub selected: Option<bool>,
    #[cfg_attr(
        feature = "serde",
        serde(skip_serializing_if = "Option::is_none", default)
    )]
    pub placeholder: Option<String>,
    #[cfg_attr(
        feature = "serde",
        serde(skip_serializing_if = "Option::is_none", default)
    )]
    pub help: Option<String>,
    #[cfg_attr(
        feature = "serde",
        serde(skip_serializing_if = "Option::is_none", default)
    )]
    pub url: Option<String>,
    #[cfg_attr(
        feature = "serde",
        serde(skip_serializing_if = "Option::is_none", default)
    )]
    pub focused: Option<bool>,
    #[cfg_attr(
        feature = "serde",
        serde(skip_serializing_if = "Vec::is_empty", default)
    )]
    pub actions: Vec<String>,
    #[cfg_attr(
        feature = "serde",
        serde(skip_serializing_if = "Vec::is_empty", default)
    )]
    pub children: Vec<AxNode>,
}

#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct AxSnapshot {
    pub window: WindowId,
    pub epoch: u64,
    pub truncated: bool,
    pub root: AxNode,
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

#[cfg(any(target_os = "macos", feature = "mock"))]
impl AxFilter {
    pub(crate) fn is_active(&self) -> bool {
        !self.roles.is_empty() || self.interactive_only
    }

    pub(crate) fn matches(&self, role: &str, actions: &[String]) -> bool {
        let role_ok = self.roles.is_empty() || self.roles.iter().any(|r| r == role);
        let interactive_ok = !self.interactive_only || !actions.is_empty();
        role_ok && interactive_ok
    }
}

#[cfg(any(target_os = "macos", feature = "mock"))]
impl AxAction {
    pub(crate) fn validate(&self) -> Result<(), OsError> {
        match self {
            Self::SetFloat(f) if !f.is_finite() => Err(OsError::InvalidInput(
                "SetFloat requires a finite number".into(),
            )),
            Self::SetPosition { x, y } if !x.is_finite() || !y.is_finite() => Err(
                OsError::InvalidInput("SetPosition requires finite coordinates".into()),
            ),
            Self::SetSize { width, height }
                if !width.is_finite() || !height.is_finite() || *width < 0.0 || *height < 0.0 =>
            {
                Err(OsError::InvalidInput(
                    "SetSize requires finite non-negative dimensions".into(),
                ))
            }
            Self::Custom(name)
                if name.trim().is_empty()
                    || name.trim().eq_ignore_ascii_case(concat!("ax", "raise")) =>
            {
                Err(OsError::InvalidInput(
                    "invalid or disallowed custom AX action".into(),
                ))
            }
            _ => Ok(()),
        }
    }
}

#[cfg(any(target_os = "macos", feature = "mock"))]
pub(crate) fn handle_identity_matches(
    expected_title: &Option<String>,
    cur_title: &Option<String>,
    expected_id: &Option<String>,
    cur_id: &Option<String>,
) -> bool {
    cur_title == expected_title
        || matches!((expected_id, cur_id), (Some(exp), Some(cur)) if !exp.is_empty() && exp == cur)
}

pub trait BackgroundAx: Send + Sync {
    fn is_trusted(&self) -> bool;
    fn list_windows(&self, pid_filter: Option<i32>) -> Result<Vec<WindowInfo>, OsError>;
    fn snapshot(&self, window: WindowId, bounds: AxBounds) -> Result<AxSnapshot, OsError>;
    fn snapshot_subtree(
        &self,
        handle: &ElementHandle,
        bounds: AxBounds,
    ) -> Result<AxSnapshot, OsError>;
    fn snapshot_filtered(
        &self,
        window: WindowId,
        bounds: AxBounds,
        filter: &AxFilter,
    ) -> Result<AxSnapshot, OsError>;
    fn perform(&self, handle: &ElementHandle, action: AxAction) -> Result<(), OsError>;
    fn focused_app_pid(&self) -> Result<Option<i32>, OsError>;
}
