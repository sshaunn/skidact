#[cfg(target_os = "macos")]
mod macos_win;

#[cfg(target_os = "macos")]
pub mod macos;
pub mod sanitize;

use serde::{Deserialize, Serialize};

use crate::error::OsError;

#[cfg(target_os = "macos")]
pub use macos::NativeAx;
pub use sanitize::sanitize_text;

pub const MAX_HANDLES: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WindowId {
    pub pid: i32,
    pub os_window_id: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowBounds {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowInfo {
    pub id: WindowId,
    pub title: String,
    pub app_name: String,
    pub bounds: WindowBounds,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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
        Self {
            max_depth: self.max_depth.clamp(1, 16),
            max_nodes: self.max_nodes.clamp(1, 1024),
            max_text_bytes: self.max_text_bytes.clamp(16, 4096),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AxNode {
    pub handle: String,
    pub role: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub actions: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub children: Vec<AxNode>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AxSnapshot {
    pub window: WindowId,
    pub epoch: u64,
    pub truncated: bool,
    pub root: AxNode,
}

#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AxAction {
    Press,
    SetValue(String),
}

pub trait BackgroundAx: Send + Sync {
    fn is_trusted(&self) -> bool;
    fn list_windows(&self, pid_filter: Option<i32>) -> Result<Vec<WindowInfo>, OsError>;
    fn snapshot(&self, window: WindowId, bounds: AxBounds) -> Result<AxSnapshot, OsError>;
    fn perform(&self, handle: &str, action: AxAction) -> Result<(), OsError>;
    fn focused_app_pid(&self) -> Result<Option<i32>, OsError>;
}
