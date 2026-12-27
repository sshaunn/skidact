#[cfg(any(target_os = "macos", target_os = "linux", feature = "test-util"))]
pub(crate) mod handle_store;
#[cfg(target_os = "linux")]
mod linux_actions;
#[cfg(target_os = "linux")]
mod linux_atspi;
#[cfg(target_os = "linux")]
mod linux_atspi_win;
#[cfg(target_os = "linux")]
mod linux_walk;
#[cfg(target_os = "linux")]
mod linux_win;
#[cfg(target_os = "macos")]
mod macos_actions;
#[cfg(target_os = "macos")]
mod macos_walk;
#[cfg(target_os = "macos")]
mod macos_win;
mod node;
mod role;
mod sanitize;
mod types;
#[cfg(any(target_os = "macos", target_os = "linux", feature = "test-util"))]
mod walk;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod worker;

use crate::error::OsError;

pub use crate::WindowId;
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub use crate::stub::StubAx as NativeAx;
pub use node::{AxNode, AxSnapshot};
pub use role::{AxActionKind, AxRole, ElementHandle};
pub use sanitize::sanitize_text;
pub use types::{
    AxAction, AxBounds, AxConfig, AxFilter, AxValue, MAX_HANDLES, MAX_HANDLES_PER_WINDOW,
    WindowBounds, WindowInfo,
};
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) use walk::AxWorkerState;
#[cfg(any(target_os = "macos", target_os = "linux", feature = "test-util"))]
pub(crate) use walk::{AxWalkBackend, WalkBudget, handle_identity_matches, walk_and_snapshot};
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub use worker::NativeAx;

pub trait BackgroundAx: Send + Sync {
    fn is_trusted(&self) -> bool;
    fn list_windows(&self, pid_filter: Option<u32>) -> Result<Vec<WindowInfo>, OsError>;
    fn snapshot(&self, window: &WindowId, bounds: AxBounds) -> Result<AxSnapshot, OsError>;
    fn snapshot_subtree(
        &self,
        handle: &ElementHandle,
        bounds: AxBounds,
    ) -> Result<AxSnapshot, OsError>;
    fn snapshot_filtered(
        &self,
        window: &WindowId,
        bounds: AxBounds,
        filter: &AxFilter,
    ) -> Result<AxSnapshot, OsError>;
    fn perform(&self, handle: &ElementHandle, action: AxAction) -> Result<(), OsError>;
    fn focused_app_pid(&self) -> Result<Option<u32>, OsError>;
}

crate::delegate_ptr_impls!(BackgroundAx {
    fn is_trusted(&self) -> bool;
    fn list_windows(&self, pid_filter: Option<u32>) -> Result<Vec<WindowInfo>, OsError>;
    fn snapshot(&self, window: &WindowId, bounds: AxBounds) -> Result<AxSnapshot, OsError>;
    fn snapshot_subtree(&self, handle: &ElementHandle, bounds: AxBounds) -> Result<AxSnapshot, OsError>;
    fn snapshot_filtered(&self, window: &WindowId, bounds: AxBounds, filter: &AxFilter) -> Result<AxSnapshot, OsError>;
    fn perform(&self, handle: &ElementHandle, action: AxAction) -> Result<(), OsError>;
    fn focused_app_pid(&self) -> Result<Option<u32>, OsError>;
});
