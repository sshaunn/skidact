#[cfg(any(target_os = "macos", target_os = "linux", feature = "mock"))]
pub(crate) mod handle_store;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
mod linux_actions;
#[cfg(target_os = "linux")]
mod linux_walk;
#[cfg(target_os = "linux")]
mod linux_win;
#[cfg(target_os = "macos")]
mod macos;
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

use std::sync::Arc;

use crate::error::OsError;

pub use crate::WindowId;
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub use crate::stub::StubAx as NativeAx;
#[cfg(target_os = "linux")]
pub use linux::NativeAx;
#[cfg(target_os = "macos")]
pub use macos::NativeAx;
pub use node::{AxNode, AxSnapshot};
pub use role::{AxRole, ElementHandle};
pub use sanitize::sanitize_text;
pub use types::{
    AxAction, AxBounds, AxConfig, AxFilter, AxValue, MAX_HANDLES, MAX_HANDLES_PER_WINDOW,
    WindowBounds, WindowInfo,
};

#[cfg(any(target_os = "macos", target_os = "linux", feature = "mock"))]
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

impl<T: BackgroundAx + ?Sized> BackgroundAx for &T {
    fn is_trusted(&self) -> bool {
        (**self).is_trusted()
    }
    fn list_windows(&self, pid_filter: Option<i32>) -> Result<Vec<WindowInfo>, OsError> {
        (**self).list_windows(pid_filter)
    }
    fn snapshot(&self, window: WindowId, bounds: AxBounds) -> Result<AxSnapshot, OsError> {
        (**self).snapshot(window, bounds)
    }
    fn snapshot_subtree(
        &self,
        handle: &ElementHandle,
        bounds: AxBounds,
    ) -> Result<AxSnapshot, OsError> {
        (**self).snapshot_subtree(handle, bounds)
    }
    fn snapshot_filtered(
        &self,
        window: WindowId,
        bounds: AxBounds,
        filter: &AxFilter,
    ) -> Result<AxSnapshot, OsError> {
        (**self).snapshot_filtered(window, bounds, filter)
    }
    fn perform(&self, handle: &ElementHandle, action: AxAction) -> Result<(), OsError> {
        (**self).perform(handle, action)
    }
    fn focused_app_pid(&self) -> Result<Option<i32>, OsError> {
        (**self).focused_app_pid()
    }
}

impl<T: BackgroundAx + ?Sized> BackgroundAx for Box<T> {
    fn is_trusted(&self) -> bool {
        (**self).is_trusted()
    }
    fn list_windows(&self, pid_filter: Option<i32>) -> Result<Vec<WindowInfo>, OsError> {
        (**self).list_windows(pid_filter)
    }
    fn snapshot(&self, window: WindowId, bounds: AxBounds) -> Result<AxSnapshot, OsError> {
        (**self).snapshot(window, bounds)
    }
    fn snapshot_subtree(
        &self,
        handle: &ElementHandle,
        bounds: AxBounds,
    ) -> Result<AxSnapshot, OsError> {
        (**self).snapshot_subtree(handle, bounds)
    }
    fn snapshot_filtered(
        &self,
        window: WindowId,
        bounds: AxBounds,
        filter: &AxFilter,
    ) -> Result<AxSnapshot, OsError> {
        (**self).snapshot_filtered(window, bounds, filter)
    }
    fn perform(&self, handle: &ElementHandle, action: AxAction) -> Result<(), OsError> {
        (**self).perform(handle, action)
    }
    fn focused_app_pid(&self) -> Result<Option<i32>, OsError> {
        (**self).focused_app_pid()
    }
}

impl<T: BackgroundAx + ?Sized> BackgroundAx for Arc<T> {
    fn is_trusted(&self) -> bool {
        (**self).is_trusted()
    }
    fn list_windows(&self, pid_filter: Option<i32>) -> Result<Vec<WindowInfo>, OsError> {
        (**self).list_windows(pid_filter)
    }
    fn snapshot(&self, window: WindowId, bounds: AxBounds) -> Result<AxSnapshot, OsError> {
        (**self).snapshot(window, bounds)
    }
    fn snapshot_subtree(
        &self,
        handle: &ElementHandle,
        bounds: AxBounds,
    ) -> Result<AxSnapshot, OsError> {
        (**self).snapshot_subtree(handle, bounds)
    }
    fn snapshot_filtered(
        &self,
        window: WindowId,
        bounds: AxBounds,
        filter: &AxFilter,
    ) -> Result<AxSnapshot, OsError> {
        (**self).snapshot_filtered(window, bounds, filter)
    }
    fn perform(&self, handle: &ElementHandle, action: AxAction) -> Result<(), OsError> {
        (**self).perform(handle, action)
    }
    fn focused_app_pid(&self) -> Result<Option<i32>, OsError> {
        (**self).focused_app_pid()
    }
}
