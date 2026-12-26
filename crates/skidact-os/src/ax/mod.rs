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
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod worker;

use crate::error::OsError;

pub use crate::WindowId;
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub use crate::stub::StubAx as NativeAx;
pub use node::{AxNode, AxSnapshot};
pub use role::{AxRole, ElementHandle};
pub use sanitize::sanitize_text;
pub use types::{
    AxAction, AxBounds, AxConfig, AxFilter, AxValue, MAX_HANDLES, MAX_HANDLES_PER_WINDOW,
    WindowBounds, WindowInfo,
};
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub use worker::NativeAx;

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

#[cfg(any(target_os = "macos", target_os = "linux", feature = "mock"))]
pub(crate) struct WalkBudget<'a> {
    pub(crate) window: WindowId,
    pub(crate) bounds: AxBounds,
    pub(crate) filter: Option<&'a AxFilter>,
    pub(crate) epoch: u64,
    pub(crate) next_id: usize,
    pub(crate) visited: usize,
    pub(crate) max_visited: usize,
    pub(crate) max_handles_per_window: usize,
    pub(crate) truncated: bool,
    pub(crate) deadline: Option<std::time::Instant>,
    pub(crate) cancel: Option<&'a std::sync::atomic::AtomicBool>,
    pub(crate) call_cancel: Option<&'a std::sync::atomic::AtomicBool>,
}

#[cfg(any(target_os = "macos", target_os = "linux", feature = "mock"))]
impl<'a> WalkBudget<'a> {
    pub(crate) fn new(
        window: WindowId,
        bounds: AxBounds,
        filter: Option<&'a AxFilter>,
        epoch: &mut u64,
        config: AxConfig,
    ) -> Self {
        let bounds = bounds.clamp_with_config(config);
        let filter = filter.filter(|f| f.is_active());
        *epoch = epoch.saturating_add(1);
        let max_visited = if filter.is_some() {
            bounds.max_nodes().saturating_mul(8).min(4096)
        } else {
            bounds.max_nodes()
        };
        Self {
            window,
            bounds,
            filter,
            epoch: *epoch,
            next_id: 0,
            visited: 0,
            max_visited,
            max_handles_per_window: config.max_handles_per_window(),
            truncated: false,
            deadline: None,
            cancel: None,
            call_cancel: None,
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub(crate) fn with_abort(
        mut self,
        deadline: std::time::Instant,
        cancel: &'a std::sync::atomic::AtomicBool,
        call_cancel: &'a std::sync::atomic::AtomicBool,
    ) -> Self {
        self.deadline = Some(deadline);
        self.cancel = Some(cancel);
        self.call_cancel = Some(call_cancel);
        self
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        use std::sync::atomic::Ordering;
        self.cancel.is_some_and(|c| c.load(Ordering::Relaxed))
            || self.call_cancel.is_some_and(|c| c.load(Ordering::Relaxed))
    }

    pub(crate) fn should_stop(&self, table_len: usize) -> bool {
        self.next_id >= self.bounds.max_nodes()
            || self.visited >= self.max_visited
            || table_len >= self.max_handles_per_window
            || self.is_cancelled()
            || self
                .deadline
                .is_some_and(|d| std::time::Instant::now() >= d)
    }

    pub(crate) fn alloc_handle(&mut self, table_len: usize) -> Option<(usize, String)> {
        if self.next_id < self.bounds.max_nodes() && table_len < self.max_handles_per_window {
            let id = self.next_id;
            self.next_id = self.next_id.saturating_add(1);
            Some((id, format!("e{}:n{id}", self.epoch)))
        } else {
            self.truncated = true;
            None
        }
    }

    pub(crate) fn finish_snapshot<H>(
        self,
        handles: &mut handle_store::HandleStore<H>,
        table: std::collections::HashMap<String, (u64, usize, H)>,
        config: AxConfig,
        merge: bool,
        root: Option<AxNode>,
        default_role: &str,
    ) -> AxSnapshot {
        if merge {
            handles.merge_window(
                self.window,
                table,
                config.max_handles(),
                config.max_handles_per_window(),
            );
        } else {
            handles.insert_window(self.window, table, config.max_handles());
        }
        let root = root.unwrap_or_else(|| {
            AxNode::new(
                ElementHandle::new(format!("e{}:n0", self.epoch)),
                default_role,
            )
        });
        AxSnapshot::new(self.window, self.epoch, self.truncated, root)
    }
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

crate::delegate_ptr_impls!(BackgroundAx {
    fn is_trusted(&self) -> bool;
    fn list_windows(&self, pid_filter: Option<i32>) -> Result<Vec<WindowInfo>, OsError>;
    fn snapshot(&self, window: WindowId, bounds: AxBounds) -> Result<AxSnapshot, OsError>;
    fn snapshot_subtree(&self, handle: &ElementHandle, bounds: AxBounds) -> Result<AxSnapshot, OsError>;
    fn snapshot_filtered(&self, window: WindowId, bounds: AxBounds, filter: &AxFilter) -> Result<AxSnapshot, OsError>;
    fn perform(&self, handle: &ElementHandle, action: AxAction) -> Result<(), OsError>;
    fn focused_app_pid(&self) -> Result<Option<i32>, OsError>;
});
