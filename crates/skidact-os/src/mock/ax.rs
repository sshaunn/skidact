use std::collections::HashMap;

use crate::ax::{
    AxAction, AxBounds, AxFilter, AxNode, AxSnapshot, BackgroundAx, ElementHandle, WalkBudget,
    WindowId, WindowInfo, handle_identity_matches,
};
use crate::error::OsError;
use crate::mock::ax_walk::walk_mock;
use crate::mock::{MockHandle, MockOs, MockOsState, RecordedAxAction};

mock_lock!(pub(crate) MockOs, MockOsState, "mock lock poisoned");

impl MockOs {
    fn snapshot_node(
        g: &mut MockOsState,
        window: WindowId,
        node: &AxNode,
        bounds: AxBounds,
        filter: Option<&AxFilter>,
        merge: bool,
    ) -> AxSnapshot {
        let mut budget = WalkBudget::new(window, bounds, filter, &mut g.ax.epoch, g.ax.config);
        let mut handles: HashMap<String, (u64, usize, MockHandle)> = HashMap::new();
        let root = walk_mock(node, 1, &mut budget, &mut handles);
        budget.finish_snapshot(
            &mut g.ax.handles,
            handles,
            g.ax.config,
            merge,
            root,
            "AXWindow",
        )
    }

    fn snapshot_impl(
        &self,
        window: WindowId,
        bounds: AxBounds,
        filter: Option<&AxFilter>,
    ) -> Result<AxSnapshot, OsError> {
        let mut g = self.lock()?;
        if !g.ax.trusted {
            return Err(OsError::not_trusted());
        }
        let node =
            g.ax.trees
                .get(&window)
                .cloned()
                .ok_or_else(OsError::window_not_found)?;
        Ok(Self::snapshot_node(
            &mut g, window, &node, bounds, filter, false,
        ))
    }
}

impl BackgroundAx for MockOs {
    fn is_trusted(&self) -> bool {
        self.state.lock().is_ok_and(|g| g.ax.trusted)
    }

    fn list_windows(&self, pid_filter: Option<i32>) -> Result<Vec<WindowInfo>, OsError> {
        let g = self.lock()?;
        if !g.ax.trusted {
            return Err(OsError::not_trusted());
        }
        if g.ax.fail_list_windows {
            return Err(OsError::action_failed("injected list_windows fault"));
        }
        Ok(g.ax
            .windows
            .iter()
            .filter(|w| pid_filter.is_none_or(|pid| w.id().pid() == pid))
            .cloned()
            .collect())
    }

    fn snapshot(&self, window: WindowId, bounds: AxBounds) -> Result<AxSnapshot, OsError> {
        self.snapshot_impl(window, bounds, None)
    }

    fn snapshot_subtree(
        &self,
        handle: &ElementHandle,
        bounds: AxBounds,
    ) -> Result<AxSnapshot, OsError> {
        let mut g = self.lock()?;
        if !g.ax.trusted {
            return Err(OsError::not_trusted());
        }
        let (window, node) =
            g.ax.handles
                .get(handle.as_str())
                .filter(|ent| ent.live_role == ent.expected_role)
                .map(|ent| (ent.window, ent.node.clone()))
                .ok_or_else(OsError::stale_handle)?;
        Ok(Self::snapshot_node(
            &mut g, window, &node, bounds, None, true,
        ))
    }

    fn snapshot_filtered(
        &self,
        window: WindowId,
        bounds: AxBounds,
        filter: &AxFilter,
    ) -> Result<AxSnapshot, OsError> {
        self.snapshot_impl(window, bounds, Some(filter))
    }

    fn perform(&self, handle: &ElementHandle, action: AxAction) -> Result<(), OsError> {
        let mut g = self.lock()?;
        if !g.ax.trusted {
            return Err(OsError::not_trusted());
        }
        if g.ax.fail_perform {
            return Err(OsError::action_failed("injected perform fault"));
        }
        let ent =
            g.ax.handles
                .get(handle.as_str())
                .ok_or_else(OsError::stale_handle)?;
        if ent.live_role != ent.expected_role
            || !handle_identity_matches(
                &ent.expected_raw_title,
                &ent.live_title,
                &ent.expected_identifier,
                &ent.live_identifier,
            )
        {
            return Err(OsError::stale_handle());
        }
        action.validate()?;
        let recorded = match action {
            AxAction::Press => RecordedAxAction::Press {
                handle: handle.as_str().to_string(),
            },
            AxAction::SetValue(value) => RecordedAxAction::SetValue {
                handle: handle.as_str().to_string(),
                value,
            },
            other => RecordedAxAction::Other {
                handle: handle.as_str().to_string(),
                action: format!("{other:?}"),
            },
        };
        g.ax.action_log.push(recorded);
        Ok(())
    }

    fn focused_app_pid(&self) -> Result<Option<i32>, OsError> {
        let g = self.lock()?;
        if !g.ax.trusted {
            return Err(OsError::not_trusted());
        }
        Ok(g.ax.focused_pid)
    }
}
