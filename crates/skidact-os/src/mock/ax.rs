use std::collections::HashMap;
use std::sync::MutexGuard;

use crate::ax::{
    AxAction, AxBounds, AxFilter, AxNode, AxRole, AxSnapshot, BackgroundAx, ElementHandle,
    WindowId, WindowInfo, handle_identity_matches,
};
use crate::error::OsError;
use crate::mock::ax_walk::{WalkCtx, walk_mock};
use crate::mock::{MockOs, MockOsState, RecordedAxAction};

impl MockOs {
    fn lock(&self) -> Result<MutexGuard<'_, MockOsState>, OsError> {
        self.state
            .lock()
            .map_err(|_| OsError::ActionFailed("mock lock poisoned".into()))
    }

    fn snapshot_node(
        g: &mut MockOsState,
        window: WindowId,
        node: &AxNode,
        bounds: AxBounds,
        filter: Option<&AxFilter>,
        merge: bool,
    ) -> AxSnapshot {
        let bounds = bounds.clamp_with_config(g.config);
        let active_filter = filter.filter(|f| f.is_active());
        g.epoch = g.epoch.saturating_add(1);
        let epoch = g.epoch;
        let max_visited = if active_filter.is_some() {
            bounds.max_nodes.saturating_mul(8).min(4096)
        } else {
            bounds.max_nodes
        };
        let mut ctx = WalkCtx {
            window,
            bounds,
            filter: active_filter,
            epoch,
            next_id: 0,
            visited: 0,
            max_visited,
            max_handles_per_window: g.config.max_handles_per_window,
            handles: HashMap::new(),
            truncated: false,
        };
        let root = walk_mock(node, 1, &mut ctx).unwrap_or_else(|| AxNode {
            handle: ElementHandle::new(format!("e{epoch}:n0")),
            role: "AXWindow".to_string(),
            canonical_role: AxRole::Window,
            ..AxNode::default()
        });
        if merge {
            g.handles.merge_window(
                window,
                ctx.handles,
                g.config.max_handles,
                g.config.max_handles_per_window,
            );
        } else {
            g.handles
                .insert_window(window, ctx.handles, g.config.max_handles);
        }
        AxSnapshot {
            window,
            epoch,
            truncated: ctx.truncated,
            root,
        }
    }

    fn snapshot_impl(
        &self,
        window: WindowId,
        bounds: AxBounds,
        filter: Option<&AxFilter>,
    ) -> Result<AxSnapshot, OsError> {
        let mut g = self.lock()?;
        if !g.trusted {
            return Err(OsError::NotTrusted);
        }
        let node = g
            .trees
            .get(&window)
            .cloned()
            .ok_or(OsError::WindowNotFound)?;
        Ok(Self::snapshot_node(
            &mut g, window, &node, bounds, filter, false,
        ))
    }
}

impl BackgroundAx for MockOs {
    fn is_trusted(&self) -> bool {
        self.state.lock().is_ok_and(|g| g.trusted)
    }

    fn list_windows(&self, pid_filter: Option<i32>) -> Result<Vec<WindowInfo>, OsError> {
        let g = self.lock()?;
        if !g.trusted {
            return Err(OsError::NotTrusted);
        }
        if g.fail_list_windows {
            return Err(OsError::ActionFailed("injected list_windows fault".into()));
        }
        Ok(g.windows
            .iter()
            .filter(|w| pid_filter.is_none_or(|pid| w.id.pid() == pid))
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
        if !g.trusted {
            return Err(OsError::NotTrusted);
        }
        let (window, node) = g
            .handles
            .get(handle.as_str())
            .filter(|ent| ent.live_role == ent.expected_role)
            .map(|ent| (ent.window, ent.node.clone()))
            .ok_or(OsError::StaleHandle)?;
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
        if !g.trusted {
            return Err(OsError::NotTrusted);
        }
        if g.fail_perform {
            return Err(OsError::ActionFailed("injected perform fault".into()));
        }
        let ent = g.handles.get(handle.as_str()).ok_or(OsError::StaleHandle)?;
        if ent.live_role != ent.expected_role
            || !handle_identity_matches(
                &ent.expected_raw_title,
                &ent.live_title,
                &ent.expected_identifier,
                &ent.live_identifier,
            )
        {
            return Err(OsError::StaleHandle);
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
        g.action_log.push(recorded);
        Ok(())
    }

    fn focused_app_pid(&self) -> Result<Option<i32>, OsError> {
        let g = self.lock()?;
        if !g.trusted {
            return Err(OsError::NotTrusted);
        }
        Ok(g.focused_pid)
    }
}
