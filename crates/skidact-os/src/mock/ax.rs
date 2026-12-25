use std::collections::HashMap;

use crate::ax::{
    AxAction, AxBounds, AxFilter, AxNode, AxRole, AxSnapshot, BackgroundAx, ElementHandle,
    WindowId, WindowInfo,
};
use crate::error::OsError;
use crate::mock::ax_walk::{walk_mock, WalkCtx};
use crate::mock::{MockOs, RecordedAxAction};

impl MockOs {
    fn snapshot_impl(
        &self,
        window: WindowId,
        bounds: AxBounds,
        filter: Option<&AxFilter>,
    ) -> Result<AxSnapshot, OsError> {
        let mut g = self
            .state
            .lock()
            .map_err(|_| OsError::ActionFailed("mock lock poisoned".into()))?;
        if !g.trusted {
            return Err(OsError::NotTrusted);
        }
        let bounds = bounds.clamp_with_config(g.config);
        let tpl = g
            .trees
            .get(&window)
            .cloned()
            .ok_or(OsError::WindowNotFound)?;
        g.epoch = g.epoch.saturating_add(1);
        let epoch = g.epoch;
        let max_visited = if filter.is_some() {
            bounds.max_nodes.saturating_mul(8).min(4096)
        } else {
            bounds.max_nodes
        };
        let mut ctx = WalkCtx {
            window,
            bounds,
            filter,
            epoch,
            next_id: 0,
            visited: 0,
            max_visited,
            max_handles_per_window: g.config.max_handles_per_window,
            handles: HashMap::new(),
            truncated: false,
        };
        let root = walk_mock(&tpl, 1, &mut ctx).unwrap_or_else(|| AxNode {
            handle: ElementHandle::new(format!("e{epoch}:n0")),
            role: "AXWindow".to_string(),
            canonical_role: AxRole::Window,
            ..AxNode::default()
        });
        let max_handles = g.config.max_handles;
        g.handle_windows.retain(|(wid, _)| *wid != window);
        while !g.handle_windows.is_empty()
            && g.handle_windows.iter().map(|(_, t)| t.len()).sum::<usize>() + ctx.handles.len()
                > max_handles
        {
            g.handle_windows.pop_front();
        }
        g.handle_windows.push_back((window, ctx.handles));
        Ok(AxSnapshot {
            window,
            epoch,
            truncated: ctx.truncated,
            root,
        })
    }
}

impl BackgroundAx for MockOs {
    fn is_trusted(&self) -> bool {
        self.state.lock().is_ok_and(|g| g.trusted)
    }

    fn list_windows(&self, pid_filter: Option<i32>) -> Result<Vec<WindowInfo>, OsError> {
        let g = self
            .state
            .lock()
            .map_err(|_| OsError::ActionFailed("mock lock poisoned".into()))?;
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
        let mut g = self
            .state
            .lock()
            .map_err(|_| OsError::ActionFailed("mock lock poisoned".into()))?;
        if !g.trusted {
            return Err(OsError::NotTrusted);
        }
        let (window, tpl) = g
            .handle_windows
            .iter()
            .rev()
            .find_map(|(_, t)| t.get(handle.as_str()))
            .filter(|ent| ent.live_role == ent.expected_role)
            .map(|ent| (ent.window, ent.tpl.clone()))
            .ok_or(OsError::StaleHandle)?;
        let bounds = bounds.clamp_with_config(g.config);
        g.epoch = g.epoch.saturating_add(1);
        let epoch = g.epoch;
        let mut ctx = WalkCtx {
            window,
            bounds,
            filter: None,
            epoch,
            next_id: 0,
            visited: 0,
            max_visited: bounds.max_nodes,
            max_handles_per_window: g.config.max_handles_per_window,
            handles: HashMap::new(),
            truncated: false,
        };
        let root = walk_mock(&tpl, 1, &mut ctx).unwrap_or_default();
        let mut merged =
            if let Some(pos) = g.handle_windows.iter().position(|(wid, _)| *wid == window) {
                g.handle_windows
                    .remove(pos)
                    .map_or_else(HashMap::new, |(_, h)| h)
            } else {
                HashMap::new()
            };
        merged.extend(ctx.handles);
        let max_per_win = g.config.max_handles_per_window;
        while merged.len() > max_per_win {
            let Some(oldest_key) = merged
                .iter()
                .min_by_key(|(_, e)| (e.epoch, e.seq))
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            merged.remove(&oldest_key);
        }
        let max_handles = g.config.max_handles;
        while !g.handle_windows.is_empty()
            && g.handle_windows.iter().map(|(_, t)| t.len()).sum::<usize>() + merged.len()
                > max_handles
        {
            g.handle_windows.pop_front();
        }
        g.handle_windows.push_back((window, merged));
        Ok(AxSnapshot {
            window,
            epoch,
            truncated: ctx.truncated,
            root,
        })
    }

    fn snapshot_filtered(
        &self,
        window: WindowId,
        bounds: AxBounds,
        filter: &AxFilter,
    ) -> Result<AxSnapshot, OsError> {
        let active = (!filter.roles.is_empty() || filter.interactive_only).then_some(filter);
        self.snapshot_impl(window, bounds, active)
    }

    fn perform(&self, handle: &ElementHandle, action: AxAction) -> Result<(), OsError> {
        let mut g = self
            .state
            .lock()
            .map_err(|_| OsError::ActionFailed("mock lock poisoned".into()))?;
        if !g.trusted {
            return Err(OsError::NotTrusted);
        }
        if g.fail_perform {
            return Err(OsError::ActionFailed("injected perform fault".into()));
        }
        let ent = g
            .handle_windows
            .iter()
            .rev()
            .find_map(|(_, t)| t.get(handle.as_str()))
            .ok_or(OsError::StaleHandle)?;
        if ent.live_role != ent.expected_role {
            return Err(OsError::StaleHandle);
        }
        if ent.live_title != ent.expected_raw_title {
            match (&ent.expected_identifier, &ent.live_identifier) {
                (Some(exp), Some(cur)) if !exp.is_empty() && exp == cur => {}
                _ => return Err(OsError::StaleHandle),
            }
        }
        let recorded = match action {
            AxAction::Press => RecordedAxAction::Press {
                handle: handle.as_str().to_string(),
            },
            AxAction::SetValue(value) => RecordedAxAction::SetValue {
                handle: handle.as_str().to_string(),
                value,
            },
            AxAction::SetFloat(f) if !f.is_finite() => {
                return Err(OsError::InvalidInput(
                    "SetFloat requires a finite number".into(),
                ));
            }
            AxAction::SetPosition { x, y } if !x.is_finite() || !y.is_finite() => {
                return Err(OsError::InvalidInput(
                    "SetPosition requires finite coordinates".into(),
                ));
            }
            AxAction::SetSize { width, height }
                if !width.is_finite() || !height.is_finite() || width < 0.0 || height < 0.0 =>
            {
                return Err(OsError::InvalidInput(
                    "SetSize requires finite non-negative dimensions".into(),
                ));
            }
            AxAction::Custom(ref name)
                if name.trim().is_empty()
                    || name.trim().eq_ignore_ascii_case(concat!("ax", "raise")) =>
            {
                return Err(OsError::InvalidInput(
                    "invalid or disallowed custom AX action".into(),
                ));
            }
            other => RecordedAxAction::Other {
                handle: handle.as_str().to_string(),
                action: format!("{other:?}"),
            },
        };
        g.action_log.push(recorded);
        Ok(())
    }

    fn focused_app_pid(&self) -> Result<Option<i32>, OsError> {
        let g = self
            .state
            .lock()
            .map_err(|_| OsError::ActionFailed("mock lock poisoned".into()))?;
        if !g.trusted {
            return Err(OsError::NotTrusted);
        }
        Ok(g.focused_pid)
    }
}
