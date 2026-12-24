use std::collections::HashMap;

use crate::ax::{
    sanitize_text, AxAction, AxBounds, AxFilter, AxNode, AxSnapshot, BackgroundAx, WindowId,
    WindowInfo,
};
use crate::error::OsError;
use crate::mock::{MockHandle, MockNodeTemplate, MockOs, RecordedAxAction};

struct WalkCtx<'a> {
    window: WindowId,
    bounds: AxBounds,
    filter: Option<&'a AxFilter>,
    epoch: u64,
    next_id: usize,
    visited: usize,
    max_visited: usize,
    max_handles_per_window: usize,
    handles: HashMap<String, MockHandle>,
    truncated: bool,
}

pub(crate) fn template_from_node(node: &AxNode) -> MockNodeTemplate {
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

fn walk_mock(tpl: &MockNodeTemplate, depth: usize, ctx: &mut WalkCtx<'_>) -> Option<AxNode> {
    ctx.visited = ctx.visited.saturating_add(1);
    let is_match = ctx
        .filter
        .is_none_or(|f| matches_tpl(&tpl.role, &tpl.actions, f));

    let mut children = Vec::new();
    if depth < ctx.bounds.max_depth {
        for ch in &tpl.children {
            if ctx.next_id >= ctx.bounds.max_nodes
                || ctx.visited >= ctx.max_visited
                || ctx.handles.len() >= ctx.max_handles_per_window
            {
                ctx.truncated = true;
                break;
            }
            if let Some(child_node) = walk_mock(ch, depth + 1, ctx) {
                children.push(child_node);
            }
        }
    } else if !tpl.children.is_empty() {
        ctx.truncated = true;
    }

    if depth > 1 && !is_match && children.is_empty() {
        return None;
    }

    if !is_match && depth > 1 {
        return Some(AxNode {
            handle: String::new(),
            role: tpl.role.clone(),
            subrole: tpl.subrole.clone(),
            actions: tpl.actions.clone(),
            children,
            ..AxNode::default()
        });
    }

    let title = tpl
        .title
        .as_deref()
        .map(|s| sanitize_text(&tpl.role, s, ctx.bounds.max_text_bytes));
    let value = tpl
        .value
        .as_deref()
        .map(|s| sanitize_text(&tpl.role, s, ctx.bounds.max_text_bytes));
    let placeholder = tpl
        .placeholder
        .as_deref()
        .map(|s| sanitize_text(&tpl.role, s, ctx.bounds.max_text_bytes));
    let help = tpl
        .help
        .as_deref()
        .map(|s| sanitize_text(&tpl.role, s, ctx.bounds.max_text_bytes));
    let url = tpl
        .url
        .as_deref()
        .map(|s| sanitize_text(&tpl.role, s, ctx.bounds.max_text_bytes));
    let id = ctx.next_id;
    ctx.next_id = ctx.next_id.saturating_add(1);
    let handle = format!("e{}:n{id}", ctx.epoch);
    if ctx.handles.len() < ctx.max_handles_per_window {
        ctx.handles.insert(
            handle.clone(),
            MockHandle {
                window: ctx.window,
                tpl: tpl.clone(),
                expected_role: tpl.role.clone(),
                expected_raw_title: tpl.title.clone(),
                expected_identifier: tpl.identifier.clone(),
                live_role: tpl.role.clone(),
                live_title: tpl.title.clone(),
                live_identifier: tpl.identifier.clone(),
            },
        );
    }

    Some(AxNode {
        handle,
        role: tpl.role.clone(),
        title,
        value,
        typed_value: tpl.typed_value.clone(),
        bounds: tpl.bounds,
        subrole: tpl.subrole.clone(),
        identifier: tpl.identifier.clone(),
        enabled: tpl.enabled,
        selected: tpl.selected,
        placeholder,
        help,
        url,
        focused: tpl.focused,
        actions: tpl.actions.clone(),
        children,
    })
}

fn matches_tpl(role: &str, actions: &[String], filter: &AxFilter) -> bool {
    let role_ok = filter.roles.is_empty() || filter.roles.iter().any(|r| r == role);
    let interactive_ok = !filter.interactive_only || !actions.is_empty();
    role_ok && interactive_ok
}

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
            handle: format!("e{epoch}:n0"),
            role: "AXWindow".to_string(),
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
            .filter(|w| pid_filter.is_none_or(|pid| w.id.pid == pid))
            .cloned()
            .collect())
    }

    fn snapshot(&self, window: WindowId, bounds: AxBounds) -> Result<AxSnapshot, OsError> {
        self.snapshot_impl(window, bounds, None)
    }

    fn snapshot_subtree(&self, handle: &str, bounds: AxBounds) -> Result<AxSnapshot, OsError> {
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
            .find_map(|(_, t)| t.get(handle))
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
            let Some(oldest_key) = merged.keys().min().cloned() else {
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

    fn perform(&self, handle: &str, action: AxAction) -> Result<(), OsError> {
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
            .find_map(|(_, t)| t.get(handle))
            .ok_or(OsError::StaleHandle)?;
        if ent.live_role != ent.expected_role {
            return Err(OsError::StaleHandle);
        }
        if ent.live_title != ent.expected_raw_title {
            match (&ent.expected_identifier, &ent.live_identifier) {
                (Some(exp), Some(cur)) if exp == cur => {}
                _ => return Err(OsError::StaleHandle),
            }
        }
        let recorded = match action {
            AxAction::Press => RecordedAxAction::Press {
                handle: handle.to_string(),
            },
            AxAction::SetValue(value) => RecordedAxAction::SetValue {
                handle: handle.to_string(),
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
                handle: handle.to_string(),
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
