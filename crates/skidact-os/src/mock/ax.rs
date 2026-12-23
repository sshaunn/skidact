use std::collections::HashMap;

use crate::ax::{
    sanitize_text, AxAction, AxBounds, AxFilter, AxNode, AxSnapshot, BackgroundAx, WindowId,
    WindowInfo, MAX_HANDLES, MAX_HANDLES_PER_WINDOW,
};
use crate::error::OsError;
use crate::mock::{MockHandle, MockNodeTemplate, MockOs, RecordedAxAction};

struct WalkCtx {
    window: WindowId,
    bounds: AxBounds,
    epoch: u64,
    next_id: usize,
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
    tpl.actions = node.actions.clone();
    tpl.children = node.children.iter().map(template_from_node).collect();
    tpl
}

fn walk_mock(tpl: &MockNodeTemplate, depth: usize, ctx: &mut WalkCtx) -> AxNode {
    let title = tpl
        .title
        .as_deref()
        .map(|s| sanitize_text(&tpl.role, s, ctx.bounds.max_text_bytes));
    let value = tpl
        .value
        .as_deref()
        .map(|s| sanitize_text(&tpl.role, s, ctx.bounds.max_text_bytes));
    let id = ctx.next_id;
    ctx.next_id = ctx.next_id.saturating_add(1);
    let handle = format!("e{}:n{id}", ctx.epoch);
    if ctx.handles.len() < MAX_HANDLES_PER_WINDOW {
        ctx.handles.insert(
            handle.clone(),
            MockHandle {
                window: ctx.window,
                tpl: tpl.clone(),
                expected_role: tpl.role.clone(),
                expected_raw_title: tpl.title.clone(),
                live_role: tpl.role.clone(),
                live_title: tpl.title.clone(),
            },
        );
    }

    let mut children = Vec::new();
    if depth < ctx.bounds.max_depth {
        for ch in &tpl.children {
            if ctx.next_id >= ctx.bounds.max_nodes || ctx.handles.len() >= MAX_HANDLES_PER_WINDOW {
                ctx.truncated = true;
                break;
            }
            children.push(walk_mock(ch, depth + 1, ctx));
        }
    } else if !tpl.children.is_empty() {
        ctx.truncated = true;
    }

    AxNode {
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
        actions: tpl.actions.clone(),
        children,
    }
}

fn node_matches_filter(node: &AxNode, filter: &AxFilter) -> bool {
    let role_ok = filter.roles.is_empty() || filter.roles.iter().any(|r| r == &node.role);
    let interactive_ok = !filter.interactive_only || !node.actions.is_empty();
    role_ok && interactive_ok
}

fn filter_children(node: &mut AxNode, filter: &AxFilter) {
    let mut kept = Vec::new();
    for mut ch in std::mem::take(&mut node.children) {
        filter_children(&mut ch, filter);
        if node_matches_filter(&ch, filter) || !ch.children.is_empty() {
            kept.push(ch);
        }
    }
    node.children = kept;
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
        let mut g = self
            .state
            .lock()
            .map_err(|_| OsError::ActionFailed("mock lock poisoned".into()))?;
        if !g.trusted {
            return Err(OsError::NotTrusted);
        }
        let bounds = bounds.clamp();
        let tpl = g
            .trees
            .get(&window)
            .cloned()
            .ok_or(OsError::WindowNotFound)?;
        g.epoch = g.epoch.saturating_add(1);
        let epoch = g.epoch;

        let mut ctx = WalkCtx {
            window,
            bounds,
            epoch,
            next_id: 0,
            handles: HashMap::new(),
            truncated: false,
        };
        let root = walk_mock(&tpl, 1, &mut ctx);
        g.handle_windows.retain(|(wid, _)| *wid != window);
        while !g.handle_windows.is_empty()
            && g.handle_windows.iter().map(|(_, t)| t.len()).sum::<usize>() + ctx.handles.len()
                > MAX_HANDLES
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
        let bounds = bounds.clamp();
        g.epoch = g.epoch.saturating_add(1);
        let epoch = g.epoch;
        let mut ctx = WalkCtx {
            window,
            bounds,
            epoch,
            next_id: 0,
            handles: HashMap::new(),
            truncated: false,
        };
        let root = walk_mock(&tpl, 1, &mut ctx);
        g.handle_windows.retain(|(wid, _)| *wid != window);
        g.handle_windows.push_back((window, ctx.handles));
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
        let mut snap = self.snapshot(window, bounds)?;
        if !filter.roles.is_empty() || filter.interactive_only {
            filter_children(&mut snap.root, filter);
        }
        Ok(snap)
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
            return Err(OsError::StaleHandle);
        }
        let recorded = match action {
            AxAction::Press => RecordedAxAction::Press {
                handle: handle.to_string(),
            },
            AxAction::SetValue(value) => RecordedAxAction::SetValue {
                handle: handle.to_string(),
                value,
            },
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
