use std::collections::HashMap;

use crate::ax::{
    sanitize_text, AxAction, AxBounds, AxNode, AxSnapshot, BackgroundAx, WindowId, WindowInfo,
    MAX_HANDLES,
};
use crate::error::OsError;
use crate::mock::{MockHandle, MockNodeTemplate, MockOs, RecordedAxAction};

pub(crate) fn template_from_node(node: &AxNode) -> MockNodeTemplate {
    let mut tpl = MockNodeTemplate::new(&node.role);
    tpl.title = node.title.clone();
    tpl.value = node.value.clone();
    tpl.actions = node.actions.clone();
    tpl.children = node.children.iter().map(template_from_node).collect();
    tpl
}

#[allow(clippy::too_many_arguments, reason = "bounded mock AX tree snapshot")]
fn walk_mock(
    tpl: &MockNodeTemplate,
    depth: usize,
    bounds: AxBounds,
    epoch: u64,
    next_id: &mut usize,
    handles: &mut HashMap<String, MockHandle>,
    truncated: &mut bool,
) -> AxNode {
    let title = tpl
        .title
        .as_deref()
        .map(|s| sanitize_text(&tpl.role, s, bounds.max_text_bytes));
    let value = tpl
        .value
        .as_deref()
        .map(|s| sanitize_text(&tpl.role, s, bounds.max_text_bytes));
    let id = *next_id;
    *next_id = next_id.saturating_add(1);
    let handle = format!("e{epoch}:n{id}");
    if handles.len() < MAX_HANDLES {
        handles.insert(
            handle.clone(),
            MockHandle {
                expected_role: tpl.role.clone(),
                expected_title: title.clone(),
                max_text_bytes: bounds.max_text_bytes,
                live_role: tpl.role.clone(),
                live_title: tpl.title.clone(),
            },
        );
    }

    let mut children = Vec::new();
    if depth < bounds.max_depth {
        for ch in &tpl.children {
            if *next_id >= bounds.max_nodes || handles.len() >= MAX_HANDLES {
                *truncated = true;
                break;
            }
            children.push(walk_mock(
                ch,
                depth + 1,
                bounds,
                epoch,
                next_id,
                handles,
                truncated,
            ));
        }
    } else if !tpl.children.is_empty() {
        *truncated = true;
    }

    AxNode {
        handle,
        role: tpl.role.clone(),
        title,
        value,
        actions: tpl.actions.clone(),
        children,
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
        g.handles.clear();

        let mut next_id = 0usize;
        let mut truncated = false;
        let mut new_handles = HashMap::new();
        let root = walk_mock(
            &tpl,
            1,
            bounds,
            epoch,
            &mut next_id,
            &mut new_handles,
            &mut truncated,
        );
        g.handles = new_handles;
        Ok(AxSnapshot {
            window,
            epoch,
            truncated,
            root,
        })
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
        let ent = g.handles.get(handle).ok_or(OsError::StaleHandle)?;
        if ent.live_role != ent.expected_role {
            return Err(OsError::StaleHandle);
        }
        if let Some(exp_t) = &ent.expected_title {
            let cur_t = ent
                .live_title
                .as_deref()
                .map(|s| sanitize_text(&ent.expected_role, s, ent.max_text_bytes));
            if cur_t.as_deref() != Some(exp_t.as_str()) {
                return Err(OsError::StaleHandle);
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
