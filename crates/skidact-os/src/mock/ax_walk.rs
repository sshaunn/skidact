use std::collections::HashMap;

use crate::ax::{
    AxBounds, AxFilter, AxNode, AxRole, AxValue, ElementHandle, WindowId, sanitize_text,
};
use crate::mock::MockHandle;

pub(crate) struct WalkCtx<'a> {
    pub(crate) window: WindowId,
    pub(crate) bounds: AxBounds,
    pub(crate) filter: Option<&'a AxFilter>,
    pub(crate) epoch: u64,
    pub(crate) next_id: usize,
    pub(crate) visited: usize,
    pub(crate) max_visited: usize,
    pub(crate) max_handles_per_window: usize,
    pub(crate) handles: HashMap<String, (u64, usize, MockHandle)>,
    pub(crate) truncated: bool,
}

pub(crate) fn walk_mock(node: &AxNode, depth: usize, ctx: &mut WalkCtx<'_>) -> Option<AxNode> {
    ctx.visited = ctx.visited.saturating_add(1);
    let is_match = ctx
        .filter
        .is_none_or(|f| f.matches(&node.role, &node.actions));

    let raw_id = node
        .identifier
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let handle = if depth == 1 || is_match {
        if ctx.next_id < ctx.bounds.max_nodes && ctx.handles.len() < ctx.max_handles_per_window {
            let id = ctx.next_id;
            ctx.next_id = ctx.next_id.saturating_add(1);
            let h = format!("e{}:n{id}", ctx.epoch);
            ctx.handles.insert(
                h.clone(),
                (
                    ctx.epoch,
                    id,
                    MockHandle {
                        window: ctx.window,
                        node: node.clone(),
                        expected_role: node.role.clone(),
                        expected_raw_title: node.title.clone(),
                        expected_identifier: raw_id.clone(),
                        live_role: node.role.clone(),
                        live_title: node.title.clone(),
                        live_identifier: raw_id.clone(),
                    },
                ),
            );
            h
        } else {
            ctx.truncated = true;
            String::new()
        }
    } else {
        String::new()
    };

    let mut children = Vec::new();
    if depth < ctx.bounds.max_depth {
        for ch in &node.children {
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
    } else if !node.children.is_empty() {
        ctx.truncated = true;
    }

    if depth > 1 && !is_match && children.is_empty() {
        return None;
    }

    let canonical_role = AxRole::from_platform_role(&node.role);
    if !is_match && depth > 1 {
        return Some(AxNode {
            handle: ElementHandle::default(),
            role: node.role.clone(),
            canonical_role,
            subrole: node.subrole.clone(),
            actions: node.actions.clone(),
            children,
            ..AxNode::default()
        });
    }

    let san = |s: &str| sanitize_text(&node.role, s, ctx.bounds.max_text_bytes);
    let typed_value = node.typed_value.as_ref().map(|tv| match tv {
        AxValue::Text(s) => AxValue::Text(san(s)),
        other => other.clone(),
    });

    Some(AxNode {
        handle: ElementHandle::new(handle),
        role: node.role.clone(),
        canonical_role,
        title: node.title.as_deref().map(san),
        value: node.value.as_deref().map(san),
        typed_value,
        bounds: node.bounds,
        subrole: node.subrole.clone(),
        identifier: raw_id.as_deref().map(san),
        enabled: node.enabled,
        selected: node.selected,
        placeholder: node.placeholder.as_deref().map(san),
        help: node.help.as_deref().map(san),
        url: node.url.as_deref().map(san),
        focused: node.focused,
        actions: node.actions.clone(),
        children,
    })
}
