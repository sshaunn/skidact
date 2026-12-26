use std::collections::HashMap;

use crate::ax::{AxBounds, AxFilter, AxNode, AxValue, ElementHandle, WindowId, sanitize_text};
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
    let canonical_role = node.canonical_role();
    let is_match = ctx
        .filter
        .is_none_or(|f| f.matches(&canonical_role, node.actions()));

    let raw_id = node
        .identifier()
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let handle = if depth == 1 || is_match {
        if ctx.next_id < ctx.bounds.max_nodes() && ctx.handles.len() < ctx.max_handles_per_window {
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
                        expected_role: node.role().to_string(),
                        expected_raw_title: node.title().map(str::to_owned),
                        expected_identifier: raw_id.clone(),
                        live_role: node.role().to_string(),
                        live_title: node.title().map(str::to_owned),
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
    if depth < ctx.bounds.max_depth() {
        for ch in node.children() {
            if ctx.next_id >= ctx.bounds.max_nodes()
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
    } else if !node.children().is_empty() {
        ctx.truncated = true;
    }

    if depth > 1 && !is_match && children.is_empty() {
        return None;
    }

    if !is_match && depth > 1 {
        return Some(
            AxNode::new(ElementHandle::default(), node.role())
                .with_subrole(node.subrole().map(str::to_owned))
                .with_actions(node.actions().to_vec())
                .with_children(children),
        );
    }

    let san = |s: &str| sanitize_text(node.role(), s, ctx.bounds.max_text_bytes());
    let typed_value = node.typed_value().map(|tv| match tv {
        AxValue::Text(s) => AxValue::Text(san(s)),
        other => other.clone(),
    });

    Some(
        AxNode::new(ElementHandle::new(handle), node.role())
            .with_title(node.title().map(san))
            .with_value(node.value().map(san))
            .with_typed_value(typed_value)
            .with_bounds(node.bounds())
            .with_subrole(node.subrole().map(str::to_owned))
            .with_identifier(raw_id.as_deref().map(san))
            .with_enabled(node.enabled())
            .with_selected(node.selected())
            .with_placeholder(node.placeholder().map(san))
            .with_help(node.help().map(san))
            .with_url(node.url().map(san))
            .with_focused(node.focused())
            .with_actions(node.actions().to_vec())
            .with_children(children),
    )
}
