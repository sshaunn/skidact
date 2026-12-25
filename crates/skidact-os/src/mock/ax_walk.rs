use std::collections::HashMap;

use crate::ax::{sanitize_text, AxBounds, AxFilter, AxNode, AxRole, ElementHandle, WindowId};
use crate::mock::{MockHandle, MockNodeTemplate};

pub(crate) struct WalkCtx<'a> {
    pub(crate) window: WindowId,
    pub(crate) bounds: AxBounds,
    pub(crate) filter: Option<&'a AxFilter>,
    pub(crate) epoch: u64,
    pub(crate) next_id: usize,
    pub(crate) visited: usize,
    pub(crate) max_visited: usize,
    pub(crate) max_handles_per_window: usize,
    pub(crate) handles: HashMap<String, MockHandle>,
    pub(crate) truncated: bool,
}

pub(crate) fn walk_mock(
    tpl: &MockNodeTemplate,
    depth: usize,
    ctx: &mut WalkCtx<'_>,
) -> Option<AxNode> {
    ctx.visited = ctx.visited.saturating_add(1);
    let is_match = ctx
        .filter
        .is_none_or(|f| matches_tpl(&tpl.role, &tpl.actions, f));

    let raw_id = tpl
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
                MockHandle {
                    window: ctx.window,
                    epoch: ctx.epoch,
                    seq: id,
                    tpl: tpl.clone(),
                    expected_role: tpl.role.clone(),
                    expected_raw_title: tpl.title.clone(),
                    expected_identifier: raw_id.clone(),
                    live_role: tpl.role.clone(),
                    live_title: tpl.title.clone(),
                    live_identifier: raw_id.clone(),
                },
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

    let canonical_role = AxRole::from_platform_role(&tpl.role);
    if !is_match && depth > 1 {
        return Some(AxNode {
            handle: ElementHandle::default(),
            role: tpl.role.clone(),
            canonical_role,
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
    let typed_value = tpl.typed_value.as_ref().map(|tv| match tv {
        crate::ax::AxValue::Text(s) => {
            crate::ax::AxValue::Text(sanitize_text(&tpl.role, s, ctx.bounds.max_text_bytes))
        }
        other => other.clone(),
    });
    let identifier = raw_id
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

    Some(AxNode {
        handle: ElementHandle::new(handle),
        role: tpl.role.clone(),
        canonical_role,
        title,
        value,
        typed_value,
        bounds: tpl.bounds,
        subrole: tpl.subrole.clone(),
        identifier,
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
