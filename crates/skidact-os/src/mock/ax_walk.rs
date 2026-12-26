use std::collections::HashMap;

use crate::ax::{AxNode, AxValue, ElementHandle, WalkBudget, sanitize_text};
use crate::mock::MockHandle;

pub(crate) fn walk_mock(
    node: &AxNode,
    depth: usize,
    budget: &mut WalkBudget<'_>,
    handles: &mut HashMap<String, (u64, usize, MockHandle)>,
) -> Option<AxNode> {
    budget.visited = budget.visited.saturating_add(1);
    let canonical_role = node.canonical_role();
    let is_match = budget
        .filter
        .is_none_or(|f| f.matches(&canonical_role, node.actions()));

    let raw_id = node
        .identifier()
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let handle = if depth == 1 || is_match {
        if let Some((id, h)) = budget.alloc_handle(handles.len()) {
            handles.insert(
                h.clone(),
                (
                    budget.epoch,
                    id,
                    MockHandle {
                        window: budget.window,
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
            String::new()
        }
    } else {
        String::new()
    };

    let mut children = Vec::new();
    if depth < budget.bounds.max_depth() {
        for ch in node.children() {
            if budget.should_stop(handles.len()) {
                budget.truncated = true;
                break;
            }
            if let Some(child_node) = walk_mock(ch, depth + 1, budget, handles) {
                children.push(child_node);
            }
        }
    } else if !node.children().is_empty() {
        budget.truncated = true;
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

    let san = |s: &str| sanitize_text(node.role(), s, budget.bounds.max_text_bytes());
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
