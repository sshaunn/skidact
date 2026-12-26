use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use cidre::{arc, ax, cf};

use crate::ax::handle_store::HandleStore;
use crate::ax::macos_win::{
    read_bounds, read_label, read_role, read_role_and_subrole, read_str_attr, resolve_ax_window,
};
use crate::ax::sanitize::sanitize_text;
use crate::ax::{
    AxBounds, AxConfig, AxFilter, AxNode, AxRole, AxSnapshot, AxValue, ElementHandle, WalkBudget,
    WindowId,
};
use crate::error::OsError;

const WALK_DEADLINE: Duration = Duration::from_secs(2);

pub(crate) struct HandleEntry {
    pub(crate) elem: arc::R<ax::UiElement>,
    pub(crate) window: WindowId,
    pub(crate) expected_role: String,
    pub(crate) expected_raw_title: Option<String>,
    pub(crate) expected_identifier: Option<String>,
}

pub(crate) struct WorkerState {
    pub(crate) epoch: u64,
    pub(crate) config: AxConfig,
    pub(crate) cancel: Arc<AtomicBool>,
    pub(crate) handles: HandleStore<HandleEntry>,
}

fn cf_as_bool(v: &cf::Type) -> Option<bool> {
    if v.get_type_id() == cf::Boolean::type_id() {
        Some(v.equal(cf::Boolean::value_true()))
    } else {
        None
    }
}

fn read_bool_attr(elem: &ax::UiElement, attr: &ax::Attr) -> Option<bool> {
    elem.attr_value(attr).ok().and_then(|v| cf_as_bool(&v))
}

fn read_url_attr(elem: &ax::UiElement) -> Option<String> {
    let val = elem.attr_value(ax::attr::url()).ok()?;
    if let Some(s) = val.try_as_string() {
        return Some(s.to_string());
    }
    if val.get_type_id() == cf::Url::type_id() {
        let desc = val.desc().to_string();
        if let Some((_, rest)) = desc.split_once("string = ")
            && let Some((raw, _)) = rest.split_once(", encoding =")
        {
            return Some(raw.to_string());
        }
    }
    None
}

fn read_value_and_typed(
    elem: &ax::UiElement,
    role: &str,
    max_text_bytes: usize,
) -> (Option<String>, Option<AxValue>) {
    let Ok(val) = elem.attr_value(ax::attr::value()) else {
        return (None, None);
    };
    if let Some(s) = val.try_as_string() {
        let san = sanitize_text(role, &s.to_string(), max_text_bytes);
        return (Some(san.clone()), Some(AxValue::Text(san)));
    }
    if let Some(flag) = cf_as_bool(&val) {
        return (Some(flag.to_string()), Some(AxValue::Bool(flag)));
    }
    if let Some(n) = val.try_as_number() {
        if let Some(i) = n.to_i64() {
            return (Some(i.to_string()), Some(AxValue::Int(i)));
        }
        if let Some(f) = n.to_f64()
            && f.is_finite()
        {
            return (Some(f.to_string()), Some(AxValue::Float(f)));
        }
    }
    (None, None)
}

pub(crate) fn handle_snapshot(
    state: &mut WorkerState,
    window: WindowId,
    bounds: AxBounds,
    filter: Option<&AxFilter>,
    call_cancel: &AtomicBool,
) -> Result<AxSnapshot, OsError> {
    let win_elem = resolve_ax_window(window)?;
    snapshot_from_elem(state, window, &win_elem, bounds, filter, false, call_cancel)
}

pub(crate) fn handle_snapshot_subtree(
    state: &mut WorkerState,
    handle: &str,
    bounds: AxBounds,
    call_cancel: &AtomicBool,
) -> Result<AxSnapshot, OsError> {
    let (window, elem) = {
        let ent = state
            .handles
            .get(handle)
            .ok_or_else(OsError::stale_handle)?;
        let el = ent.elem.retained();
        let _ = el.set_messaging_timeout_secs(0.5);
        if read_role(&el) != ent.expected_role {
            return Err(OsError::stale_handle());
        }
        (ent.window, el)
    };
    snapshot_from_elem(state, window, &elem, bounds, None, true, call_cancel)
}

fn snapshot_from_elem(
    state: &mut WorkerState,
    window: WindowId,
    root_elem: &ax::UiElement,
    bounds: AxBounds,
    filter: Option<&AxFilter>,
    merge_handles: bool,
    call_cancel: &AtomicBool,
) -> Result<AxSnapshot, OsError> {
    let cancel = Arc::clone(&state.cancel);
    let mut budget = WalkBudget::new(window, bounds, filter, &mut state.epoch, state.config)
        .with_abort(Instant::now() + WALK_DEADLINE, &cancel, call_cancel);
    let mut table: HashMap<String, (u64, usize, HandleEntry)> = HashMap::new();
    let root = walk_ax(root_elem, 1, &mut budget, &mut table);
    Ok(budget.finish_snapshot(
        &mut state.handles,
        table,
        state.config,
        merge_handles,
        root,
        "AXWindow",
    ))
}

fn walk_ax(
    elem: &ax::UiElement,
    depth: usize,
    budget: &mut WalkBudget<'_>,
    table: &mut HashMap<String, (u64, usize, HandleEntry)>,
) -> Option<AxNode> {
    if budget.is_cancelled() {
        budget.truncated = true;
        return None;
    }
    budget.visited = budget.visited.saturating_add(1);
    let _ = elem.set_messaging_timeout_secs(0.5);
    let (role, subrole) = read_role_and_subrole(elem);
    let actions: Vec<String> = elem
        .actions()
        .map(|arr| arr.iter().map(|a| a.to_string()).collect())
        .unwrap_or_default();
    let canonical_role = AxRole::from_platform_role(&role);
    let is_match = budget
        .filter
        .is_none_or(|f| f.matches(&canonical_role, &actions));

    let raw_title = read_label(elem);
    let id_attr = ax::Attr::with_string(cf::str!(c"AXIdentifier"));
    let raw_identifier = read_str_attr(elem, id_attr).filter(|s| !s.is_empty());

    // Pre-order handle allocation ensures root & ancestors never become phantom handles when children hit the cap.
    let handle = if depth == 1 || is_match {
        if let Some((id, h)) = budget.alloc_handle(table.len()) {
            table.insert(
                h.clone(),
                (
                    budget.epoch,
                    id,
                    HandleEntry {
                        elem: elem.retained(),
                        window: budget.window,
                        expected_role: role.clone(),
                        expected_raw_title: raw_title.clone(),
                        expected_identifier: raw_identifier.clone(),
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
        if let Ok(arr) = elem.children() {
            for ch in arr.iter() {
                if budget.should_stop(table.len()) {
                    budget.truncated = true;
                    break;
                }
                if let Some(child_node) = walk_ax(ch, depth + 1, budget, table) {
                    children.push(child_node);
                }
            }
        }
    } else if elem.children().is_ok_and(|a| !a.is_empty()) {
        budget.truncated = true;
    }

    if depth > 1 && !is_match && children.is_empty() {
        return None;
    }

    if !is_match && depth > 1 {
        return Some(
            AxNode::new(ElementHandle::default(), role)
                .with_subrole(subrole)
                .with_actions(actions)
                .with_children(children),
        );
    }

    let max_text_bytes = budget.bounds.max_text_bytes();
    let san = |s: &str| sanitize_text(&role, s, max_text_bytes);
    let title = raw_title.as_deref().map(san);
    let (value, typed_value) = read_value_and_typed(elem, &role, max_text_bytes);
    let identifier = raw_identifier.as_deref().map(san);
    let enabled = read_bool_attr(elem, ax::attr::enabled());
    let selected = read_bool_attr(elem, ax::attr::selected());
    let placeholder = read_str_attr(elem, ax::attr::placeholder_value())
        .as_deref()
        .map(san);
    let help = read_str_attr(elem, ax::attr::help()).as_deref().map(san);
    let url = read_url_attr(elem).as_deref().map(san);
    let focused = read_bool_attr(elem, ax::attr::focused());
    let bounds = read_bounds(elem);

    Some(
        AxNode::new(ElementHandle::new(handle), role)
            .with_title(title)
            .with_value(value)
            .with_typed_value(typed_value)
            .with_bounds(bounds)
            .with_subrole(subrole)
            .with_identifier(identifier)
            .with_enabled(enabled)
            .with_selected(selected)
            .with_placeholder(placeholder)
            .with_help(help)
            .with_url(url)
            .with_focused(focused)
            .with_actions(actions)
            .with_children(children),
    )
}
