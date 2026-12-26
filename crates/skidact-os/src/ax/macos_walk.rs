use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use cidre::{arc, ax, cf};

use crate::ax::handle_store::HandleStore;
use crate::ax::macos_win::{
    read_bounds, read_label, read_role, read_role_and_subrole, read_str_attr, resolve_ax_window,
};
use crate::ax::sanitize::sanitize_text;
use crate::ax::{
    AxBounds, AxConfig, AxFilter, AxNode, AxRole, AxSnapshot, AxValue, ElementHandle, WindowId,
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

struct WalkCtx<'a> {
    window: WindowId,
    bounds: AxBounds,
    filter: Option<&'a AxFilter>,
    epoch: u64,
    deadline: Instant,
    cancel: &'a AtomicBool,
    next_id: usize,
    visited: usize,
    max_visited: usize,
    max_handles_per_window: usize,
    table: HashMap<String, (u64, usize, HandleEntry)>,
    truncated: bool,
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
) -> Result<AxSnapshot, OsError> {
    let win_elem = resolve_ax_window(window)?;
    snapshot_from_elem(state, window, &win_elem, bounds, filter, false)
}

pub(crate) fn handle_snapshot_subtree(
    state: &mut WorkerState,
    handle: &str,
    bounds: AxBounds,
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
    snapshot_from_elem(state, window, &elem, bounds, None, true)
}

fn snapshot_from_elem(
    state: &mut WorkerState,
    window: WindowId,
    root_elem: &ax::UiElement,
    bounds: AxBounds,
    filter: Option<&AxFilter>,
    merge_handles: bool,
) -> Result<AxSnapshot, OsError> {
    let bounds = bounds.clamp_with_config(state.config);
    let active_filter = filter.filter(|f| f.is_active());
    state.epoch = state.epoch.saturating_add(1);
    let epoch = state.epoch;
    let max_visited = if active_filter.is_some() {
        bounds.max_nodes().saturating_mul(8).min(4096)
    } else {
        bounds.max_nodes()
    };
    let cancel = Arc::clone(&state.cancel);
    let mut ctx = WalkCtx {
        window,
        bounds,
        filter: active_filter,
        epoch,
        deadline: Instant::now() + WALK_DEADLINE,
        cancel: &cancel,
        next_id: 0,
        visited: 0,
        max_visited,
        max_handles_per_window: state.config.max_handles_per_window(),
        table: HashMap::new(),
        truncated: false,
    };
    let root = walk_ax(root_elem, 1, &mut ctx)
        .unwrap_or_else(|| AxNode::new(ElementHandle::new(format!("e{epoch}:n0")), "AXWindow"));
    if merge_handles {
        state.handles.merge_window(
            window,
            ctx.table,
            state.config.max_handles(),
            state.config.max_handles_per_window(),
        );
    } else {
        state
            .handles
            .insert_window(window, ctx.table, state.config.max_handles());
    }
    Ok(AxSnapshot::new(window, epoch, ctx.truncated, root))
}

fn walk_ax(elem: &ax::UiElement, depth: usize, ctx: &mut WalkCtx<'_>) -> Option<AxNode> {
    if ctx.cancel.load(Ordering::Relaxed) {
        ctx.truncated = true;
        return None;
    }
    ctx.visited = ctx.visited.saturating_add(1);
    let _ = elem.set_messaging_timeout_secs(0.5);
    let (role, subrole) = read_role_and_subrole(elem);
    let actions: Vec<String> = elem
        .actions()
        .map(|arr| arr.iter().map(|a| a.to_string()).collect())
        .unwrap_or_default();
    let canonical_role = AxRole::from_platform_role(&role);
    let is_match = ctx
        .filter
        .is_none_or(|f| f.matches(&canonical_role, &actions));

    let raw_title = read_label(elem);
    let id_attr = ax::Attr::with_string(cf::str!(c"AXIdentifier"));
    let raw_identifier = read_str_attr(elem, id_attr).filter(|s| !s.is_empty());

    // Pre-order handle allocation ensures root & ancestors never become phantom handles when children hit the cap.
    let handle = if depth == 1 || is_match {
        if ctx.next_id < ctx.bounds.max_nodes() && ctx.table.len() < ctx.max_handles_per_window {
            let id = ctx.next_id;
            ctx.next_id = ctx.next_id.saturating_add(1);
            let h = format!("e{}:n{id}", ctx.epoch);
            ctx.table.insert(
                h.clone(),
                (
                    ctx.epoch,
                    id,
                    HandleEntry {
                        elem: elem.retained(),
                        window: ctx.window,
                        expected_role: role.clone(),
                        expected_raw_title: raw_title.clone(),
                        expected_identifier: raw_identifier.clone(),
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
        if let Ok(arr) = elem.children() {
            for ch in arr.iter() {
                if ctx.next_id >= ctx.bounds.max_nodes()
                    || ctx.visited >= ctx.max_visited
                    || ctx.table.len() >= ctx.max_handles_per_window
                    || ctx.cancel.load(Ordering::Relaxed)
                    || Instant::now() >= ctx.deadline
                {
                    ctx.truncated = true;
                    break;
                }
                if let Some(child_node) = walk_ax(ch, depth + 1, ctx) {
                    children.push(child_node);
                }
            }
        }
    } else if elem.children().is_ok_and(|a| !a.is_empty()) {
        ctx.truncated = true;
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

    let max_text_bytes = ctx.bounds.max_text_bytes();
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
