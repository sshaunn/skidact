use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use cidre::{arc, ax, cf};

use crate::ax::macos_win::{read_bounds, read_label, read_role, read_str_attr, resolve_ax_window};
use crate::ax::sanitize::sanitize_text;
use crate::ax::{
    AxBounds, AxFilter, AxNode, AxSnapshot, AxValue, WindowId, MAX_HANDLES, MAX_HANDLES_PER_WINDOW,
};
use crate::error::OsError;

const WALK_DEADLINE: Duration = Duration::from_secs(2);

pub(crate) struct HandleEntry {
    pub(crate) window: WindowId,
    pub(crate) elem: arc::R<ax::UiElement>,
    pub(crate) expected_role: String,
    pub(crate) expected_raw_title: Option<String>,
}

pub(crate) struct WindowHandles {
    pub(crate) window: WindowId,
    pub(crate) handles: HashMap<String, HandleEntry>,
}

pub(crate) struct WorkerState {
    pub(crate) epoch: u64,
    pub(crate) windows: VecDeque<WindowHandles>,
}

impl WorkerState {
    pub(crate) fn total_handles(&self) -> usize {
        self.windows.iter().map(|w| w.handles.len()).sum()
    }

    pub(crate) fn insert_window(
        &mut self,
        window: WindowId,
        handles: HashMap<String, HandleEntry>,
    ) {
        self.windows.retain(|w| w.window != window);
        while !self.windows.is_empty() && self.total_handles() + handles.len() > MAX_HANDLES {
            self.windows.pop_front();
        }
        self.windows.push_back(WindowHandles { window, handles });
    }

    pub(crate) fn get_handle(&self, handle: &str) -> Option<&HandleEntry> {
        self.windows
            .iter()
            .rev()
            .find_map(|w| w.handles.get(handle))
    }
}

struct WalkCtx {
    window: WindowId,
    bounds: AxBounds,
    epoch: u64,
    deadline: Instant,
    next_id: usize,
    table: HashMap<String, HandleEntry>,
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
        if let Some(f) = n.to_f64() {
            if f.is_finite() {
                return (Some(f.to_string()), Some(AxValue::Float(f)));
            }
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
    if !ax::is_process_trusted() {
        return Err(OsError::NotTrusted);
    }
    let win_elem = resolve_ax_window(window)?;
    snapshot_from_elem(state, window, &win_elem, bounds, filter)
}

pub(crate) fn handle_snapshot_subtree(
    state: &mut WorkerState,
    handle: &str,
    bounds: AxBounds,
) -> Result<AxSnapshot, OsError> {
    if !ax::is_process_trusted() {
        return Err(OsError::NotTrusted);
    }
    let (window, elem) = {
        let ent = state.get_handle(handle).ok_or(OsError::StaleHandle)?;
        let el = ent.elem.retained();
        let _ = el.set_messaging_timeout_secs(0.5);
        if read_role(&el) != ent.expected_role {
            return Err(OsError::StaleHandle);
        }
        (ent.window, el)
    };
    snapshot_from_elem(state, window, &elem, bounds, None)
}

fn snapshot_from_elem(
    state: &mut WorkerState,
    window: WindowId,
    root_elem: &ax::UiElement,
    bounds: AxBounds,
    filter: Option<&AxFilter>,
) -> Result<AxSnapshot, OsError> {
    let bounds = bounds.clamp();
    state.epoch = state.epoch.saturating_add(1);
    let epoch = state.epoch;
    let mut ctx = WalkCtx {
        window,
        bounds,
        epoch,
        deadline: Instant::now() + WALK_DEADLINE,
        next_id: 0,
        table: HashMap::new(),
        truncated: false,
    };
    let mut root = walk_ax(root_elem, 1, &mut ctx);
    if let Some(f) = filter {
        if !f.roles.is_empty() || f.interactive_only {
            filter_children(&mut root, f);
        }
    }
    state.insert_window(window, ctx.table);
    Ok(AxSnapshot {
        window,
        epoch,
        truncated: ctx.truncated,
        root,
    })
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

fn walk_ax(elem: &ax::UiElement, depth: usize, ctx: &mut WalkCtx) -> AxNode {
    let _ = elem.set_messaging_timeout_secs(0.5);
    let role = read_role(elem);
    let raw_title = read_label(elem);
    let title = raw_title
        .as_deref()
        .map(|s| sanitize_text(&role, s, ctx.bounds.max_text_bytes));
    let (value, typed_value) = read_value_and_typed(elem, &role, ctx.bounds.max_text_bytes);
    let subrole = read_str_attr(elem, ax::attr::subrole());
    let id_attr = ax::Attr::with_string(cf::str!(c"AXIdentifier"));
    let identifier = read_str_attr(elem, id_attr);
    let enabled = read_bool_attr(elem, ax::attr::enabled());
    let selected = read_bool_attr(elem, ax::attr::selected());
    let bounds = read_bounds(elem);
    let actions = elem
        .actions()
        .map(|arr| arr.iter().map(|a| a.to_string()).collect())
        .unwrap_or_default();

    let id = ctx.next_id;
    ctx.next_id = ctx.next_id.saturating_add(1);
    let handle = format!("e{}:n{id}", ctx.epoch);
    if ctx.table.len() < MAX_HANDLES_PER_WINDOW {
        ctx.table.insert(
            handle.clone(),
            HandleEntry {
                window: ctx.window,
                elem: elem.retained(),
                expected_role: role.clone(),
                expected_raw_title: raw_title,
            },
        );
    }

    let mut children = Vec::new();
    if depth < ctx.bounds.max_depth {
        if let Ok(arr) = elem.children() {
            for ch in arr.iter() {
                if ctx.next_id >= ctx.bounds.max_nodes
                    || ctx.table.len() >= MAX_HANDLES_PER_WINDOW
                    || Instant::now() >= ctx.deadline
                {
                    ctx.truncated = true;
                    break;
                }
                children.push(walk_ax(ch, depth + 1, ctx));
            }
        }
    } else if elem.children().is_ok_and(|a| !a.is_empty()) {
        ctx.truncated = true;
    }

    AxNode {
        handle,
        role,
        title,
        value,
        typed_value,
        bounds,
        subrole,
        identifier,
        enabled,
        selected,
        actions,
        children,
    }
}
