use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use cidre::{arc, ax, cf};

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
    pub(crate) window: WindowId,
    pub(crate) epoch: u64,
    pub(crate) seq: usize,
    pub(crate) elem: arc::R<ax::UiElement>,
    pub(crate) expected_role: String,
    pub(crate) expected_raw_title: Option<String>,
    pub(crate) expected_identifier: Option<String>,
}

pub(crate) struct WindowHandles {
    pub(crate) window: WindowId,
    pub(crate) handles: HashMap<String, HandleEntry>,
}

pub(crate) struct WorkerState {
    pub(crate) epoch: u64,
    pub(crate) config: AxConfig,
    pub(crate) cancel: Arc<AtomicBool>,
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
        while !self.windows.is_empty()
            && self.total_handles() + handles.len() > self.config.max_handles
        {
            self.windows.pop_front();
        }
        self.windows.push_back(WindowHandles { window, handles });
    }

    pub(crate) fn merge_window(
        &mut self,
        window: WindowId,
        new_handles: HashMap<String, HandleEntry>,
    ) {
        let mut merged = if let Some(pos) = self.windows.iter().position(|w| w.window == window) {
            self.windows
                .remove(pos)
                .map_or_else(HashMap::new, |w| w.handles)
        } else {
            HashMap::new()
        };
        merged.extend(new_handles);
        while merged.len() > self.config.max_handles_per_window {
            let Some(oldest_key) = merged
                .iter()
                .min_by_key(|(_, e)| (e.epoch, e.seq))
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            merged.remove(&oldest_key);
        }
        while !self.windows.is_empty()
            && self.total_handles() + merged.len() > self.config.max_handles
        {
            self.windows.pop_front();
        }
        self.windows.push_back(WindowHandles {
            window,
            handles: merged,
        });
    }

    pub(crate) fn get_handle(&self, handle: &str) -> Option<&HandleEntry> {
        self.windows
            .iter()
            .rev()
            .find_map(|w| w.handles.get(handle))
    }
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

fn read_url_attr(elem: &ax::UiElement) -> Option<String> {
    let val = elem.attr_value(ax::attr::url()).ok()?;
    if let Some(s) = val.try_as_string() {
        return Some(s.to_string());
    }
    if val.get_type_id() == cf::Url::type_id() {
        let desc = val.desc().to_string();
        if let Some((_, rest)) = desc.split_once("string = ") {
            if let Some((raw, _)) = rest.split_once(", encoding =") {
                return Some(raw.to_string());
            }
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
    snapshot_from_elem(state, window, &win_elem, bounds, filter, false)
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
    let active_filter = filter.filter(|f| !f.roles.is_empty() || f.interactive_only);
    state.epoch = state.epoch.saturating_add(1);
    let epoch = state.epoch;
    let max_visited = if active_filter.is_some() {
        bounds.max_nodes.saturating_mul(8).min(4096)
    } else {
        bounds.max_nodes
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
        max_handles_per_window: state.config.max_handles_per_window,
        table: HashMap::new(),
        truncated: false,
    };
    let root = walk_ax(root_elem, 1, &mut ctx).unwrap_or_else(|| AxNode {
        handle: ElementHandle::new(format!("e{epoch}:n0")),
        role: "AXWindow".to_string(),
        canonical_role: AxRole::Window,
        ..AxNode::default()
    });
    if merge_handles {
        state.merge_window(window, ctx.table);
    } else {
        state.insert_window(window, ctx.table);
    }
    Ok(AxSnapshot {
        window,
        epoch,
        truncated: ctx.truncated,
        root,
    })
}

fn matches_filter(role: &str, actions: &[String], filter: &AxFilter) -> bool {
    let role_ok = filter.roles.is_empty() || filter.roles.iter().any(|r| r == role);
    let interactive_ok = !filter.interactive_only || !actions.is_empty();
    role_ok && interactive_ok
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
    let is_match = ctx
        .filter
        .is_none_or(|f| matches_filter(&role, &actions, f));

    let raw_title = read_label(elem);
    let id_attr = ax::Attr::with_string(cf::str!(c"AXIdentifier"));
    let raw_identifier = read_str_attr(elem, id_attr).filter(|s| !s.is_empty());

    // Pre-order handle allocation ensures root & ancestors never become phantom handles when children hit the cap.
    let handle = if depth == 1 || is_match {
        if ctx.next_id < ctx.bounds.max_nodes && ctx.table.len() < ctx.max_handles_per_window {
            let id = ctx.next_id;
            ctx.next_id = ctx.next_id.saturating_add(1);
            let h = format!("e{}:n{id}", ctx.epoch);
            ctx.table.insert(
                h.clone(),
                HandleEntry {
                    window: ctx.window,
                    epoch: ctx.epoch,
                    seq: id,
                    elem: elem.retained(),
                    expected_role: role.clone(),
                    expected_raw_title: raw_title.clone(),
                    expected_identifier: raw_identifier.clone(),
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
        if let Ok(arr) = elem.children() {
            for ch in arr.iter() {
                if ctx.next_id >= ctx.bounds.max_nodes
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

    let canonical_role = AxRole::from_platform_role(&role);
    if !is_match && depth > 1 {
        return Some(AxNode {
            handle: ElementHandle::default(),
            role,
            canonical_role,
            subrole,
            actions,
            children,
            ..AxNode::default()
        });
    }

    let title = raw_title
        .as_deref()
        .map(|s| sanitize_text(&role, s, ctx.bounds.max_text_bytes));
    let (value, typed_value) = read_value_and_typed(elem, &role, ctx.bounds.max_text_bytes);
    let identifier = raw_identifier
        .as_deref()
        .map(|s| sanitize_text(&role, s, ctx.bounds.max_text_bytes));
    let enabled = read_bool_attr(elem, ax::attr::enabled());
    let selected = read_bool_attr(elem, ax::attr::selected());
    let placeholder = read_str_attr(elem, ax::attr::placeholder_value())
        .map(|s| sanitize_text(&role, &s, ctx.bounds.max_text_bytes));
    let help = read_str_attr(elem, ax::attr::help())
        .map(|s| sanitize_text(&role, &s, ctx.bounds.max_text_bytes));
    let url = read_url_attr(elem).map(|s| sanitize_text(&role, &s, ctx.bounds.max_text_bytes));
    let focused = read_bool_attr(elem, ax::attr::focused());
    let bounds = read_bounds(elem);

    Some(AxNode {
        handle: ElementHandle::new(handle),
        role,
        canonical_role,
        title,
        value,
        typed_value,
        bounds,
        subrole,
        identifier,
        enabled,
        selected,
        placeholder,
        help,
        url,
        focused,
        actions,
        children,
    })
}
