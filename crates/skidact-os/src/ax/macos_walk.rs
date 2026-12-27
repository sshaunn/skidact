use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use cidre::{arc, ax, cf};

use crate::ax::macos_win::{
    read_bounds, read_label, read_role, read_role_and_subrole, read_str_attr, resolve_ax_window,
};
use crate::ax::sanitize::sanitize_text;
use crate::ax::{
    AxBounds, AxFilter, AxNode, AxSnapshot, AxValue, AxWalkBackend, AxWorkerState, WalkBudget,
    WindowId, walk_and_snapshot,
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
    state: &mut AxWorkerState<HandleEntry>,
    window: WindowId,
    bounds: AxBounds,
    filter: Option<&AxFilter>,
    call_cancel: &AtomicBool,
) -> Result<AxSnapshot, OsError> {
    let win_elem = resolve_ax_window(window)?;
    snapshot_from_elem(state, window, &win_elem, bounds, filter, false, call_cancel)
}

pub(crate) fn handle_snapshot_subtree(
    state: &mut AxWorkerState<HandleEntry>,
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
    state: &mut AxWorkerState<HandleEntry>,
    window: WindowId,
    root_elem: &ax::UiElement,
    bounds: AxBounds,
    filter: Option<&AxFilter>,
    merge_handles: bool,
    call_cancel: &AtomicBool,
) -> Result<AxSnapshot, OsError> {
    let cancel = Arc::clone(&state.cancel);
    let budget = WalkBudget::new(window, bounds, filter, &mut state.epoch, state.config)
        .with_abort(Instant::now() + WALK_DEADLINE, &cancel, call_cancel);
    Ok(walk_and_snapshot(
        &MacOsWalkBackend,
        &root_elem.retained(),
        budget,
        &mut state.handles,
        state.config,
        merge_handles,
    ))
}

struct MacOsWalkBackend;

impl AxWalkBackend for MacOsWalkBackend {
    type Node<'a> = arc::R<ax::UiElement>;
    type Handle = HandleEntry;

    fn default_role(&self) -> &'static str {
        "AXWindow"
    }

    fn role_and_subrole(&self, elem: &arc::R<ax::UiElement>) -> (String, Option<String>) {
        let _ = elem.set_messaging_timeout_secs(0.5);
        read_role_and_subrole(elem)
    }

    fn actions(&self, elem: &arc::R<ax::UiElement>) -> Vec<String> {
        elem.actions()
            .map(|arr| arr.iter().map(|a| a.to_string()).collect())
            .unwrap_or_default()
    }

    fn raw_title(&self, elem: &arc::R<ax::UiElement>) -> Option<String> {
        read_label(elem)
    }

    fn raw_identifier(&self, elem: &arc::R<ax::UiElement>) -> Option<String> {
        let id_attr = ax::Attr::with_string(cf::str!(c"AXIdentifier"));
        read_str_attr(elem, id_attr)
    }

    fn make_handle(
        &self,
        elem: &arc::R<ax::UiElement>,
        window: WindowId,
        role: &str,
        raw_title: &Option<String>,
        raw_id: &Option<String>,
        _max_text_bytes: usize,
    ) -> HandleEntry {
        HandleEntry {
            elem: elem.retained(),
            window,
            expected_role: role.to_string(),
            expected_raw_title: raw_title.clone(),
            expected_identifier: raw_id.clone(),
        }
    }

    fn children<'a>(&self, elem: &Self::Node<'a>) -> Vec<Self::Node<'a>> {
        elem.children()
            .map(|arr| arr.iter().map(|c| c.retained()).collect())
            .unwrap_or_default()
    }

    fn has_children(&self, elem: &arc::R<ax::UiElement>) -> bool {
        elem.children().is_ok_and(|a| !a.is_empty())
    }

    fn populate_node(
        &self,
        elem: &arc::R<ax::UiElement>,
        base: AxNode,
        role: &str,
        raw_title: Option<&str>,
        raw_id: Option<&str>,
        max_text_bytes: usize,
    ) -> AxNode {
        let san = |s: &str| sanitize_text(role, s, max_text_bytes);
        let title = raw_title.map(san);
        let (value, typed_value) = read_value_and_typed(elem, role, max_text_bytes);
        let identifier = raw_id.map(san);
        let enabled = read_bool_attr(elem, ax::attr::enabled());
        let selected = read_bool_attr(elem, ax::attr::selected());
        let placeholder = read_str_attr(elem, ax::attr::placeholder_value())
            .as_deref()
            .map(san);
        let help = read_str_attr(elem, ax::attr::help()).as_deref().map(san);
        let url = read_url_attr(elem).as_deref().map(san);
        let focused = read_bool_attr(elem, ax::attr::focused());
        let bounds = read_bounds(elem);

        base.with_title(title)
            .with_value(value)
            .with_typed_value(typed_value)
            .with_bounds(bounds)
            .with_identifier(identifier)
            .with_enabled(enabled)
            .with_selected(selected)
            .with_placeholder(placeholder)
            .with_help(help)
            .with_url(url)
            .with_focused(focused)
    }
}
