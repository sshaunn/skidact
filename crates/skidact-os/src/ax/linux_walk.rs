use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use zbus::blocking::{Connection, Proxy};
use zbus::zvariant::OwnedObjectPath;

use crate::ax::handle_store::HandleStore;
use crate::ax::{
    AxBounds, AxConfig, AxFilter, AxNode, AxRole, AxSnapshot, AxValue, WindowBounds, WindowId,
    handle_identity_matches, sanitize_text,
};
use crate::error::OsError;

pub(crate) const ATSPI_REGISTRY_BUS: &str = "org.a11y.atspi.Registry";
pub(crate) const ATSPI_ROOT_PATH: &str = "/org/a11y/atspi/accessible/root";
pub(crate) const IFACE_ACCESSIBLE: &str = "org.a11y.atspi.Accessible";
pub(crate) const IFACE_COMPONENT: &str = "org.a11y.atspi.Component";
const IFACE_TEXT: &str = "org.a11y.atspi.Text";
pub(crate) const IFACE_EDITABLE_TEXT: &str = "org.a11y.atspi.EditableText";
pub(crate) const IFACE_VALUE: &str = "org.a11y.atspi.Value";
pub(crate) const IFACE_ACTION: &str = "org.a11y.atspi.Action";

pub(crate) const STATE_CHECKED: u32 = 4;
const STATE_ENABLED: u32 = 8;
const STATE_FOCUSED: u32 = 12;
const STATE_SELECTED: u32 = 24;
const STATE_SENSITIVE: u32 = 25;

pub(crate) struct LinuxTarget {
    pub(crate) bus_name: String,
    pub(crate) path: String,
    pub(crate) window: WindowId,
    pub(crate) expected_title: Option<String>,
    pub(crate) expected_id: Option<String>,
}

pub(crate) struct WorkerState {
    atspi: Option<Connection>,
    pub(crate) handles: HandleStore<LinuxTarget>,
    epoch: u64,
    next_seq: usize,
    cfg: AxConfig,
}

impl WorkerState {
    pub(crate) fn new(cfg: AxConfig) -> Self {
        Self {
            atspi: None,
            handles: HandleStore::new(),
            epoch: 0,
            next_seq: 0,
            cfg,
        }
    }

    pub(crate) fn conn(&mut self) -> Result<&Connection, OsError> {
        if self.atspi.is_none() {
            self.atspi = Some(connect_atspi()?);
        }
        self.atspi.as_ref().ok_or_else(OsError::not_trusted)
    }
}

pub(crate) fn connect_atspi() -> Result<Connection, OsError> {
    if let Ok(addr) = std::env::var("AT_SPI_BUS_ADDRESS")
        && !addr.is_empty()
        && let Ok(conn) = zbus::blocking::connection::Builder::address(addr.as_str())
            .and_then(zbus::blocking::connection::Builder::build)
    {
        return Ok(conn);
    }
    let session = Connection::session().map_err(|_| OsError::not_trusted())?;
    let proxy = Proxy::new(&session, "org.a11y.Bus", "/org/a11y/bus", "org.a11y.Bus")
        .map_err(|_| OsError::not_trusted())?;
    let addr: String = proxy
        .call("GetAddress", &())
        .map_err(|_| OsError::not_trusted())?;
    if addr.is_empty() {
        return Err(OsError::not_trusted());
    }
    zbus::blocking::connection::Builder::address(addr.as_str())
        .and_then(zbus::blocking::connection::Builder::build)
        .map_err(|_| OsError::not_trusted())
}

pub(crate) fn has_state(states: &[u32], state: u32) -> bool {
    let word = (state / 32) as usize;
    let bit = state % 32;
    states.get(word).is_some_and(|w| (w & (1u32 << bit)) != 0)
}

pub(crate) fn proxy<'a>(
    conn: &'a Connection,
    bus: &'a str,
    path: &'a str,
    iface: &'a str,
) -> Option<Proxy<'a>> {
    Proxy::new(conn, bus, path, iface).ok()
}

pub(crate) fn bus_pid(conn: &Connection, bus_name: &str) -> Option<i32> {
    let p = proxy(
        conn,
        "org.freedesktop.DBus",
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
    )?;
    let pid: u32 = p.call("GetConnectionUnixProcessID", &(bus_name,)).ok()?;
    i32::try_from(pid).ok()
}

pub(crate) fn get_children(conn: &Connection, bus: &str, path: &str) -> Vec<(String, String)> {
    let Some(p) = proxy(conn, bus, path, IFACE_ACCESSIBLE) else {
        return Vec::new();
    };
    let Ok(children): Result<Vec<(String, OwnedObjectPath)>, _> = p.call("GetChildren", &()) else {
        return Vec::new();
    };
    children
        .into_iter()
        .map(|(b, o)| (b, o.to_string()))
        .collect()
}

pub(crate) fn read_extents(conn: &Connection, bus: &str, path: &str) -> Option<WindowBounds> {
    let p = proxy(conn, bus, path, IFACE_COMPONENT)?;
    let (x, y, w, h): (i32, i32, i32, i32) = p.call("GetExtents", &(0u32,)).ok()?;
    let width = u32::try_from(w.max(0)).ok()?;
    let height = u32::try_from(h.max(0)).ok()?;
    Some(WindowBounds::new(x, y, width, height))
}

fn read_actions(conn: &Connection, bus: &str, path: &str) -> Vec<String> {
    let Some(p) = proxy(conn, bus, path, IFACE_ACTION) else {
        return Vec::new();
    };
    let Ok(count): Result<i32, _> = p.get_property("NActions") else {
        return Vec::new();
    };
    let n = count.clamp(0, 32);
    let mut out = Vec::with_capacity(n as usize);
    for idx in 0..n {
        if let Ok(name) = p.call::<_, _, String>("GetName", &(idx,))
            && !name.is_empty()
        {
            out.push(name);
        }
    }
    out
}

fn read_text_value(conn: &Connection, bus: &str, path: &str) -> Option<String> {
    let p = proxy(conn, bus, path, IFACE_TEXT)?;
    let count: i32 = p.get_property("CharacterCount").ok()?;
    if count <= 0 {
        return None;
    }
    let end = count.min(4096);
    p.call::<_, _, String>("GetText", &(0i32, end)).ok()
}

fn read_numeric_value(conn: &Connection, bus: &str, path: &str) -> Option<AxValue> {
    let p = proxy(conn, bus, path, IFACE_VALUE)?;
    let val: f64 = p.get_property("CurrentValue").ok()?;
    Some(AxValue::Float(val))
}

fn find_window_root(conn: &Connection, window: WindowId) -> Result<(String, String), OsError> {
    if window.pid() <= 0 || window.os_window_id() == 0 {
        return Err(OsError::window_not_found());
    }
    for (app_bus, app_path) in get_children(conn, ATSPI_REGISTRY_BUS, ATSPI_ROOT_PATH) {
        if bus_pid(conn, &app_bus) != Some(window.pid()) {
            continue;
        }
        let wins = get_children(conn, &app_bus, &app_path);
        if let Some(first) = wins.into_iter().next() {
            return Ok(first);
        }
    }
    Err(OsError::window_not_found())
}

struct WalkCtx<'a> {
    conn: &'a Connection,
    window: WindowId,
    bounds: AxBounds,
    filter: Option<&'a AxFilter>,
    epoch: u64,
    next_seq: &'a mut usize,
    node_count: usize,
    truncated: bool,
    handles: HashMap<String, (u64, usize, LinuxTarget)>,
    cancel: &'a AtomicBool,
}

fn walk_node(
    ctx: &mut WalkCtx<'_>,
    bus: &str,
    path: &str,
    depth: usize,
) -> Result<AxNode, OsError> {
    if ctx.cancel.load(Ordering::Acquire) {
        return Err(OsError::timeout());
    }
    if ctx.node_count >= ctx.bounds.max_nodes() {
        ctx.truncated = true;
        return Err(OsError::action_failed("node limit reached"));
    }
    ctx.node_count = ctx.node_count.saturating_add(1);

    let acc = proxy(ctx.conn, bus, path, IFACE_ACCESSIBLE)
        .ok_or_else(|| OsError::action_failed("accessible proxy failed"))?;
    let role: String = acc
        .call("GetRoleName", &())
        .unwrap_or_else(|_| "unknown".to_string());
    let title = acc
        .get_property::<String>("Name")
        .ok()
        .filter(|s| !s.is_empty())
        .map(|s| sanitize_text(&role, &s, ctx.bounds.max_text_bytes()));
    let help = acc
        .get_property::<String>("Description")
        .ok()
        .filter(|s| !s.is_empty())
        .map(|s| sanitize_text(&role, &s, ctx.bounds.max_text_bytes()));
    let states: Vec<u32> = acc.call("GetState", &()).unwrap_or_default();
    let enabled = Some(has_state(&states, STATE_ENABLED) && has_state(&states, STATE_SENSITIVE));
    let focused = Some(has_state(&states, STATE_FOCUSED));
    let selected = Some(has_state(&states, STATE_SELECTED) || has_state(&states, STATE_CHECKED));

    let value = read_text_value(ctx.conn, bus, path)
        .as_deref()
        .map(|s| sanitize_text(&role, s, ctx.bounds.max_text_bytes()));
    let typed_value = read_numeric_value(ctx.conn, bus, path);
    let bounds = read_extents(ctx.conn, bus, path);
    let actions = read_actions(ctx.conn, bus, path);

    let canonical = AxRole::from_platform_role(&role);
    let keep = ctx
        .filter
        .is_none_or(|f| !f.is_active() || f.matches(&canonical, &actions));

    let seq = *ctx.next_seq;
    *ctx.next_seq = ctx.next_seq.saturating_add(1);
    let handle_str = format!("e{}:n{seq}", ctx.epoch);
    if keep {
        ctx.handles.insert(
            handle_str.clone(),
            (
                ctx.epoch,
                seq,
                LinuxTarget {
                    bus_name: bus.to_string(),
                    path: path.to_string(),
                    window: ctx.window,
                    expected_title: title.clone(),
                    expected_id: None,
                },
            ),
        );
    }

    let mut children_nodes = Vec::new();
    if depth < ctx.bounds.max_depth() {
        for (c_bus, c_path) in get_children(ctx.conn, bus, path) {
            if ctx.cancel.load(Ordering::Acquire) {
                return Err(OsError::timeout());
            }
            if ctx.node_count >= ctx.bounds.max_nodes() {
                ctx.truncated = true;
                break;
            }
            if let Ok(child_node) = walk_node(ctx, &c_bus, &c_path, depth.saturating_add(1)) {
                children_nodes.push(child_node);
            }
        }
    } else if !get_children(ctx.conn, bus, path).is_empty() {
        ctx.truncated = true;
    }

    Ok(AxNode::new(handle_str.into(), role)
        .with_title(title)
        .with_value(value)
        .with_typed_value(typed_value)
        .with_bounds(bounds)
        .with_enabled(enabled)
        .with_selected(selected)
        .with_help(help)
        .with_focused(focused)
        .with_actions(actions)
        .with_children(children_nodes))
}

pub(crate) fn handle_snapshot(
    state: &mut WorkerState,
    window: WindowId,
    bounds: AxBounds,
    filter: Option<AxFilter>,
    cancel: &Arc<AtomicBool>,
) -> Result<AxSnapshot, OsError> {
    let bounds = bounds.clamp_with_config(state.cfg);
    let conn = connect_atspi()?;
    let (root_bus, root_path) = find_window_root(&conn, window)?;
    state.epoch = state.epoch.saturating_add(1);
    let epoch = state.epoch;
    let mut ctx = WalkCtx {
        conn: &conn,
        window,
        bounds,
        filter: filter.as_ref(),
        epoch,
        next_seq: &mut state.next_seq,
        node_count: 0,
        truncated: false,
        handles: HashMap::new(),
        cancel,
    };
    let root = walk_node(&mut ctx, &root_bus, &root_path, 0)?;
    let truncated = ctx.truncated;
    let handles = ctx.handles;
    state
        .handles
        .insert_window(window, handles, state.cfg.max_handles());
    Ok(AxSnapshot::new(window, epoch, truncated, root))
}

pub(crate) fn handle_snapshot_subtree(
    state: &mut WorkerState,
    handle: &str,
    bounds: AxBounds,
    cancel: &Arc<AtomicBool>,
) -> Result<AxSnapshot, OsError> {
    let bounds = bounds.clamp_with_config(state.cfg);
    let target = state
        .handles
        .get(handle)
        .ok_or_else(OsError::stale_handle)?;
    let bus = target.bus_name.clone();
    let path = target.path.clone();
    let window = target.window;
    let exp_title = target.expected_title.clone();
    let exp_id = target.expected_id.clone();

    let conn = state.conn()?;
    let acc = proxy(conn, &bus, &path, IFACE_ACCESSIBLE).ok_or_else(OsError::stale_handle)?;
    let cur_role: String = acc
        .call("GetRoleName", &())
        .map_err(|_| OsError::stale_handle())?;
    let cur_title = acc
        .get_property::<String>("Name")
        .ok()
        .filter(|s| !s.is_empty())
        .map(|s| sanitize_text(&cur_role, &s, bounds.max_text_bytes()));
    if !handle_identity_matches(&exp_title, &cur_title, &exp_id, &None) {
        return Err(OsError::stale_handle());
    }

    let conn = connect_atspi()?;
    state.epoch = state.epoch.saturating_add(1);
    let epoch = state.epoch;
    let mut ctx = WalkCtx {
        conn: &conn,
        window,
        bounds,
        filter: None,
        epoch,
        next_seq: &mut state.next_seq,
        node_count: 0,
        truncated: false,
        handles: HashMap::new(),
        cancel,
    };
    let root = walk_node(&mut ctx, &bus, &path, 0)?;
    let truncated = ctx.truncated;
    let handles = ctx.handles;
    state.handles.merge_window(
        window,
        handles,
        state.cfg.max_handles(),
        state.cfg.max_handles_per_window(),
    );
    Ok(AxSnapshot::new(window, epoch, truncated, root))
}
