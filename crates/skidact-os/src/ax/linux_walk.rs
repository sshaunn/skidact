use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use zbus::blocking::{Connection, Proxy};
use zbus::zvariant::OwnedObjectPath;

use crate::ax::handle_store::HandleStore;
use crate::ax::linux_win::find_window_root;
use crate::ax::{
    AxBounds, AxConfig, AxFilter, AxNode, AxRole, AxSnapshot, AxValue, ElementHandle, WalkBudget,
    WindowBounds, WindowId, handle_identity_matches, sanitize_text,
};
use crate::error::OsError;

const WALK_DEADLINE: Duration = Duration::from_secs(2);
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
    pub(crate) max_text_bytes: usize,
}

pub(crate) struct WorkerState {
    atspi: Option<Connection>,
    pub(crate) handles: HandleStore<LinuxTarget>,
    pub(crate) epoch: u64,
    pub(crate) cfg: AxConfig,
    pub(crate) cancel: Arc<AtomicBool>,
}

impl WorkerState {
    pub(crate) fn new(cfg: AxConfig, cancel: Arc<AtomicBool>) -> Self {
        Self {
            atspi: None,
            handles: HandleStore::new(),
            epoch: 0,
            cfg,
            cancel,
        }
    }

    pub(crate) fn conn(&mut self) -> Result<Connection, OsError> {
        if self.atspi.as_ref().is_some_and(Connection::is_closed) {
            self.atspi = None;
        }
        if let Some(conn) = &self.atspi {
            return Ok(conn.clone());
        }
        let conn = crate::platform::connect_atspi()?;
        self.atspi = Some(conn.clone());
        Ok(conn)
    }

    pub(crate) fn reconnect_atspi(&mut self) -> Result<Connection, OsError> {
        self.atspi = None;
        self.conn()
    }
}

pub(crate) fn has_state(states: &[u32], state: u32) -> bool {
    states
        .get((state / 32) as usize)
        .is_some_and(|w| (w & (1u32 << (state % 32))) != 0)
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
    const DBUS: &str = "org.freedesktop.DBus";
    let p = proxy(conn, DBUS, "/org/freedesktop/DBus", DBUS)?;
    i32::try_from(
        p.call::<_, _, u32>("GetConnectionUnixProcessID", &(bus_name,))
            .ok()?,
    )
    .ok()
}

pub(crate) fn get_children(conn: &Connection, bus: &str, path: &str) -> Vec<(String, String)> {
    let Some(p) = proxy(conn, bus, path, IFACE_ACCESSIBLE) else {
        return Vec::new();
    };
    let mut raw: Vec<(String, OwnedObjectPath)> = p.call("GetChildren", &()).unwrap_or_default();
    if raw.is_empty()
        && let Ok(n) = p.get_property::<i32>("ChildCount")
    {
        raw = (0..n.clamp(0, 4096))
            .filter_map(|i| p.call("GetChildAtIndex", &(i,)).ok())
            .collect();
    }
    raw.into_iter()
        .filter(|(_, o)| o.as_str() != "/org/a11y/atspi/null")
        .map(|(b, o)| {
            (
                if b.is_empty() { bus.to_string() } else { b },
                o.to_string(),
            )
        })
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
    (0..count.clamp(0, 32))
        .filter_map(|i| {
            p.call::<_, _, String>("GetName", &(i,))
                .ok()
                .filter(|s| !s.is_empty())
        })
        .collect()
}

pub(crate) fn read_prop_str(
    conn: &Connection,
    bus: &str,
    path: &str,
    iface: &str,
    prop: &str,
) -> Option<String> {
    proxy(conn, bus, path, iface)?
        .get_property::<String>(prop)
        .ok()
        .filter(|s| !s.is_empty())
}

fn with_reconnect<T>(
    state: &mut WorkerState,
    mut f: impl FnMut(&Connection) -> Result<T, OsError>,
) -> Result<(Connection, T), OsError> {
    let mut conn = state.conn()?;
    match f(&conn) {
        Ok(val) => Ok((conn, val)),
        Err(_) if conn.is_closed() => {
            conn = state.reconnect_atspi()?;
            let val = f(&conn)?;
            Ok((conn, val))
        }
        Err(e) => Err(e),
    }
}

pub(crate) fn resolve_and_verify_handle(
    state: &mut WorkerState,
    handle: &str,
) -> Result<(Connection, String, String, WindowId), OsError> {
    let t = state
        .handles
        .get(handle)
        .ok_or_else(OsError::stale_handle)?;
    let (bus, path, window) = (t.bus_name.clone(), t.path.clone(), t.window);
    let (exp_title, exp_id, max_bytes) = (
        t.expected_title.clone(),
        t.expected_id.clone(),
        t.max_text_bytes,
    );
    let (conn, cur_role) = with_reconnect(state, |c| {
        proxy(c, &bus, &path, IFACE_ACCESSIBLE)
            .ok_or_else(OsError::stale_handle)?
            .call::<_, _, String>("GetRoleName", &())
            .map_err(|_| OsError::stale_handle())
    })?;
    let cur_title = read_prop_str(&conn, &bus, &path, IFACE_ACCESSIBLE, "Name")
        .map(|s| sanitize_text(&cur_role, &s, max_bytes));
    if !handle_identity_matches(&exp_title, &cur_title, &exp_id, &None) {
        return Err(OsError::stale_handle());
    }
    Ok((conn, bus, path, window))
}

fn walk_node(
    conn: &Connection,
    bus: &str,
    path: &str,
    depth: usize,
    budget: &mut WalkBudget<'_>,
    table: &mut HashMap<String, (u64, usize, LinuxTarget)>,
) -> Option<AxNode> {
    if budget.is_cancelled() {
        budget.truncated = true;
        return None;
    }
    budget.visited = budget.visited.saturating_add(1);

    let acc = proxy(conn, bus, path, IFACE_ACCESSIBLE)?;
    let role: String = acc
        .call("GetRoleName", &())
        .unwrap_or_else(|_| "unknown".to_string());
    let max_text_bytes = budget.bounds.max_text_bytes();
    let raw_title = read_prop_str(conn, bus, path, IFACE_ACCESSIBLE, "Name");
    let title = raw_title
        .as_deref()
        .map(|s| sanitize_text(&role, s, max_text_bytes));
    let actions = read_actions(conn, bus, path);
    let canonical = AxRole::from_platform_role(&role);
    let is_match = budget
        .filter
        .is_none_or(|f| f.matches(&canonical, &actions));

    let handle = if (depth == 0 || is_match)
        && let Some((id, h)) = budget.alloc_handle(table.len())
    {
        let target = LinuxTarget {
            bus_name: bus.to_string(),
            path: path.to_string(),
            window: budget.window,
            expected_title: title.clone(),
            expected_id: None,
            max_text_bytes,
        };
        table.insert(h.clone(), (budget.epoch, id, target));
        h
    } else {
        String::new()
    };

    let mut children = Vec::new();
    if depth < budget.bounds.max_depth() {
        for (c_bus, c_path) in get_children(conn, bus, path) {
            if budget.should_stop(table.len()) {
                budget.truncated = true;
                break;
            }
            if let Some(child_node) = walk_node(conn, &c_bus, &c_path, depth + 1, budget, table) {
                children.push(child_node);
            }
        }
    } else if !get_children(conn, bus, path).is_empty() {
        budget.truncated = true;
    }

    if depth > 0 && !is_match {
        return (!children.is_empty()).then(|| {
            AxNode::new(ElementHandle::default(), role)
                .with_actions(actions)
                .with_children(children)
        });
    }

    let help = read_prop_str(conn, bus, path, IFACE_ACCESSIBLE, "Description")
        .map(|s| sanitize_text(&role, &s, max_text_bytes));
    let states: Vec<u32> = acc.call("GetState", &()).unwrap_or_default();
    let enabled = Some(has_state(&states, STATE_ENABLED) && has_state(&states, STATE_SENSITIVE));
    let focused = Some(has_state(&states, STATE_FOCUSED));
    let selected = Some(has_state(&states, STATE_SELECTED) || has_state(&states, STATE_CHECKED));
    let value = proxy(conn, bus, path, IFACE_TEXT)
        .and_then(|p| {
            let n: i32 = p.get_property("CharacterCount").ok()?;
            (n > 0).then(|| p.call::<_, _, String>("GetText", &(0i32, n.min(4096))).ok())?
        })
        .map(|s| sanitize_text(&role, &s, max_text_bytes));
    let typed_value = proxy(conn, bus, path, IFACE_VALUE)
        .and_then(|p| p.get_property::<f64>("CurrentValue").ok())
        .map(AxValue::Float);

    Some(
        AxNode::new(ElementHandle::new(handle), role)
            .with_title(title)
            .with_value(value)
            .with_typed_value(typed_value)
            .with_bounds(read_extents(conn, bus, path))
            .with_enabled(enabled)
            .with_selected(selected)
            .with_help(help)
            .with_focused(focused)
            .with_actions(actions)
            .with_children(children),
    )
}

fn snap_root(
    state: &mut WorkerState,
    conn: &Connection,
    window: WindowId,
    (bus, path): (&str, &str),
    bounds: AxBounds,
    (filter, merge): (Option<&AxFilter>, bool),
    call_cancel: &AtomicBool,
) -> AxSnapshot {
    let cancel = Arc::clone(&state.cancel);
    let mut budget = WalkBudget::new(window, bounds, filter, &mut state.epoch, state.cfg)
        .with_abort(Instant::now() + WALK_DEADLINE, &cancel, call_cancel);
    let mut table: HashMap<String, (u64, usize, LinuxTarget)> = HashMap::new();
    let root = walk_node(conn, bus, path, 0, &mut budget, &mut table);
    budget.finish_snapshot(&mut state.handles, table, state.cfg, merge, root, "frame")
}

pub(crate) fn handle_snapshot(
    state: &mut WorkerState,
    window: WindowId,
    bounds: AxBounds,
    filter: Option<&AxFilter>,
    call_cancel: &AtomicBool,
) -> Result<AxSnapshot, OsError> {
    let (conn, (bus, path)) = with_reconnect(state, |c| find_window_root(c, window))?;
    Ok(snap_root(
        state,
        &conn,
        window,
        (&bus, &path),
        bounds,
        (filter, false),
        call_cancel,
    ))
}

pub(crate) fn handle_snapshot_subtree(
    state: &mut WorkerState,
    handle: &str,
    bounds: AxBounds,
    call_cancel: &AtomicBool,
) -> Result<AxSnapshot, OsError> {
    let (conn, bus, path, window) = resolve_and_verify_handle(state, handle)?;
    Ok(snap_root(
        state,
        &conn,
        window,
        (&bus, &path),
        bounds,
        (None, true),
        call_cancel,
    ))
}
