use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use zbus::{Connection, block_on};

use super::linux_atspi::{
    IFACE_ACCESSIBLE, IFACE_TEXT, IFACE_VALUE, STATE_CHECKED, STATE_ENABLED, STATE_FOCUSED,
    STATE_SELECTED, STATE_SENSITIVE, get_children, has_state, proxy, read_actions, read_extents,
    read_prop_str,
};
use super::linux_atspi_win::atspi_bounds_and_space;
use crate::ax::linux_actions::handle_perform;
use crate::ax::linux_win::{find_window_root, focused_app_pid_impl, list_windows_impl};
use crate::ax::worker::AxBackend;
use crate::ax::{
    AxAction, AxActionKind, AxBounds, AxConfig, AxFilter, AxNode, AxRole, AxSnapshot, AxValue,
    AxWalkBackend, AxWorkerState, WalkBudget, WindowId, WindowInfo, handle_identity_matches,
    sanitize_text, walk_and_snapshot,
};
use crate::error::OsError;
use crate::{CoordUnit, CoordinateSpace};

const WALK_DEADLINE: Duration = Duration::from_secs(2);

pub(crate) struct LinuxAxBackend {
    state: LinuxWorkerState,
}

impl AxBackend for LinuxAxBackend {
    const CHECK_TRUST_ON_CALL: bool = false;

    fn is_trusted() -> bool {
        crate::platform::connect_atspi().is_ok()
    }

    fn init(config: AxConfig, cancel: Arc<AtomicBool>) -> Self {
        Self {
            state: LinuxWorkerState::new(config, cancel),
        }
    }

    fn list_windows(&mut self, pid_filter: Option<u32>) -> Result<Vec<WindowInfo>, OsError> {
        list_windows_impl(pid_filter)
    }

    fn snapshot(
        &mut self,
        window: &WindowId,
        bounds: AxBounds,
        filter: Option<&AxFilter>,
        call_cancel: &AtomicBool,
    ) -> Result<AxSnapshot, OsError> {
        let (conn, (bus, path)) = with_reconnect(&mut self.state, |c| find_window_root(c, window))?;
        let coord_space = if window.parse_atspi().is_some() {
            atspi_bounds_and_space(&conn, &bus, &path, window).1
        } else {
            CoordinateSpace::virtual_physical()
        };
        Ok(snap_root(
            &mut self.state,
            &conn,
            (window.clone(), coord_space),
            (&bus, &path),
            bounds,
            (filter, false),
            call_cancel,
        ))
    }

    fn snapshot_subtree(
        &mut self,
        handle: &str,
        bounds: AxBounds,
        call_cancel: &AtomicBool,
    ) -> Result<AxSnapshot, OsError> {
        let (conn, bus, path, window) = resolve_and_verify_handle(&mut self.state, handle)?;
        let coord_space = if window.parse_atspi().is_some() {
            CoordinateSpace::window(window.clone(), CoordUnit::LogicalPoints)
        } else {
            CoordinateSpace::virtual_physical()
        };
        Ok(snap_root(
            &mut self.state,
            &conn,
            (window, coord_space),
            (&bus, &path),
            bounds,
            (None, true),
            call_cancel,
        ))
    }

    fn perform(&mut self, handle: &str, action: AxAction) -> Result<(), OsError> {
        handle_perform(&mut self.state, handle, action)
    }

    fn focused_app_pid(&mut self) -> Result<Option<u32>, OsError> {
        focused_app_pid_impl()
    }
}

pub(crate) struct LinuxTarget {
    pub(crate) bus_name: String,
    pub(crate) path: String,
    pub(crate) window: WindowId,
    pub(crate) expected_role: String,
    pub(crate) expected_title: Option<String>,
    pub(crate) max_text_bytes: usize,
}

pub(crate) struct LinuxWorkerState {
    atspi: Option<Connection>,
    pub(crate) inner: AxWorkerState<LinuxTarget>,
}

impl LinuxWorkerState {
    pub(crate) fn new(cfg: AxConfig, cancel: Arc<AtomicBool>) -> Self {
        Self {
            atspi: None,
            inner: AxWorkerState::new(cfg, cancel),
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

fn with_reconnect<T>(
    state: &mut LinuxWorkerState,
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
    state: &mut LinuxWorkerState,
    handle: &str,
) -> Result<(Connection, String, String, WindowId), OsError> {
    let t = state
        .inner
        .handles
        .get(handle)
        .ok_or_else(OsError::stale_handle)?;
    let (bus, path, window) = (t.bus_name.clone(), t.path.clone(), t.window.clone());
    let (exp_role, exp_title, max_bytes) = (
        t.expected_role.clone(),
        t.expected_title.clone(),
        t.max_text_bytes,
    );
    let (conn, cur_role) = with_reconnect(state, |c| {
        let p = proxy(c, &bus, &path, IFACE_ACCESSIBLE).ok_or_else(OsError::stale_handle)?;
        block_on(p.call::<_, _, String>("GetRoleName", &())).map_err(|_| OsError::stale_handle())
    })?;
    if cur_role != exp_role {
        return Err(OsError::stale_handle());
    }
    let cur_title = read_prop_str(&conn, &bus, &path, IFACE_ACCESSIBLE, "Name")
        .map(|s| sanitize_text("AXLabel", &s, max_bytes));
    if !handle_identity_matches(&exp_title, &cur_title, &None, &None) {
        return Err(OsError::stale_handle());
    }
    Ok((conn, bus, path, window))
}

struct LinuxWalkBackend<'a> {
    conn: &'a Connection,
}

impl AxWalkBackend for LinuxWalkBackend<'_> {
    type Node<'a> = (String, String);
    type Handle = LinuxTarget;

    fn default_role(&self) -> AxRole {
        AxRole::Window
    }

    fn role_and_subrole(&self, (bus, path): &(String, String)) -> (String, Option<String>) {
        let role = proxy(self.conn, bus, path, IFACE_ACCESSIBLE)
            .and_then(|acc| block_on(acc.call("GetRoleName", &())).ok())
            .unwrap_or_else(|| "unknown".to_string());
        (role, None)
    }

    fn actions(&self, (bus, path): &(String, String)) -> Vec<AxActionKind> {
        read_actions(self.conn, bus, path)
            .into_iter()
            .map(|a| AxActionKind::from_platform_action(&a))
            .collect()
    }

    fn raw_title(&self, (bus, path): &(String, String)) -> Option<String> {
        read_prop_str(self.conn, bus, path, IFACE_ACCESSIBLE, "Name")
    }

    fn raw_identifier(&self, _: &(String, String)) -> Option<String> {
        None
    }

    fn make_handle(
        &self,
        (bus, path): &(String, String),
        window: &WindowId,
        role: &str,
        raw_title: &Option<String>,
        _raw_id: &Option<String>,
        max_text_bytes: usize,
    ) -> LinuxTarget {
        LinuxTarget {
            bus_name: bus.clone(),
            path: path.clone(),
            window: window.clone(),
            expected_role: role.to_string(),
            expected_title: raw_title
                .as_deref()
                .map(|s| sanitize_text("AXLabel", s, max_text_bytes)),
            max_text_bytes,
        }
    }

    fn children<'a>(&self, (bus, path): &Self::Node<'a>) -> Vec<Self::Node<'a>> {
        get_children(self.conn, bus, path)
    }

    fn populate_node(
        &self,
        (bus, path): &(String, String),
        base: AxNode,
        role: &str,
        raw_title: Option<&str>,
        _raw_id: Option<&str>,
        max_text_bytes: usize,
    ) -> AxNode {
        let san_label = |s: &str| sanitize_text("AXLabel", s, max_text_bytes);
        let san_val = |s: &str| sanitize_text(role, s, max_text_bytes);
        let title = raw_title.map(san_label);
        let help = read_prop_str(self.conn, bus, path, IFACE_ACCESSIBLE, "Description")
            .as_deref()
            .map(san_label);
        let states: Vec<u32> = proxy(self.conn, bus, path, IFACE_ACCESSIBLE)
            .and_then(|acc| block_on(acc.call("GetState", &())).ok())
            .unwrap_or_default();
        let enabled =
            Some(has_state(&states, STATE_ENABLED) && has_state(&states, STATE_SENSITIVE));
        let focused = Some(has_state(&states, STATE_FOCUSED));
        let selected =
            Some(has_state(&states, STATE_SELECTED) || has_state(&states, STATE_CHECKED));
        let value = proxy(self.conn, bus, path, IFACE_TEXT)
            .and_then(|p| {
                let n: i32 = block_on(p.get_property("CharacterCount")).ok()?;
                (n > 0).then(|| {
                    block_on(p.call::<_, _, String>("GetText", &(0i32, n.min(4096)))).ok()
                })?
            })
            .as_deref()
            .map(san_val);
        let typed_value = proxy(self.conn, bus, path, IFACE_VALUE)
            .and_then(|p| block_on(p.get_property::<f64>("CurrentValue")).ok())
            .filter(|f| f.is_finite())
            .map(AxValue::Float);

        base.with_title(title)
            .with_value(value)
            .with_typed_value(typed_value)
            .with_bounds(read_extents(self.conn, bus, path))
            .with_enabled(enabled)
            .with_selected(selected)
            .with_help(help)
            .with_focused(focused)
    }
}

fn snap_root(
    state: &mut LinuxWorkerState,
    conn: &Connection,
    (window, coord_space): (WindowId, CoordinateSpace),
    (bus, path): (&str, &str),
    bounds: AxBounds,
    (filter, merge): (Option<&AxFilter>, bool),
    call_cancel: &AtomicBool,
) -> AxSnapshot {
    let cancel = Arc::clone(&state.inner.cancel);
    let budget = WalkBudget::new(
        window,
        bounds,
        filter,
        &mut state.inner.epoch,
        &state.inner.config,
    )
    .with_coordinate_space(coord_space)
    .with_abort(Instant::now() + WALK_DEADLINE, &cancel, call_cancel);
    walk_and_snapshot(
        &LinuxWalkBackend { conn },
        &(bus.to_string(), path.to_string()),
        budget,
        &mut state.inner.handles,
        merge,
    )
}
