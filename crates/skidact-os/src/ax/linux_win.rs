use crate::ax::{WindowId, WindowInfo};
use crate::error::OsError;

#[cfg(any(
    feature = "doctor",
    feature = "foreground-input",
    feature = "capture",
    feature = "clipboard"
))]
pub(crate) fn list_windows_impl(
    _state: &mut super::linux_walk::WorkerState,
    pid_filter: Option<i32>,
) -> Result<Vec<WindowInfo>, OsError> {
    x11_list_windows(pid_filter)
}

#[cfg(not(any(
    feature = "doctor",
    feature = "foreground-input",
    feature = "capture",
    feature = "clipboard"
)))]
pub(crate) fn list_windows_impl(
    state: &mut super::linux_walk::WorkerState,
    pid_filter: Option<i32>,
) -> Result<Vec<WindowInfo>, OsError> {
    let conn = state.conn()?;
    list_atspi_windows(conn, pid_filter)
}

#[cfg(not(any(
    feature = "doctor",
    feature = "foreground-input",
    feature = "capture",
    feature = "clipboard"
)))]
fn list_atspi_windows(
    conn: &zbus::blocking::Connection,
    pid_filter: Option<i32>,
) -> Result<Vec<WindowInfo>, OsError> {
    use super::linux_walk::{
        ATSPI_REGISTRY_BUS, ATSPI_ROOT_PATH, IFACE_ACCESSIBLE, bus_pid, get_children, proxy,
        read_extents,
    };
    let mut out = Vec::new();
    for (app_bus, app_path) in get_children(conn, ATSPI_REGISTRY_BUS, ATSPI_ROOT_PATH) {
        let Some(pid) = bus_pid(conn, &app_bus) else {
            continue;
        };
        if pid_filter.is_some_and(|f| f != pid) {
            continue;
        }
        let app_name = proxy(conn, &app_bus, &app_path, IFACE_ACCESSIBLE)
            .and_then(|p| p.get_property::<String>("Name").ok())
            .unwrap_or_default();
        for (idx, (w_bus, w_path)) in get_children(conn, &app_bus, &app_path)
            .into_iter()
            .enumerate()
        {
            let title = proxy(conn, &w_bus, &w_path, IFACE_ACCESSIBLE)
                .and_then(|p| p.get_property::<String>("Name").ok())
                .unwrap_or_default();
            let bounds =
                read_extents(conn, &w_bus, &w_path).unwrap_or_else(|| crate::Rect::new(0, 0, 0, 0));
            let wid = WindowId::new(pid, u64::try_from(idx + 1).unwrap_or(1));
            out.push(WindowInfo::new(wid, title, app_name.clone(), bounds));
        }
    }
    Ok(out)
}

#[cfg(any(
    feature = "doctor",
    feature = "foreground-input",
    feature = "capture",
    feature = "clipboard"
))]
pub(crate) fn focused_app_pid_impl() -> Result<Option<i32>, OsError> {
    x11_focused_app_pid()
}

#[cfg(not(any(
    feature = "doctor",
    feature = "foreground-input",
    feature = "capture",
    feature = "clipboard"
)))]
pub(crate) fn focused_app_pid_impl() -> Result<Option<i32>, OsError> {
    Ok(None)
}

#[cfg(any(
    feature = "doctor",
    feature = "foreground-input",
    feature = "capture",
    feature = "clipboard"
))]
fn x11_list_windows(pid_filter: Option<i32>) -> Result<Vec<WindowInfo>, OsError> {
    use x11rb::connection::Connection as _;
    use x11rb::protocol::xproto::{AtomEnum, ConnectionExt as _, MapState};

    let (conn, screen_num) =
        x11rb::connect(None).map_err(|e| OsError::action_failed(format!("x11 connect: {e}")))?;
    let root = conn
        .setup()
        .roots
        .get(screen_num)
        .ok_or_else(|| OsError::action_failed("missing x11 screen"))?
        .root;

    let atom_client_list = conn.intern_atom(false, b"_NET_CLIENT_LIST")?.reply()?.atom;
    let atom_pid = conn.intern_atom(false, b"_NET_WM_PID")?.reply()?.atom;
    let atom_net_name = conn.intern_atom(false, b"_NET_WM_NAME")?.reply()?.atom;
    let atom_utf8 = conn.intern_atom(false, b"UTF8_STRING")?.reply()?.atom;

    let reply = conn
        .get_property(false, root, atom_client_list, AtomEnum::WINDOW, 0, 4096)?
        .reply()?;
    let mut candidate_wins: Vec<u32> = reply.value32().into_iter().flatten().collect();
    if candidate_wins.is_empty()
        && let Ok(c) = conn.query_tree(root)
        && let Ok(tree) = c.reply()
    {
        candidate_wins = tree.children;
    }
    let mut windows = Vec::new();
    for win in candidate_wins {
        let Some(attrs) = conn
            .get_window_attributes(win)
            .ok()
            .and_then(|c| c.reply().ok())
        else {
            continue;
        };
        if attrs.map_state != MapState::VIEWABLE {
            continue;
        }
        let pid_prop = conn
            .get_property(false, win, atom_pid, AtomEnum::CARDINAL, 0, 1)
            .ok()
            .and_then(|c| c.reply().ok());
        let pid = pid_prop
            .and_then(|p| p.value32().and_then(|mut it| it.next()))
            .and_then(|v| i32::try_from(v).ok())
            .unwrap_or(0);
        if pid_filter.is_some_and(|f| f != pid) {
            continue;
        }
        let title = read_x11_str(&conn, win, atom_net_name, atom_utf8)
            .or_else(|| {
                read_x11_str(
                    &conn,
                    win,
                    AtomEnum::WM_NAME.into(),
                    AtomEnum::STRING.into(),
                )
            })
            .unwrap_or_default();
        let app_name = read_x11_class(&conn, win).unwrap_or_default();
        let bounds =
            read_x11_bounds(&conn, root, win).unwrap_or_else(|| crate::Rect::new(0, 0, 0, 0));
        windows.push(WindowInfo::new(
            WindowId::new(pid, u64::from(win)),
            title,
            app_name,
            bounds,
        ));
    }
    Ok(windows)
}

#[cfg(any(
    feature = "doctor",
    feature = "foreground-input",
    feature = "capture",
    feature = "clipboard"
))]
fn x11_focused_app_pid() -> Result<Option<i32>, OsError> {
    use x11rb::connection::Connection as _;
    use x11rb::protocol::xproto::{AtomEnum, ConnectionExt as _};

    let (conn, screen_num) =
        x11rb::connect(None).map_err(|e| OsError::action_failed(format!("x11 connect: {e}")))?;
    let root = conn
        .setup()
        .roots
        .get(screen_num)
        .ok_or_else(|| OsError::action_failed("missing x11 screen"))?
        .root;
    let atom_active = conn
        .intern_atom(false, b"_NET_ACTIVE_WINDOW")?
        .reply()?
        .atom;
    let atom_pid = conn.intern_atom(false, b"_NET_WM_PID")?.reply()?.atom;
    let active = conn
        .get_property(false, root, atom_active, AtomEnum::WINDOW, 0, 1)?
        .reply()?;
    let Some(win) = active
        .value32()
        .and_then(|mut it| it.next())
        .filter(|&w| w != 0)
    else {
        return Ok(None);
    };
    let pid_prop = conn
        .get_property(false, win, atom_pid, AtomEnum::CARDINAL, 0, 1)?
        .reply()?;
    Ok(pid_prop
        .value32()
        .and_then(|mut it| it.next())
        .and_then(|v| i32::try_from(v).ok()))
}

#[cfg(any(
    feature = "doctor",
    feature = "foreground-input",
    feature = "capture",
    feature = "clipboard"
))]
fn read_x11_str(
    conn: &impl x11rb::protocol::xproto::ConnectionExt,
    win: u32,
    prop: u32,
    ty: u32,
) -> Option<String> {
    let rep = conn
        .get_property(false, win, prop, ty, 0, 1024)
        .ok()?
        .reply()
        .ok()?;
    if rep.value.is_empty() {
        return None;
    }
    Some(String::from_utf8_lossy(&rep.value).into_owned())
}

#[cfg(any(
    feature = "doctor",
    feature = "foreground-input",
    feature = "capture",
    feature = "clipboard"
))]
fn read_x11_class(conn: &impl x11rb::protocol::xproto::ConnectionExt, win: u32) -> Option<String> {
    use x11rb::protocol::xproto::AtomEnum;
    let rep = conn
        .get_property(false, win, AtomEnum::WM_CLASS, AtomEnum::STRING, 0, 256)
        .ok()?
        .reply()
        .ok()?;
    let parts: Vec<&[u8]> = rep
        .value
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .collect();
    parts
        .get(1)
        .or_else(|| parts.first())
        .map(|s| String::from_utf8_lossy(s).into_owned())
}

#[cfg(any(
    feature = "doctor",
    feature = "foreground-input",
    feature = "capture",
    feature = "clipboard"
))]
fn read_x11_bounds(
    conn: &impl x11rb::protocol::xproto::ConnectionExt,
    root: u32,
    win: u32,
) -> Option<crate::Rect> {
    let geom = conn.get_geometry(win).ok()?.reply().ok()?;
    let tr = conn
        .translate_coordinates(win, root, 0, 0)
        .ok()?
        .reply()
        .ok()?;
    Some(crate::Rect::new(
        i32::from(tr.dst_x),
        i32::from(tr.dst_y),
        u32::from(geom.width),
        u32::from(geom.height),
    ))
}
