use std::cmp::Reverse;

use x11rb::connection::Connection as _;
use x11rb::protocol::xproto::{AtomEnum, ConnectionExt as _, MapState};
use x11rb::rust_connection::RustConnection;
use zbus::blocking::Connection;

use super::linux_walk::{
    ATSPI_REGISTRY_BUS, ATSPI_ROOT_PATH, IFACE_ACCESSIBLE, bus_pid, get_children, read_extents,
    read_prop_str,
};
use crate::ax::{WindowBounds, WindowId, WindowInfo};
use crate::error::OsError;

const TREE_FALLBACK_MAX_DEPTH: usize = 3;
const TREE_FALLBACK_MAX_WINDOWS: usize = 4096;

pub(crate) struct X11WindowMeta {
    pub(crate) title: String,
    pub(crate) bounds: crate::Rect,
    pub(crate) same_pid_index: usize,
    pub(crate) same_pid_count: usize,
}

struct X11Atoms {
    client_list: u32,
    pid: u32,
    net_name: u32,
    utf8: u32,
}

impl X11Atoms {
    fn intern(conn: &RustConnection) -> Result<Self, OsError> {
        Ok(Self {
            client_list: conn.intern_atom(false, b"_NET_CLIENT_LIST")?.reply()?.atom,
            pid: conn.intern_atom(false, b"_NET_WM_PID")?.reply()?.atom,
            net_name: conn.intern_atom(false, b"_NET_WM_NAME")?.reply()?.atom,
            utf8: conn.intern_atom(false, b"UTF8_STRING")?.reply()?.atom,
        })
    }
}

pub(crate) fn list_windows_impl(pid_filter: Option<i32>) -> Result<Vec<WindowInfo>, OsError> {
    let (conn, screen_num) =
        x11rb::connect(None).map_err(|e| OsError::action_failed(format!("x11 connect: {e}")))?;
    let root = x11_root(&conn, screen_num)?;
    let atoms = X11Atoms::intern(&conn)?;
    let candidate_wins = enumerate_candidate_windows(&conn, root, atoms.client_list)?;

    let mut windows = Vec::new();
    for win in candidate_wins {
        if !is_viewable(&conn, win) {
            continue;
        }
        let pid = read_window_pid(&conn, win, atoms.pid).unwrap_or(0);
        if pid_filter.is_some_and(|f| f != pid) {
            continue;
        }
        let title = read_window_title(&conn, win, &atoms);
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

pub(crate) fn lookup_x11_window(window: WindowId) -> Result<Option<X11WindowMeta>, OsError> {
    let Ok(xwin) = u32::try_from(window.os_window_id()) else {
        return Ok(None);
    };
    if xwin == 0 {
        return Ok(None);
    }
    let (conn, screen_num) =
        x11rb::connect(None).map_err(|e| OsError::action_failed(format!("x11 connect: {e}")))?;
    let root = x11_root(&conn, screen_num)?;
    if !is_viewable(&conn, xwin) {
        return Ok(None);
    }
    let atoms = X11Atoms::intern(&conn)?;
    let title = read_window_title(&conn, xwin, &atoms);
    let bounds = read_x11_bounds(&conn, root, xwin).unwrap_or_else(|| crate::Rect::new(0, 0, 0, 0));

    let candidates = enumerate_candidate_windows(&conn, root, atoms.client_list)?;
    let same_pid: Vec<u32> = candidates
        .into_iter()
        .filter(|&w| {
            is_viewable(&conn, w) && read_window_pid(&conn, w, atoms.pid) == Some(window.pid())
        })
        .collect();
    let same_pid_index = same_pid.iter().position(|&w| w == xwin).unwrap_or(0);
    let same_pid_count = same_pid.len();

    Ok(Some(X11WindowMeta {
        title,
        bounds,
        same_pid_index,
        same_pid_count,
    }))
}

pub(crate) fn focused_app_pid_impl() -> Result<Option<i32>, OsError> {
    let (conn, screen_num) =
        x11rb::connect(None).map_err(|e| OsError::action_failed(format!("x11 connect: {e}")))?;
    let root = x11_root(&conn, screen_num)?;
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
    Ok(read_window_pid(&conn, win, atom_pid))
}

fn x11_root(conn: &RustConnection, screen_num: usize) -> Result<u32, OsError> {
    conn.setup()
        .roots
        .get(screen_num)
        .map(|s| s.root)
        .ok_or_else(|| OsError::action_failed("missing x11 screen"))
}

fn enumerate_candidate_windows(
    conn: &RustConnection,
    root: u32,
    atom_client_list: u32,
) -> Result<Vec<u32>, OsError> {
    let reply = conn
        .get_property(false, root, atom_client_list, AtomEnum::WINDOW, 0, 4096)?
        .reply()?;
    let mut wins: Vec<u32> = reply.value32().into_iter().flatten().collect();
    if wins.is_empty() {
        // Reparented WM frames sit between root and client windows; walk bounded depth.
        collect_tree_windows(conn, root, 0, &mut wins);
    }
    Ok(wins)
}

fn collect_tree_windows(conn: &impl ConnectionExt, parent: u32, depth: usize, out: &mut Vec<u32>) {
    if depth >= TREE_FALLBACK_MAX_DEPTH || out.len() >= TREE_FALLBACK_MAX_WINDOWS {
        return;
    }
    let Ok(cookie) = conn.query_tree(parent) else {
        return;
    };
    let Ok(tree) = cookie.reply() else {
        return;
    };
    for child in tree.children {
        if out.len() >= TREE_FALLBACK_MAX_WINDOWS {
            break;
        }
        out.push(child);
        collect_tree_windows(conn, child, depth + 1, out);
    }
}

fn is_viewable(conn: &impl ConnectionExt, win: u32) -> bool {
    conn.get_window_attributes(win)
        .ok()
        .and_then(|c| c.reply().ok())
        .is_some_and(|attrs| attrs.map_state == MapState::VIEWABLE)
}

fn read_window_pid(conn: &impl ConnectionExt, win: u32, atom_pid: u32) -> Option<i32> {
    conn.get_property(false, win, atom_pid, AtomEnum::CARDINAL, 0, 1)
        .ok()?
        .reply()
        .ok()?
        .value32()
        .and_then(|mut it| it.next())
        .and_then(|v| i32::try_from(v).ok())
}

fn read_window_title(conn: &impl ConnectionExt, win: u32, atoms: &X11Atoms) -> String {
    read_x11_str(conn, win, atoms.net_name, atoms.utf8)
        .or_else(|| read_x11_str(conn, win, AtomEnum::WM_NAME.into(), AtomEnum::STRING.into()))
        .unwrap_or_default()
}

fn read_x11_str(conn: &impl ConnectionExt, win: u32, prop: u32, ty: u32) -> Option<String> {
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

fn read_x11_class(conn: &impl ConnectionExt, win: u32) -> Option<String> {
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

fn read_x11_bounds(conn: &impl ConnectionExt, root: u32, win: u32) -> Option<crate::Rect> {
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

fn bounds_distance(a: WindowBounds, b: crate::Rect) -> u64 {
    let dx = a.x().abs_diff(b.x());
    let dy = a.y().abs_diff(b.y());
    let dw = a.width().abs_diff(b.width());
    let dh = a.height().abs_diff(b.height());
    u64::from(dx) + u64::from(dy) + u64::from(dw) + u64::from(dh)
}

fn match_atspi_window(
    conn: &Connection,
    wins: Vec<(String, String)>,
    meta: &X11WindowMeta,
) -> Result<(String, String), OsError> {
    wins.into_iter()
        .enumerate()
        .max_by_key(|(idx, (w_bus, w_path))| {
            let title_match = !meta.title.is_empty()
                && read_prop_str(conn, w_bus, w_path, IFACE_ACCESSIBLE, "Name").as_deref()
                    == Some(meta.title.as_str());
            let dist = read_extents(conn, w_bus, w_path)
                .map_or(u64::MAX, |ext| bounds_distance(ext, meta.bounds));
            (
                u8::from(title_match),
                Reverse(dist),
                u8::from(*idx == meta.same_pid_index),
            )
        })
        .map(|(_, w)| w)
        .ok_or_else(OsError::window_not_found)
}

pub(crate) fn find_window_root(
    conn: &Connection,
    window: WindowId,
) -> Result<(String, String), OsError> {
    if window.pid() <= 0 || window.os_window_id() == 0 {
        return Err(OsError::window_not_found());
    }
    let x11_meta = match lookup_x11_window(window) {
        Ok(Some(meta)) => Some(meta),
        Ok(None) => return Err(OsError::window_not_found()),
        Err(_) => None,
    };

    let mut pid_wins = Vec::new();
    for (app_bus, app_path) in get_children(conn, ATSPI_REGISTRY_BUS, ATSPI_ROOT_PATH) {
        if bus_pid(conn, &app_bus) == Some(window.pid()) {
            pid_wins.extend(get_children(conn, &app_bus, &app_path));
        }
    }
    if pid_wins.is_empty() {
        return Err(OsError::window_not_found());
    }

    if let Some(meta) = x11_meta {
        return match_atspi_window(conn, pid_wins, &meta);
    }
    let idx = usize::try_from(window.os_window_id())
        .ok()
        .and_then(|id| id.checked_sub(1))
        .ok_or_else(OsError::window_not_found)?;
    pid_wins
        .into_iter()
        .nth(idx)
        .ok_or_else(OsError::window_not_found)
}
