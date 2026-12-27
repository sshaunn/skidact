use std::cmp::Reverse;

use x11rb::protocol::randr::ConnectionExt as _;
use x11rb::protocol::xproto::{AtomEnum, ConnectionExt, MapState};
use x11rb::rust_connection::RustConnection;
use zbus::blocking::Connection;

use super::linux_atspi::{
    ATSPI_REGISTRY_BUS, ATSPI_ROOT_PATH, IFACE_ACCESSIBLE, bus_pid, get_children, read_extents,
    read_prop_str,
};
use super::linux_atspi_win::{focused_app_pid_atspi, list_windows_atspi, lookup_atspi_window};
use crate::CoordinateSpace;
use crate::ax::sanitize::sanitize_text;
use crate::ax::{WindowBounds, WindowId, WindowInfo};
use crate::error::OsError;
use crate::platform::linux_x11::{connect_x11_root, intern_atom, window_bounds};

const TREE_FALLBACK_MAX_DEPTH: usize = 3;
const TREE_FALLBACK_MAX_WINDOWS: usize = 4096;

pub(crate) struct X11WindowMeta {
    pub(crate) raw_title: Option<String>,
    pub(crate) bounds: crate::Rect,
    pub(crate) same_pid_index: usize,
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
            client_list: intern_atom(conn, b"_NET_CLIENT_LIST")?,
            pid: intern_atom(conn, b"_NET_WM_PID")?,
            net_name: intern_atom(conn, b"_NET_WM_NAME")?,
            utf8: intern_atom(conn, b"UTF8_STRING")?,
        })
    }
}

fn is_xwayland(conn: &RustConnection, root: u32) -> bool {
    let has_ext = conn
        .query_extension(b"XWAYLAND")
        .ok()
        .and_then(|c| c.reply().ok())
        .is_some_and(|r| r.present);
    if has_ext {
        return true;
    }
    conn.randr_get_screen_resources_current(root)
        .ok()
        .and_then(|c| c.reply().ok())
        .is_some_and(|res| {
            res.outputs.into_iter().any(|output| {
                conn.randr_get_output_info(output, res.config_timestamp)
                    .ok()
                    .and_then(|c| c.reply().ok())
                    .is_some_and(|info| info.name.starts_with(b"XWAYLAND"))
            })
        })
}

fn connect_non_xwayland_x11() -> Option<(RustConnection, u32)> {
    let (conn, _, root) = connect_x11_root().ok()?;
    (!is_xwayland(&conn, root)).then_some((conn, root))
}

pub(crate) fn list_windows_impl(pid_filter: Option<u32>) -> Result<Vec<WindowInfo>, OsError> {
    let Some((conn, root)) = connect_non_xwayland_x11() else {
        let atspi = crate::platform::connect_atspi()?;
        return list_windows_atspi(&atspi, pid_filter);
    };
    let atoms = X11Atoms::intern(&conn)?;
    let candidate_wins = enumerate_candidate_windows(&conn, root, atoms.client_list)?;

    let mut windows = Vec::new();
    for win in candidate_wins {
        if !is_viewable(&conn, win) {
            continue;
        }
        let pid = read_window_pid(&conn, win, atoms.pid).unwrap_or(0);
        let pid_u32 = u32::try_from(pid).ok().filter(|&p| p > 0);
        if let Some(want) = pid_filter
            && pid_u32 != Some(want)
        {
            continue;
        }
        let title = read_window_title_raw(&conn, win, &atoms)
            .map(|s| sanitize_text("AXWindow", &s, 512))
            .unwrap_or_default();
        let app_name = read_x11_class(&conn, win).unwrap_or_default();
        let bounds =
            window_bounds(&conn, root, win).unwrap_or_else(|_| crate::Rect::new(0, 0, 0, 0));
        windows.push(
            WindowInfo::new(
                crate::platform::linux::window_id(pid, win),
                title,
                app_name,
                bounds,
            )
            .with_pid(pid_u32)
            .with_coordinate_space(CoordinateSpace::virtual_physical()),
        );
    }
    Ok(windows)
}

pub(crate) fn lookup_x11_window(pid: i32, xwin: u32) -> Result<Option<X11WindowMeta>, OsError> {
    if xwin == 0 {
        return Ok(None);
    }
    let (conn, _, root) = connect_x11_root()?;
    if !is_viewable(&conn, xwin) {
        return Ok(None);
    }
    let atoms = X11Atoms::intern(&conn)?;
    let raw_title = read_window_title_raw(&conn, xwin, &atoms);
    let bounds = window_bounds(&conn, root, xwin).unwrap_or_else(|_| crate::Rect::new(0, 0, 0, 0));

    let candidates = enumerate_candidate_windows(&conn, root, atoms.client_list)?;
    let same_pid: Vec<u32> = candidates
        .into_iter()
        .filter(|&w| is_viewable(&conn, w) && read_window_pid(&conn, w, atoms.pid) == Some(pid))
        .collect();
    let same_pid_index = same_pid.iter().position(|&w| w == xwin).unwrap_or(0);

    Ok(Some(X11WindowMeta {
        raw_title,
        bounds,
        same_pid_index,
    }))
}

pub(crate) fn focused_app_pid_impl() -> Result<Option<u32>, OsError> {
    let Some((conn, root)) = connect_non_xwayland_x11() else {
        let atspi = crate::platform::connect_atspi()?;
        return focused_app_pid_atspi(&atspi);
    };
    let atom_active = intern_atom(&conn, b"_NET_ACTIVE_WINDOW")?;
    let atom_pid = intern_atom(&conn, b"_NET_WM_PID")?;
    let active = conn
        .get_property(false, root, atom_active, AtomEnum::WINDOW, 0, 1)
        .map_err(OsError::from_x11_conn)?
        .reply()
        .map_err(OsError::from_x11_reply)?;
    let Some(win) = active
        .value32()
        .and_then(|mut it| it.next())
        .filter(|&w| w != 0)
    else {
        return Ok(None);
    };
    Ok(read_window_pid(&conn, win, atom_pid)
        .and_then(|p| u32::try_from(p).ok())
        .filter(|&p| p > 0))
}

fn enumerate_candidate_windows(
    conn: &RustConnection,
    root: u32,
    atom_client_list: u32,
) -> Result<Vec<u32>, OsError> {
    let reply = conn
        .get_property(false, root, atom_client_list, AtomEnum::WINDOW, 0, 4096)
        .map_err(OsError::from_x11_conn)?
        .reply()
        .map_err(OsError::from_x11_reply)?;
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

fn get_prop(
    conn: &impl ConnectionExt,
    win: u32,
    prop: u32,
    ty: u32,
    long_len: u32,
) -> Option<x11rb::protocol::xproto::GetPropertyReply> {
    conn.get_property(false, win, prop, ty, 0, long_len)
        .ok()?
        .reply()
        .ok()
}

fn read_window_pid(conn: &impl ConnectionExt, win: u32, atom_pid: u32) -> Option<i32> {
    get_prop(conn, win, atom_pid, AtomEnum::CARDINAL.into(), 1)?
        .value32()
        .and_then(|mut it| it.next())
        .and_then(|v| i32::try_from(v).ok())
}

fn read_window_title_raw(conn: &impl ConnectionExt, win: u32, atoms: &X11Atoms) -> Option<String> {
    read_x11_str(conn, win, atoms.net_name, atoms.utf8)
        .or_else(|| read_x11_str(conn, win, AtomEnum::WM_NAME.into(), AtomEnum::STRING.into()))
}

fn read_x11_str(conn: &impl ConnectionExt, win: u32, prop: u32, ty: u32) -> Option<String> {
    let rep = get_prop(conn, win, prop, ty, 1024)?;
    (!rep.value.is_empty()).then(|| String::from_utf8_lossy(&rep.value).into_owned())
}

fn read_x11_class(conn: &impl ConnectionExt, win: u32) -> Option<String> {
    let rep = get_prop(
        conn,
        win,
        AtomEnum::WM_CLASS.into(),
        AtomEnum::STRING.into(),
        256,
    )?;
    let parts: Vec<&[u8]> = rep
        .value
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .collect();
    parts
        .get(1)
        .or_else(|| parts.first())
        .map(|s| sanitize_text("AXApplication", &String::from_utf8_lossy(s), 512))
}

fn bounds_distance(a: WindowBounds, b: crate::Rect) -> u64 {
    let dx = a.x().abs_diff(b.x());
    let dy = a.y().abs_diff(b.y());
    let dw = a.width().abs_diff(b.width());
    let dh = a.height().abs_diff(b.height());
    u64::from(dx) + u64::from(dy) + u64::from(dw) + u64::from(dh)
}

fn score_atspi_window(
    title_match: bool,
    dist: u64,
    idx: usize,
    same_pid_index: usize,
) -> Option<(u8, Reverse<u64>, u8)> {
    if !title_match && dist == u64::MAX {
        return None;
    }
    Some((
        u8::from(title_match),
        Reverse(dist),
        u8::from(idx == same_pid_index),
    ))
}

fn match_atspi_window(
    conn: &Connection,
    wins: Vec<(String, String)>,
    meta: &X11WindowMeta,
) -> Result<(String, String), OsError> {
    wins.into_iter()
        .enumerate()
        .filter_map(|(idx, (w_bus, w_path))| {
            let title_match = meta
                .raw_title
                .as_deref()
                .filter(|s| !s.is_empty())
                .is_some_and(|raw| {
                    read_prop_str(conn, &w_bus, &w_path, IFACE_ACCESSIBLE, "Name").as_deref()
                        == Some(raw)
                });
            let dist = read_extents(conn, &w_bus, &w_path)
                .map_or(u64::MAX, |ext| bounds_distance(ext, meta.bounds));
            let score = score_atspi_window(title_match, dist, idx, meta.same_pid_index)?;
            Some((score, (w_bus, w_path)))
        })
        .max_by_key(|(score, _)| *score)
        .map(|(_, w)| w)
        .ok_or_else(OsError::window_not_found)
}

pub(crate) fn find_window_root(
    conn: &Connection,
    window: &WindowId,
) -> Result<(String, String), OsError> {
    if window.parse_atspi().is_some() {
        let (bus, path, _) = lookup_atspi_window(conn, window)?;
        return Ok((bus, path));
    }
    let (pid, xwin) = window.parse_x11().ok_or_else(OsError::window_not_found)?;
    if pid <= 0 || xwin == 0 {
        return Err(OsError::window_not_found());
    }
    let x11_meta = match lookup_x11_window(pid, xwin) {
        Ok(Some(meta)) => Some(meta),
        Ok(None) => return Err(OsError::window_not_found()),
        Err(_) => None,
    };

    let mut pid_wins = Vec::new();
    for (app_bus, app_path) in get_children(conn, ATSPI_REGISTRY_BUS, ATSPI_ROOT_PATH) {
        if bus_pid(conn, &app_bus) == Some(pid) {
            pid_wins.extend(get_children(conn, &app_bus, &app_path));
        }
    }
    if pid_wins.is_empty() {
        return Err(OsError::window_not_found());
    }

    if let Some(meta) = x11_meta {
        return match_atspi_window(conn, pid_wins, &meta);
    }
    let idx = usize::try_from(xwin)
        .ok()
        .and_then(|id| id.checked_sub(1))
        .ok_or_else(OsError::window_not_found)?;
    pid_wins
        .into_iter()
        .nth(idx)
        .ok_or_else(OsError::window_not_found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn score_atspi_window_fails_closed_when_no_title_or_bounds_match() {
        assert!(score_atspi_window(false, u64::MAX, 0, 0).is_none());
        assert!(score_atspi_window(true, u64::MAX, 0, 0).is_some());
        assert!(score_atspi_window(false, 42, 0, 0).is_some());
    }
}
