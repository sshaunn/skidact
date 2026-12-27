use zbus::blocking::Connection;
use zbus::zvariant::OwnedObjectPath;

use super::linux_atspi::{
    ATSPI_REGISTRY_BUS, ATSPI_ROOT_PATH, IFACE_ACCESSIBLE, IFACE_COMPONENT, bus_pid, get_children,
    has_state, proxy, read_prop_str,
};
use crate::ax::sanitize::sanitize_text;
use crate::ax::{WindowBounds, WindowId, WindowInfo};
use crate::error::OsError;
use crate::{CoordUnit, CoordinateSpace};

const STATE_ACTIVE: u32 = 1;
const COORD_TYPE_SCREEN: u32 = 0;
const COORD_TYPE_WINDOW: u32 = 1;

fn read_extents_coord(
    conn: &Connection,
    bus: &str,
    path: &str,
    coord_type: u32,
) -> Option<WindowBounds> {
    let p = proxy(conn, bus, path, IFACE_COMPONENT)?;
    let (x, y, w, h): (i32, i32, i32, i32) = p.call("GetExtents", &(coord_type,)).ok()?;
    let width = u32::try_from(w.max(0)).ok()?;
    let height = u32::try_from(h.max(0)).ok()?;
    Some(WindowBounds::new(x, y, width, height))
}

pub(crate) fn atspi_bounds_and_space(
    conn: &Connection,
    bus: &str,
    path: &str,
    wid: &WindowId,
) -> (WindowBounds, CoordinateSpace) {
    if let Some(b) = read_extents_coord(conn, bus, path, COORD_TYPE_SCREEN)
        && b.width() > 0
        && b.height() > 0
    {
        let space = if b.x() != 0 || b.y() != 0 {
            CoordinateSpace::virtual_logical()
        } else {
            CoordinateSpace::window(wid.clone(), CoordUnit::LogicalPoints)
        };
        return (b, space);
    }
    let bounds = read_extents_coord(conn, bus, path, COORD_TYPE_WINDOW)
        .unwrap_or_else(|| WindowBounds::new(0, 0, 0, 0));
    (
        bounds,
        CoordinateSpace::window(wid.clone(), CoordUnit::LogicalPoints),
    )
}

fn read_app_name(conn: &Connection, bus: &str, path: &str) -> String {
    read_prop_str(conn, bus, path, IFACE_ACCESSIBLE, "Name")
        .map(|s| sanitize_text("AXApplication", &s, 512))
        .unwrap_or_default()
}

fn read_parent_app_name(conn: &Connection, bus: &str, path: &str) -> String {
    let Some(acc) = proxy(conn, bus, path, IFACE_ACCESSIBLE) else {
        return String::new();
    };
    let Ok((parent_bus, parent_path)) = acc.get_property::<(String, OwnedObjectPath)>("Parent")
    else {
        return String::new();
    };
    if parent_path.as_str() == "/org/a11y/atspi/null" {
        return String::new();
    }
    let target_bus = if parent_bus.is_empty() {
        bus
    } else {
        parent_bus.as_str()
    };
    read_app_name(conn, target_bus, parent_path.as_str())
}

pub(crate) fn list_windows_atspi(
    conn: &Connection,
    pid: Option<u32>,
) -> Result<Vec<WindowInfo>, OsError> {
    let mut windows = Vec::new();
    for (app_bus, app_path) in get_children(conn, ATSPI_REGISTRY_BUS, ATSPI_ROOT_PATH) {
        let pid_u32 = bus_pid(conn, &app_bus)
            .and_then(|p| u32::try_from(p).ok())
            .filter(|&p| p > 0);
        if let Some(want) = pid
            && pid_u32 != Some(want)
        {
            continue;
        }
        let app_name = read_app_name(conn, &app_bus, &app_path);
        for (w_bus, w_path) in get_children(conn, &app_bus, &app_path) {
            let wid = crate::platform::linux::atspi_window_id(&w_bus, &w_path);
            let title = read_prop_str(conn, &w_bus, &w_path, IFACE_ACCESSIBLE, "Name")
                .map(|s| sanitize_text("AXWindow", &s, 512))
                .unwrap_or_default();
            let (bounds, coord_space) = atspi_bounds_and_space(conn, &w_bus, &w_path, &wid);
            windows.push(
                WindowInfo::new(wid, title, app_name.clone(), bounds)
                    .with_pid(pid_u32)
                    .with_coordinate_space(coord_space),
            );
        }
    }
    Ok(windows)
}

pub(crate) fn focused_app_pid_atspi(conn: &Connection) -> Result<Option<u32>, OsError> {
    for (app_bus, app_path) in get_children(conn, ATSPI_REGISTRY_BUS, ATSPI_ROOT_PATH) {
        for (w_bus, w_path) in get_children(conn, &app_bus, &app_path) {
            let states: Vec<u32> = proxy(conn, &w_bus, &w_path, IFACE_ACCESSIBLE)
                .and_then(|acc| acc.call("GetState", &()).ok())
                .unwrap_or_default();
            if has_state(&states, STATE_ACTIVE) {
                return Ok(bus_pid(conn, &app_bus)
                    .and_then(|p| u32::try_from(p).ok())
                    .filter(|&p| p > 0));
            }
        }
    }
    Ok(None)
}

pub(crate) fn lookup_atspi_window(
    conn: &Connection,
    wid: &WindowId,
) -> Result<(String, String, WindowInfo), OsError> {
    let (bus, path) = wid.parse_atspi().ok_or_else(OsError::window_not_found)?;
    let acc = proxy(conn, bus, path, IFACE_ACCESSIBLE).ok_or_else(OsError::window_not_found)?;
    let _role: String = acc
        .call("GetRoleName", &())
        .map_err(|_| OsError::window_not_found())?;

    let title = read_prop_str(conn, bus, path, IFACE_ACCESSIBLE, "Name")
        .map(|s| sanitize_text("AXWindow", &s, 512))
        .unwrap_or_default();
    let app_name = read_parent_app_name(conn, bus, path);
    let pid_u32 = bus_pid(conn, bus)
        .and_then(|p| u32::try_from(p).ok())
        .filter(|&p| p > 0);
    let (bounds, coord_space) = atspi_bounds_and_space(conn, bus, path, wid);
    let info = WindowInfo::new(wid.clone(), title, app_name, bounds)
        .with_pid(pid_u32)
        .with_coordinate_space(coord_space);
    Ok((bus.to_string(), path.to_string(), info))
}
