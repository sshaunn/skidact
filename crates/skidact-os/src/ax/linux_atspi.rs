use zbus::zvariant::OwnedObjectPath;
use zbus::{Connection, Proxy, block_on};

use crate::ax::WindowBounds;

pub(crate) const ATSPI_REGISTRY_BUS: &str = "org.a11y.atspi.Registry";
pub(crate) const ATSPI_ROOT_PATH: &str = "/org/a11y/atspi/accessible/root";
pub(crate) const IFACE_ACCESSIBLE: &str = "org.a11y.atspi.Accessible";
pub(crate) const IFACE_COMPONENT: &str = "org.a11y.atspi.Component";
pub(crate) const IFACE_TEXT: &str = "org.a11y.atspi.Text";
pub(crate) const IFACE_EDITABLE_TEXT: &str = "org.a11y.atspi.EditableText";
pub(crate) const IFACE_VALUE: &str = "org.a11y.atspi.Value";
pub(crate) const IFACE_ACTION: &str = "org.a11y.atspi.Action";

pub(crate) const STATE_CHECKED: u32 = 4;
pub(crate) const STATE_ENABLED: u32 = 8;
pub(crate) const STATE_FOCUSED: u32 = 12;
pub(crate) const STATE_SELECTED: u32 = 24;
pub(crate) const STATE_SENSITIVE: u32 = 25;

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
    block_on(Proxy::new(conn, bus, path, iface)).ok()
}

pub(crate) fn bus_pid(conn: &Connection, bus_name: &str) -> Option<i32> {
    const DBUS: &str = "org.freedesktop.DBus";
    let p = proxy(conn, DBUS, "/org/freedesktop/DBus", DBUS)?;
    i32::try_from(block_on(p.call::<_, _, u32>("GetConnectionUnixProcessID", &(bus_name,))).ok()?)
        .ok()
}

pub(crate) fn get_children(conn: &Connection, bus: &str, path: &str) -> Vec<(String, String)> {
    let Some(p) = proxy(conn, bus, path, IFACE_ACCESSIBLE) else {
        return Vec::new();
    };
    let mut raw: Vec<(String, OwnedObjectPath)> =
        block_on(p.call("GetChildren", &())).unwrap_or_default();
    if raw.is_empty()
        && let Ok(n) = block_on(p.get_property::<i32>("ChildCount"))
    {
        raw = (0..n.clamp(0, 4096))
            .filter_map(|i| block_on(p.call("GetChildAtIndex", &(i,))).ok())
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

pub(crate) fn read_extents_coord(
    conn: &Connection,
    bus: &str,
    path: &str,
    coord: u32,
) -> Option<WindowBounds> {
    let p = proxy(conn, bus, path, IFACE_COMPONENT)?;
    let (x, y, w, h): (i32, i32, i32, i32) = block_on(p.call("GetExtents", &(coord,))).ok()?;
    Some(WindowBounds::new(
        x,
        y,
        u32::try_from(w.max(0)).ok()?,
        u32::try_from(h.max(0)).ok()?,
    ))
}

pub(crate) fn read_extents(conn: &Connection, bus: &str, path: &str) -> Option<WindowBounds> {
    read_extents_coord(conn, bus, path, 0)
}

pub(crate) fn read_actions(conn: &Connection, bus: &str, path: &str) -> Vec<String> {
    let Some(p) = proxy(conn, bus, path, IFACE_ACTION) else {
        return Vec::new();
    };
    let Ok(count): Result<i32, _> = block_on(p.get_property("NActions")) else {
        return Vec::new();
    };
    (0..count.clamp(0, 32))
        .filter_map(|i| {
            block_on(p.call::<_, _, String>("GetName", &(i,)))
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
    let p = proxy(conn, bus, path, iface)?;
    block_on(p.get_property::<String>(prop))
        .ok()
        .filter(|s| !s.is_empty())
}
