use std::time::{Duration, Instant};

use x11rb::CURRENT_TIME;
use x11rb::connection::Connection as _;
use x11rb::protocol::Event;
use x11rb::protocol::xproto::{Atom, ConnectionExt as _, GetPropertyType, Property};
use x11rb::rust_connection::RustConnection;

use crate::clipboard::linux_x11::{Atoms, INCR_CHUNK_SIZE, INCR_TIMEOUT, READ_TIMEOUT};
use crate::error::OsError;

fn poll_event_until<T>(
    conn: &RustConnection,
    timeout: Duration,
    rx: &std::sync::mpsc::Receiver<()>,
    mut on_event: impl FnMut(Event) -> Result<Option<T>, OsError>,
) -> Result<T, OsError> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(ev) = conn.poll_for_event()? {
            if let Some(res) = on_event(ev)? {
                return Ok(res);
            }
        } else {
            if Instant::now() >= deadline {
                return Err(OsError::timeout());
            }
            let _ = rx.recv_timeout(Duration::from_millis(5));
        }
    }
}

pub(crate) fn read_x11_selection(
    conn: &RustConnection,
    win: u32,
    atoms: &Atoms,
    target: Atom,
    max_bytes: usize,
) -> Result<Option<(Atom, Vec<u8>)>, OsError> {
    conn.delete_property(win, atoms.prop)?;
    conn.convert_selection(win, atoms.clipboard, target, atoms.prop, CURRENT_TIME)?;
    conn.flush()?;

    let (_tx, rx) = std::sync::mpsc::channel::<()>();
    let prop_atom = poll_event_until(conn, READ_TIMEOUT, &rx, |ev| {
        if let Event::SelectionNotify(sn) = ev
            && sn.requestor == win
            && sn.selection == atoms.clipboard
            && sn.target == target
        {
            return Ok(Some(sn.property));
        }
        Ok(None)
    })?;
    if prop_atom == 0 {
        return Ok(None);
    }

    let max_words = u32::try_from((max_bytes / 4).saturating_add(1)).unwrap_or(u32::MAX / 4);
    let prop = conn
        .get_property(true, win, prop_atom, GetPropertyType::ANY, 0, max_words)?
        .reply()?;
    if prop.type_ != atoms.incr {
        if prop.bytes_after > 0 || prop.value.len() > max_bytes {
            return Err(OsError::invalid_input(
                "clipboard payload exceeds max_bytes",
            ));
        }
        return Ok(Some((prop.type_, prop.value)));
    }

    conn.flush()?;
    let chunk_words =
        u32::try_from((INCR_CHUNK_SIZE / 4).saturating_add(1)).unwrap_or(u32::MAX / 4);
    let (mut buf, mut actual_type) = (Vec::new(), target);
    poll_event_until(conn, INCR_TIMEOUT, &rx, |ev| {
        if let Event::PropertyNotify(pn) = ev
            && pn.window == win
            && pn.atom == prop_atom
            && pn.state == Property::NEW_VALUE
        {
            let chunk = conn
                .get_property(true, win, prop_atom, GetPropertyType::ANY, 0, chunk_words)?
                .reply()?;
            conn.flush()?;
            if chunk.value.is_empty() {
                return Ok(Some(Some((actual_type, std::mem::take(&mut buf)))));
            }
            if chunk.type_ != 0 {
                actual_type = chunk.type_;
            }
            if buf.len().saturating_add(chunk.value.len()) > max_bytes {
                return Err(OsError::invalid_input(
                    "INCR clipboard payload exceeds max_bytes",
                ));
            }
            buf.extend_from_slice(&chunk.value);
        }
        Ok(None)
    })
}

pub(crate) fn read_owner_tag(conn: &RustConnection, win: u32, atoms: &Atoms) -> u64 {
    if let Ok(Some((_, ts))) = read_x11_selection(conn, win, atoms, atoms.timestamp, 64)
        && !ts.is_empty()
    {
        return fnv1a_64(&ts) | 1;
    }
    if let Ok(Some((_, text))) = read_x11_selection(conn, win, atoms, atoms.utf8_string, 4096) {
        return fnv1a_64(&text) | 1;
    }
    0
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h = (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
    }
    h
}

pub(crate) fn parse_targets_formats(
    conn: &RustConnection,
    atoms: &Atoms,
    raw: &[u8],
) -> Vec<String> {
    let mut formats = Vec::new();
    for chunk in raw.as_chunks::<4>().0 {
        let atom = u32::from_ne_bytes(*chunk);
        if atom == atoms.utf8_string || atom == atoms.text_plain {
            if !formats.iter().any(|f| f == "text/plain") {
                formats.push("text/plain".to_string());
            }
        } else if atom != atoms.targets
            && atom != atoms.timestamp
            && let Ok(c) = conn.get_atom_name(atom)
            && let Ok(r) = c.reply()
            && let Ok(name) = std::str::from_utf8(&r.name)
            && name.contains('/')
            && !formats.iter().any(|f| f == name)
        {
            formats.push(name.to_string());
        }
    }
    formats
}
