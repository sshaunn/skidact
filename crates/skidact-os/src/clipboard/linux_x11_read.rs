use std::time::{Duration, Instant};

use x11rb::CURRENT_TIME;
use x11rb::connection::Connection as _;
use x11rb::protocol::Event;
use x11rb::protocol::xproto::{Atom, ConnectionExt as _, GetPropertyType, Property};
use x11rb::rust_connection::RustConnection;

use crate::clipboard::DEFAULT_MAX_CLIPBOARD_BYTES;
use crate::clipboard::linux_x11::{Atoms, INCR_TIMEOUT, READ_TIMEOUT};
use crate::error::OsError;

const PROP_SLICE_WORDS: usize = 16 * 1024;

fn poll_event_until<T>(
    conn: &RustConnection,
    timeout: Duration,
    rx: &std::sync::mpsc::Receiver<()>,
    mut on_event: impl FnMut(Event) -> Result<Option<T>, OsError>,
) -> Result<T, OsError> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(ev) = conn.poll_for_event().map_err(OsError::from_x11_conn)? {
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

fn read_property_full(
    conn: &RustConnection,
    win: u32,
    prop_atom: Atom,
    max_bytes: usize,
) -> Result<(Atom, Vec<u8>), OsError> {
    let mut offset_words: u32 = 0;
    let mut buf = Vec::new();
    let mut actual_type: Atom = 0;
    loop {
        let remaining = max_bytes.saturating_sub(buf.len());
        let req_words = u32::try_from((remaining / 4).saturating_add(1).min(PROP_SLICE_WORDS))
            .unwrap_or(PROP_SLICE_WORDS as u32);
        let rep = conn
            .get_property(
                false,
                win,
                prop_atom,
                GetPropertyType::ANY,
                offset_words,
                req_words,
            )
            .map_err(OsError::from_x11_conn)?
            .reply()
            .map_err(OsError::from_x11_reply)?;
        if rep.type_ != 0 {
            actual_type = rep.type_;
        }
        let next_len = buf.len().saturating_add(rep.value.len());
        let remaining_after = usize::try_from(rep.bytes_after).unwrap_or(usize::MAX);
        if next_len > max_bytes || next_len.saturating_add(remaining_after) > max_bytes {
            let _ = conn.delete_property(win, prop_atom);
            let _ = conn.flush();
            return Err(OsError::invalid_input(
                "clipboard payload exceeds max_bytes",
            ));
        }
        buf.extend_from_slice(&rep.value);
        if rep.bytes_after == 0 || rep.value.is_empty() {
            break;
        }
        let words_read = u32::try_from(rep.value.len().div_ceil(4)).unwrap_or(u32::MAX);
        offset_words = offset_words.saturating_add(words_read);
    }
    conn.delete_property(win, prop_atom)
        .map_err(OsError::from_x11_conn)?;
    conn.flush().map_err(OsError::from_x11_conn)?;
    Ok((actual_type, buf))
}

pub(crate) fn read_x11_selection(
    conn: &RustConnection,
    win: u32,
    atoms: &Atoms,
    target: Atom,
    max_bytes: usize,
) -> Result<Option<(Atom, Vec<u8>)>, OsError> {
    while conn
        .poll_for_event()
        .map_err(OsError::from_x11_conn)?
        .is_some()
    {}
    conn.delete_property(win, atoms.prop)
        .map_err(OsError::from_x11_conn)?;
    conn.convert_selection(win, atoms.clipboard, target, atoms.prop, CURRENT_TIME)
        .map_err(OsError::from_x11_conn)?;
    conn.flush().map_err(OsError::from_x11_conn)?;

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

    let (prop_type, prop_val) = read_property_full(conn, win, prop_atom, max_bytes)?;
    if prop_type != atoms.incr {
        return Ok(Some((prop_type, prop_val)));
    }

    let (mut buf, mut actual_type) = (Vec::new(), target);
    poll_event_until(conn, INCR_TIMEOUT, &rx, |ev| {
        if let Event::PropertyNotify(pn) = ev
            && pn.window == win
            && pn.atom == prop_atom
            && pn.state == Property::NEW_VALUE
        {
            let remaining = max_bytes.saturating_sub(buf.len());
            let (chunk_type, chunk_val) = read_property_full(conn, win, prop_atom, remaining)?;
            if chunk_val.is_empty() {
                return Ok(Some(Some((actual_type, std::mem::take(&mut buf)))));
            }
            if chunk_type != 0 {
                actual_type = chunk_type;
            }
            buf.extend_from_slice(&chunk_val);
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
    if let Ok(Some((_, text))) = read_x11_selection(
        conn,
        win,
        atoms,
        atoms.utf8_string,
        DEFAULT_MAX_CLIPBOARD_BYTES,
    ) {
        return fnv1a_64(&text) | 1;
    }
    if let Ok(Some((_, targets))) = read_x11_selection(conn, win, atoms, atoms.targets, 64 * 1024)
        && !targets.is_empty()
    {
        return fnv1a_64(&targets) | 1;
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
