#[path = "linux_x11_read.rs"]
mod read;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub(crate) use read::{parse_targets_formats, read_owner_tag, read_x11_selection};
use skidact_core::SharedBytes;
use x11rb::COPY_DEPTH_FROM_PARENT;
use x11rb::connection::Connection as _;
use x11rb::protocol::Event;
use x11rb::protocol::xproto::{
    Atom, AtomEnum, ChangeWindowAttributesAux, ConnectionExt as _, CreateWindowAux, EventMask,
    PropMode, Property, SELECTION_NOTIFY_EVENT, SelectionNotifyEvent, SelectionRequestEvent,
    WindowClass,
};
use x11rb::rust_connection::RustConnection;
use x11rb::wrapper::ConnectionExt as _;

use crate::clipboard::ClipboardEntry;
use crate::error::OsError;

pub(super) const READ_TIMEOUT: Duration = Duration::from_secs(2);
pub(super) const INCR_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) const INCR_CHUNK_SIZE: usize = 64 * 1024;

#[derive(Clone, Copy)]
pub(crate) struct Atoms {
    pub(crate) clipboard: Atom,
    pub(crate) targets: Atom,
    pub(crate) timestamp: Atom,
    pub(crate) incr: Atom,
    pub(crate) utf8_string: Atom,
    pub(crate) text: Atom,
    pub(crate) text_plain: Atom,
    pub(crate) text_plain_utf8: Atom,
    pub(crate) prop: Atom,
    pub(crate) stop: Atom,
}

impl Atoms {
    pub(crate) fn intern(conn: &RustConnection) -> Result<Self, OsError> {
        let atom =
            |n: &[u8]| -> Result<Atom, OsError> { Ok(conn.intern_atom(false, n)?.reply()?.atom) };
        Ok(Self {
            clipboard: atom(b"CLIPBOARD")?,
            targets: atom(b"TARGETS")?,
            timestamp: atom(b"TIMESTAMP")?,
            incr: atom(b"INCR")?,
            utf8_string: atom(b"UTF8_STRING")?,
            text: atom(b"TEXT")?,
            text_plain: atom(b"text/plain")?,
            text_plain_utf8: atom(b"text/plain;charset=utf-8")?,
            prop: atom(b"SKIDACT_CLIP_PROP")?,
            stop: atom(b"SKIDACT_CLIP_STOP")?,
        })
    }
}

struct IncrTransfer {
    requestor: u32,
    property: Atom,
    target: Atom,
    data: SharedBytes,
    offset: usize,
    deadline: Instant,
}

pub(crate) fn create_hidden_window(
    conn: &RustConnection,
    screen_num: usize,
) -> Result<u32, OsError> {
    let root = conn
        .setup()
        .roots
        .get(screen_num)
        .ok_or_else(|| OsError::action_failed("missing x11 screen"))?
        .root;
    let win = conn
        .generate_id()
        .map_err(|e| OsError::action_failed(format!("x11 generate_id: {e}")))?;
    let aux = CreateWindowAux::new().event_mask(EventMask::PROPERTY_CHANGE);
    conn.create_window(
        COPY_DEPTH_FROM_PARENT,
        win,
        root,
        0,
        0,
        1,
        1,
        0,
        WindowClass::INPUT_ONLY,
        0,
        &aux,
    )?;
    conn.flush()?;
    Ok(win)
}

pub(crate) fn owner_loop(
    conn: Arc<RustConnection>,
    owner_win: u32,
    atoms: Atoms,
    entries: Arc<Mutex<Vec<ClipboardEntry>>>,
    revision: Arc<AtomicU64>,
    we_own: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
) {
    let mut transfers: HashMap<(u32, Atom), IncrTransfer> = HashMap::new();
    while !stop.load(Ordering::Acquire) {
        let Ok(ev) = conn.wait_for_event() else { break };
        let now = Instant::now();
        transfers.retain(|_, t| t.deadline > now);
        match ev {
            Event::SelectionRequest(req) => {
                handle_selection_request(&conn, &atoms, &entries, &req, &mut transfers);
            }
            Event::PropertyNotify(pn) if pn.state == Property::DELETE => {
                advance_incr_transfer(&conn, &mut transfers, pn.window, pn.atom);
            }
            Event::SelectionClear(clr) if clr.selection == atoms.clipboard => {
                we_own.store(false, Ordering::Release);
                transfers.clear();
                revision.fetch_add(1, Ordering::AcqRel);
            }
            Event::ClientMessage(msg) if msg.window == owner_win && msg.type_ == atoms.stop => {
                break;
            }
            _ => {}
        }
    }
}

fn advance_incr_transfer(
    conn: &RustConnection,
    transfers: &mut HashMap<(u32, Atom), IncrTransfer>,
    window: u32,
    atom: Atom,
) {
    let Some(t) = transfers.get_mut(&(window, atom)) else {
        return;
    };
    if t.offset < t.data.len() {
        let end = t.offset.saturating_add(INCR_CHUNK_SIZE).min(t.data.len());
        if let Some(chunk) = t.data.get(t.offset..end) {
            let _ =
                conn.change_property8(PropMode::REPLACE, t.requestor, t.property, t.target, chunk);
            let _ = conn.flush();
            t.offset = end;
            t.deadline = Instant::now() + INCR_TIMEOUT;
            return;
        }
    }
    let _ = conn.change_property8(PropMode::REPLACE, t.requestor, t.property, t.target, &[]);
    let _ = conn.flush();
    transfers.remove(&(window, atom));
}

fn handle_selection_request(
    conn: &RustConnection,
    atoms: &Atoms,
    entries: &Mutex<Vec<ClipboardEntry>>,
    req: &SelectionRequestEvent,
    transfers: &mut HashMap<(u32, Atom), IncrTransfer>,
) {
    let prop = if req.property == 0 {
        req.target
    } else {
        req.property
    };
    let mut served = false;
    if let Ok(guard) = entries.lock() {
        if req.target == atoms.targets {
            let mut list: Vec<u32> = vec![atoms.targets];
            for e in guard.iter() {
                if e.mime() == "text/plain" {
                    list.extend_from_slice(&[
                        atoms.utf8_string,
                        atoms.text_plain,
                        atoms.text_plain_utf8,
                        atoms.text,
                        Atom::from(AtomEnum::STRING),
                    ]);
                } else if let Ok(c) = conn.intern_atom(false, e.mime().as_bytes())
                    && let Ok(r) = c.reply()
                {
                    list.push(r.atom);
                }
            }
            let _ = conn.change_property32(
                PropMode::REPLACE,
                req.requestor,
                prop,
                AtomEnum::ATOM,
                &list,
            );
            served = true;
        } else if let Some(entry) = find_matching_entry(conn, atoms, &guard, req.target) {
            let data = entry.data();
            if data.len() > INCR_CHUNK_SIZE {
                let _ = conn.change_window_attributes(
                    req.requestor,
                    &ChangeWindowAttributesAux::new().event_mask(EventMask::PROPERTY_CHANGE),
                );
                let total_u32 = u32::try_from(data.len()).unwrap_or(u32::MAX);
                let _ = conn.change_property32(
                    PropMode::REPLACE,
                    req.requestor,
                    prop,
                    atoms.incr,
                    &[total_u32],
                );
                transfers.insert(
                    (req.requestor, prop),
                    IncrTransfer {
                        requestor: req.requestor,
                        property: prop,
                        target: req.target,
                        data: data.clone(),
                        offset: 0,
                        deadline: Instant::now() + INCR_TIMEOUT,
                    },
                );
            } else {
                let _ =
                    conn.change_property8(PropMode::REPLACE, req.requestor, prop, req.target, data);
            }
            served = true;
        }
    }
    let notify = SelectionNotifyEvent {
        response_type: SELECTION_NOTIFY_EVENT,
        sequence: 0,
        time: req.time,
        requestor: req.requestor,
        selection: req.selection,
        target: req.target,
        property: if served { prop } else { 0 },
    };
    let _ = conn.send_event(false, req.requestor, EventMask::NO_EVENT, notify);
    let _ = conn.flush();
}

fn find_matching_entry<'a>(
    conn: &RustConnection,
    atoms: &Atoms,
    entries: &'a [ClipboardEntry],
    target: Atom,
) -> Option<&'a ClipboardEntry> {
    let is_text = target == atoms.utf8_string
        || target == atoms.text_plain
        || target == atoms.text_plain_utf8
        || target == atoms.text
        || target == Atom::from(AtomEnum::STRING);
    if is_text {
        return entries.iter().find(|e| e.mime() == "text/plain");
    }
    let name = conn.get_atom_name(target).ok()?.reply().ok()?;
    let mime = std::str::from_utf8(&name.name).ok()?;
    entries.iter().find(|e| e.mime() == mime)
}
