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
    Atom, AtomEnum, CLIENT_MESSAGE_EVENT, ChangeWindowAttributesAux, ClientMessageData,
    ClientMessageEvent, ConnectionExt as _, CreateWindowAux, EventMask, PropMode, Property,
    SELECTION_NOTIFY_EVENT, SelectionNotifyEvent, SelectionRequestEvent, WindowClass,
};
use x11rb::rust_connection::RustConnection;
use x11rb::wrapper::ConnectionExt as _;

use crate::clipboard::ClipboardEntry;
use crate::error::OsError;
use crate::platform::linux_x11::intern_atom;

pub(super) const READ_TIMEOUT: Duration = Duration::from_secs(2);
pub(super) const INCR_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) const INCR_CHUNK_SIZE: usize = 64 * 1024;
const MAX_ACTIVE_TRANSFERS: usize = 16;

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
        Ok(Self {
            clipboard: intern_atom(conn, b"CLIPBOARD")?,
            targets: intern_atom(conn, b"TARGETS")?,
            timestamp: intern_atom(conn, b"TIMESTAMP")?,
            incr: intern_atom(conn, b"INCR")?,
            utf8_string: intern_atom(conn, b"UTF8_STRING")?,
            text: intern_atom(conn, b"TEXT")?,
            text_plain: intern_atom(conn, b"text/plain")?,
            text_plain_utf8: intern_atom(conn, b"text/plain;charset=utf-8")?,
            prop: intern_atom(conn, b"SKIDACT_CLIP_PROP")?,
            stop: intern_atom(conn, b"SKIDACT_CLIP_STOP")?,
        })
    }

    fn text_atoms(&self) -> [Atom; 5] {
        [
            self.utf8_string,
            self.text_plain,
            self.text_plain_utf8,
            self.text,
            Atom::from(AtomEnum::STRING),
        ]
    }
}

fn is_text_mime(mime: &str) -> bool {
    mime == "text/plain" || mime == "text/plain;charset=utf-8"
}

pub(crate) struct IncrTransfer {
    requestor: u32,
    property: Atom,
    target: Atom,
    data: SharedBytes,
    offset: usize,
    deadline: Instant,
}

pub(crate) type TransferMap = HashMap<(u32, Atom), IncrTransfer>;

fn reset_requestor_mask(conn: &RustConnection, requestor: u32) {
    let _ = conn.change_window_attributes(
        requestor,
        &ChangeWindowAttributesAux::new().event_mask(EventMask::NO_EVENT),
    );
    let _ = conn.flush();
}

fn remove_transfer(conn: &RustConnection, transfers: &mut TransferMap, key: (u32, Atom)) {
    if let Some(t) = transfers.remove(&key)
        && !transfers.values().any(|o| o.requestor == t.requestor)
    {
        reset_requestor_mask(conn, t.requestor);
    }
}

pub(crate) fn clear_transfers(conn: &RustConnection, transfers: &Mutex<TransferMap>) {
    if let Ok(mut guard) = transfers.lock() {
        for (_, t) in guard.drain() {
            reset_requestor_mask(conn, t.requestor);
        }
    }
}

pub(crate) fn create_hidden_window(conn: &RustConnection, root: u32) -> Result<u32, OsError> {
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
    )
    .map_err(OsError::from_x11_conn)?;
    conn.flush().map_err(OsError::from_x11_conn)?;
    Ok(win)
}

pub(crate) fn send_stop_message(conn: &RustConnection, owner_win: u32, stop_atom: Atom) {
    let msg = ClientMessageEvent {
        response_type: CLIENT_MESSAGE_EVENT,
        format: 32,
        sequence: 0,
        window: owner_win,
        type_: stop_atom,
        data: ClientMessageData::from([0u32; 5]),
    };
    let _ = conn.send_event(false, owner_win, EventMask::NO_EVENT, msg);
    let _ = conn.flush();
}

pub(crate) struct OwnerLoopCtx {
    pub(crate) conn: Arc<RustConnection>,
    pub(crate) owner_win: u32,
    pub(crate) atoms: Atoms,
    pub(crate) entries: Arc<Mutex<Vec<ClipboardEntry>>>,
    pub(crate) transfers: Arc<Mutex<TransferMap>>,
    pub(crate) revision: Arc<AtomicU64>,
    pub(crate) we_own: Arc<AtomicBool>,
    pub(crate) stop: Arc<AtomicBool>,
}

pub(crate) fn owner_loop(ctx: OwnerLoopCtx) {
    let OwnerLoopCtx {
        conn,
        owner_win,
        atoms,
        entries,
        transfers,
        revision,
        we_own,
        stop,
    } = ctx;
    while !stop.load(Ordering::Acquire) {
        let Ok(ev) = conn.wait_for_event() else { break };
        let now = Instant::now();
        if let Ok(mut t_guard) = transfers.lock() {
            let expired: Vec<(u32, Atom)> = t_guard
                .iter()
                .filter(|(_, t)| t.deadline <= now)
                .map(|(k, _)| *k)
                .collect();
            for k in expired {
                remove_transfer(&conn, &mut t_guard, k);
            }
        }
        match ev {
            Event::SelectionRequest(req) => {
                if let Ok(mut t_guard) = transfers.lock() {
                    let rev = revision.load(Ordering::Acquire);
                    handle_selection_request(&conn, &atoms, &entries, &req, rev, &mut t_guard);
                }
            }
            Event::PropertyNotify(pn) if pn.state == Property::DELETE => {
                if let Ok(mut t_guard) = transfers.lock() {
                    advance_incr_transfer(&conn, &mut t_guard, pn.window, pn.atom);
                }
            }
            Event::SelectionClear(clr) if clr.selection == atoms.clipboard => {
                we_own.store(false, Ordering::Release);
                clear_transfers(&conn, &transfers);
                revision.fetch_add(1, Ordering::AcqRel);
            }
            Event::ClientMessage(msg) if msg.window == owner_win && msg.type_ == atoms.stop => {
                break;
            }
            _ => {}
        }
    }
    clear_transfers(&conn, &transfers);
}

fn advance_incr_transfer(
    conn: &RustConnection,
    transfers: &mut TransferMap,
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
    remove_transfer(conn, transfers, (window, atom));
}

fn handle_selection_request(
    conn: &RustConnection,
    atoms: &Atoms,
    entries: &Mutex<Vec<ClipboardEntry>>,
    req: &SelectionRequestEvent,
    revision: u64,
    transfers: &mut TransferMap,
) {
    let prop = if req.property == 0 {
        req.target
    } else {
        req.property
    };
    let mut served = false;
    if let Ok(guard) = entries.lock() {
        if req.target == atoms.targets {
            let mut list: Vec<u32> = vec![atoms.targets, atoms.timestamp];
            for e in guard.iter() {
                if is_text_mime(e.mime()) {
                    list.extend_from_slice(&atoms.text_atoms());
                } else if let Ok(atom) = intern_atom(conn, e.mime().as_bytes()) {
                    list.push(atom);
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
        } else if req.target == atoms.timestamp {
            let ts = u32::try_from(revision & u64::from(u32::MAX))
                .unwrap_or(1)
                .max(1);
            let _ = conn.change_property32(
                PropMode::REPLACE,
                req.requestor,
                prop,
                AtomEnum::INTEGER,
                &[ts],
            );
            served = true;
        } else if let Some(entry) = find_matching_entry(conn, atoms, &guard, req.target) {
            let data = entry.data();
            if data.len() > INCR_CHUNK_SIZE {
                if !transfers.contains_key(&(req.requestor, prop))
                    && transfers.len() >= MAX_ACTIVE_TRANSFERS
                    && let Some(evict_key) = transfers
                        .iter()
                        .min_by_key(|(_, t)| t.deadline)
                        .map(|(k, _)| *k)
                {
                    remove_transfer(conn, transfers, evict_key);
                }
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
    if atoms.text_atoms().contains(&target) {
        return entries.iter().find(|e| is_text_mime(e.mime()));
    }
    let name = conn.get_atom_name(target).ok()?.reply().ok()?;
    let mime = std::str::from_utf8(&name.name).ok()?;
    entries.iter().find(|e| e.mime() == mime)
}
