use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use x11rb::COPY_DEPTH_FROM_PARENT;
use x11rb::CURRENT_TIME;
use x11rb::connection::Connection as _;
use x11rb::protocol::Event;
use x11rb::protocol::xproto::{
    Atom, AtomEnum, ConnectionExt as _, CreateWindowAux, EventMask, GetPropertyType, PropMode,
    SELECTION_NOTIFY_EVENT, SelectionNotifyEvent, SelectionRequestEvent, WindowClass,
};
use x11rb::rust_connection::RustConnection;
use x11rb::wrapper::ConnectionExt as _;

use crate::clipboard::ClipboardEntry;
use crate::error::OsError;

const READ_TIMEOUT: Duration = Duration::from_secs(2);

pub(crate) struct Atoms {
    pub(crate) clipboard: Atom,
    pub(crate) targets: Atom,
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
            clipboard: conn.intern_atom(false, b"CLIPBOARD")?.reply()?.atom,
            targets: conn.intern_atom(false, b"TARGETS")?.reply()?.atom,
            utf8_string: conn.intern_atom(false, b"UTF8_STRING")?.reply()?.atom,
            text: conn.intern_atom(false, b"TEXT")?.reply()?.atom,
            text_plain: conn.intern_atom(false, b"text/plain")?.reply()?.atom,
            text_plain_utf8: conn
                .intern_atom(false, b"text/plain;charset=utf-8")?
                .reply()?
                .atom,
            prop: conn.intern_atom(false, b"SKIDACT_CLIP_PROP")?.reply()?.atom,
            stop: conn.intern_atom(false, b"SKIDACT_CLIP_STOP")?.reply()?.atom,
        })
    }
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
        &CreateWindowAux::new(),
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
    while !stop.load(Ordering::Acquire) {
        let Ok(ev) = conn.wait_for_event() else {
            break;
        };
        match ev {
            Event::SelectionRequest(req) => {
                handle_selection_request(&conn, owner_win, &atoms, &entries, &req);
            }
            Event::SelectionClear(clr) if clr.selection == atoms.clipboard => {
                we_own.store(false, Ordering::Release);
                revision.fetch_add(1, Ordering::AcqRel);
            }
            Event::ClientMessage(msg) if msg.window == owner_win && msg.type_ == atoms.stop => {
                break;
            }
            _ => {}
        }
    }
}

fn handle_selection_request(
    conn: &RustConnection,
    _owner_win: u32,
    atoms: &Atoms,
    entries: &Mutex<Vec<ClipboardEntry>>,
    req: &SelectionRequestEvent,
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
                    list.push(atoms.utf8_string);
                    list.push(atoms.text_plain);
                    list.push(atoms.text_plain_utf8);
                    list.push(atoms.text);
                    list.push(Atom::from(AtomEnum::STRING));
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
            let _ = conn.change_property8(
                PropMode::REPLACE,
                req.requestor,
                prop,
                req.target,
                entry.data(),
            );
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
    let is_text_target = target == atoms.utf8_string
        || target == atoms.text_plain
        || target == atoms.text_plain_utf8
        || target == atoms.text
        || target == Atom::from(AtomEnum::STRING);
    if is_text_target {
        return entries.iter().find(|e| e.mime() == "text/plain");
    }
    let name = conn.get_atom_name(target).ok()?.reply().ok()?;
    let mime = std::str::from_utf8(&name.name).ok()?;
    entries.iter().find(|e| e.mime() == mime)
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

    let deadline = Instant::now() + READ_TIMEOUT;
    let (_tx, rx) = std::sync::mpsc::channel::<()>();
    loop {
        if let Some(ev) = conn.poll_for_event()? {
            if let Event::SelectionNotify(sn) = ev
                && sn.requestor == win
                && sn.selection == atoms.clipboard
                && sn.target == target
            {
                if sn.property == 0 {
                    return Ok(None);
                }
                let max_words =
                    u32::try_from((max_bytes / 4).saturating_add(1)).unwrap_or(u32::MAX / 4);
                let prop = conn
                    .get_property(true, win, sn.property, GetPropertyType::ANY, 0, max_words)?
                    .reply()?;
                return Ok(Some((prop.type_, prop.value)));
            }
        } else {
            if Instant::now() >= deadline {
                return Err(OsError::timeout());
            }
            let _ = rx.recv_timeout(Duration::from_millis(5));
        }
    }
}

pub(crate) fn parse_targets_formats(
    conn: &RustConnection,
    atoms: &Atoms,
    raw: &[u8],
) -> Vec<String> {
    let mut formats = Vec::new();
    for chunk in raw.chunks_exact(4) {
        let atom = u32::from_ne_bytes([
            chunk.first().copied().unwrap_or(0),
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
            chunk.get(3).copied().unwrap_or(0),
        ]);
        if atom == atoms.utf8_string || atom == atoms.text_plain {
            if !formats.iter().any(|f| f == "text/plain") {
                formats.push("text/plain".to_string());
            }
        } else if atom != atoms.targets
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
