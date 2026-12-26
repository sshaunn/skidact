use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;

use skidact_core::SharedBytes;
use x11rb::CURRENT_TIME;
use x11rb::connection::Connection as _;
use x11rb::protocol::xproto::{
    AtomEnum, CLIENT_MESSAGE_EVENT, ClientMessageData, ClientMessageEvent, ConnectionExt as _,
    EventMask,
};
use x11rb::rust_connection::RustConnection;

use crate::clipboard::linux_x11::{Atoms, create_hidden_window, owner_loop, read_x11_selection};
use crate::clipboard::{
    Clipboard, ClipboardEntry, ClipboardFormats, ClipboardRead, ClipboardRevision,
    ClipboardSnapshot, ClipboardText, ClipboardWriteOptions, DEFAULT_MAX_CLIPBOARD_BYTES,
    validate_clipboard_len, validate_entries_size,
};
use crate::error::OsError;

struct Inner {
    owner_conn: Arc<RustConnection>,
    owner_win: u32,
    reader_conn: Mutex<RustConnection>,
    reader_win: u32,
    atoms: Atoms,
    entries: Arc<Mutex<Vec<ClipboardEntry>>>,
    revision: Arc<AtomicU64>,
    last_ext_owner: AtomicU64,
    we_own: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    thread: Mutex<Option<JoinHandle<()>>>,
    write_lock: Mutex<()>,
}

impl Inner {
    fn new() -> Result<Self, OsError> {
        let (owner_conn, owner_screen) = x11rb::connect(None)
            .map_err(|e| OsError::action_failed(format!("x11 connect: {e}")))?;
        let owner_win = create_hidden_window(&owner_conn, owner_screen)?;
        let atoms = Atoms::intern(&owner_conn)?;
        let owner_conn = Arc::new(owner_conn);

        let (reader_conn, reader_screen) = x11rb::connect(None)
            .map_err(|e| OsError::action_failed(format!("x11 connect: {e}")))?;
        let reader_win = create_hidden_window(&reader_conn, reader_screen)?;

        let entries = Arc::new(Mutex::new(Vec::new()));
        let revision = Arc::new(AtomicU64::new(1));
        let we_own = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));

        let t_conn = Arc::clone(&owner_conn);
        let t_atoms = Atoms::intern(&owner_conn)?;
        let t_entries = Arc::clone(&entries);
        let t_rev = Arc::clone(&revision);
        let t_own = Arc::clone(&we_own);
        let t_stop = Arc::clone(&stop);

        let thread = std::thread::Builder::new()
            .name("skidact-x11-clipboard".to_string())
            .spawn(move || owner_loop(t_conn, owner_win, t_atoms, t_entries, t_rev, t_own, t_stop))
            .map_err(|e| OsError::action_failed(format!("spawn clipboard thread: {e}")))?;

        Ok(Self {
            owner_conn,
            owner_win,
            reader_conn: Mutex::new(reader_conn),
            reader_win,
            atoms,
            entries,
            revision,
            last_ext_owner: AtomicU64::new(0),
            we_own,
            stop,
            thread: Mutex::new(Some(thread)),
            write_lock: Mutex::new(()),
        })
    }

    fn sync_external_owner(&self) -> Result<ClipboardRevision, OsError> {
        let owner = self
            .owner_conn
            .get_selection_owner(self.atoms.clipboard)?
            .reply()?
            .owner;
        if owner == self.owner_win {
            self.we_own.store(true, Ordering::Release);
            self.last_ext_owner.store(0, Ordering::Release);
        } else {
            self.we_own.store(false, Ordering::Release);
            let prev = self.last_ext_owner.swap(u64::from(owner), Ordering::AcqRel);
            if prev != u64::from(owner) {
                self.revision.fetch_add(1, Ordering::AcqRel);
            }
        }
        Ok(ClipboardRevision::from_raw(
            self.revision.load(Ordering::Acquire),
        ))
    }

    fn set_owned_entries(
        &self,
        new_entries: Vec<ClipboardEntry>,
    ) -> Result<ClipboardRevision, OsError> {
        {
            let mut guard = self
                .entries
                .lock()
                .map_err(|_| OsError::action_failed("clipboard entries lock poisoned"))?;
            *guard = new_entries;
        }
        self.we_own.store(true, Ordering::Release);
        self.last_ext_owner.store(0, Ordering::Release);
        self.owner_conn
            .set_selection_owner(self.owner_win, self.atoms.clipboard, CURRENT_TIME)?;
        self.owner_conn.flush()?;
        let rev = self
            .revision
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1);
        Ok(ClipboardRevision::from_raw(rev))
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let msg = ClientMessageEvent {
            response_type: CLIENT_MESSAGE_EVENT,
            format: 32,
            sequence: 0,
            window: self.owner_win,
            type_: self.atoms.stop,
            data: ClientMessageData::from([0u32; 5]),
        };
        let _ = self
            .owner_conn
            .send_event(false, self.owner_win, EventMask::NO_EVENT, msg);
        let _ = self.owner_conn.flush();
        if let Ok(mut guard) = self.thread.lock()
            && let Some(h) = guard.take()
        {
            let _ = h.join();
        }
    }
}

/// Native Linux X11 clipboard backed by a dedicated selection-owner thread.
pub struct LinuxClipboard {
    inner: OnceLock<Result<Arc<Inner>, String>>,
}

impl fmt::Debug for LinuxClipboard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinuxClipboard").finish_non_exhaustive()
    }
}

impl LinuxClipboard {
    #[must_use]
    pub fn general() -> Self {
        Self {
            inner: OnceLock::new(),
        }
    }

    fn get_inner(&self) -> Result<&Arc<Inner>, OsError> {
        let res = self
            .inner
            .get_or_init(|| Inner::new().map(Arc::new).map_err(|e| e.to_string()));
        res.as_ref()
            .map_err(|msg| OsError::action_failed(msg.clone()))
    }
}

impl Clipboard for LinuxClipboard {
    fn revision(&self) -> Result<ClipboardRevision, OsError> {
        self.get_inner()?.sync_external_owner()
    }

    fn available_formats(&self) -> Result<ClipboardFormats, OsError> {
        let inner = self.get_inner()?;
        let rev = inner.sync_external_owner()?;
        if inner.we_own.load(Ordering::Acquire) {
            let guard = inner
                .entries
                .lock()
                .map_err(|_| OsError::action_failed("clipboard entries lock poisoned"))?;
            let formats = guard.iter().map(|e| e.mime().to_string()).collect();
            return Ok(ClipboardFormats::new(rev, formats));
        }
        let reader = inner
            .reader_conn
            .lock()
            .map_err(|_| OsError::action_failed("clipboard reader lock poisoned"))?;
        let Some((_, raw)) = read_x11_selection(
            &reader,
            inner.reader_win,
            &inner.atoms,
            inner.atoms.targets,
            64 * 1024,
        )?
        else {
            return Ok(ClipboardFormats::new(rev, Vec::new()));
        };
        let mut formats = Vec::new();
        for chunk in raw.chunks_exact(4) {
            let atom = u32::from_ne_bytes([
                chunk.first().copied().unwrap_or(0),
                chunk.get(1).copied().unwrap_or(0),
                chunk.get(2).copied().unwrap_or(0),
                chunk.get(3).copied().unwrap_or(0),
            ]);
            if atom == inner.atoms.utf8_string || atom == inner.atoms.text_plain {
                if !formats.iter().any(|f| f == "text/plain") {
                    formats.push("text/plain".to_string());
                }
            } else if atom != inner.atoms.targets
                && let Ok(c) = reader.get_atom_name(atom)
                && let Ok(r) = c.reply()
                && let Ok(name) = std::str::from_utf8(&r.name)
                && name.contains('/')
                && !formats.iter().any(|f| f == name)
            {
                formats.push(name.to_string());
            }
        }
        Ok(ClipboardFormats::new(rev, formats))
    }

    fn read_text_with_revision(&self) -> Result<ClipboardText, OsError> {
        let read = self.read_format_with_revision("text/plain")?;
        let rev = read.revision();
        let text = match read.into_data() {
            Some(bytes) => {
                let s = String::from_utf8(bytes.to_vec())
                    .map_err(|_| OsError::invalid_input("clipboard text is not valid UTF-8"))?;
                Some(s)
            }
            None => None,
        };
        Ok(ClipboardText::new(rev, text))
    }

    fn read_format_with_revision(&self, mime: &str) -> Result<ClipboardRead, OsError> {
        let inner = self.get_inner()?;
        let rev = inner.sync_external_owner()?;
        if inner.we_own.load(Ordering::Acquire) {
            let guard = inner
                .entries
                .lock()
                .map_err(|_| OsError::action_failed("clipboard entries lock poisoned"))?;
            let data = guard
                .iter()
                .find(|e| e.mime() == mime)
                .map(|e| e.data().clone());
            return Ok(ClipboardRead::new(rev, data));
        }
        let reader = inner
            .reader_conn
            .lock()
            .map_err(|_| OsError::action_failed("clipboard reader lock poisoned"))?;
        let target = if mime == "text/plain" || mime == "text/plain;charset=utf-8" {
            inner.atoms.utf8_string
        } else {
            reader.intern_atom(false, mime.as_bytes())?.reply()?.atom
        };
        let Some((_, data)) = read_x11_selection(
            &reader,
            inner.reader_win,
            &inner.atoms,
            target,
            DEFAULT_MAX_CLIPBOARD_BYTES,
        )?
        else {
            return Ok(ClipboardRead::new(rev, None));
        };
        validate_clipboard_len(data.len(), "clipboard payload")?;
        Ok(ClipboardRead::new(rev, Some(SharedBytes::from_vec(data))))
    }

    fn write_text(
        &self,
        text: &str,
        options: ClipboardWriteOptions,
    ) -> Result<ClipboardRevision, OsError> {
        validate_clipboard_len(text.len(), "clipboard text")?;
        let entry = ClipboardEntry::new(
            "text/plain",
            SharedBytes::from_vec(text.as_bytes().to_vec()),
        );
        self.write_entries_with_options(&[entry], options)
    }

    fn write_entries_with_options(
        &self,
        entries: &[ClipboardEntry],
        _options: ClipboardWriteOptions,
    ) -> Result<ClipboardRevision, OsError> {
        validate_entries_size(entries)?;
        let inner = self.get_inner()?;
        let _guard = inner
            .write_lock
            .lock()
            .map_err(|_| OsError::action_failed("clipboard write lock poisoned"))?;
        inner.set_owned_entries(entries.to_vec())
    }

    fn clear(&self) -> Result<ClipboardRevision, OsError> {
        let inner = self.get_inner()?;
        let _guard = inner
            .write_lock
            .lock()
            .map_err(|_| OsError::action_failed("clipboard write lock poisoned"))?;
        {
            let mut entries = inner
                .entries
                .lock()
                .map_err(|_| OsError::action_failed("clipboard entries lock poisoned"))?;
            entries.clear();
        }
        inner.we_own.store(false, Ordering::Release);
        inner
            .owner_conn
            .set_selection_owner(0u32, inner.atoms.clipboard, CURRENT_TIME)?;
        inner.owner_conn.flush()?;
        let rev = inner
            .revision
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1);
        Ok(ClipboardRevision::from_raw(rev))
    }

    fn snapshot(&self, max_total_bytes: usize) -> Result<ClipboardSnapshot, OsError> {
        let cap = max_total_bytes.min(DEFAULT_MAX_CLIPBOARD_BYTES);
        let formats = self.available_formats()?;
        let rev = formats.revision();
        let mut entries = Vec::new();
        let mut total = 0usize;
        let mut complete = true;
        for mime in formats.formats() {
            let read = self.read_format_with_revision(mime)?;
            if let Some(data) = read.into_data() {
                if total.saturating_add(data.len()) > cap {
                    complete = false;
                    break;
                }
                total = total.saturating_add(data.len());
                entries.push(ClipboardEntry::new(mime.clone(), data));
            }
        }
        Ok(ClipboardSnapshot::new(rev, entries, complete))
    }

    fn restore_if_revision(
        &self,
        snapshot: &ClipboardSnapshot,
        expected_revision: ClipboardRevision,
    ) -> Result<bool, OsError> {
        let inner = self.get_inner()?;
        let _guard = inner
            .write_lock
            .lock()
            .map_err(|_| OsError::action_failed("clipboard write lock poisoned"))?;
        let current = inner.sync_external_owner()?;
        if current != expected_revision {
            return Ok(false);
        }
        if snapshot.entries().is_empty() {
            let mut entries = inner
                .entries
                .lock()
                .map_err(|_| OsError::action_failed("clipboard entries lock poisoned"))?;
            entries.clear();
            inner.we_own.store(false, Ordering::Release);
            inner
                .owner_conn
                .set_selection_owner(0u32, inner.atoms.clipboard, CURRENT_TIME)?;
            inner.owner_conn.flush()?;
            inner.revision.fetch_add(1, Ordering::AcqRel);
        } else {
            inner.set_owned_entries(snapshot.entries().to_vec())?;
        }
        Ok(true)
    }
}
