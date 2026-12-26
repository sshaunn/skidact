use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;

use skidact_core::SharedBytes;
use x11rb::CURRENT_TIME;
use x11rb::connection::Connection as _;
use x11rb::protocol::xproto::{
    CLIENT_MESSAGE_EVENT, ClientMessageData, ClientMessageEvent, ConnectionExt as _, EventMask,
};
use x11rb::rust_connection::RustConnection;

use crate::clipboard::linux_x11::{
    Atoms, create_hidden_window, owner_loop, parse_targets_formats, read_owner_tag,
    read_x11_selection,
};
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
    last_ext_sig: Mutex<(u32, u64)>,
    we_own: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    thread: Mutex<Option<JoinHandle<()>>>,
    write_lock: Mutex<()>,
}

fn lock_m<'a, T>(m: &'a Mutex<T>, label: &str) -> Result<MutexGuard<'a, T>, OsError> {
    m.lock()
        .map_err(|_| OsError::action_failed(format!("{label} lock poisoned")))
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

        let (tc, te, tr, to, ts) = (
            owner_conn.clone(),
            entries.clone(),
            revision.clone(),
            we_own.clone(),
            stop.clone(),
        );
        let thread = std::thread::Builder::new()
            .name("skidact-x11-clipboard".into())
            .spawn(move || owner_loop(tc, owner_win, atoms, te, tr, to, ts))
            .map_err(|e| OsError::action_failed(format!("spawn clipboard thread: {e}")))?;

        Ok(Self {
            owner_conn,
            owner_win,
            reader_conn: Mutex::new(reader_conn),
            reader_win,
            atoms,
            entries,
            revision,
            last_ext_sig: Mutex::new((0, 0)),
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
            if let Ok(mut sig) = self.last_ext_sig.lock() {
                *sig = (0, 0);
            }
        } else {
            self.we_own.store(false, Ordering::Release);
            let tag = if owner == 0 {
                0
            } else {
                self.reader_conn
                    .lock()
                    .map(|r| read_owner_tag(&r, self.reader_win, &self.atoms))
                    .unwrap_or(0)
            };
            let mut sig = lock_m(&self.last_ext_sig, "clipboard sig")?;
            if *sig != (owner, tag) {
                *sig = (owner, tag);
                self.revision.fetch_add(1, Ordering::AcqRel);
            }
        }
        Ok(ClipboardRevision::from_raw(
            self.revision.load(Ordering::Acquire),
        ))
    }

    fn publish_owner(&self, owner: u32, we_own: bool) -> Result<ClipboardRevision, OsError> {
        self.we_own.store(we_own, Ordering::Release);
        if let Ok(mut sig) = self.last_ext_sig.lock() {
            *sig = (0, 0);
        }
        self.owner_conn
            .set_selection_owner(owner, self.atoms.clipboard, CURRENT_TIME)?;
        self.owner_conn.flush()?;
        let rev = self
            .revision
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1);
        Ok(ClipboardRevision::from_raw(rev))
    }

    fn set_owned_entries(
        &self,
        new_entries: Vec<ClipboardEntry>,
    ) -> Result<ClipboardRevision, OsError> {
        *lock_m(&self.entries, "clipboard entries")? = new_entries;
        self.publish_owner(self.owner_win, true)
    }

    fn clear_owned(&self) -> Result<ClipboardRevision, OsError> {
        lock_m(&self.entries, "clipboard entries")?.clear();
        self.publish_owner(0, false)
    }

    fn signal_stop(&self) {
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
    }

    fn shutdown(&self) {
        self.signal_stop();
        if let Ok(mut guard) = self.thread.lock()
            && let Some(h) = guard.take()
        {
            let _ = h.join();
        }
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.signal_stop();
    }
}

/// Native Linux X11 clipboard backed by a dedicated selection-owner thread.
pub struct LinuxClipboard {
    inner: Mutex<Option<Arc<Inner>>>,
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
            inner: Mutex::new(None),
        }
    }

    fn get_inner(&self) -> Result<Arc<Inner>, OsError> {
        let mut guard = lock_m(&self.inner, "clipboard init")?;
        if let Some(ref inner) = *guard {
            return Ok(Arc::clone(inner));
        }
        let inner = Arc::new(Inner::new()?);
        *guard = Some(Arc::clone(&inner));
        Ok(inner)
    }

    /// Stops the background X11 selection-owner thread and joins it deterministically.
    pub fn shutdown(&self) {
        if let Some(inner) = self.inner.lock().ok().and_then(|mut g| g.take()) {
            inner.shutdown();
        }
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
            let guard = lock_m(&inner.entries, "clipboard entries")?;
            return Ok(ClipboardFormats::new(
                rev,
                guard.iter().map(|e| e.mime().to_string()).collect(),
            ));
        }
        let reader = lock_m(&inner.reader_conn, "clipboard reader")?;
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
        Ok(ClipboardFormats::new(
            rev,
            parse_targets_formats(&reader, &inner.atoms, &raw),
        ))
    }

    fn read_text_with_revision(&self) -> Result<ClipboardText, OsError> {
        let read = self.read_format_with_revision("text/plain")?;
        let rev = read.revision();
        let text = read
            .into_data()
            .map(|b| {
                String::from_utf8(b.to_vec())
                    .map_err(|_| OsError::invalid_input("clipboard text is not valid UTF-8"))
            })
            .transpose()?;
        Ok(ClipboardText::new(rev, text))
    }

    fn read_format_with_revision(&self, mime: &str) -> Result<ClipboardRead, OsError> {
        let inner = self.get_inner()?;
        let rev = inner.sync_external_owner()?;
        if inner.we_own.load(Ordering::Acquire) {
            let guard = lock_m(&inner.entries, "clipboard entries")?;
            let data = guard
                .iter()
                .find(|e| e.mime() == mime)
                .map(|e| e.data().clone());
            return Ok(ClipboardRead::new(rev, data));
        }
        let reader = lock_m(&inner.reader_conn, "clipboard reader")?;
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
        Ok(ClipboardRead::new(rev, Some(SharedBytes::from(data))))
    }

    fn write_text(
        &self,
        text: &str,
        options: ClipboardWriteOptions,
    ) -> Result<ClipboardRevision, OsError> {
        validate_clipboard_len(text.len(), "clipboard text")?;
        let entry = ClipboardEntry::new("text/plain", SharedBytes::from(text.as_bytes().to_vec()));
        self.write_entries_with_options(&[entry], options)
    }

    fn write_entries_with_options(
        &self,
        entries: &[ClipboardEntry],
        _options: ClipboardWriteOptions,
    ) -> Result<ClipboardRevision, OsError> {
        validate_entries_size(entries)?;
        let inner = self.get_inner()?;
        let _guard = lock_m(&inner.write_lock, "clipboard write")?;
        inner.set_owned_entries(entries.to_vec())
    }

    fn clear(&self) -> Result<ClipboardRevision, OsError> {
        let inner = self.get_inner()?;
        let _guard = lock_m(&inner.write_lock, "clipboard write")?;
        inner.clear_owned()
    }

    fn snapshot(&self, max_total_bytes: usize) -> Result<ClipboardSnapshot, OsError> {
        let cap = max_total_bytes.min(DEFAULT_MAX_CLIPBOARD_BYTES);
        let formats = self.available_formats()?;
        let rev = formats.revision();
        let mut entries = Vec::new();
        let mut total = 0usize;
        let mut complete = true;
        for mime in formats.formats() {
            if let Some(data) = self.read_format_with_revision(mime)?.into_data() {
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
        if !snapshot.complete() {
            return Err(OsError::invalid_input("incomplete clipboard snapshot"));
        }
        let inner = self.get_inner()?;
        let _guard = lock_m(&inner.write_lock, "clipboard write")?;
        if inner.sync_external_owner()? != expected_revision {
            return Ok(false);
        }
        if snapshot.entries().is_empty() {
            inner.clear_owned()?;
        } else {
            inner.set_owned_entries(snapshot.entries().to_vec())?;
        }
        Ok(true)
    }
}
