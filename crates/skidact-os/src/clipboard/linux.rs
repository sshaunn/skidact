use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;

use skidact_core::SharedBytes;
use x11rb::CURRENT_TIME;
use x11rb::connection::Connection as _;
use x11rb::protocol::xproto::ConnectionExt as _;
use x11rb::rust_connection::RustConnection;

use crate::clipboard::linux_x11::{
    Atoms, OwnerLoopCtx, TransferMap, clear_transfers, create_hidden_window, owner_loop,
    parse_targets_formats, read_owner_tag, read_x11_selection, send_stop_message,
};
use crate::clipboard::{
    Clipboard, ClipboardEntry, ClipboardFormats, ClipboardRead, ClipboardRevision,
    ClipboardSnapshot, ClipboardText, ClipboardWriteOptions, DEFAULT_MAX_CLIPBOARD_BYTES,
    validate_clipboard_len, validate_entries_size,
};
use crate::error::{OsError, OsErrorKind};
use crate::platform::linux_x11::intern_atom;

struct Inner {
    owner_conn: Arc<RustConnection>,
    owner_win: u32,
    reader_conn: Mutex<RustConnection>,
    reader_win: u32,
    atoms: Atoms,
    entries: Arc<Mutex<Vec<ClipboardEntry>>>,
    transfers: Arc<Mutex<TransferMap>>,
    revision: Arc<AtomicU64>,
    last_ext_sig: Mutex<Option<(u32, u64)>>,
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
        let (owner_conn, _, owner_root) = crate::platform::linux_x11::connect_x11_root()?;
        let owner_win = create_hidden_window(&owner_conn, owner_root)?;
        let atoms = Atoms::intern(&owner_conn)?;
        let owner_conn = Arc::new(owner_conn);
        let (reader_conn, _, reader_root) = crate::platform::linux_x11::connect_x11_root()?;
        let reader_win = create_hidden_window(&reader_conn, reader_root)?;

        let entries = Arc::new(Mutex::new(Vec::new()));
        let transfers = Arc::new(Mutex::new(TransferMap::new()));
        let revision = Arc::new(AtomicU64::new(1));
        let we_own = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let loop_ctx = OwnerLoopCtx {
            conn: owner_conn.clone(),
            owner_win,
            atoms,
            entries: entries.clone(),
            transfers: transfers.clone(),
            revision: revision.clone(),
            we_own: we_own.clone(),
            stop: stop.clone(),
        };
        let thread = std::thread::Builder::new()
            .name("skidact-x11-clipboard".into())
            .spawn(move || owner_loop(loop_ctx))
            .map_err(|e| OsError::action_failed(format!("spawn clipboard thread: {e}")))?;
        Ok(Self {
            owner_conn,
            owner_win,
            reader_conn: Mutex::new(reader_conn),
            reader_win,
            atoms,
            entries,
            transfers,
            revision,
            last_ext_sig: Mutex::new(None),
            we_own,
            stop,
            thread: Mutex::new(Some(thread)),
            write_lock: Mutex::new(()),
        })
    }

    fn reset_ext_sig(&self, val: Option<(u32, u64)>) {
        if let Ok(mut sig) = self.last_ext_sig.lock() {
            *sig = val;
        }
    }

    fn sync_external_owner(&self) -> Result<ClipboardRevision, OsError> {
        let owner = self
            .owner_conn
            .get_selection_owner(self.atoms.clipboard)
            .map_err(OsError::from_x11_conn)?
            .reply()
            .map_err(OsError::from_x11_reply)?
            .owner;
        if owner == self.owner_win {
            self.we_own.store(true, Ordering::Release);
            self.reset_ext_sig(None);
            return Ok(ClipboardRevision::from_raw(
                self.revision.load(Ordering::Acquire),
            ));
        }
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
        if *sig != Some((owner, tag)) {
            *sig = Some((owner, tag));
            self.revision.fetch_add(1, Ordering::AcqRel);
        }
        Ok(ClipboardRevision::from_raw(
            self.revision.load(Ordering::Acquire),
        ))
    }

    fn publish_owner(&self, owner: u32, we_own: bool) -> Result<ClipboardRevision, OsError> {
        self.we_own.store(we_own, Ordering::Release);
        self.reset_ext_sig(if we_own { None } else { Some((0, 0)) });
        self.owner_conn
            .set_selection_owner(owner, self.atoms.clipboard, CURRENT_TIME)
            .map_err(OsError::from_x11_conn)?;
        self.owner_conn.flush().map_err(OsError::from_x11_conn)?;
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
        clear_transfers(&self.owner_conn, &self.transfers);
        *lock_m(&self.entries, "clipboard entries")? = new_entries;
        self.publish_owner(self.owner_win, true)
    }

    fn clear_owned(&self) -> Result<ClipboardRevision, OsError> {
        clear_transfers(&self.owner_conn, &self.transfers);
        lock_m(&self.entries, "clipboard entries")?.clear();
        self.publish_owner(0, false)
    }

    fn with_write_lock<T>(
        &self,
        f: impl FnOnce(&Self) -> Result<T, OsError>,
    ) -> Result<T, OsError> {
        let _guard = lock_m(&self.write_lock, "clipboard write")?;
        f(self)
    }

    fn signal_stop(&self) {
        self.stop.store(true, Ordering::Release);
        send_stop_message(&self.owner_conn, self.owner_win, self.atoms.stop);
    }

    fn shutdown(&self) {
        self.signal_stop();
        if let Some(h) = self.thread.lock().ok().and_then(|mut g| g.take()) {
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
    fn read_owned_or_x11<T>(
        &self,
        owned: impl FnOnce(&[ClipboardEntry]) -> T,
        x11: impl FnOnce(&RustConnection, u32, &Atoms) -> Result<T, OsError>,
    ) -> Result<(ClipboardRevision, T), OsError> {
        let inner = self.get_inner()?;
        let rev = inner.sync_external_owner()?;
        if inner.we_own.load(Ordering::Acquire) {
            let guard = lock_m(&inner.entries, "clipboard entries")?;
            return Ok((rev, owned(&guard)));
        }
        let reader = lock_m(&inner.reader_conn, "clipboard reader")?;
        let val = x11(&reader, inner.reader_win, &inner.atoms)?;
        Ok((rev, val))
    }
}

impl Clipboard for LinuxClipboard {
    fn revision(&self) -> Result<ClipboardRevision, OsError> {
        self.get_inner()?.sync_external_owner()
    }

    fn available_formats(&self) -> Result<ClipboardFormats, OsError> {
        let (rev, formats) = self.read_owned_or_x11(
            |entries| entries.iter().map(|e| e.mime().to_string()).collect(),
            |reader, win, atoms| {
                let raw = read_x11_selection(reader, win, atoms, atoms.targets, 64 * 1024)?;
                Ok(raw.map_or_else(Vec::new, |(_, r)| parse_targets_formats(reader, atoms, &r)))
            },
        )?;
        Ok(ClipboardFormats::new(rev, formats))
    }

    fn read_text_with_revision(&self) -> Result<ClipboardText, OsError> {
        let read = self.read_format_with_revision("text/plain")?;
        let rev = read.revision();
        let text = read
            .into_data()
            .map(|b| str::from_utf8(&b).map(str::to_owned))
            .transpose()
            .map_err(|_| OsError::invalid_input("clipboard text is not valid UTF-8"))?;
        Ok(ClipboardText::new(rev, text))
    }

    fn read_format_with_revision(&self, mime: &str) -> Result<ClipboardRead, OsError> {
        let (rev, data) = self.read_owned_or_x11(
            |entries| {
                entries
                    .iter()
                    .find(|e| e.mime() == mime)
                    .map(|e| e.data().clone())
            },
            |reader, win, atoms| {
                let target = if mime == "text/plain" || mime == "text/plain;charset=utf-8" {
                    atoms.utf8_string
                } else {
                    intern_atom(reader, mime.as_bytes())?
                };
                let Some((_, data)) =
                    read_x11_selection(reader, win, atoms, target, DEFAULT_MAX_CLIPBOARD_BYTES)?
                else {
                    return Ok(None);
                };
                validate_clipboard_len(data.len(), "clipboard payload")?;
                Ok(Some(SharedBytes::from(data)))
            },
        )?;
        Ok(ClipboardRead::new(rev, data))
    }

    fn write_entries_with_options(
        &self,
        entries: &[ClipboardEntry],
        _options: ClipboardWriteOptions,
    ) -> Result<ClipboardRevision, OsError> {
        validate_entries_size(entries)?;
        self.get_inner()?
            .with_write_lock(|i| i.set_owned_entries(entries.to_vec()))
    }

    fn clear(&self) -> Result<ClipboardRevision, OsError> {
        self.get_inner()?.with_write_lock(Inner::clear_owned)
    }

    fn snapshot(&self, max_total_bytes: usize) -> Result<ClipboardSnapshot, OsError> {
        let cap = max_total_bytes.min(DEFAULT_MAX_CLIPBOARD_BYTES);
        for _ in 0..2 {
            let formats = self.available_formats()?;
            let rev = formats.revision();
            let mut entries = Vec::new();
            let mut total = 0usize;
            let mut complete = true;
            for mime in formats.formats() {
                match self.read_format_with_revision(mime) {
                    Ok(read) => match read.into_data() {
                        Some(data) if total.saturating_add(data.len()) > cap => {
                            complete = false;
                            break;
                        }
                        Some(data) => {
                            total = total.saturating_add(data.len());
                            entries.push(ClipboardEntry::new(mime.clone(), data));
                        }
                        None => complete = false,
                    },
                    Err(e) if e.kind() == OsErrorKind::InvalidInput => complete = false,
                    Err(e) => return Err(e),
                }
            }
            if self.revision()? == rev {
                return Ok(ClipboardSnapshot::new(rev, entries, complete));
            }
        }
        Err(OsError::action_failed(
            "clipboard changed concurrently during snapshot",
        ))
    }

    fn restore_if_revision(
        &self,
        snapshot: &ClipboardSnapshot,
        expected_revision: ClipboardRevision,
    ) -> Result<bool, OsError> {
        if !snapshot.complete() {
            return Err(OsError::invalid_input("incomplete clipboard snapshot"));
        }
        self.get_inner()?.with_write_lock(|i| {
            if i.sync_external_owner()? != expected_revision {
                return Ok(false);
            }
            if snapshot.entries().is_empty() {
                i.clear_owned()?;
            } else {
                i.set_owned_entries(snapshot.entries().to_vec())?;
            }
            Ok(true)
        })
    }
}
