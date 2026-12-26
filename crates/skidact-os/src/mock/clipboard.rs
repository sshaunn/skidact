use std::sync::{Arc, Mutex, MutexGuard};

use skidact_core::SharedBytes;

use crate::clipboard::mime::{mime_to_uti, uti_to_mime};
use crate::clipboard::{
    Clipboard, ClipboardEntry, ClipboardFormats, ClipboardRead, ClipboardRevision,
    ClipboardSensitivity, ClipboardSnapshot, ClipboardText, ClipboardWriteOptions,
    DEFAULT_MAX_CLIPBOARD_BYTES, is_promise_uti, validate_clipboard_len, validate_entries_size,
};
use crate::error::OsError;

const TEXT_PLAIN_MIME: &str = "text/plain";
const TRANSIENT_MIME: &str = "application/x-apple-uti.org.nspasteboard.TransientType";
const CONCEALED_MIME: &str = "application/x-apple-uti.org.nspasteboard.ConcealedType";

#[derive(Debug)]
struct MockClipboardState {
    revision: u64,
    entries: Vec<ClipboardEntry>,
    has_promise: bool,
}

/// Deterministic in-memory [`Clipboard`] backend for tests.
#[derive(Debug, Clone)]
pub struct MockClipboard {
    state: Arc<Mutex<MockClipboardState>>,
}

impl Default for MockClipboard {
    fn default() -> Self {
        Self::new()
    }
}

impl MockClipboard {
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(MockClipboardState {
                revision: 1,
                entries: Vec::new(),
                has_promise: false,
            })),
        }
    }

    pub fn set_has_promise(&self, has_promise: bool) {
        if let Ok(mut g) = self.state.lock() {
            g.has_promise = has_promise;
        }
    }

    #[must_use]
    pub fn current_utis(&self) -> Vec<String> {
        self.state.lock().map_or_else(
            |_| Vec::new(),
            |g| g.entries.iter().map(|e| mime_to_uti(e.mime())).collect(),
        )
    }

    #[must_use]
    pub fn current_formats(&self) -> Vec<String> {
        self.state.lock().map_or_else(
            |_| Vec::new(),
            |g| g.entries.iter().map(|e| e.mime().to_string()).collect(),
        )
    }

    fn lock(&self) -> Result<MutexGuard<'_, MockClipboardState>, OsError> {
        self.state
            .lock()
            .map_err(|_| OsError::action_failed("mock clipboard mutex poisoned"))
    }
}

fn append_mock_sensitivity(entries: &mut Vec<ClipboardEntry>, sensitivity: ClipboardSensitivity) {
    match sensitivity {
        ClipboardSensitivity::Normal => {}
        ClipboardSensitivity::Transient => entries.push(ClipboardEntry::new(
            TRANSIENT_MIME,
            SharedBytes::from_static(b""),
        )),
        ClipboardSensitivity::Concealed => {
            entries.push(ClipboardEntry::new(
                CONCEALED_MIME,
                SharedBytes::from_static(b""),
            ));
            entries.push(ClipboardEntry::new(
                TRANSIENT_MIME,
                SharedBytes::from_static(b""),
            ));
        }
    }
}

impl Clipboard for MockClipboard {
    fn revision(&self) -> Result<ClipboardRevision, OsError> {
        Ok(ClipboardRevision::from_raw(self.lock()?.revision))
    }

    fn available_formats(&self) -> Result<ClipboardFormats, OsError> {
        let g = self.lock()?;
        Ok(ClipboardFormats::new(
            ClipboardRevision::from_raw(g.revision),
            g.entries.iter().map(|e| e.mime().to_string()).collect(),
        ))
    }

    fn read_text_with_revision(&self) -> Result<ClipboardText, OsError> {
        let g = self.lock()?;
        let text = g
            .entries
            .iter()
            .find(|e| e.mime() == TEXT_PLAIN_MIME)
            .and_then(|e| {
                std::str::from_utf8(e.data().as_slice())
                    .ok()
                    .map(ToOwned::to_owned)
            });
        if let Some(t) = &text {
            validate_clipboard_len(t.len(), "mock clipboard text")?;
        }
        Ok(ClipboardText::new(
            ClipboardRevision::from_raw(g.revision),
            text,
        ))
    }

    fn read_format_with_revision(&self, mime: &str) -> Result<ClipboardRead, OsError> {
        let g = self.lock()?;
        let uti = mime_to_uti(mime);
        if is_promise_uti(&uti) {
            return Ok(ClipboardRead::new(
                ClipboardRevision::from_raw(g.revision),
                None,
            ));
        }
        let norm_mime = uti_to_mime(&uti);
        let data = g
            .entries
            .iter()
            .find(|e| e.mime() == mime || e.mime() == norm_mime)
            .map(|e| e.data().clone());
        if let Some(b) = &data {
            validate_clipboard_len(b.len(), "mock clipboard format")?;
        }
        Ok(ClipboardRead::new(
            ClipboardRevision::from_raw(g.revision),
            data,
        ))
    }

    fn write_entries_with_options(
        &self,
        entries: &[ClipboardEntry],
        options: ClipboardWriteOptions,
    ) -> Result<ClipboardRevision, OsError> {
        validate_entries_size(entries)?;
        let mut g = self.lock()?;
        g.revision = g.revision.saturating_add(1);
        g.entries = entries.to_vec();
        append_mock_sensitivity(&mut g.entries, options.sensitivity());
        g.has_promise = false;
        Ok(ClipboardRevision::from_raw(g.revision))
    }

    fn write_text(
        &self,
        text: &str,
        options: ClipboardWriteOptions,
    ) -> Result<ClipboardRevision, OsError> {
        validate_clipboard_len(text.len(), "clipboard text")?;
        self.write_entries_with_options(
            &[ClipboardEntry::new(
                TEXT_PLAIN_MIME,
                SharedBytes::from(text.as_bytes().to_vec()),
            )],
            options,
        )
    }

    fn clear(&self) -> Result<ClipboardRevision, OsError> {
        let mut g = self.lock()?;
        g.revision = g.revision.saturating_add(1);
        g.entries.clear();
        g.has_promise = false;
        Ok(ClipboardRevision::from_raw(g.revision))
    }

    fn snapshot(&self, max_total_bytes: usize) -> Result<ClipboardSnapshot, OsError> {
        let cap = max_total_bytes.min(DEFAULT_MAX_CLIPBOARD_BYTES);
        let g = self.lock()?;
        let mut entries = Vec::new();
        let mut complete = !g.has_promise;
        let mut total_bytes: usize = 0;

        for entry in &g.entries {
            if total_bytes.saturating_add(entry.data().len()) > cap {
                complete = false;
                break;
            }
            total_bytes = total_bytes.saturating_add(entry.data().len());
            entries.push(entry.clone());
        }

        Ok(ClipboardSnapshot::new(
            ClipboardRevision::from_raw(g.revision),
            entries,
            complete,
        ))
    }

    fn restore_if_revision(
        &self,
        snapshot: &ClipboardSnapshot,
        expected_revision: ClipboardRevision,
    ) -> Result<bool, OsError> {
        if !snapshot.complete() {
            return Ok(false);
        }
        let mut g = self.lock()?;
        if ClipboardRevision::from_raw(g.revision) != expected_revision {
            return Ok(false);
        }
        g.revision = g.revision.saturating_add(1);
        g.entries = snapshot.entries().to_vec();
        g.has_promise = false;
        Ok(true)
    }
}
