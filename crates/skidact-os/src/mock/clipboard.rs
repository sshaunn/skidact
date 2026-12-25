use std::sync::{Arc, Mutex};

use skidact_core::SharedBytes;

use crate::clipboard::mime::{mime_to_uti, uti_to_mime};
use crate::clipboard::{
    Clipboard, ClipboardEntry, ClipboardRevision, ClipboardSensitivity, ClipboardSnapshot,
    ClipboardWriteOptions,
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
            |g| g.entries.iter().map(|e| mime_to_uti(&e.mime)).collect(),
        )
    }

    #[must_use]
    pub fn current_formats(&self) -> Vec<String> {
        self.state.lock().map_or_else(
            |_| Vec::new(),
            |g| g.entries.iter().map(|e| e.mime.clone()).collect(),
        )
    }
}

fn append_mock_sensitivity(entries: &mut Vec<ClipboardEntry>, sensitivity: ClipboardSensitivity) {
    match sensitivity {
        ClipboardSensitivity::Normal => {}
        ClipboardSensitivity::Transient => entries.push(ClipboardEntry {
            mime: TRANSIENT_MIME.to_string(),
            data: SharedBytes::from_static(b""),
        }),
        ClipboardSensitivity::Concealed => {
            entries.push(ClipboardEntry {
                mime: CONCEALED_MIME.to_string(),
                data: SharedBytes::from_static(b""),
            });
            entries.push(ClipboardEntry {
                mime: TRANSIENT_MIME.to_string(),
                data: SharedBytes::from_static(b""),
            });
        }
    }
}

impl Clipboard for MockClipboard {
    fn revision(&self) -> Result<ClipboardRevision, OsError> {
        self.state
            .lock()
            .map(|g| ClipboardRevision::from_raw(g.revision))
            .map_err(|_| OsError::ActionFailed("mock clipboard mutex poisoned".into()))
    }

    fn available_formats(&self) -> Result<(ClipboardRevision, Vec<String>), OsError> {
        let g = self
            .state
            .lock()
            .map_err(|_| OsError::ActionFailed("mock clipboard mutex poisoned".into()))?;
        Ok((
            ClipboardRevision::from_raw(g.revision),
            g.entries.iter().map(|e| e.mime.clone()).collect(),
        ))
    }

    fn read_text_with_revision(&self) -> Result<(ClipboardRevision, Option<String>), OsError> {
        let g = self
            .state
            .lock()
            .map_err(|_| OsError::ActionFailed("mock clipboard mutex poisoned".into()))?;
        let text = g
            .entries
            .iter()
            .find(|e| e.mime == TEXT_PLAIN_MIME)
            .and_then(|e| {
                std::str::from_utf8(e.data.as_slice())
                    .ok()
                    .map(ToOwned::to_owned)
            });
        if text
            .as_ref()
            .is_some_and(|t| t.len() > crate::clipboard::DEFAULT_MAX_CLIPBOARD_BYTES)
        {
            return Err(OsError::InvalidInput(
                "mock clipboard text exceeds max".into(),
            ));
        }
        Ok((ClipboardRevision::from_raw(g.revision), text))
    }

    fn read_format_with_revision(
        &self,
        mime: &str,
    ) -> Result<(ClipboardRevision, Option<SharedBytes>), OsError> {
        let g = self
            .state
            .lock()
            .map_err(|_| OsError::ActionFailed("mock clipboard mutex poisoned".into()))?;
        let uti = mime_to_uti(mime);
        if crate::clipboard::is_promise_uti(&uti) {
            return Ok((ClipboardRevision::from_raw(g.revision), None));
        }
        let norm_mime = uti_to_mime(&uti);
        let data = g
            .entries
            .iter()
            .find(|e| e.mime == mime || e.mime == norm_mime)
            .map(|e| e.data.clone());
        if data
            .as_ref()
            .is_some_and(|b| b.len() > crate::clipboard::DEFAULT_MAX_CLIPBOARD_BYTES)
        {
            return Err(OsError::InvalidInput(
                "mock clipboard format exceeds max".into(),
            ));
        }
        Ok((ClipboardRevision::from_raw(g.revision), data))
    }

    fn write_entries_with_options(
        &self,
        entries: &[ClipboardEntry],
        options: ClipboardWriteOptions,
    ) -> Result<ClipboardRevision, OsError> {
        let total: usize = entries
            .iter()
            .try_fold(0usize, |acc, e| acc.checked_add(e.data.len()))
            .ok_or_else(|| OsError::InvalidInput("clipboard entries size overflow".into()))?;
        if total > crate::clipboard::DEFAULT_MAX_CLIPBOARD_BYTES {
            return Err(OsError::InvalidInput("clipboard entries exceed max".into()));
        }
        let mut g = self
            .state
            .lock()
            .map_err(|_| OsError::ActionFailed("mock clipboard mutex poisoned".into()))?;
        g.revision = g.revision.saturating_add(1);
        g.entries = entries.to_vec();
        append_mock_sensitivity(&mut g.entries, options.sensitivity);
        g.has_promise = false;
        Ok(ClipboardRevision::from_raw(g.revision))
    }

    fn write_text(
        &self,
        text: &str,
        options: ClipboardWriteOptions,
    ) -> Result<ClipboardRevision, OsError> {
        if text.len() > crate::clipboard::DEFAULT_MAX_CLIPBOARD_BYTES {
            return Err(OsError::InvalidInput(format!(
                "clipboard text size {} exceeds max {}",
                text.len(),
                crate::clipboard::DEFAULT_MAX_CLIPBOARD_BYTES
            )));
        }
        let mut g = self
            .state
            .lock()
            .map_err(|_| OsError::ActionFailed("mock clipboard mutex poisoned".into()))?;
        g.revision = g.revision.saturating_add(1);
        g.entries.clear();
        g.has_promise = false;
        g.entries.push(ClipboardEntry {
            mime: TEXT_PLAIN_MIME.to_string(),
            data: SharedBytes::from(text.as_bytes().to_vec()),
        });
        append_mock_sensitivity(&mut g.entries, options.sensitivity);
        Ok(ClipboardRevision::from_raw(g.revision))
    }

    fn clear(&self) -> Result<ClipboardRevision, OsError> {
        let mut g = self
            .state
            .lock()
            .map_err(|_| OsError::ActionFailed("mock clipboard mutex poisoned".into()))?;
        g.revision = g.revision.saturating_add(1);
        g.entries.clear();
        g.has_promise = false;
        Ok(ClipboardRevision::from_raw(g.revision))
    }

    fn snapshot(&self, max_total_bytes: usize) -> Result<ClipboardSnapshot, OsError> {
        let cap = max_total_bytes.min(crate::clipboard::DEFAULT_MAX_CLIPBOARD_BYTES);
        let g = self
            .state
            .lock()
            .map_err(|_| OsError::ActionFailed("mock clipboard mutex poisoned".into()))?;
        let mut entries = Vec::new();
        let mut complete = !g.has_promise;
        let mut total_bytes: usize = 0;

        for entry in &g.entries {
            if total_bytes.saturating_add(entry.data.len()) > cap {
                complete = false;
                break;
            }
            total_bytes = total_bytes.saturating_add(entry.data.len());
            entries.push(entry.clone());
        }

        Ok(ClipboardSnapshot {
            revision: ClipboardRevision::from_raw(g.revision),
            entries,
            complete,
        })
    }

    fn restore_if_revision(
        &self,
        snapshot: &ClipboardSnapshot,
        expected_revision: ClipboardRevision,
    ) -> Result<bool, OsError> {
        if !snapshot.complete {
            return Ok(false);
        }
        let mut g = self
            .state
            .lock()
            .map_err(|_| OsError::ActionFailed("mock clipboard mutex poisoned".into()))?;
        if ClipboardRevision::from_raw(g.revision) != expected_revision {
            return Ok(false);
        }
        g.revision = g.revision.saturating_add(1);
        g.entries = snapshot.entries.clone();
        g.has_promise = false;
        Ok(true)
    }
}
