use std::sync::{Arc, Mutex};

use crate::clipboard::{
    Clipboard, ClipboardEntry, ClipboardSensitivity, ClipboardSnapshot, ClipboardWriteOptions,
};
use crate::error::OsError;

const UTF8_TEXT_UTI: &str = "public.utf8-plain-text";
const TRANSIENT_UTI: &str = "org.nspasteboard.TransientType";
const CONCEALED_UTI: &str = "org.nspasteboard.ConcealedType";

#[derive(Debug)]
struct MockClipboardState {
    change_count: i64,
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
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(MockClipboardState {
                change_count: 1,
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

    pub fn current_utis(&self) -> Vec<String> {
        self.state.lock().map_or_else(
            |_| Vec::new(),
            |g| g.entries.iter().map(|e| e.uti.clone()).collect(),
        )
    }
}

impl Clipboard for MockClipboard {
    fn change_count(&self) -> Result<i64, OsError> {
        self.state
            .lock()
            .map(|g| g.change_count)
            .map_err(|_| OsError::ActionFailed("mock clipboard mutex poisoned".into()))
    }

    fn read_text(&self) -> Result<Option<String>, OsError> {
        let g = self
            .state
            .lock()
            .map_err(|_| OsError::ActionFailed("mock clipboard mutex poisoned".into()))?;
        Ok(g.entries
            .iter()
            .find(|e| e.uti == UTF8_TEXT_UTI)
            .and_then(|e| String::from_utf8(e.data.clone()).ok()))
    }

    fn read_uti(&self, uti: &str) -> Result<Option<Vec<u8>>, OsError> {
        let g = self
            .state
            .lock()
            .map_err(|_| OsError::ActionFailed("mock clipboard mutex poisoned".into()))?;
        Ok(g.entries
            .iter()
            .find(|e| e.uti == uti)
            .map(|e| e.data.clone()))
    }

    fn write_entries(&self, entries: &[ClipboardEntry]) -> Result<i64, OsError> {
        let total: usize = entries.iter().map(|e| e.data.len()).sum();
        if total > crate::clipboard::DEFAULT_MAX_CLIPBOARD_BYTES {
            return Err(OsError::InvalidInput("clipboard entries exceed max".into()));
        }
        let mut g = self
            .state
            .lock()
            .map_err(|_| OsError::ActionFailed("mock clipboard mutex poisoned".into()))?;
        g.change_count = g.change_count.saturating_add(1);
        g.entries = entries.to_vec();
        g.has_promise = false;
        Ok(g.change_count)
    }

    fn write_text(&self, text: &str, options: ClipboardWriteOptions) -> Result<i64, OsError> {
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
        g.change_count = g.change_count.saturating_add(1);
        g.entries.clear();
        g.has_promise = false;
        g.entries.push(ClipboardEntry {
            uti: UTF8_TEXT_UTI.to_string(),
            data: text.as_bytes().to_vec(),
        });
        match options.sensitivity {
            ClipboardSensitivity::Normal => {}
            ClipboardSensitivity::Transient => g.entries.push(ClipboardEntry {
                uti: TRANSIENT_UTI.to_string(),
                data: Vec::new(),
            }),
            ClipboardSensitivity::Concealed => {
                g.entries.push(ClipboardEntry {
                    uti: CONCEALED_UTI.to_string(),
                    data: Vec::new(),
                });
                g.entries.push(ClipboardEntry {
                    uti: TRANSIENT_UTI.to_string(),
                    data: Vec::new(),
                });
            }
        }
        Ok(g.change_count)
    }

    fn clear(&self) -> Result<i64, OsError> {
        let mut g = self
            .state
            .lock()
            .map_err(|_| OsError::ActionFailed("mock clipboard mutex poisoned".into()))?;
        g.change_count = g.change_count.saturating_add(1);
        g.entries.clear();
        g.has_promise = false;
        Ok(g.change_count)
    }

    fn snapshot(&self, max_total_bytes: usize) -> Result<ClipboardSnapshot, OsError> {
        let g = self
            .state
            .lock()
            .map_err(|_| OsError::ActionFailed("mock clipboard mutex poisoned".into()))?;
        let mut entries = Vec::new();
        let mut complete = !g.has_promise;
        let mut total_bytes: usize = 0;

        for entry in &g.entries {
            if total_bytes.saturating_add(entry.data.len()) > max_total_bytes {
                complete = false;
                break;
            }
            total_bytes = total_bytes.saturating_add(entry.data.len());
            entries.push(entry.clone());
        }

        Ok(ClipboardSnapshot {
            change_count: g.change_count,
            entries,
            complete,
        })
    }

    fn restore_if_change_count(
        &self,
        snapshot: &ClipboardSnapshot,
        expected_change_count: i64,
    ) -> Result<bool, OsError> {
        if !snapshot.complete {
            return Ok(false);
        }
        let mut g = self
            .state
            .lock()
            .map_err(|_| OsError::ActionFailed("mock clipboard mutex poisoned".into()))?;
        if g.change_count != expected_change_count {
            return Ok(false);
        }
        g.change_count = g.change_count.saturating_add(1);
        g.entries = snapshot.entries.clone();
        g.has_promise = false;
        Ok(true)
    }
}
