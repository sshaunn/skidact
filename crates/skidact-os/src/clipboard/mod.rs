#[cfg(target_os = "macos")]
mod macos;

#[cfg(target_os = "macos")]
pub use macos::MacOsClipboard;

use serde::{Deserialize, Serialize};

use crate::error::OsError;

/// Default maximum total bytes read during a clipboard snapshot (16 MiB).
pub const DEFAULT_MAX_CLIPBOARD_BYTES: usize = 16 * 1024 * 1024;

/// Sensitivity marker attached to clipboard writes.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClipboardSensitivity {
    Normal,
    Transient,
    Concealed,
}

/// Options controlling how text is written to the clipboard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardWriteOptions {
    pub sensitivity: ClipboardSensitivity,
}

impl Default for ClipboardWriteOptions {
    fn default() -> Self {
        Self {
            sensitivity: ClipboardSensitivity::Normal,
        }
    }
}

/// Single UTI-typed payload captured in a clipboard snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardEntry {
    pub uti: String,
    pub data: Vec<u8>,
}

/// Bounded snapshot of clipboard contents for compare-and-swap restoration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardSnapshot {
    pub change_count: i64,
    pub entries: Vec<ClipboardEntry>,
    pub complete: bool,
}

pub(crate) fn is_promise_uti(uti: &str) -> bool {
    let lower = uti.to_ascii_lowercase();
    lower.contains("promise") || lower.starts_with("com.apple.nsfilepromise")
}

/// Cross-platform clipboard interface with CAS snapshot/restore support.
pub trait Clipboard: Send + Sync {
    fn change_count(&self) -> Result<i64, OsError>;
    fn available_utis(&self) -> Result<(i64, Vec<String>), OsError>;
    fn read_text(&self) -> Result<Option<String>, OsError> {
        Ok(self.read_text_with_count()?.1)
    }
    fn read_text_with_count(&self) -> Result<(i64, Option<String>), OsError>;
    fn read_uti(&self, uti: &str) -> Result<Option<Vec<u8>>, OsError> {
        Ok(self.read_uti_with_count(uti)?.1)
    }
    fn read_uti_with_count(&self, uti: &str) -> Result<(i64, Option<Vec<u8>>), OsError>;
    fn write_text(&self, text: &str, options: ClipboardWriteOptions) -> Result<i64, OsError>;
    fn write_entries_with_options(
        &self,
        entries: &[ClipboardEntry],
        options: ClipboardWriteOptions,
    ) -> Result<i64, OsError>;
    fn write_entries(&self, entries: &[ClipboardEntry]) -> Result<i64, OsError> {
        self.write_entries_with_options(entries, ClipboardWriteOptions::default())
    }
    fn clear(&self) -> Result<i64, OsError>;
    fn snapshot(&self, max_total_bytes: usize) -> Result<ClipboardSnapshot, OsError>;
    fn restore_if_change_count(
        &self,
        snapshot: &ClipboardSnapshot,
        expected_change_count: i64,
    ) -> Result<bool, OsError>;
    fn restore_if_unchanged(&self, snapshot: &ClipboardSnapshot) -> Result<bool, OsError> {
        self.restore_if_change_count(snapshot, snapshot.change_count)
    }
}
