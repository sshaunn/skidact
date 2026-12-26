#[cfg(target_os = "macos")]
mod macos;
pub mod mime;

use core::fmt;

use skidact_core::SharedBytes;

#[cfg(not(target_os = "macos"))]
pub use crate::stub::StubClipboard as NativeClipboard;
#[cfg(target_os = "macos")]
pub use macos::{MacOsClipboard, MacOsClipboard as NativeClipboard};

use crate::error::OsError;

/// Default maximum total bytes read during a clipboard snapshot (16 MiB).
pub const DEFAULT_MAX_CLIPBOARD_BYTES: usize = 16 * 1024 * 1024;

/// Opaque cross-platform clipboard revision token for compare-and-swap restoration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ClipboardRevision(u64);

impl ClipboardRevision {
    #[must_use]
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn as_raw(&self) -> u64 {
        self.0
    }
}

impl fmt::Display for ClipboardRevision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Sensitivity marker attached to clipboard writes.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum ClipboardSensitivity {
    Normal,
    Transient,
    Concealed,
}

/// Options controlling how text is written to the clipboard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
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

/// Single MIME-typed payload captured in a clipboard snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ClipboardEntry {
    pub mime: String,
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_bytes"))]
    pub data: SharedBytes,
}

/// Bounded snapshot of clipboard contents for compare-and-swap restoration.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ClipboardSnapshot {
    pub revision: ClipboardRevision,
    pub entries: Vec<ClipboardEntry>,
    pub complete: bool,
}

#[cfg(any(target_os = "macos", feature = "mock"))]
pub(crate) fn is_promise_uti(uti: &str) -> bool {
    let lower = uti.to_ascii_lowercase();
    lower.contains("promise") || lower.starts_with("com.apple.nsfilepromise")
}

#[cfg(any(target_os = "macos", feature = "mock"))]
pub(crate) fn validate_clipboard_len(len: usize, label: &str) -> Result<(), OsError> {
    if len > DEFAULT_MAX_CLIPBOARD_BYTES {
        return Err(OsError::InvalidInput(format!(
            "{label} size {len} exceeds max {DEFAULT_MAX_CLIPBOARD_BYTES}"
        )));
    }
    Ok(())
}

#[cfg(any(target_os = "macos", feature = "mock"))]
pub(crate) fn validate_entries_size(entries: &[ClipboardEntry]) -> Result<(), OsError> {
    let total = entries
        .iter()
        .try_fold(0usize, |acc, e| acc.checked_add(e.data.len()))
        .ok_or_else(|| OsError::InvalidInput("clipboard entries size overflow".into()))?;
    validate_clipboard_len(total, "clipboard entries")
}

/// Cross-platform clipboard interface with CAS snapshot/restore support.
pub trait Clipboard: Send + Sync {
    fn revision(&self) -> Result<ClipboardRevision, OsError>;
    fn available_formats(&self) -> Result<(ClipboardRevision, Vec<String>), OsError>;
    fn read_text(&self) -> Result<Option<String>, OsError> {
        Ok(self.read_text_with_revision()?.1)
    }
    fn read_text_with_revision(&self) -> Result<(ClipboardRevision, Option<String>), OsError>;
    fn read_format(&self, mime: &str) -> Result<Option<SharedBytes>, OsError> {
        Ok(self.read_format_with_revision(mime)?.1)
    }
    fn read_format_with_revision(
        &self,
        mime: &str,
    ) -> Result<(ClipboardRevision, Option<SharedBytes>), OsError>;
    fn write_text(
        &self,
        text: &str,
        options: ClipboardWriteOptions,
    ) -> Result<ClipboardRevision, OsError>;
    fn write_entries_with_options(
        &self,
        entries: &[ClipboardEntry],
        options: ClipboardWriteOptions,
    ) -> Result<ClipboardRevision, OsError>;
    fn write_entries(&self, entries: &[ClipboardEntry]) -> Result<ClipboardRevision, OsError> {
        self.write_entries_with_options(entries, ClipboardWriteOptions::default())
    }
    fn clear(&self) -> Result<ClipboardRevision, OsError>;
    fn snapshot(&self, max_total_bytes: usize) -> Result<ClipboardSnapshot, OsError>;
    fn restore_if_revision(
        &self,
        snapshot: &ClipboardSnapshot,
        expected_revision: ClipboardRevision,
    ) -> Result<bool, OsError>;
    fn restore_if_unchanged(&self, snapshot: &ClipboardSnapshot) -> Result<bool, OsError> {
        self.restore_if_revision(snapshot, snapshot.revision)
    }
}
