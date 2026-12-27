#[cfg(target_os = "linux")]
pub(crate) mod linux;
#[cfg(target_os = "linux")]
mod linux_x11;
#[cfg(target_os = "macos")]
pub(crate) mod macos;
#[cfg(any(target_os = "macos", feature = "test-util"))]
pub(crate) mod mime;
mod types;

use skidact_core::SharedBytes;

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub use crate::stub::StubClipboard as NativeClipboard;
#[cfg(target_os = "linux")]
pub use linux::LinuxClipboard as NativeClipboard;
#[cfg(target_os = "macos")]
pub use macos::MacOsClipboard as NativeClipboard;
pub use types::{
    ClipboardEntry, ClipboardFormats, ClipboardRead, ClipboardRevision, ClipboardSensitivity,
    ClipboardSnapshot, ClipboardText, ClipboardWriteOptions,
};

use crate::error::OsError;

/// Default maximum total bytes read during a clipboard snapshot (16 MiB).
pub const DEFAULT_MAX_CLIPBOARD_BYTES: usize = 16 * 1024 * 1024;

#[cfg(any(target_os = "macos", feature = "test-util"))]
pub(crate) fn is_promise_uti(uti: &str) -> bool {
    let lower = uti.to_ascii_lowercase();
    lower.contains("promise") || lower.starts_with("com.apple.nsfilepromise")
}

pub(crate) fn validate_clipboard_len(len: usize, label: &str) -> Result<(), OsError> {
    if len > DEFAULT_MAX_CLIPBOARD_BYTES {
        return Err(OsError::invalid_input(format!(
            "{label} size {len} exceeds max {DEFAULT_MAX_CLIPBOARD_BYTES}"
        )));
    }
    Ok(())
}

#[cfg(any(target_os = "macos", target_os = "linux", feature = "test-util"))]
pub(crate) fn validate_entries_size(entries: &[ClipboardEntry]) -> Result<(), OsError> {
    let total = entries
        .iter()
        .try_fold(0usize, |acc, e| acc.checked_add(e.data().len()))
        .ok_or_else(|| OsError::invalid_input("clipboard entries size overflow"))?;
    validate_clipboard_len(total, "clipboard entries")
}

/// Cross-platform clipboard interface with CAS snapshot/restore support.
pub trait Clipboard: Send + Sync {
    fn revision(&self) -> Result<ClipboardRevision, OsError>;
    fn available_formats(&self) -> Result<ClipboardFormats, OsError>;
    fn read_text(&self) -> Result<Option<String>, OsError> {
        Ok(self.read_text_with_revision()?.into_text())
    }
    fn read_text_with_revision(&self) -> Result<ClipboardText, OsError>;
    fn read_format(&self, mime: &str) -> Result<Option<SharedBytes>, OsError> {
        Ok(self.read_format_with_revision(mime)?.into_data())
    }
    fn read_format_with_revision(&self, mime: &str) -> Result<ClipboardRead, OsError>;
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
        self.restore_if_revision(snapshot, snapshot.revision())
    }
}

crate::delegate_ptr_impls!(Clipboard {
    fn revision(&self) -> Result<ClipboardRevision, OsError>;
    fn available_formats(&self) -> Result<ClipboardFormats, OsError>;
    fn read_text(&self) -> Result<Option<String>, OsError>;
    fn read_text_with_revision(&self) -> Result<ClipboardText, OsError>;
    fn read_format(&self, mime: &str) -> Result<Option<SharedBytes>, OsError>;
    fn read_format_with_revision(&self, mime: &str) -> Result<ClipboardRead, OsError>;
    fn write_text(&self, text: &str, options: ClipboardWriteOptions) -> Result<ClipboardRevision, OsError>;
    fn write_entries_with_options(&self, entries: &[ClipboardEntry], options: ClipboardWriteOptions) -> Result<ClipboardRevision, OsError>;
    fn write_entries(&self, entries: &[ClipboardEntry]) -> Result<ClipboardRevision, OsError>;
    fn clear(&self) -> Result<ClipboardRevision, OsError>;
    fn snapshot(&self, max_total_bytes: usize) -> Result<ClipboardSnapshot, OsError>;
    fn restore_if_revision(&self, snapshot: &ClipboardSnapshot, expected_revision: ClipboardRevision) -> Result<bool, OsError>;
    fn restore_if_unchanged(&self, snapshot: &ClipboardSnapshot) -> Result<bool, OsError>;
});
