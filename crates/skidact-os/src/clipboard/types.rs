use core::fmt;

use skidact_core::SharedBytes;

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
    sensitivity: ClipboardSensitivity,
}

impl Default for ClipboardWriteOptions {
    fn default() -> Self {
        Self {
            sensitivity: ClipboardSensitivity::Normal,
        }
    }
}

impl ClipboardWriteOptions {
    #[must_use]
    pub const fn new(sensitivity: ClipboardSensitivity) -> Self {
        Self { sensitivity }
    }

    #[must_use]
    pub const fn with_sensitivity(mut self, sensitivity: ClipboardSensitivity) -> Self {
        self.sensitivity = sensitivity;
        self
    }

    #[must_use]
    pub const fn sensitivity(&self) -> ClipboardSensitivity {
        self.sensitivity
    }
}

/// Single MIME-typed payload captured in a clipboard snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ClipboardEntry {
    mime: String,
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_bytes"))]
    data: SharedBytes,
}

impl ClipboardEntry {
    #[must_use]
    pub fn new(mime: impl Into<String>, data: SharedBytes) -> Self {
        Self {
            mime: mime.into(),
            data,
        }
    }

    #[must_use]
    pub fn mime(&self) -> &str {
        &self.mime
    }

    #[must_use]
    pub const fn data(&self) -> &SharedBytes {
        &self.data
    }

    #[must_use]
    pub fn into_data(self) -> SharedBytes {
        self.data
    }
}

/// Bounded snapshot of clipboard contents for compare-and-swap restoration.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ClipboardSnapshot {
    revision: ClipboardRevision,
    entries: Vec<ClipboardEntry>,
    complete: bool,
}

impl ClipboardSnapshot {
    #[must_use]
    pub const fn new(
        revision: ClipboardRevision,
        entries: Vec<ClipboardEntry>,
        complete: bool,
    ) -> Self {
        Self {
            revision,
            entries,
            complete,
        }
    }

    #[must_use]
    pub const fn revision(&self) -> ClipboardRevision {
        self.revision
    }

    #[must_use]
    pub fn entries(&self) -> &[ClipboardEntry] {
        &self.entries
    }

    #[must_use]
    pub const fn complete(&self) -> bool {
        self.complete
    }
}

/// Result of querying available clipboard formats together with the observed revision.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ClipboardFormats {
    revision: ClipboardRevision,
    formats: Vec<String>,
}

impl ClipboardFormats {
    #[must_use]
    pub const fn new(revision: ClipboardRevision, formats: Vec<String>) -> Self {
        Self { revision, formats }
    }

    #[must_use]
    pub const fn revision(&self) -> ClipboardRevision {
        self.revision
    }

    #[must_use]
    pub fn formats(&self) -> &[String] {
        &self.formats
    }

    #[must_use]
    pub fn into_formats(self) -> Vec<String> {
        self.formats
    }
}

/// Result of reading plain text from the clipboard together with its revision.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ClipboardText {
    revision: ClipboardRevision,
    text: Option<String>,
}

impl ClipboardText {
    #[must_use]
    pub const fn new(revision: ClipboardRevision, text: Option<String>) -> Self {
        Self { revision, text }
    }

    #[must_use]
    pub const fn revision(&self) -> ClipboardRevision {
        self.revision
    }

    #[must_use]
    pub fn text(&self) -> Option<&str> {
        self.text.as_deref()
    }

    #[must_use]
    pub fn into_text(self) -> Option<String> {
        self.text
    }
}

/// Result of reading a MIME-typed payload from the clipboard together with its revision.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ClipboardRead {
    revision: ClipboardRevision,
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_bytes::option"))]
    data: Option<SharedBytes>,
}

impl ClipboardRead {
    #[must_use]
    pub const fn new(revision: ClipboardRevision, data: Option<SharedBytes>) -> Self {
        Self { revision, data }
    }

    #[must_use]
    pub const fn revision(&self) -> ClipboardRevision {
        self.revision
    }

    #[must_use]
    pub const fn data(&self) -> Option<&SharedBytes> {
        self.data.as_ref()
    }

    #[must_use]
    pub fn into_data(self) -> Option<SharedBytes> {
        self.data
    }
}
