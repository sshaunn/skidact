use std::sync::Mutex;

use cidre::{arc, ns, objc};

use skidact_core::SharedBytes;

use crate::clipboard::mime::{mime_to_uti, uti_to_mime};
use crate::clipboard::{
    Clipboard, ClipboardEntry, ClipboardRevision, ClipboardSensitivity, ClipboardSnapshot,
    ClipboardWriteOptions,
};
use crate::error::OsError;

const TRANSIENT_TYPE: &str = "org.nspasteboard.TransientType";
const CONCEALED_TYPE: &str = "org.nspasteboard.ConcealedType";

#[derive(Debug)]
enum PasteboardKind {
    General,
    Named { name: String, ephemeral: bool },
}

/// Native macOS clipboard backed by `NSPasteboard`.
#[derive(Debug)]
pub struct MacOsClipboard {
    kind: PasteboardKind,
    lock: Mutex<()>,
}

impl MacOsClipboard {
    /// Returns a handle to the shared system general pasteboard.
    pub fn general() -> Self {
        Self {
            kind: PasteboardKind::General,
            lock: Mutex::new(()),
        }
    }

    /// Creates an isolated ephemeral pasteboard via `pasteboardWithUniqueName`.
    /// Released globally on `Drop`.
    pub fn unique_ephemeral() -> Self {
        let name = objc::ar_pool(|| {
            let pb = ns::Pasteboard::with_unique_name();
            pb.name().to_string()
        });
        Self {
            kind: PasteboardKind::Named {
                name,
                ephemeral: true,
            },
            lock: Mutex::new(()),
        }
    }

    fn pasteboard(&self) -> arc::R<ns::Pasteboard> {
        match &self.kind {
            PasteboardKind::General => ns::Pasteboard::general(),
            PasteboardKind::Named { name, .. } => {
                let ns_name = ns::String::with_str(name);
                ns::Pasteboard::with_name(&ns_name)
            }
        }
    }

    fn with_locked_pb<R: Clone>(
        &self,
        f: impl FnOnce(&mut ns::Pasteboard) -> R,
    ) -> Result<R, OsError> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| OsError::ActionFailed("clipboard mutex poisoned".into()))?;
        Ok(objc::ar_pool(|| {
            let mut pb = self.pasteboard();
            f(&mut pb)
        }))
    }
}

impl Drop for MacOsClipboard {
    fn drop(&mut self) {
        if let PasteboardKind::Named {
            ephemeral: true, ..
        } = &self.kind
        {
            if let Ok(_guard) = self.lock.lock() {
                objc::ar_pool(|| {
                    let pb = self.pasteboard();
                    pb.release_globally();
                });
            }
        }
    }
}

fn apply_sensitivity_markers(
    pb: &mut ns::Pasteboard,
    sensitivity: ClipboardSensitivity,
) -> Result<(), OsError> {
    let markers: &[&str] = match sensitivity {
        ClipboardSensitivity::Normal => &[],
        ClipboardSensitivity::Transient => &[TRANSIENT_TYPE],
        ClipboardSensitivity::Concealed => &[CONCEALED_TYPE, TRANSIENT_TYPE],
    };
    for uti in markers {
        let ns_uti = ns::String::with_str(uti);
        let empty = ns::Data::with_bytes(&[]);
        if !pb.set_data_for_type(Some(&empty), &ns_uti) {
            let _ = pb.clear_contents();
            return Err(OsError::ActionFailed(format!(
                "NSPasteboard failed to set sensitivity marker {uti}"
            )));
        }
    }
    Ok(())
}

fn pb_rev(pb: &ns::Pasteboard) -> ClipboardRevision {
    ClipboardRevision::from_raw(u64::try_from(pb.change_count()).unwrap_or(0))
}

fn read_stable_pb<T: Clone>(
    cb: &MacOsClipboard,
    mut f: impl FnMut(&mut ns::Pasteboard) -> Result<T, OsError>,
) -> Result<(ClipboardRevision, T), OsError> {
    cb.with_locked_pb(|pb| {
        for _ in 0..2 {
            let before = pb.change_count() as i64;
            let val = f(pb)?;
            let after = pb.change_count() as i64;
            if before == after {
                return Ok((
                    ClipboardRevision::from_raw(u64::try_from(after).unwrap_or(0)),
                    val,
                ));
            }
        }
        Err(OsError::ActionFailed(
            "clipboard changed concurrently during read".into(),
        ))
    })?
}

impl Clipboard for MacOsClipboard {
    fn revision(&self) -> Result<ClipboardRevision, OsError> {
        self.with_locked_pb(|pb| pb_rev(pb))
    }

    fn available_formats(&self) -> Result<(ClipboardRevision, Vec<String>), OsError> {
        read_stable_pb(self, |pb| {
            Ok(pb
                .types()
                .map(|types| types.iter().map(|u| uti_to_mime(&u.to_string())).collect())
                .unwrap_or_default())
        })
    }

    fn read_text_with_revision(&self) -> Result<(ClipboardRevision, Option<String>), OsError> {
        read_stable_pb(self, |pb| {
            let Some(s) = pb.string_for_type(ns::pasteboard_types::string()) else {
                return Ok(None);
            };
            let text = s.to_string();
            if text.len() > crate::clipboard::DEFAULT_MAX_CLIPBOARD_BYTES {
                return Err(OsError::InvalidInput(format!(
                    "clipboard text size {} exceeds max {}",
                    text.len(),
                    crate::clipboard::DEFAULT_MAX_CLIPBOARD_BYTES
                )));
            }
            Ok(Some(text))
        })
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
        self.with_locked_pb(|pb| {
            let _ = pb.clear_contents();
            let ns_str = ns::String::with_str(text);
            if !pb.set_string_for_type(&ns_str, ns::pasteboard_types::string()) {
                return Err(OsError::ActionFailed(
                    "NSPasteboard setString:forType: failed".into(),
                ));
            }
            apply_sensitivity_markers(pb, options.sensitivity)?;
            Ok(pb_rev(pb))
        })?
    }

    fn clear(&self) -> Result<ClipboardRevision, OsError> {
        self.with_locked_pb(|pb| {
            let _ = pb.clear_contents();
            pb_rev(pb)
        })
    }

    fn snapshot(&self, max_total_bytes: usize) -> Result<ClipboardSnapshot, OsError> {
        let cap = max_total_bytes.min(crate::clipboard::DEFAULT_MAX_CLIPBOARD_BYTES);
        self.with_locked_pb(|pb| {
            let revision = pb_rev(pb);
            let mut entries = Vec::new();
            let multi_item = pb
                .as_id_ref()
                .value_for_key_path(ns::str!(c"pasteboardItems.@count"))
                .ok()
                .flatten()
                .and_then(|v| objc::Obj::try_cast(&*v, ns::Number::cls()).map(|n| n.as_i64()))
                .is_some_and(|count| count > 1);
            let mut complete = !multi_item;
            let mut total_bytes: usize = 0;

            let Some(types) = pb.types() else {
                return ClipboardSnapshot {
                    revision,
                    entries,
                    complete,
                };
            };

            for uti_ns in types.iter() {
                let uti = uti_ns.to_string();
                if crate::clipboard::is_promise_uti(&uti) {
                    complete = false;
                    continue;
                }
                let Some(data_ns) = pb.data_for_type(uti_ns) else {
                    complete = false;
                    continue;
                };
                let slice = data_ns.as_slice();
                if total_bytes.saturating_add(slice.len()) > cap {
                    complete = false;
                    break;
                }
                total_bytes = total_bytes.saturating_add(slice.len());
                entries.push(ClipboardEntry {
                    mime: uti_to_mime(&uti),
                    data: SharedBytes::from(slice.to_vec()),
                });
            }

            ClipboardSnapshot {
                revision,
                entries,
                complete,
            }
        })
    }

    fn read_format_with_revision(
        &self,
        mime: &str,
    ) -> Result<(ClipboardRevision, Option<SharedBytes>), OsError> {
        let uti = mime_to_uti(mime);
        if crate::clipboard::is_promise_uti(&uti) {
            let rev = self.revision()?;
            return Ok((rev, None));
        }
        read_stable_pb(self, |pb| {
            let ns_uti = ns::String::with_str(&uti);
            let Some(data) = pb.data_for_type(&ns_uti) else {
                return Ok(None);
            };
            let slice = data.as_slice();
            if slice.len() > crate::clipboard::DEFAULT_MAX_CLIPBOARD_BYTES {
                return Err(OsError::InvalidInput(format!(
                    "clipboard format {mime} size {} exceeds max {}",
                    slice.len(),
                    crate::clipboard::DEFAULT_MAX_CLIPBOARD_BYTES
                )));
            }
            Ok(Some(SharedBytes::from(slice.to_vec())))
        })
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
            return Err(OsError::InvalidInput(format!(
                "clipboard entries size {total} exceeds max {}",
                crate::clipboard::DEFAULT_MAX_CLIPBOARD_BYTES
            )));
        }
        self.with_locked_pb(|pb| {
            let _ = pb.clear_contents();
            for entry in entries {
                let uti_str = mime_to_uti(&entry.mime);
                let uti = ns::String::with_str(&uti_str);
                let data = ns::Data::with_bytes(&entry.data);
                if !pb.set_data_for_type(Some(&data), &uti) {
                    return Err(OsError::ActionFailed(format!(
                        "NSPasteboard write_entries failed for {}",
                        entry.mime
                    )));
                }
            }
            apply_sensitivity_markers(pb, options.sensitivity)?;
            Ok(pb_rev(pb))
        })?
    }

    fn restore_if_revision(
        &self,
        snapshot: &ClipboardSnapshot,
        expected_revision: ClipboardRevision,
    ) -> Result<bool, OsError> {
        if !snapshot.complete {
            return Ok(false);
        }
        self.with_locked_pb(|pb| {
            if pb_rev(pb) != expected_revision {
                return Ok(false);
            }
            let _ = pb.clear_contents();
            for entry in &snapshot.entries {
                let uti_str = mime_to_uti(&entry.mime);
                let uti = ns::String::with_str(&uti_str);
                let data = ns::Data::with_bytes(&entry.data);
                if !pb.set_data_for_type(Some(&data), &uti) {
                    return Err(OsError::ActionFailed(format!(
                        "NSPasteboard restore failed for {}",
                        entry.mime
                    )));
                }
            }
            Ok(true)
        })?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_marks_multi_item_pasteboard_incomplete() {
        let cb = MacOsClipboard::unique_ephemeral();
        let PasteboardKind::Named { ref name, .. } = cb.kind else {
            panic!("expected named ephemeral pasteboard");
        };
        let script = format!(
            "ObjC.import('AppKit'); var pb = $.NSPasteboard.pasteboardWithName({name:?}); pb.clearContents; pb.writeObjects($(['item-one', 'item-two']));"
        );
        let out = std::process::Command::new("osascript")
            .arg("-l")
            .arg("JavaScript")
            .arg("-e")
            .arg(&script)
            .output()
            .expect("invoke osascript");
        assert!(
            out.status.success(),
            "osascript failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let snap = cb.snapshot(64 * 1024).expect("snapshot");
        assert!(
            !snap.complete,
            "multi-item pasteboard snapshot must set complete = false"
        );
    }
}
