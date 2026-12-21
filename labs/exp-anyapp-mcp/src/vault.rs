use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{json, Value};

use crate::mcp::wire::McpToolDef;

pub const MAX_NOTE_BYTES: usize = 128 * 1024;
static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

pub struct ScopedVault {
    root: PathBuf,
}

impl ScopedVault {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    pub fn write_note(&self, rel_path: &str, content: &str) -> Result<usize, String> {
        if content.len() > MAX_NOTE_BYTES {
            return Err(format!("note exceeds {} byte limit", MAX_NOTE_BYTES));
        }
        let segments = validate_rel_path(rel_path)?;

        fs::create_dir_all(&self.root).map_err(|e| format!("create vault root: {e}"))?;
        ensure_not_symlink(&self.root)?;

        let mut cur = self.root.clone();
        let dir_count = segments.len().saturating_sub(1);
        for seg in segments.iter().take(dir_count) {
            cur.push(seg);
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        return Err("symlink or non-dir segment rejected".into());
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    fs::create_dir(&cur).map_err(|ce| format!("create subdir: {ce}"))?;
                    ensure_not_symlink(&cur)?;
                }
                Err(e) => return Err(format!("stat subdir: {e}")),
            }
        }

        let file_name = segments.last().ok_or("empty rel_path")?;
        cur.push(file_name);
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() || meta.is_dir() {
                return Err("target symlink or dir rejected".into());
            }
        }

        let parent = cur.parent().ok_or("missing parent")?;
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = parent.join(format!(".skidact-tmp-{}-{seq}", std::process::id()));
        let write_res = (|| -> std::io::Result<()> {
            let mut f = fs::File::create(&tmp)?;
            f.write_all(content.as_bytes())?;
            f.sync_all()?;
            fs::rename(&tmp, &cur)?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp);
            return Err(format!("atomic write failed: {e}"));
        }
        Ok(content.len())
    }
}

fn ensure_not_symlink(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("stat path: {e}"))?;
    if meta.file_type().is_symlink() {
        return Err("symlink rejected".into());
    }
    Ok(())
}

fn validate_rel_path(rel_path: &str) -> Result<Vec<&str>, String> {
    if rel_path.is_empty()
        || rel_path.starts_with('/')
        || rel_path.contains('\\')
        || rel_path.contains('\0')
    {
        return Err("invalid relative path".into());
    }
    let parts: Vec<&str> = rel_path.split('/').collect();
    for seg in &parts {
        if seg.is_empty() || *seg == "." || *seg == ".." || seg.starts_with('.') {
            return Err("forbidden path segment".into());
        }
    }
    let last = parts.last().ok_or("missing filename")?;
    if !last.ends_with(".md") {
        return Err("only .md notes are allowed".into());
    }
    Ok(parts)
}

pub fn vault_tool_defs() -> Vec<McpToolDef> {
    vec![McpToolDef {
        name: "vault_write_note".into(),
        description: "Atomically write a markdown note inside the scoped vault root (requires FLAG_ONE_TIME approval)".into(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "rel_path": { "type": "string" },
                "content": { "type": "string" }
            },
            "required": ["rel_path", "content"]
        }),
    }]
}

pub fn execute_vault_tool(vault: &ScopedVault, args: &Value) -> Result<Value, String> {
    let rel_path = args
        .get("rel_path")
        .and_then(Value::as_str)
        .ok_or("missing rel_path")?;
    let content = args
        .get("content")
        .and_then(Value::as_str)
        .ok_or("missing content")?;
    let bytes = vault.write_note(rel_path, content)?;
    Ok(json!({ "ok": true, "rel_path": rel_path, "bytes": bytes }))
}
