#[cfg(target_os = "macos")]
pub mod macos;

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use mod_mcp::{ToolDef, ToolRisk};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const MAX_SNAPSHOT_JSON_BYTES: usize = 64 * 1024;
pub const MAX_HANDLES: usize = 512;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WindowInfo {
    pub pid: i32,
    pub index: usize,
    pub title: String,
    pub app_name: String,
}

#[derive(Debug, Clone, Copy)]
pub struct AxBounds {
    pub max_depth: usize,
    pub max_nodes: usize,
    pub max_text_bytes: usize,
}

impl Default for AxBounds {
    fn default() -> Self {
        Self {
            max_depth: 8,
            max_nodes: 256,
            max_text_bytes: 512,
        }
    }
}

impl AxBounds {
    pub fn clamp(self) -> Self {
        Self {
            max_depth: self.max_depth.clamp(1, 16),
            max_nodes: self.max_nodes.clamp(1, 1024),
            max_text_bytes: self.max_text_bytes.clamp(16, 4096),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AxNode {
    pub handle: String,
    pub role: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub actions: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub children: Vec<AxNode>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AxAction {
    Press,
    SetValue(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AxError {
    NotTrusted,
    WindowNotFound,
    StaleHandle,
    ActionFailed(String),
}

impl core::fmt::Display for AxError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotTrusted => write!(f, "macOS Accessibility TCC permission not granted"),
            Self::WindowNotFound => write!(f, "target window not found"),
            Self::StaleHandle => write!(f, "stale or unknown element handle; re-snapshot"),
            Self::ActionFailed(m) => write!(f, "ax action failed: {m}"),
        }
    }
}

/// Unconditionally redacts `AXSecureTextField`, secret tokens (`sk-`, `ghp_`, `AKIA`,
/// `BEGIN PRIVATE KEY`), and strips ASCII control chars (`< 0x20` except `\n`/`\t`).
pub fn sanitize_text(role: &str, raw: &str, max_bytes: usize) -> String {
    if role == "AXSecureTextField"
        || raw.contains("BEGIN PRIVATE KEY")
        || raw.contains("BEGIN RSA PRIVATE KEY")
        || raw.contains("BEGIN EC PRIVATE KEY")
        || raw.contains("BEGIN OPENSSH PRIVATE KEY")
    {
        return "[REDACTED]".to_string();
    }
    let mut out = String::new();
    for ch in raw.chars() {
        let clean = if (ch as u32) < 0x20 && ch != '\n' && ch != '\t' {
            ' '
        } else {
            ch
        };
        if out.len() + clean.len_utf8() > max_bytes {
            break;
        }
        out.push(clean);
    }
    redact_token_prefixes(&out)
}

fn redact_token_prefixes(s: &str) -> String {
    let mut out = s.to_string();
    for prefix in ["sk-", "ghp_", "AKIA"] {
        let mut search_from = 0usize;
        while let Some(rel) = out.get(search_from..).and_then(|sub| sub.find(prefix)) {
            let pos = search_from + rel;
            let tail = out.get(pos..).unwrap_or("");
            let end = tail
                .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_')))
                .unwrap_or(tail.len());
            if end >= prefix.len() + 10 {
                out.replace_range(pos..pos + end, "[REDACTED_TOKEN]");
                search_from = pos + "[REDACTED_TOKEN]".len();
            } else {
                search_from = pos + prefix.len();
            }
        }
    }
    out
}

pub type AxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait AxBackend: Send + Sync + 'static {
    fn is_trusted(&self) -> bool;
    fn is_handle_valid(&self, handle: &str) -> bool;
    fn list_windows(&self) -> AxFuture<'_, Result<Vec<WindowInfo>, AxError>>;
    fn snapshot(
        &self,
        pid: i32,
        window_index: usize,
        bounds: AxBounds,
    ) -> AxFuture<'_, Result<(AxNode, bool), AxError>>;
    fn perform(&self, handle: String, action: AxAction) -> AxFuture<'_, Result<(), AxError>>;
}

pub fn ax_tool_defs() -> Vec<ToolDef> {
    let mut out = Vec::new();
    let specs = [
        (
            "ax_list_windows",
            "List accessible windows (pid, index, title, app_name)",
            json!({ "type": "object", "properties": {} }),
            ToolRisk::ReadOnly,
        ),
        (
            "ax_snapshot",
            "Snapshot bounded UI accessibility tree with epoch handles",
            json!({
                "type": "object",
                "properties": {
                    "pid": { "type": "integer" },
                    "window_index": { "type": "integer", "default": 0 },
                    "max_depth": { "type": "integer", "default": 8 },
                    "max_nodes": { "type": "integer", "default": 256 }
                },
                "required": ["pid"]
            }),
            ToolRisk::ReadOnly,
        ),
        (
            "ax_press",
            "Background AXPress on an element handle (requires one-time approval)",
            json!({
                "type": "object",
                "properties": { "handle": { "type": "string" } },
                "required": ["handle"]
            }),
            ToolRisk::Mutating,
        ),
        (
            "ax_set_value",
            "Background AXSetValue on an element handle (requires one-time approval)",
            json!({
                "type": "object",
                "properties": {
                    "handle": { "type": "string" },
                    "value": { "type": "string" }
                },
                "required": ["handle", "value"]
            }),
            ToolRisk::Mutating,
        ),
    ];
    for (name, desc, schema, risk) in specs {
        if let Ok(def) = ToolDef::new(name, desc, schema, risk) {
            out.push(def);
        }
    }
    out
}

pub async fn execute_ax_tool<A: AxBackend>(
    backend: &Arc<A>,
    name: &str,
    args: &Value,
) -> Result<Value, String> {
    if !backend.is_trusted() {
        return Err(AxError::NotTrusted.to_string());
    }
    match name {
        "ax_list_windows" => {
            let wins = backend.list_windows().await.map_err(|e| e.to_string())?;
            Ok(json!({ "untrusted_ui_content": true, "windows": wins }))
        }
        "ax_snapshot" => {
            let pid = args
                .get("pid")
                .and_then(Value::as_i64)
                .and_then(|v| i32::try_from(v).ok())
                .ok_or("missing integer pid")?;
            let widx = args
                .get("window_index")
                .and_then(Value::as_u64)
                .unwrap_or(0) as usize;
            let bounds = AxBounds {
                max_depth: args.get("max_depth").and_then(Value::as_u64).unwrap_or(8) as usize,
                max_nodes: args.get("max_nodes").and_then(Value::as_u64).unwrap_or(256) as usize,
                max_text_bytes: 512,
            }
            .clamp();
            let (tree, truncated) = backend
                .snapshot(pid, widx, bounds)
                .await
                .map_err(|e| e.to_string())?;
            let out = json!({
                "untrusted_ui_content": true,
                "truncated": truncated,
                "tree": tree
            });
            let encoded = serde_json::to_string(&out).unwrap_or_default();
            if encoded.len() > MAX_SNAPSHOT_JSON_BYTES {
                return Err("snapshot exceeds 64 KiB cap; reduce max_depth or max_nodes".into());
            }
            Ok(out)
        }
        "ax_press" => {
            let handle = args
                .get("handle")
                .and_then(Value::as_str)
                .ok_or("missing handle")?
                .to_string();
            backend
                .perform(handle, AxAction::Press)
                .await
                .map_err(|e| e.to_string())?;
            Ok(json!({ "ok": true }))
        }
        "ax_set_value" => {
            let handle = args
                .get("handle")
                .and_then(Value::as_str)
                .ok_or("missing handle")?
                .to_string();
            let value = args
                .get("value")
                .and_then(Value::as_str)
                .ok_or("missing value")?
                .to_string();
            backend
                .perform(handle, AxAction::SetValue(value))
                .await
                .map_err(|e| e.to_string())?;
            Ok(json!({ "ok": true }))
        }
        _ => Err(format!("unknown tool: {name}")),
    }
}
