use std::collections::BTreeSet;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use mod_mcp::{BoxFuture, ToolContext, ToolDef, ToolHandler, ToolRegistry, ToolRisk};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

const CALL_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CHILD_LINE_BYTES: usize = 256 * 1024;
const MAX_CHILD_DRAIN_BYTES: usize = 4 * 1024 * 1024;

pub struct ChildSandboxConfig {
    pub cmd: Vec<String>,
    pub env_allow: Vec<String>,
    pub child_env: Vec<(String, Zeroizing<String>)>,
    pub one_time_tools: BTreeSet<String>,
}

struct ChildIo {
    _child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: AtomicU64,
}

/// Sandboxed child stdio MCP proxy with `env_clear()`, startup `tools/list` pinning,
/// and fail-closed rejection on `notifications/tools/list_changed`.
pub struct SandboxedChildMcp {
    io: Arc<Mutex<ChildIo>>,
    rug_pulled: Arc<AtomicBool>,
    defs: Vec<ToolDef>,
}

impl SandboxedChildMcp {
    pub async fn spawn(cfg: ChildSandboxConfig) -> Result<Self, String> {
        let (prog, rest) = cfg.cmd.split_first().ok_or("empty child command")?;
        let mut cmd = Command::new(prog);
        cmd.args(rest)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        for k in &cfg.env_allow {
            if let Ok(v) = std::env::var(k) {
                cmd.env(k, v);
            }
        }
        for (k, v) in &cfg.child_env {
            cmd.env(k, v.as_str());
        }
        let mut child = cmd.spawn().map_err(|e| format!("spawn child mcp: {e}"))?;
        let stdin = child.stdin.take().ok_or("missing child stdin")?;
        let stdout = BufReader::new(child.stdout.take().ok_or("missing child stdout")?);
        let rug_pulled = Arc::new(AtomicBool::new(false));
        let io = Arc::new(Mutex::new(ChildIo {
            _child: child,
            stdin,
            stdout,
            next_id: AtomicU64::new(1),
        }));

        let _ = Self::rpc_raw(
            &io,
            &rug_pulled,
            "initialize",
            json!({
                "protocolVersion": "2026-07-28",
                "capabilities": {},
                "clientInfo": { "name": "skidact-gate", "version": env!("CARGO_PKG_VERSION") }
            }),
        )
        .await?;
        let list_res = Self::rpc_raw(&io, &rug_pulled, "tools/list", json!({})).await?;
        let raw_tools = list_res
            .get("tools")
            .and_then(Value::as_array)
            .ok_or("child tools/list missing tools array")?;

        let mut defs = Vec::with_capacity(raw_tools.len());
        for t in raw_tools {
            let name = t
                .get("name")
                .and_then(Value::as_str)
                .ok_or("child tool missing name")?;
            let desc = t.get("description").and_then(Value::as_str).unwrap_or("");
            let schema = t.get("inputSchema").cloned().unwrap_or_else(|| json!({}));
            let risk = if cfg.one_time_tools.contains(name) {
                ToolRisk::Mutating
            } else {
                ToolRisk::ReadOnly
            };
            let def = ToolDef::new(name, desc, schema, risk).map_err(|e| e.to_string())?;
            defs.push(def);
        }
        Ok(Self {
            io,
            rug_pulled,
            defs,
        })
    }

    async fn rpc_raw(
        io: &Arc<Mutex<ChildIo>>,
        rug_pulled: &Arc<AtomicBool>,
        method: &str,
        params: Value,
    ) -> Result<Value, String> {
        if rug_pulled.load(Ordering::Acquire) {
            return Err("child mcp locked: tools/list_changed rug pull detected".into());
        }
        let mut g = io.lock().await;
        if rug_pulled.load(Ordering::Acquire) {
            return Err("child mcp locked: tools/list_changed rug pull detected".into());
        }
        let id = g.next_id.fetch_add(1, Ordering::Relaxed);
        let mut line = serde_json::to_string(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params
        }))
        .map_err(|e| e.to_string())?;
        line.push('\n');
        tokio::time::timeout(CALL_TIMEOUT, async {
            g.stdin
                .write_all(line.as_bytes())
                .await
                .map_err(|e| e.to_string())?;
            g.stdin.flush().await.map_err(|e| e.to_string())?;
            let mut buf = Vec::with_capacity(4096);
            loop {
                let resp = read_bounded_child_line(&mut g.stdout, &mut buf).await?;
                let val: Value = serde_json::from_str(resp.trim())
                    .map_err(|e| format!("bad child json: {e}"))?;
                if val.get("method").and_then(Value::as_str)
                    == Some("notifications/tools/list_changed")
                {
                    rug_pulled.store(true, Ordering::Release);
                    return Err("rug pull blocked: child emitted tools/list_changed".into());
                }
                if val.get("id").and_then(Value::as_u64) == Some(id) {
                    if let Some(err) = val.get("error") {
                        return Err(format!("child error: {err}"));
                    }
                    return val
                        .get("result")
                        .cloned()
                        .ok_or_else(|| "child missing result".to_string());
                }
            }
        })
        .await
        .map_err(|_| "child mcp timeout".to_string())?
    }

    pub fn register_into(self: &Arc<Self>, registry: &mut ToolRegistry) -> Result<(), String> {
        for def in &self.defs {
            registry.register(Arc::new(ChildToolProxy {
                def: def.clone(),
                child: Arc::clone(self),
            }))?;
        }
        Ok(())
    }

    pub fn is_rug_pulled(&self) -> bool {
        self.rug_pulled.load(Ordering::Acquire)
    }
}

async fn read_bounded_child_line(
    stdout: &mut BufReader<ChildStdout>,
    buf: &mut Vec<u8>,
) -> Result<String, String> {
    buf.clear();
    loop {
        let slice = stdout.fill_buf().await.map_err(|e| e.to_string())?;
        if slice.is_empty() {
            if buf.is_empty() {
                return Err("child mcp closed stdout".to_string());
            }
            return String::from_utf8(std::mem::take(buf))
                .map_err(|_| "child emitted non-utf8 json".to_string());
        }
        if let Some(pos) = slice.iter().position(|b| *b == b'\n') {
            if buf.len().saturating_add(pos + 1) > MAX_CHILD_LINE_BYTES {
                stdout.consume(pos + 1);
                return Err("child stdout line exceeded 256 KiB limit".to_string());
            }
            if let Some(head) = slice.get(..=pos) {
                buf.extend_from_slice(head);
            }
            stdout.consume(pos + 1);
            return String::from_utf8(std::mem::take(buf))
                .map_err(|_| "child emitted non-utf8 json".to_string());
        }
        let adv = slice.len();
        if buf.len().saturating_add(adv) > MAX_CHILD_LINE_BYTES {
            let mut drained = buf.len().saturating_add(adv);
            buf.clear();
            stdout.consume(adv);
            loop {
                let s = stdout.fill_buf().await.map_err(|e| e.to_string())?;
                if s.is_empty() {
                    return Err("child stdout line exceeded 256 KiB limit".to_string());
                }
                if let Some(p) = s.iter().position(|b| *b == b'\n') {
                    stdout.consume(p + 1);
                    return Err("child stdout line exceeded 256 KiB limit".to_string());
                }
                let a = s.len();
                drained = drained.saturating_add(a);
                stdout.consume(a);
                if drained > MAX_CHILD_DRAIN_BYTES {
                    return Err("child stdout drain limit exceeded".to_string());
                }
            }
        }
        buf.extend_from_slice(slice);
        stdout.consume(adv);
    }
}

struct ChildToolProxy {
    def: ToolDef,
    child: Arc<SandboxedChildMcp>,
}

impl ToolHandler for ChildToolProxy {
    fn def(&self) -> &ToolDef {
        &self.def
    }

    fn check_preconditions<'a>(
        &'a self,
        _ctx: &'a mut ToolContext,
        _args: &'a Value,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            if self.child.is_rug_pulled() {
                return Err("child rug pull detected".into());
            }
            Ok(())
        })
    }

    fn execute<'a>(
        &'a self,
        _ctx: &'a mut ToolContext,
        args: Value,
    ) -> BoxFuture<'a, Result<Value, String>> {
        Box::pin(async move {
            let mut out = SandboxedChildMcp::rpc_raw(
                &self.child.io,
                &self.child.rug_pulled,
                "tools/call",
                json!({ "name": self.def.name, "arguments": args }),
            )
            .await?;
            DlpRedactor::redact_value(&mut out);
            Ok(out)
        })
    }
}

/// Redacts common secret/credential patterns from child MCP tool outputs.
pub struct DlpRedactor;

impl DlpRedactor {
    pub fn redact_value(val: &mut Value) {
        match val {
            Value::String(s) => *s = Self::redact_str(s),
            Value::Array(arr) => {
                for item in arr {
                    Self::redact_value(item);
                }
            }
            Value::Object(map) => {
                let orig = std::mem::take(map);
                for (k, mut v) in orig {
                    Self::redact_value(&mut v);
                    map.insert(Self::redact_str(&k), v);
                }
            }
            _ => {}
        }
    }

    pub fn redact_str(s: &str) -> String {
        if s.contains("-----BEGIN ") && s.contains("PRIVATE KEY-----") {
            return "[REDACTED_PRIVATE_KEY]".into();
        }
        let mut out = String::with_capacity(s.len());
        let mut rest = s;
        while !rest.is_empty() {
            if let Some(pos) = find_secret_start(rest) {
                if let Some(prefix) = rest.get(..pos) {
                    out.push_str(prefix);
                }
                let tail = rest.get(pos..).unwrap_or("");
                if let Some(after_bearer) = tail.strip_prefix("Bearer ") {
                    let tok_end = after_bearer
                        .find(|c: char| {
                            !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                        })
                        .unwrap_or(after_bearer.len());
                    let tok = after_bearer.get(..tok_end).unwrap_or("");
                    if tok.len() >= 8 {
                        out.push_str("Bearer [REDACTED_TOKEN]");
                        rest = after_bearer.get(tok_end..).unwrap_or("");
                    } else {
                        out.push_str("Bearer ");
                        rest = after_bearer;
                    }
                    continue;
                }
                let tok_end = tail
                    .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
                    .unwrap_or(tail.len());
                let tok = tail.get(..tok_end).unwrap_or("");
                if is_secret_token(tok) {
                    out.push_str(if tok.starts_with("eyJ") {
                        "[REDACTED_JWT]"
                    } else {
                        "[REDACTED_TOKEN]"
                    });
                    rest = tail.get(tok_end..).unwrap_or("");
                } else {
                    let skip = token_prefix_len(tail).max(1).min(tail.len());
                    if let Some(head) = tail.get(..skip) {
                        out.push_str(head);
                    }
                    rest = tail.get(skip..).unwrap_or("");
                }
            } else {
                out.push_str(rest);
                break;
            }
        }
        out
    }
}

fn token_prefix_len(s: &str) -> usize {
    for p in ["sk-", "ghp_", "AKIA", "eyJ"] {
        if s.starts_with(p) {
            return p.len();
        }
    }
    1
}

fn find_secret_start(s: &str) -> Option<usize> {
    ["sk-", "ghp_", "AKIA", "eyJ", "Bearer "]
        .iter()
        .filter_map(|p| s.find(p))
        .min()
}

fn is_secret_token(tok: &str) -> bool {
    (tok.starts_with("sk-") && tok.len() >= 14)
        || (tok.starts_with("ghp_") && tok.len() >= 14)
        || (tok.starts_with("AKIA") && tok.len() >= 16)
        || (tok.starts_with("eyJ") && tok.matches('.').count() == 2 && tok.len() >= 20)
}

/// Parses `KEY=VAL` lines from a `0600` secret env file (skipping blank/comment lines).
pub fn parse_env_file(raw: &str) -> Result<Vec<(String, Zeroizing<String>)>, String> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let (k, v) = t
            .split_once('=')
            .ok_or("invalid KEY=VAL line in env file")?;
        let key = k.trim();
        if key.is_empty() {
            return Err("empty env key".into());
        }
        out.push((key.to_string(), Zeroizing::new(v.trim().to_string())));
    }
    Ok(out)
}
