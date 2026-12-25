use std::collections::BTreeSet;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::Mutex;

use crate::BoxFuture;
use crate::mcp::io::{LineRead, read_bounded_line};
use crate::mcp::registry::{ToolDef, ToolHandler, ToolRegistry, ToolRisk};

const CALL_TIMEOUT: Duration = Duration::from_secs(30);

pub struct ChildSandboxConfig {
    pub cmd: Vec<String>,
    pub env_allow: Vec<String>,
    pub read_only_tools: BTreeSet<String>,
}

struct ChildIo {
    _child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: AtomicU64,
    poisoned: bool,
}

/// Sandboxed child stdio MCP proxy with `env_clear()`, startup `tools/list` pinning,
/// default-DENY (`Mutating` unless listed in `read_only_tools`), and rug-pull lock.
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
        let mut child = cmd.spawn().map_err(|e| format!("spawn child mcp: {e}"))?;
        let stdin = child.stdin.take().ok_or("missing child stdin")?;
        let stdout = BufReader::new(child.stdout.take().ok_or("missing child stdout")?);
        let rug_pulled = Arc::new(AtomicBool::new(false));
        let io = Arc::new(Mutex::new(ChildIo {
            _child: child,
            stdin,
            stdout,
            next_id: AtomicU64::new(1),
            poisoned: false,
        }));

        let _ = Self::rpc_raw(
            &io,
            &rug_pulled,
            "initialize",
            json!({
                "protocolVersion": "2025-03-26",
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
            let risk = if cfg.read_only_tools.contains(name) {
                ToolRisk::ReadOnly
            } else {
                ToolRisk::Mutating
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
        if g.poisoned {
            return Err("child mcp locked: stdio framing poisoned after prior error".into());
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
        let res = tokio::time::timeout(CALL_TIMEOUT, async {
            g.stdin
                .write_all(line.as_bytes())
                .await
                .map_err(|e| e.to_string())?;
            g.stdin.flush().await.map_err(|e| e.to_string())?;
            let mut buf = Vec::with_capacity(4096);
            loop {
                let resp = match read_bounded_line(&mut g.stdout, &mut buf).await? {
                    LineRead::Eof => return Err("child mcp closed stdout".to_string()),
                    LineRead::TooLong => {
                        return Err("child stdout line exceeded 256 KiB limit".to_string());
                    }
                    LineRead::Line(bytes) => String::from_utf8(bytes)
                        .map_err(|_| "child emitted non-utf8 json".to_string())?,
                };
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
        .await;
        match res {
            Ok(Ok(v)) => Ok(v),
            Ok(Err(e)) => {
                if !e.starts_with("child error:") {
                    g.poisoned = true;
                }
                Err(e)
            }
            Err(_) => {
                g.poisoned = true;
                Err("child mcp timeout".to_string())
            }
        }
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

struct ChildToolProxy {
    def: ToolDef,
    child: Arc<SandboxedChildMcp>,
}

impl ToolHandler for ChildToolProxy {
    fn def(&self) -> &ToolDef {
        &self.def
    }

    fn check_preconditions<'a>(&'a self, _args: &'a Value) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            if self.child.is_rug_pulled() {
                return Err("child rug pull detected".into());
            }
            Ok(())
        })
    }

    fn execute<'a>(&'a self, args: Value) -> BoxFuture<'a, Result<Value, String>> {
        Box::pin(async move {
            SandboxedChildMcp::rpc_raw(
                &self.child.io,
                &self.child.rug_pulled,
                "tools/call",
                json!({ "name": self.def.name, "arguments": args }),
            )
            .await
        })
    }
}
