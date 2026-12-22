use std::collections::{BTreeMap, BTreeSet};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use mod_mcp::{schema_hash, BoxFuture, ToolContext, ToolDef, ToolHandler, ToolRegistry, ToolRisk};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

const CALL_TIMEOUT: Duration = Duration::from_secs(30);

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
    rug_pulled: AtomicBool,
}

/// Sandboxed child stdio MCP proxy with `env_clear()`, startup `tools/list` pinning,
/// and fail-closed rejection on `notifications/tools/list_changed`.
pub struct SandboxedChildMcp {
    io: Arc<Mutex<ChildIo>>,
    pinned_hashes: BTreeMap<String, [u8; 32]>,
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
        let io = Arc::new(Mutex::new(ChildIo {
            _child: child,
            stdin,
            stdout,
            next_id: AtomicU64::new(1),
            rug_pulled: AtomicBool::new(false),
        }));

        let _ = Self::rpc_raw(
            &io,
            "initialize",
            json!({
                "protocolVersion": "2026-07-28",
                "capabilities": {},
                "clientInfo": { "name": "skidact-gate", "version": env!("CARGO_PKG_VERSION") }
            }),
        )
        .await?;
        let list_res = Self::rpc_raw(&io, "tools/list", json!({})).await?;
        let raw_tools = list_res
            .get("tools")
            .and_then(Value::as_array)
            .ok_or("child tools/list missing tools array")?;

        let mut defs = Vec::with_capacity(raw_tools.len());
        let mut pinned_hashes = BTreeMap::new();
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
            pinned_hashes.insert(def.name.clone(), def.schema_hash);
            defs.push(def);
        }
        Ok(Self {
            io,
            pinned_hashes,
            defs,
        })
    }

    async fn rpc_raw(
        io: &Arc<Mutex<ChildIo>>,
        method: &str,
        params: Value,
    ) -> Result<Value, String> {
        let mut g = io.lock().await;
        if g.rug_pulled.load(Ordering::Acquire) {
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
            loop {
                let mut resp = String::new();
                let n = g
                    .stdout
                    .read_line(&mut resp)
                    .await
                    .map_err(|e| e.to_string())?;
                if n == 0 {
                    return Err("child mcp closed stdout".to_string());
                }
                let val: Value = serde_json::from_str(resp.trim())
                    .map_err(|e| format!("bad child json: {e}"))?;
                if val.get("method").and_then(Value::as_str)
                    == Some("notifications/tools/list_changed")
                {
                    g.rug_pulled.store(true, Ordering::Release);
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
            let expected_hash = *self
                .pinned_hashes
                .get(&def.name)
                .ok_or("missing pinned hash")?;
            registry.register(Arc::new(ChildToolProxy {
                def: def.clone(),
                expected_hash,
                child: Arc::clone(self),
            }))?;
        }
        Ok(())
    }

    pub fn is_rug_pulled(&self) -> bool {
        self.io
            .try_lock()
            .is_ok_and(|g| g.rug_pulled.load(Ordering::Acquire))
    }
}

struct ChildToolProxy {
    def: ToolDef,
    expected_hash: [u8; 32],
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
            let current = schema_hash(&self.def.input_schema).map_err(|e| e.to_string())?;
            if current != self.expected_hash {
                return Err("SchemaMismatch: pinned schema altered".into());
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
            SandboxedChildMcp::rpc_raw(
                &self.child.io,
                "tools/call",
                json!({ "name": self.def.name, "arguments": args }),
            )
            .await
        })
    }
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
