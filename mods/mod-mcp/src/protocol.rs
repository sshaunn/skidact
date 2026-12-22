use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, Semaphore};
use tokio::task::JoinHandle;

use crate::host::{ApprovalPollState, McpRpcReq, McpRpcRes};
use crate::jcs::parse_strict_jcs_json;
use crate::{BoxFuture, RESERVED_EXECUTE_TOOL};

pub const MAX_JSONRPC_LINE_BYTES: usize = 256 * 1024;
pub const MAX_DRAIN_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_CONCURRENT_CALLS: usize = 16;

pub trait RpcTransport: Send + Sync + 'static {
    fn roundtrip(&self, payload: &[u8]) -> BoxFuture<'_, Result<Vec<u8>, String>>;
}

pub trait McpBackend: Send + Sync + 'static {
    fn roundtrip(&self, req: McpRpcReq) -> BoxFuture<'_, Result<McpRpcRes, String>>;
}

pub struct RemoteMcpBackend<T: RpcTransport> {
    transport: T,
}

impl<T: RpcTransport> RemoteMcpBackend<T> {
    pub fn new(transport: T) -> Self {
        Self { transport }
    }
}

impl<T: RpcTransport> McpBackend for RemoteMcpBackend<T> {
    fn roundtrip(&self, req: McpRpcReq) -> BoxFuture<'_, Result<McpRpcRes, String>> {
        Box::pin(async move {
            let payload = serde_json::to_vec(&req).map_err(|e| e.to_string())?;
            let raw = self.transport.roundtrip(&payload).await?;
            serde_json::from_slice(&raw).map_err(|e| e.to_string())
        })
    }
}

#[derive(Debug, Deserialize)]
struct JsonRpcReq {
    #[allow(dead_code, reason = "validated as 2.0 on dispatch")]
    jsonrpc: Option<String>,
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Default)]
struct ServerState {
    initialized: bool,
    supports_tasks: bool,
    inflight: HashMap<String, JoinHandle<()>>,
}

pub struct McpServer<B: McpBackend> {
    backend: Arc<B>,
    state: Arc<Mutex<ServerState>>,
    sem: Arc<Semaphore>,
}

impl<B: McpBackend> McpServer<B> {
    pub fn new(backend: Arc<B>) -> Self {
        Self {
            backend,
            state: Arc::new(Mutex::new(ServerState::default())),
            sem: Arc::new(Semaphore::new(MAX_CONCURRENT_CALLS)),
        }
    }

    async fn handle_line(&self, line: &str, out_tx: &mpsc::Sender<String>) {
        let parsed: Result<Value, _> = parse_strict_jcs_json(line);
        let val = match parsed {
            Ok(v) => v,
            Err(_) => {
                let _ = send_err(out_tx, Value::Null, -32700, "parse error").await;
                return;
            }
        };
        let req: JsonRpcReq = match serde_json::from_value(val) {
            Ok(r) => r,
            Err(_) => {
                let _ = send_err(out_tx, Value::Null, -32600, "invalid request").await;
                return;
            }
        };
        let Some(id) = req.id else {
            if req.method == "notifications/cancelled" {
                self.handle_cancelled(&req.params).await;
            }
            return;
        };

        if req.method == "initialize" {
            let tasks_ok = client_supports_tasks(&req.params);
            if let Ok(mut g) = self.state.lock() {
                g.initialized = true;
                g.supports_tasks = tasks_ok;
            }
            let caps = if tasks_ok {
                json!({
                    "tools": { "listChanged": false },
                    "extensions": { "io.modelcontextprotocol/tasks": {} }
                })
            } else {
                json!({ "tools": { "listChanged": false } })
            };
            let resp = json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2026-07-28",
                    "capabilities": caps,
                    "serverInfo": { "name": "skidact-mod-mcp", "version": env!("CARGO_PKG_VERSION") }
                }
            });
            let _ = out_tx.send(resp.to_string()).await;
            return;
        }

        let (initialized, supports_tasks) = self
            .state
            .lock()
            .map_or((false, false), |g| (g.initialized, g.supports_tasks));
        if !initialized {
            let _ = send_err(out_tx, id, -32600, "server not initialized").await;
            return;
        }

        let Ok(permit) = Arc::clone(&self.sem).try_acquire_owned() else {
            let _ = send_err(out_tx, id, -32000, "too many concurrent requests").await;
            return;
        };
        let id_key = id.to_string();
        let backend = Arc::clone(&self.backend);
        let tx = out_tx.clone();
        let st = Arc::clone(&self.state);
        let id_key_clean = id_key.clone();
        let handle = tokio::spawn(async move {
            let _permit = permit;
            let resp =
                dispatch_method(&*backend, supports_tasks, id, &req.method, req.params).await;
            let _ = tx.send(resp.to_string()).await;
            if let Ok(mut g) = st.lock() {
                g.inflight.remove(&id_key_clean);
            }
        });
        if let Ok(mut g) = self.state.lock() {
            g.inflight.insert(id_key, handle);
        }
    }

    async fn handle_cancelled(&self, params: &Value) {
        if let Some(req_id) = params.get("requestId") {
            let key = req_id.to_string();
            if let Ok(mut g) = self.state.lock() {
                if let Some(h) = g.inflight.remove(&key) {
                    h.abort();
                }
            }
        }
        if let Some(aid) = params.get("approvalId").and_then(Value::as_str) {
            let _ = self
                .backend
                .roundtrip(McpRpcReq::CancelApproval {
                    approval_id: aid.to_string(),
                })
                .await;
        }
    }
}

fn client_supports_tasks(params: &Value) -> bool {
    let caps = params.get("capabilities");
    caps.and_then(|c| c.get("extensions"))
        .and_then(|e| e.get("io.modelcontextprotocol/tasks"))
        .is_some()
        || caps.and_then(|c| c.get("tasks")).is_some()
}

async fn dispatch_method<B: McpBackend>(
    backend: &B,
    supports_tasks: bool,
    id: Value,
    method: &str,
    params: Value,
) -> Value {
    match method {
        "tools/list" => match backend.roundtrip(McpRpcReq::ListTools).await {
            Ok(McpRpcRes::Tools { tools }) => {
                let mut list: Vec<Value> = tools
                    .into_iter()
                    .map(|t| {
                        json!({
                            "name": t.name,
                            "description": t.description,
                            "inputSchema": t.input_schema,
                        })
                    })
                    .collect();
                if !supports_tasks {
                    list.push(json!({
                        "name": RESERVED_EXECUTE_TOOL,
                        "description": "Execute a previously approved high-risk action by approval_id",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "approval_id": { "type": "string" }
                            },
                            "required": ["approval_id"]
                        }
                    }));
                }
                json!({ "jsonrpc": "2.0", "id": id, "result": { "tools": list } })
            }
            Ok(McpRpcRes::Err { message }) => err_val(id, -32000, &message),
            Ok(_) => err_val(id, -32000, "unexpected list response"),
            Err(e) => err_val(id, -32000, &e),
        },
        "tools/call" => handle_tools_call(backend, supports_tasks, id, params).await,
        "tasks/get" => {
            let Some(tid) = params.get("taskId").and_then(Value::as_str) else {
                return err_val(id, -32602, "missing taskId");
            };
            match backend
                .roundtrip(McpRpcReq::PollApproval {
                    approval_id: tid.to_string(),
                })
                .await
            {
                Ok(McpRpcRes::Poll { state }) => {
                    let status = match state {
                        ApprovalPollState::Pending | ApprovalPollState::Approved => {
                            "input_required"
                        }
                        ApprovalPollState::Executing => "working",
                        ApprovalPollState::Completed { .. } => "completed",
                        ApprovalPollState::Denied | ApprovalPollState::Expired => "failed",
                        ApprovalPollState::Cancelled => "cancelled",
                    };
                    json!({ "jsonrpc": "2.0", "id": id, "result": { "taskId": tid, "status": status } })
                }
                Ok(McpRpcRes::Err { message }) => err_val(id, -32000, &message),
                Ok(_) => err_val(id, -32000, "unexpected poll response"),
                Err(e) => err_val(id, -32000, &e),
            }
        }
        "tasks/result" => {
            let Some(tid) = params.get("taskId").and_then(Value::as_str) else {
                return err_val(id, -32602, "missing taskId");
            };
            redeem_approved(backend, id, tid.to_string(), None).await
        }
        "tasks/cancel" => {
            let Some(tid) = params.get("taskId").and_then(Value::as_str) else {
                return err_val(id, -32602, "missing taskId");
            };
            match backend
                .roundtrip(McpRpcReq::CancelApproval {
                    approval_id: tid.to_string(),
                })
                .await
            {
                Ok(McpRpcRes::Cancelled) => {
                    json!({ "jsonrpc": "2.0", "id": id, "result": { "taskId": tid, "status": "cancelled" } })
                }
                Ok(McpRpcRes::Err { message }) => err_val(id, -32000, &message),
                Ok(_) => err_val(id, -32000, "unexpected cancel response"),
                Err(e) => err_val(id, -32000, &e),
            }
        }
        _ => err_val(id, -32601, "method not found"),
    }
}

async fn handle_tools_call<B: McpBackend>(
    backend: &B,
    supports_tasks: bool,
    id: Value,
    params: Value,
) -> Value {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return err_val(id, -32602, "missing tool name");
    };
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    if name == RESERVED_EXECUTE_TOOL {
        let Some(aid) = args.get("approval_id").and_then(Value::as_str) else {
            return err_val(id, -32602, "missing approval_id");
        };
        let ticket_hex = params
            .get("_meta")
            .and_then(|m| m.get("skidact_approval_ticket"))
            .and_then(Value::as_str)
            .map(str::to_string);
        return redeem_approved(backend, id, aid.to_string(), ticket_hex).await;
    }

    let lease_id = args
        .get("_skidact_lease_id")
        .and_then(Value::as_str)
        .map(str::to_string);
    let req_uses = params
        .get("_meta")
        .and_then(|m| m.get("requested_lease_uses"))
        .and_then(Value::as_u64)
        .and_then(|u| u32::try_from(u).ok());
    match backend
        .roundtrip(McpRpcReq::Call {
            name: name.to_string(),
            arguments: args,
            lease_id,
            requested_lease_uses: req_uses,
        })
        .await
    {
        Ok(McpRpcRes::Ok { result, lease_id }) => {
            let payload = if let Some(lid) = lease_id {
                json!({ "result": result, "lease_id": lid })
            } else {
                result
            };
            tool_ok(id, payload)
        }
        Ok(McpRpcRes::PendingApproval { challenge }) => {
            if supports_tasks && params.get("task").is_some() {
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "task": {
                            "taskId": challenge.approval_id,
                            "status": "input_required",
                            "_meta": { "skidact_approval": challenge }
                        }
                    }
                })
            } else {
                tool_ok(
                    id,
                    json!({
                        "status": "pending_approval",
                        "approval_id": challenge.approval_id,
                        "action_digest": challenge.action_digest_hex,
                        "action_topic": challenge.action_topic,
                        "lease_topic": challenge.lease_topic,
                        "expires_at": challenge.expires_at_unix_s
                    }),
                )
            }
        }
        Ok(McpRpcRes::Err { message }) => tool_err(id, &message),
        Ok(_) => tool_err(id, "unexpected call response"),
        Err(e) => tool_err(id, &e),
    }
}

async fn redeem_approved<B: McpBackend>(
    backend: &B,
    id: Value,
    approval_id: String,
    ticket_hex: Option<String>,
) -> Value {
    match backend
        .roundtrip(McpRpcReq::ExecuteApproved {
            approval_id,
            ticket_hex,
        })
        .await
    {
        Ok(McpRpcRes::Ok { result, lease_id }) => {
            let payload = if let Some(lid) = lease_id {
                json!({ "result": result, "lease_id": lid })
            } else {
                result
            };
            tool_ok(id, payload)
        }
        Ok(McpRpcRes::Err { message }) => tool_err(id, &message),
        Ok(_) => tool_err(id, "unexpected redeem response"),
        Err(e) => tool_err(id, &e),
    }
}

fn tool_ok(id: Value, val: Value) -> Value {
    let text = serde_json::to_string(&val).unwrap_or_else(|_| "{}".to_string());
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": { "content": [{ "type": "text", "text": text }], "isError": false }
    })
}

fn tool_err(id: Value, msg: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": { "content": [{ "type": "text", "text": msg }], "isError": true }
    })
}

fn err_val(id: Value, code: i64, msg: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": msg } })
}

async fn send_err(tx: &mpsc::Sender<String>, id: Value, code: i64, msg: &str) -> bool {
    tx.send(err_val(id, code, msg).to_string()).await.is_ok()
}

/// Serves bounded 256 KiB NDJSON MCP stdio traffic (`<= 4 MiB` oversized line drain cap).
pub async fn serve_mcp_stdio<R, W, B>(
    mut reader: R,
    mut writer: W,
    backend: Arc<B>,
) -> Result<(), String>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
    B: McpBackend,
{
    let server = McpServer::new(backend);
    let (out_tx, mut out_rx) = mpsc::channel::<String>(64);
    let writer_task = tokio::spawn(async move {
        while let Some(line) = out_rx.recv().await {
            if writer.write_all(line.as_bytes()).await.is_err()
                || writer.write_all(b"\n").await.is_err()
                || writer.flush().await.is_err()
            {
                break;
            }
        }
    });

    let mut buf = Vec::with_capacity(4096);
    loop {
        buf.clear();
        let n = reader
            .read_until(b'\n', &mut buf)
            .await
            .map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        if buf.len() > MAX_JSONRPC_LINE_BYTES {
            let mut drained = buf.len();
            if !buf.ends_with(b"\n") {
                loop {
                    let slice = reader.fill_buf().await.map_err(|e| e.to_string())?;
                    if slice.is_empty() {
                        break;
                    }
                    if let Some(pos) = slice.iter().position(|b| *b == b'\n') {
                        reader.consume(pos + 1);
                        break;
                    }
                    let adv = slice.len();
                    drained = drained.saturating_add(adv);
                    reader.consume(adv);
                    if drained > MAX_DRAIN_BYTES {
                        drop(out_tx);
                        let _ = writer_task.await;
                        return Err("oversized line drain limit exceeded".into());
                    }
                }
            }
            let _ = send_err(&out_tx, Value::Null, -32600, "line exceeds 256 KiB limit").await;
            continue;
        }
        let line = String::from_utf8_lossy(&buf);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        server.handle_line(trimmed, &out_tx).await;
    }

    drop(out_tx);
    let _ = writer_task.await;
    Ok(())
}
