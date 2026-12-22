use std::sync::{Arc, Mutex};

use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, Semaphore};

use crate::jcs::parse_strict_jcs_json;
use crate::wire::{McpRpcReq, McpRpcRes};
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
    jsonrpc: Option<String>,
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

pub struct McpServer<B: McpBackend> {
    backend: Arc<B>,
    initialized: Arc<Mutex<bool>>,
    sem: Arc<Semaphore>,
}

impl<B: McpBackend> McpServer<B> {
    pub fn new(backend: Arc<B>) -> Self {
        Self {
            backend,
            initialized: Arc::new(Mutex::new(false)),
            sem: Arc::new(Semaphore::new(MAX_CONCURRENT_CALLS)),
        }
    }

    async fn handle_line(&self, line: &str, out_tx: &mpsc::Sender<String>) {
        let Ok(val) = parse_strict_jcs_json(line) else {
            let _ = send_err(out_tx, Value::Null, -32700, "parse error").await;
            return;
        };
        let Ok(req) = serde_json::from_value::<JsonRpcReq>(val) else {
            let _ = send_err(out_tx, Value::Null, -32600, "invalid request").await;
            return;
        };
        if req.jsonrpc.as_deref() != Some("2.0") {
            let id = req.id.unwrap_or(Value::Null);
            let _ = send_err(out_tx, id, -32600, "invalid jsonrpc version").await;
            return;
        }
        let Some(id) = req.id else {
            return;
        };

        if req.method == "initialize" {
            if let Ok(mut g) = self.initialized.lock() {
                *g = true;
            }
            let resp = json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2026-07-28",
                    "capabilities": { "tools": { "listChanged": false } },
                    "serverInfo": { "name": "skidact-mod-mcp", "version": env!("CARGO_PKG_VERSION") }
                }
            });
            let _ = out_tx.send(resp.to_string()).await;
            return;
        }

        let initialized = self.initialized.lock().is_ok_and(|g| *g);
        if !initialized {
            let _ = send_err(out_tx, id, -32600, "server not initialized").await;
            return;
        }

        let Ok(permit) = Arc::clone(&self.sem).try_acquire_owned() else {
            let _ = send_err(out_tx, id, -32000, "too many concurrent requests").await;
            return;
        };
        let backend = Arc::clone(&self.backend);
        let tx = out_tx.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let resp = dispatch_method(&*backend, id, &req.method, req.params).await;
            let _ = tx.send(resp.to_string()).await;
        });
    }
}

async fn dispatch_method<B: McpBackend>(
    backend: &B,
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
                json!({ "jsonrpc": "2.0", "id": id, "result": { "tools": list } })
            }
            Ok(McpRpcRes::Err { message }) => err_val(id, -32000, &message),
            Ok(_) => err_val(id, -32000, "unexpected list response"),
            Err(e) => err_val(id, -32000, &e),
        },
        "tools/call" => handle_tools_call(backend, id, params).await,
        _ => err_val(id, -32601, "method not found"),
    }
}

async fn handle_tools_call<B: McpBackend>(backend: &B, id: Value, params: Value) -> Value {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return err_val(id, -32602, "missing tool name");
    };
    let mut args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    if name == RESERVED_EXECUTE_TOOL {
        let Some(aid) = args.get("approval_id").and_then(Value::as_str) else {
            return err_val(id, -32602, "missing approval_id");
        };
        return match backend
            .roundtrip(McpRpcReq::ExecuteApproved {
                approval_id: aid.to_string(),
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
        };
    }

    let lease_id = args
        .as_object_mut()
        .and_then(|map| map.remove("_skidact_lease_id"))
        .and_then(|v| v.as_str().map(str::to_string));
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
        Ok(McpRpcRes::PendingApproval { challenge }) => tool_ok(
            id,
            json!({
                "status": "pending_approval",
                "approval_id": challenge.approval_id,
                "action_digest": challenge.action_digest_hex,
                "action_topic": challenge.action_topic,
                "lease_topic": challenge.lease_topic,
                "expires_at": challenge.expires_at_unix_s
            }),
        ),
        Ok(McpRpcRes::Err { message }) => tool_err(id, &message),
        Ok(_) => tool_err(id, "unexpected call response"),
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

enum LineRead {
    Eof,
    Line(Vec<u8>),
    TooLong,
}

async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
) -> Result<LineRead, String> {
    buf.clear();
    loop {
        let slice = reader.fill_buf().await.map_err(|e| e.to_string())?;
        if slice.is_empty() {
            return if buf.is_empty() {
                Ok(LineRead::Eof)
            } else {
                Ok(LineRead::Line(std::mem::take(buf)))
            };
        }
        if let Some(pos) = slice.iter().position(|b| *b == b'\n') {
            let need = buf.len().saturating_add(pos + 1);
            if need > MAX_JSONRPC_LINE_BYTES {
                reader.consume(pos + 1);
                buf.clear();
                return Ok(LineRead::TooLong);
            }
            if let Some(head) = slice.get(..=pos) {
                buf.extend_from_slice(head);
            }
            reader.consume(pos + 1);
            return Ok(LineRead::Line(std::mem::take(buf)));
        }
        let adv = slice.len();
        if buf.len().saturating_add(adv) > MAX_JSONRPC_LINE_BYTES {
            let mut drained = buf.len().saturating_add(adv);
            buf.clear();
            reader.consume(adv);
            loop {
                let s = reader.fill_buf().await.map_err(|e| e.to_string())?;
                if s.is_empty() {
                    return Ok(LineRead::TooLong);
                }
                if let Some(p) = s.iter().position(|b| *b == b'\n') {
                    reader.consume(p + 1);
                    return Ok(LineRead::TooLong);
                }
                let a = s.len();
                drained = drained.saturating_add(a);
                reader.consume(a);
                if drained > MAX_DRAIN_BYTES {
                    return Err("oversized line drain limit exceeded".into());
                }
            }
        }
        buf.extend_from_slice(slice);
        reader.consume(adv);
    }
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

    let mut scratch = Vec::with_capacity(4096);
    let mut res = Ok(());
    loop {
        match read_bounded_line(&mut reader, &mut scratch).await {
            Ok(LineRead::Eof) => break,
            Ok(LineRead::TooLong) => {
                let _ = send_err(&out_tx, Value::Null, -32600, "line exceeds 256 KiB limit").await;
            }
            Ok(LineRead::Line(line_bytes)) => {
                let line = String::from_utf8_lossy(&line_bytes);
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    server.handle_line(trimmed, &out_tx).await;
                }
            }
            Err(e) => {
                res = Err(e);
                break;
            }
        }
    }

    drop(out_tx);
    let _ = writer_task.await;
    res
}
