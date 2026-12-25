use std::sync::{Arc, Mutex};

use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Semaphore, mpsc};

use crate::mcp::io::{LineRead, read_bounded_line};
use crate::mcp::strict_json::{action_topic, canonicalize_json_str};
use crate::mcp::wire::{McpRpcReq, McpRpcRes};
use crate::{BoxFuture, RESERVED_EXECUTE_TOOL};

const MAX_CONCURRENT_CALLS: usize = 16;

pub type RpcCallFn =
    Arc<dyn Fn(McpRpcReq) -> BoxFuture<'static, Result<McpRpcRes, String>> + Send + Sync>;

#[derive(Debug, Deserialize)]
struct JsonRpcReq {
    jsonrpc: Option<String>,
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

struct McpServer {
    call_fn: RpcCallFn,
    initialized: Arc<Mutex<bool>>,
    sem: Arc<Semaphore>,
}

impl McpServer {
    fn new(call_fn: RpcCallFn) -> Self {
        Self {
            call_fn,
            initialized: Arc::new(Mutex::new(false)),
            sem: Arc::new(Semaphore::new(MAX_CONCURRENT_CALLS)),
        }
    }

    async fn handle_line(&self, line: &str, out_tx: &mpsc::Sender<String>) {
        let Ok(canon) = canonicalize_json_str(line) else {
            let _ = send_err(out_tx, Value::Null, -32700, "parse error").await;
            return;
        };
        let Ok(req) = serde_json::from_str::<JsonRpcReq>(&canon) else {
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
                    "protocolVersion": "2025-03-26",
                    "capabilities": { "tools": { "listChanged": false } },
                    "serverInfo": { "name": "skidact-gate", "version": env!("CARGO_PKG_VERSION") }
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
        let call_fn = Arc::clone(&self.call_fn);
        let tx = out_tx.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let resp = dispatch_method(&call_fn, id, &req.method, req.params).await;
            let _ = tx.send(resp.to_string()).await;
        });
    }
}

async fn dispatch_method(call_fn: &RpcCallFn, id: Value, method: &str, params: Value) -> Value {
    match method {
        "tools/list" => match call_fn(McpRpcReq::ListTools).await {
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
        "tools/call" => handle_tools_call(call_fn, id, params).await,
        _ => err_val(id, -32601, "method not found"),
    }
}

async fn handle_tools_call(call_fn: &RpcCallFn, id: Value, params: Value) -> Value {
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
        return match call_fn(McpRpcReq::ExecuteApproved {
            approval_id: aid.to_string(),
        })
        .await
        {
            Ok(McpRpcRes::Ok { result }) => tool_ok(id, result),
            Ok(McpRpcRes::Err { message }) => tool_err(id, &message),
            Ok(_) => tool_err(id, "unexpected redeem response"),
            Err(e) => tool_err(id, &e),
        };
    }

    match call_fn(McpRpcReq::Call {
        name: name.to_string(),
        arguments: args,
    })
    .await
    {
        Ok(McpRpcRes::Ok { result }) => tool_ok(id, result),
        Ok(McpRpcRes::PendingApproval { challenge }) => {
            let topic = skidact_core::auth::decode_hex(&challenge.action_digest_hex)
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .map(|d| action_topic(&d))
                .unwrap_or_default();
            tool_ok(
                id,
                json!({
                    "status": "pending_approval",
                    "approval_id": challenge.approval_id,
                    "action_digest": challenge.action_digest_hex,
                    "action_topic": topic,
                    "expires_at": challenge.expires_at_unix_s
                }),
            )
        }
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

/// Serves bounded 256 KiB NDJSON MCP stdio traffic (`<= 4 MiB` oversized line drain cap).
pub async fn serve_mcp_stdio<R, W>(
    mut reader: R,
    mut writer: W,
    call_fn: RpcCallFn,
) -> Result<(), String>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let server = McpServer::new(call_fn);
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
