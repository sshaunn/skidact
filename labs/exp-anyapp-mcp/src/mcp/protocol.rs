use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, Semaphore};

use crate::mcp::wire::McpToolDef;

pub const MAX_JSONRPC_LINE_BYTES: usize = 256 * 1024;
const MAX_CONCURRENT_CALLS: usize = 16;

pub trait McpBackend: Send + Sync + 'static {
    fn list_tools(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<McpToolDef>, String>> + Send + '_>>;
    fn call_tool(
        &self,
        name: String,
        arguments: Value,
        ticket_hex: Option<String>,
    ) -> Pin<Box<dyn Future<Output = Result<Value, String>> + Send + '_>>;
}

#[derive(Deserialize)]
struct RpcReq {
    jsonrpc: String,
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Serialize)]
struct RpcResp {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<RpcErr>,
}

#[derive(Serialize)]
struct RpcErr {
    code: i32,
    message: String,
}

fn ok_resp(id: Value, result: Value) -> String {
    serde_json::to_string(&RpcResp {
        jsonrpc: "2.0",
        id,
        result: Some(result),
        error: None,
    })
    .unwrap_or_default()
}

fn err_resp(id: Value, code: i32, message: impl Into<String>) -> String {
    serde_json::to_string(&RpcResp {
        jsonrpc: "2.0",
        id,
        result: None,
        error: Some(RpcErr {
            code,
            message: message.into(),
        }),
    })
    .unwrap_or_default()
}

async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<Option<Result<String, ()>>> {
    let mut buf = Vec::new();
    let n = reader
        .take((max_bytes + 1) as u64)
        .read_until(b'\n', &mut buf)
        .await?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > max_bytes {
        if !buf.ends_with(b"\n") {
            let mut sink = Vec::new();
            while reader.read_until(b'\n', &mut sink).await? > 0 {
                if sink.ends_with(b"\n") {
                    break;
                }
                sink.clear();
            }
        }
        return Ok(Some(Err(())));
    }
    Ok(Some(Ok(String::from_utf8_lossy(&buf).into_owned())))
}

pub async fn serve_mcp_stdio<R, W, B>(
    mut reader: R,
    mut writer: W,
    backend: Arc<B>,
) -> std::io::Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
    B: McpBackend,
{
    let (tx, mut rx) = mpsc::channel::<String>(64);
    let writer_task = tokio::spawn(async move {
        while let Some(line) = rx.recv().await {
            if writer.write_all(line.as_bytes()).await.is_err() {
                break;
            }
            if writer.write_all(b"\n").await.is_err() {
                break;
            }
            if writer.flush().await.is_err() {
                break;
            }
        }
    });

    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CALLS));
    let mut initialized = false;

    while let Some(line_res) = read_bounded_line(&mut reader, MAX_JSONRPC_LINE_BYTES).await? {
        let line = match line_res {
            Ok(s) => s,
            Err(()) => {
                let _ = tx
                    .send(err_resp(Value::Null, -32600, "line exceeds 256 KiB limit"))
                    .await;
                continue;
            }
        };
        if line.trim().is_empty() {
            continue;
        }
        let req: RpcReq = match serde_json::from_str(&line) {
            Ok(r) => r,
            Err(_) => {
                let _ = tx.send(err_resp(Value::Null, -32700, "parse error")).await;
                continue;
            }
        };
        let Some(id) = req.id else {
            // Notifications (e.g. notifications/initialized, notifications/cancelled) have no reply.
            continue;
        };
        if req.jsonrpc != "2.0" {
            let _ = tx
                .send(err_resp(id, -32600, "invalid jsonrpc version"))
                .await;
            continue;
        }

        match req.method.as_str() {
            "initialize" => {
                initialized = true;
                let proto = req
                    .params
                    .get("protocolVersion")
                    .and_then(Value::as_str)
                    .filter(|v| *v == "2024-11-05" || *v == "2025-03-26")
                    .unwrap_or("2025-03-26");
                let _ = tx
                    .send(ok_resp(
                        id,
                        json!({
                            "protocolVersion": proto,
                            "capabilities": { "tools": {} },
                            "serverInfo": { "name": "skidact-anyapp-mcp", "version": "0.3.0" }
                        }),
                    ))
                    .await;
            }
            "ping" => {
                let _ = tx.send(ok_resp(id, json!({}))).await;
            }
            "tools/list" if !initialized => {
                let _ = tx
                    .send(err_resp(id, -32600, "server not initialized"))
                    .await;
            }
            "tools/list" => {
                let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
                    break;
                };
                let (b, t) = (Arc::clone(&backend), tx.clone());
                tokio::spawn(async move {
                    let _permit = permit;
                    let msg = match b.list_tools().await {
                        Ok(tools) => ok_resp(id, json!({ "tools": tools })),
                        Err(e) => err_resp(id, -32603, e),
                    };
                    let _ = t.send(msg).await;
                });
            }
            "tools/call" if !initialized => {
                let _ = tx
                    .send(err_resp(id, -32600, "server not initialized"))
                    .await;
            }
            "tools/call" => {
                let Some(name) = req
                    .params
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                else {
                    let _ = tx.send(err_resp(id, -32602, "missing tool name")).await;
                    continue;
                };
                let args = req
                    .params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let ticket_hex = req
                    .params
                    .get("_meta")
                    .and_then(|m| m.get("skidact_approval_ticket"))
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
                    break;
                };
                let (b, t) = (Arc::clone(&backend), tx.clone());
                tokio::spawn(async move {
                    let _permit = permit;
                    let msg = match b.call_tool(name, args, ticket_hex).await {
                        Ok(val) => {
                            let text = serde_json::to_string(&val).unwrap_or_else(|_| "{}".into());
                            ok_resp(
                                id,
                                json!({ "content": [{ "type": "text", "text": text }], "isError": false }),
                            )
                        }
                        Err(e) => ok_resp(
                            id,
                            json!({ "content": [{ "type": "text", "text": e }], "isError": true }),
                        ),
                    };
                    let _ = t.send(msg).await;
                });
            }
            _ => {
                let _ = tx.send(err_resp(id, -32601, "method not found")).await;
            }
        }
    }

    drop(tx);
    let _ = writer_task.await;
    Ok(())
}
