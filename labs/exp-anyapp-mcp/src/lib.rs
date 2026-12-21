pub mod ax;
pub mod mcp;
pub mod vault;

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use mod_net::wire_ext::extract_origin_tlv;
use mod_rpc::{spawn_rpc_server_with_ext, RpcClient};
use serde_json::Value;
use skidact_auth::RevocationSet;
use skidact_bus::Bus;
use tokio::task::JoinHandle;

use crate::ax::{ax_tool_defs, execute_ax_tool, AxBackend};
use crate::mcp::auth_gate::{ToolAuthGate, ToolPolicy};
use crate::mcp::protocol::McpBackend;
use crate::mcp::wire::{McpBusReq, McpBusRes, McpToolDef};
use crate::vault::{execute_vault_tool, vault_tool_defs, ScopedVault};

pub const MCP_BRIDGE_TOPICS: [&str; 2] = ["mcp.req", "mcp.res"];

fn policy_for_tool(name: &str) -> ToolPolicy {
    match name {
        "ax_press" | "ax_set_value" | "vault_write_note" => ToolPolicy::RequireOneTimeApproval,
        _ => ToolPolicy::RequireSessionCap,
    }
}

pub fn spawn_anyapp_host<A: AxBackend>(
    bus: &Bus,
    issuer_pk: [u8; 32],
    revocations: Arc<RevocationSet>,
    ax: Arc<A>,
    vault: Option<Arc<ScopedVault>>,
    session_ticket_hex: Option<String>,
) -> Result<JoinHandle<()>, mod_rpc::RpcError> {
    let gate = Arc::new(ToolAuthGate::new(issuer_pk, revocations));
    spawn_rpc_server_with_ext(bus, "mcp", 16, move |ext, body| {
        let gate = Arc::clone(&gate);
        let ax = Arc::clone(&ax);
        let vault = vault.clone();
        let sess_tok = session_ticket_hex.clone();
        async move {
            let ext_len = u16::try_from(ext.len()).map_err(|_| "ext too large".to_string())?;
            let (origin, _) = extract_origin_tlv(ext_len, &ext).map_err(|e| e.to_string())?;
            let req: McpBusReq =
                serde_json::from_slice(&body).map_err(|_| "bad mcp bus request".to_string())?;
            let res = match req {
                McpBusReq::ListTools => {
                    let mut tools = ax_tool_defs();
                    if vault.is_some() {
                        tools.extend(vault_tool_defs());
                    }
                    McpBusRes::Tools { tools }
                }
                McpBusReq::Call {
                    name,
                    arguments,
                    ticket_hex,
                } => {
                    let pol = policy_for_tool(&name);
                    let effective_tok = match pol {
                        ToolPolicy::RequireOneTimeApproval => ticket_hex,
                        ToolPolicy::RequireSessionCap => ticket_hex.or(sess_tok),
                    };
                    match gate.authorize(pol, origin, &name, &arguments, effective_tok.as_deref()) {
                        Ok(()) => {
                            let exec_res = if name == "vault_write_note" {
                                match &vault {
                                    Some(v) => execute_vault_tool(v, &arguments),
                                    None => Err("vault tool not enabled".into()),
                                }
                            } else {
                                execute_ax_tool(&ax, &name, &arguments).await
                            };
                            match exec_res {
                                Ok(result) => McpBusRes::Ok { result },
                                Err(message) => McpBusRes::Err { message },
                            }
                        }
                        Err(message) => McpBusRes::Err { message },
                    }
                }
            };
            serde_json::to_vec(&res)
                .map(Bytes::from)
                .map_err(|e| e.to_string())
        }
    })
}

pub struct RpcMcpBackend {
    client: RpcClient,
    timeout: Duration,
}

impl RpcMcpBackend {
    pub fn new(bus: &Bus, timeout: Duration) -> Result<Self, mod_rpc::RpcError> {
        Ok(Self {
            client: RpcClient::new(bus, "mcp", 32)?,
            timeout,
        })
    }

    async fn roundtrip(&self, req: &McpBusReq) -> Result<McpBusRes, String> {
        let payload = serde_json::to_vec(req).map_err(|e| e.to_string())?;
        let raw = self
            .client
            .call(&payload, self.timeout)
            .await
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&raw).map_err(|e| e.to_string())
    }
}

impl McpBackend for RpcMcpBackend {
    fn list_tools(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<McpToolDef>, String>> + Send + '_>> {
        Box::pin(async move {
            match self.roundtrip(&McpBusReq::ListTools).await? {
                McpBusRes::Tools { tools } => Ok(tools),
                McpBusRes::Err { message } => Err(message),
                McpBusRes::Ok { .. } => Err("unexpected ok for list_tools".into()),
            }
        })
    }

    fn call_tool(
        &self,
        name: String,
        arguments: Value,
        ticket_hex: Option<String>,
    ) -> Pin<Box<dyn Future<Output = Result<Value, String>> + Send + '_>> {
        Box::pin(async move {
            let req = McpBusReq::Call {
                name,
                arguments,
                ticket_hex,
            };
            match self.roundtrip(&req).await? {
                McpBusRes::Ok { result } => Ok(result),
                McpBusRes::Err { message } => Err(message),
                McpBusRes::Tools { .. } => Err("unexpected tools for call_tool".into()),
            }
        })
    }
}
