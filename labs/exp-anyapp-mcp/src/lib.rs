pub mod ax;

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use mod_mcp::{
    ApprovalVerifier, BoxFuture, CapabilityLeaseWal, DlpRedactor, ExecutionReceiptLog, McpHost,
    McpHostConfig, OriginMode, RemoteMcpBackend, RpcTransport, ToolContext, ToolDef, ToolHandler,
    ToolRegistry, ToolRisk,
};
use mod_rpc::{peer_reply_topic, spawn_rpc_server_with_ext, RpcClient};
use serde_json::Value;
use skidact_auth::{NodeKeypair, RevocationSet};
use skidact_bus::Bus;
use tokio::task::JoinHandle;

use crate::ax::{ax_tool_defs, execute_ax_tool, AxBackend, AxError};

pub fn mcp_bridge_topics_for_peer(client_pk: &[u8; 32]) -> Vec<String> {
    vec!["mcp.req".into(), peer_reply_topic("mcp", client_pk)]
}

struct AxToolHandler<A: AxBackend> {
    def: ToolDef,
    ax: Arc<A>,
}

impl<A: AxBackend> ToolHandler for AxToolHandler<A> {
    fn def(&self) -> &ToolDef {
        &self.def
    }

    fn check_preconditions<'a>(
        &'a self,
        _ctx: &'a mut ToolContext,
        args: &'a Value,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            if !self.ax.is_trusted() {
                return Err(AxError::NotTrusted.to_string());
            }
            if self.def.risk == ToolRisk::Mutating {
                let handle = args
                    .get("handle")
                    .and_then(Value::as_str)
                    .ok_or("missing handle")?;
                if !self.ax.is_handle_valid(handle) {
                    return Err(AxError::StaleHandle.to_string());
                }
            }
            Ok(())
        })
    }

    fn execute<'a>(
        &'a self,
        _ctx: &'a mut ToolContext,
        args: Value,
    ) -> BoxFuture<'a, Result<Value, String>> {
        Box::pin(async move { execute_ax_tool(&self.ax, &self.def.name, &args).await })
    }
}

pub fn build_anyapp_host<A: AxBackend>(
    issuer_pk: [u8; 32],
    host_kp: NodeKeypair,
    revocations: Arc<RevocationSet>,
    ax: Arc<A>,
) -> Arc<McpHost> {
    let mut registry = ToolRegistry::new();
    for def in ax_tool_defs() {
        let _ = registry.register(Arc::new(AxToolHandler {
            def,
            ax: Arc::clone(&ax),
        }));
    }
    let verifier = Arc::new(ApprovalVerifier::new(vec![issuer_pk], revocations));
    let leases = Arc::new(CapabilityLeaseWal::in_memory());
    let receipts = Arc::new(ExecutionReceiptLog::in_memory(host_kp));
    Arc::new(McpHost::new(
        McpHostConfig {
            origin_mode: OriginMode::RequireRemoteTlv,
            ..Default::default()
        },
        registry,
        verifier,
        leases,
        receipts,
        vec![Arc::new(DlpRedactor)],
        None,
    ))
}

pub fn spawn_anyapp_host_rpc(
    bus: &Bus,
    host: Arc<McpHost>,
) -> Result<(JoinHandle<()>, JoinHandle<()>), mod_rpc::RpcError> {
    let h1 = Arc::clone(&host);
    let srv_mcp = spawn_rpc_server_with_ext(bus, "mcp", 16, move |ext, body| {
        let h = Arc::clone(&h1);
        async move { h.handle_mcp_rpc_frame(&ext, &body).await.map(Bytes::from) }
    })?;
    let srv_app = spawn_rpc_server_with_ext(bus, "skidact.approval", 8, move |ext, body| {
        let h = Arc::clone(&host);
        async move {
            h.handle_approval_rpc_frame(&ext, &body)
                .await
                .map(Bytes::from)
        }
    })?;
    Ok((srv_mcp, srv_app))
}

pub struct RpcClientTransport {
    client: RpcClient,
    timeout: Duration,
}

impl RpcTransport for RpcClientTransport {
    fn roundtrip(&self, payload: &[u8]) -> BoxFuture<'_, Result<Vec<u8>, String>> {
        let req = payload.to_vec();
        Box::pin(async move {
            self.client
                .call(&req, self.timeout)
                .await
                .map(|b| b.to_vec())
                .map_err(|e| e.to_string())
        })
    }
}

pub fn new_remote_mcp_backend(
    bus: &Bus,
    local_pk: [u8; 32],
    timeout: Duration,
) -> Result<RemoteMcpBackend<RpcClientTransport>, mod_rpc::RpcError> {
    let client = RpcClient::new_for_peer(bus, "mcp", local_pk, 32)?;
    Ok(RemoteMcpBackend::new(RpcClientTransport { client, timeout }))
}
