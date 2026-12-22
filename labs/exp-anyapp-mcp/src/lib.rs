pub mod ax;

use std::sync::Arc;

use bytes::Bytes;
use mod_mcp::{
    ApprovalVerifier, BoxFuture, CapabilityLeaseWal, ExecutionReceiptLog, McpHost, McpHostConfig,
    RemoteMcpBackend, RpcTransport, ToolContext, ToolDef, ToolHandler, ToolRegistry, ToolRisk,
};
use mod_net::{PeerLink, PeerSession};
use serde_json::Value;
use skidact_auth::{NodeKeypair, RevocationSet};

use crate::ax::{ax_tool_defs, execute_ax_tool, AxBackend, AxError};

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
        McpHostConfig::default(),
        registry,
        verifier,
        leases,
        receipts,
        None,
    ))
}

pub fn serve_anyapp_session(session: &PeerSession, host: Arc<McpHost>) {
    session.serve(move |origin, _vt, svc, body| {
        let h = Arc::clone(&host);
        async move {
            match svc.as_str() {
                "mcp" => h.handle_mcp_rpc(origin, &body).await.map(Bytes::from),
                "skidact.approval" => h.handle_approval_rpc(origin, &body).await.map(Bytes::from),
                _ => Err("unknown service".into()),
            }
        }
    });
}

pub struct LinkRpcTransport {
    link: Arc<PeerLink>,
}

impl RpcTransport for LinkRpcTransport {
    fn roundtrip(&self, payload: &[u8]) -> BoxFuture<'_, Result<Vec<u8>, String>> {
        let req = Bytes::copy_from_slice(payload);
        Box::pin(async move {
            self.link
                .call("mcp", req)
                .await
                .map(|b| b.to_vec())
                .map_err(|e| e.to_string())
        })
    }
}

pub fn new_remote_mcp_backend(link: Arc<PeerLink>) -> RemoteMcpBackend<LinkRpcTransport> {
    RemoteMcpBackend::new(LinkRpcTransport { link })
}
