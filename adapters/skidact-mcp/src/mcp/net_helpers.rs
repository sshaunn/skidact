use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::mcp::host::McpHost;
use crate::mcp::wire::{McpRpcReq, McpRpcRes};
use skidact_core::SharedBytes;
use skidact_core::auth::{NodeId, NodeKeypair, RevocationSet};
use skidact_net::{Invite, NetConfig, NetError, NetNode, PeerLink, PeerSession, TransportMode};

/// Serves `"mcp"` and `"skidact.approval"` RPCs on an authenticated `PeerSession`.
pub fn serve_mcp_session(session: &PeerSession, host: Arc<McpHost>) {
    session.serve(move |origin, svc, body| {
        let h = Arc::clone(&host);
        async move {
            let res = match svc.as_str() {
                "mcp" => h.handle_mcp_rpc(origin, &body).await,
                "skidact.approval" => h.handle_approval_rpc(origin, &body).await,
                _ => Err("unknown service".into()),
            };
            res.map(SharedBytes::from)
        }
    });
}

/// Binds a host `NetNode` with relay/direct transport and bounded per-peer reconnect slots.
pub async fn bind_host_node(
    kp: &NodeKeypair,
    rev: Arc<RevocationSet>,
    allow_peers: Vec<NodeId>,
    relay_urls: Vec<String>,
    max_per_peer: usize,
) -> Result<NetNode, NetError> {
    let node = NetNode::bind(
        kp,
        rev,
        NetConfig::default()
            .with_relay_urls(relay_urls.clone())
            .with_transport_mode(TransportMode::DirectAndRelay)
            .with_allow_peers(allow_peers)
            .with_ticket_issuer(kp.id())
            .with_max_per_peer(max_per_peer),
    )
    .await?;
    if !relay_urls.is_empty() {
        node.wait_online(Duration::from_secs(5)).await?;
    }
    Ok(node)
}

/// Binds a client/approver `NetNode` from an `Invite` and dials the host via `PeerLink`.
pub async fn dial_invite_link(
    kp: &NodeKeypair,
    inv: &Invite,
) -> Result<(Arc<NetNode>, Arc<PeerLink>), NetError> {
    let relay_urls = inv.relay_urls();
    let peer_id = inv.node_id();
    let node = Arc::new(
        NetNode::bind(
            kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_relay_urls(relay_urls)
                .with_transport_mode(TransportMode::DirectAndRelay)
                .with_allow_peers(vec![peer_id])
                .with_ticket_issuer(peer_id),
        )
        .await?,
    );
    let link = Arc::new(PeerLink::dial_invite(Arc::clone(&node), inv).await?);
    Ok((node, link))
}

/// Calls a JSON RPC service over `PeerLink`, serializing `req` and deserializing `Res`.
pub async fn call_json<Req: Serialize, Res: DeserializeOwned>(
    link: &PeerLink,
    service: &str,
    req: &Req,
) -> Result<Res, String> {
    let payload = serde_json::to_vec(req).map_err(|e| e.to_string())?;
    let raw = link
        .call(service, payload)
        .await
        .map_err(|e| e.to_string())?;
    serde_json::from_slice(&raw).map_err(|e| e.to_string())
}

/// Calls `"mcp"` service directly over `PeerLink`.
pub async fn call_mcp(link: &PeerLink, req: &McpRpcReq) -> Result<McpRpcRes, String> {
    call_json(link, "mcp", req).await
}
