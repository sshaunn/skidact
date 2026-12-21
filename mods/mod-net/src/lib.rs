//! Layer-1 QUIC P2P & Relay bridge (`iroh`) for `skidact` buses.
//! Exposes mechanism & config knobs only; UI, bitrate presets, and routing policy belong in Layer 3.

mod bridge;
pub mod wire_ext;

use core::fmt;
use std::sync::Arc;

use iroh::{endpoint::presets, Endpoint, EndpointAddr, RelayMap, RelayMode, RelayUrl, SecretKey};
use skidact_auth::{NodeId, NodeKeypair};
use skidact_bus::Bus;
use zeroize::Zeroizing;

pub use bridge::PeerBridge;

pub const SKIDACT_ALPN: &[u8] = b"skidact/net/1";

#[derive(Debug)]
pub enum NetError {
    Wire(skidact_wire::WireError),
    Auth(skidact_auth::AuthError),
    Bus(skidact_bus::BusError),
    InvalidRelayUrl,
    UnauthorizedPeer,
    Protocol(String),
    Transport(String),
}

impl fmt::Display for NetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for NetError {}

impl From<skidact_wire::WireError> for NetError {
    fn from(e: skidact_wire::WireError) -> Self {
        Self::Wire(e)
    }
}
impl From<skidact_auth::AuthError> for NetError {
    fn from(e: skidact_auth::AuthError) -> Self {
        Self::Auth(e)
    }
}
impl From<skidact_bus::BusError> for NetError {
    fn from(e: skidact_bus::BusError) -> Self {
        Self::Bus(e)
    }
}

/// Policy knobs injected by Layer 3 applications into `NetNode`.
#[derive(Debug, Clone)]
pub struct NetConfig {
    /// Custom relay URLs (e.g. self-hosted `my-server`). Empty disables relays (direct/LAN only).
    pub relay_urls: Vec<String>,
    /// Default-deny peer allowlist; only listed `NodeId`s may bridge.
    pub allow_peers: Vec<NodeId>,
    /// Concrete local topic names to bridge across peers (`TopicId`s remapped by name).
    pub bridge_topics: Vec<String>,
    pub alpn: Vec<u8>,
}

impl Default for NetConfig {
    fn default() -> Self {
        Self {
            relay_urls: Vec::new(),
            allow_peers: Vec::new(),
            bridge_topics: Vec::new(),
            alpn: SKIDACT_ALPN.to_vec(),
        }
    }
}

impl NetConfig {
    /// Parses `relay_urls` into `iroh::RelayMode` (`Disabled` if empty, `Custom` otherwise).
    pub fn build_relay_mode(&self) -> Result<RelayMode, NetError> {
        if self.relay_urls.is_empty() {
            return Ok(RelayMode::Disabled);
        }
        let mut urls = Vec::with_capacity(self.relay_urls.len());
        for raw in &self.relay_urls {
            let u: RelayUrl = raw.parse().map_err(|_| NetError::InvalidRelayUrl)?;
            urls.push(u);
        }
        Ok(RelayMode::Custom(RelayMap::from_iter(urls)))
    }
}

/// Bound `iroh` P2P endpoint bridging a local `Bus` to authorized remote `skidact` nodes.
pub struct NetNode {
    local_id: NodeId,
    endpoint: Endpoint,
    bus: Arc<Bus>,
    cfg: NetConfig,
}

impl NetNode {
    /// Binds a QUIC endpoint using the node's Ed25519 `NodeKeypair` (same `NodeId`!).
    pub async fn bind(
        keypair: &NodeKeypair,
        bus: Arc<Bus>,
        cfg: NetConfig,
    ) -> Result<Self, NetError> {
        let relay_mode = cfg.build_relay_mode()?;
        let seed = Zeroizing::new(keypair.to_bytes());
        let sk = SecretKey::from_bytes(&seed);
        let endpoint = Endpoint::builder(presets::Minimal)
            .secret_key(sk)
            .alpns(vec![cfg.alpn.clone()])
            .relay_mode(relay_mode)
            .bind()
            .await
            .map_err(|e| NetError::Transport(e.to_string()))?;
        Ok(Self {
            local_id: keypair.id(),
            endpoint,
            bus,
            cfg,
        })
    }

    pub fn node_id(&self) -> NodeId {
        self.local_id
    }

    pub fn endpoint_addr(&self) -> EndpointAddr {
        self.endpoint.addr()
    }

    /// Returns an `EndpointAddr` targeting loopback on the bound socket port for deterministic local tests.
    pub fn loopback_addr(&self) -> EndpointAddr {
        let addr = match self.endpoint.bound_sockets().into_iter().next() {
            Some(s) if s.is_ipv4() => std::net::SocketAddr::from(([127, 0, 0, 1], s.port())),
            Some(s) => std::net::SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], s.port())),
            None => std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
        };
        EndpointAddr::new(self.endpoint.id()).with_ip_addr(addr)
    }

    /// Dials an authorized peer and establishes a bidirectional loop-free topic bridge.
    pub async fn connect_peer(&self, addr: EndpointAddr) -> Result<PeerBridge, NetError> {
        let peer_id = NodeId(*addr.id.as_bytes());
        if !self.cfg.allow_peers.contains(&peer_id) {
            return Err(NetError::UnauthorizedPeer);
        }
        let conn = self
            .endpoint
            .connect(addr, &self.cfg.alpn)
            .await
            .map_err(|e| NetError::Transport(e.to_string()))?;
        PeerBridge::start(
            self.local_id,
            peer_id,
            conn,
            Arc::clone(&self.bus),
            &self.cfg.bridge_topics,
            true,
        )
        .await
    }

    /// Accepts the next incoming QUIC connection, enforcing `allow_peers` before bridging.
    pub async fn accept_peer(&self) -> Result<PeerBridge, NetError> {
        let incoming = self
            .endpoint
            .accept()
            .await
            .ok_or_else(|| NetError::Transport("endpoint closed".into()))?;
        let conn = incoming
            .await
            .map_err(|e| NetError::Transport(e.to_string()))?;
        let peer_id = NodeId(*conn.remote_id().as_bytes());
        if !self.cfg.allow_peers.contains(&peer_id) {
            conn.close(403u32.into(), b"unauthorized");
            return Err(NetError::UnauthorizedPeer);
        }
        PeerBridge::start(
            self.local_id,
            peer_id,
            conn,
            Arc::clone(&self.bus),
            &self.cfg.bridge_topics,
            false,
        )
        .await
    }

    pub async fn close(self) {
        self.endpoint.close().await;
    }
}
