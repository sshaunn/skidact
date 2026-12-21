//! Layer-1 QUIC P2P & Relay bridge (`iroh`) for `skidact` buses.
//! Exposes mechanism & config knobs only; UI, bitrate presets, and routing policy belong in Layer 3.

mod bridge;
pub mod wire_ext;

use core::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::{presets, QuicTransportConfig};
use iroh::{
    Endpoint, EndpointAddr, RelayConfig, RelayMap, RelayMode, RelayProtocolVersion, RelayUrl,
    SecretKey, TransportAddr,
};
use skidact_auth::{AuthError, NodeId, NodeKeypair, RevocationSet, VerifyPolicy};
use skidact_bus::Bus;
use tokio::sync::{broadcast, watch, Semaphore};
use zeroize::Zeroizing;

pub use bridge::PeerBridge;

pub const SKIDACT_ALPN: &[u8] = b"skidact/net/1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TransportMode {
    #[default]
    DirectAndRelay,
    RelayOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisconnectReason {
    Closed,
    Revoked,
    Expired,
    WriteStall,
    ProtocolViolation,
    Unauthorized,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerEvent {
    Connected(NodeId),
    Disconnected(NodeId, DisconnectReason),
    PathChanged {
        peer_id: NodeId,
        is_direct: bool,
        rtt_ms: u32,
    },
}

#[derive(Debug)]
pub enum NetError {
    Wire(skidact_wire::WireError),
    Auth(AuthError),
    Bus(skidact_bus::BusError),
    InvalidRelayUrl,
    UnauthorizedPeer,
    Timeout,
    CapacityExceeded,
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
impl From<AuthError> for NetError {
    fn from(e: AuthError) -> Self {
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
    pub relay_urls: Vec<String>,
    pub relay_auth_token: Option<String>,
    pub enable_relay_quic: bool,
    pub transport_mode: TransportMode,
    pub use_env_proxy: bool,
    pub allow_peers: Vec<NodeId>,
    pub bridge_topics: Vec<String>,
    pub bulk_topics: Vec<String>,
    pub ticket_issuer: Option<[u8; 32]>,
    pub verify_policy: VerifyPolicy,
    pub require_mutual_ticket: bool,
    pub handshake_timeout: Duration,
    pub write_stall_timeout: Duration,
    pub partial_frame_timeout: Duration,
    pub max_egress_msgs: usize,
    pub max_egress_bytes: usize,
    pub max_peers: usize,
    pub alpn: Vec<u8>,
}

impl Default for NetConfig {
    fn default() -> Self {
        Self {
            relay_urls: Vec::new(),
            relay_auth_token: None,
            enable_relay_quic: false,
            transport_mode: TransportMode::DirectAndRelay,
            use_env_proxy: true,
            allow_peers: Vec::new(),
            bridge_topics: Vec::new(),
            bulk_topics: Vec::new(),
            ticket_issuer: None,
            verify_policy: VerifyPolicy::default(),
            require_mutual_ticket: false,
            handshake_timeout: Duration::from_secs(5),
            write_stall_timeout: Duration::from_secs(5),
            partial_frame_timeout: Duration::from_secs(5),
            max_egress_msgs: 64,
            max_egress_bytes: 4 * 1024 * 1024,
            max_peers: 32,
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
        let mut cfgs = Vec::with_capacity(self.relay_urls.len());
        for raw in &self.relay_urls {
            let url: RelayUrl = raw.parse().map_err(|_| NetError::InvalidRelayUrl)?;
            let mut rc = if self.enable_relay_quic {
                RelayConfig::from(url)
            } else {
                RelayConfig::new(url, None)
            };
            if let Some(tok) = &self.relay_auth_token {
                rc = rc.with_auth_token(tok.clone());
            }
            cfgs.push(rc);
        }
        Ok(RelayMode::Custom(RelayMap::from_iter(cfgs)))
    }
}

fn is_poisoned_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            (a == 198 && (b == 18 || b == 19)) || (a == 169 && b == 254)
        }
        IpAddr::V6(v6) => (v6.segments().first().copied().unwrap_or(0) & 0xffc0) == 0xfe80,
    }
}

/// Strips local VPN/TUN (`198.18.0.0/15`) and link-local (`169.254.0.0/16`) addresses from `addr`.
pub fn sanitize_addr(addr: EndpointAddr) -> EndpointAddr {
    let clean = addr
        .addrs
        .into_iter()
        .filter(|ta| !matches!(ta, TransportAddr::Ip(sa) if is_poisoned_ip(sa.ip())));
    EndpointAddr::new(addr.id).with_addrs(clean)
}

/// Bound `iroh` P2P/Relay endpoint bridging a local `Bus` to authorized remote `skidact` nodes.
pub struct NetNode {
    local_id: NodeId,
    endpoint: Endpoint,
    bus: Arc<Bus>,
    revocations: Arc<RevocationSet>,
    rev_tx: watch::Sender<u64>,
    events_tx: broadcast::Sender<PeerEvent>,
    peer_sem: Arc<Semaphore>,
    cfg: NetConfig,
}

impl NetNode {
    /// Binds a QUIC endpoint using the node's Ed25519 `NodeKeypair` (same `NodeId`!).
    pub async fn bind(
        keypair: &NodeKeypair,
        bus: Arc<Bus>,
        revocations: Arc<RevocationSet>,
        cfg: NetConfig,
    ) -> Result<Self, NetError> {
        let relay_mode = cfg.build_relay_mode()?;
        let seed = Zeroizing::new(keypair.to_bytes());
        let mut builder = Endpoint::builder(presets::Minimal)
            .secret_key(SecretKey::from_bytes(&seed))
            .alpns(vec![cfg.alpn.clone()])
            .relay_mode(relay_mode)
            .min_relay_protocol_version(RelayProtocolVersion::V3);
        if cfg.transport_mode == TransportMode::RelayOnly {
            builder = builder.clear_ip_transports();
        }
        if cfg.use_env_proxy {
            builder = builder.proxy_from_env();
        }
        let tc = QuicTransportConfig::builder()
            .send_window(2 * 1024 * 1024)
            .datagram_receive_buffer_size(Some(256 * 1024))
            .datagram_send_buffer_size(256 * 1024)
            .build();
        let endpoint = builder
            .transport_config(tc)
            .bind()
            .await
            .map_err(|e| NetError::Transport(e.to_string()))?;
        let (rev_tx, _) = watch::channel(revocations.epoch());
        let (events_tx, _) = broadcast::channel(64);
        let peer_sem = Arc::new(Semaphore::new(cfg.max_peers.max(1)));
        Ok(Self {
            local_id: keypair.id(),
            endpoint,
            bus,
            revocations,
            rev_tx,
            events_tx,
            peer_sem,
            cfg,
        })
    }

    pub fn node_id(&self) -> NodeId {
        self.local_id
    }
    pub fn sanitized_addr(&self) -> EndpointAddr {
        sanitize_addr(self.endpoint.addr())
    }

    pub fn loopback_addr(&self) -> EndpointAddr {
        let addr = match self.endpoint.bound_sockets().into_iter().next() {
            Some(s) if s.is_ipv4() => std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, s.port())),
            Some(s) => std::net::SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], s.port())),
            None => std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        };
        EndpointAddr::new(self.endpoint.id()).with_ip_addr(addr)
    }

    pub async fn wait_online(&self, wait: Duration) -> Result<(), NetError> {
        tokio::time::timeout(wait, self.endpoint.online())
            .await
            .map_err(|_| NetError::Timeout)?;
        Ok(())
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<PeerEvent> {
        self.events_tx.subscribe()
    }

    pub fn revoke(
        &self,
        ticket_id: [u8; 16],
        exp_unix_s: u64,
        now_unix_s: u64,
    ) -> Result<(), NetError> {
        self.revocations
            .record_or_revoke(ticket_id, exp_unix_s, now_unix_s)?;
        let _ = self.rev_tx.send(self.revocations.epoch());
        Ok(())
    }

    pub async fn connect_peer(
        &self,
        addr: EndpointAddr,
        local_ticket: Vec<u8>,
    ) -> Result<PeerBridge, NetError> {
        let clean = sanitize_addr(addr);
        let peer_id = NodeId(*clean.id.as_bytes());
        if !self.cfg.allow_peers.contains(&peer_id) {
            return Err(NetError::UnauthorizedPeer);
        }
        let permit = Arc::clone(&self.peer_sem)
            .try_acquire_owned()
            .map_err(|_| NetError::CapacityExceeded)?;
        let conn = tokio::time::timeout(
            self.cfg.handshake_timeout,
            self.endpoint.connect(clean, &self.cfg.alpn),
        )
        .await
        .map_err(|_| NetError::Timeout)?
        .map_err(|e| NetError::Transport(e.to_string()))?;
        PeerBridge::start(self.ctx(), peer_id, conn, local_ticket, true, permit).await
    }

    pub async fn accept_peer(&self, local_ticket: Vec<u8>) -> Result<PeerBridge, NetError> {
        let incoming = self
            .endpoint
            .accept()
            .await
            .ok_or_else(|| NetError::Transport("endpoint closed".into()))?;
        let conn = tokio::time::timeout(self.cfg.handshake_timeout, incoming)
            .await
            .map_err(|_| NetError::Timeout)?
            .map_err(|e| NetError::Transport(e.to_string()))?;
        let peer_id = NodeId(*conn.remote_id().as_bytes());
        if !self.cfg.allow_peers.contains(&peer_id) {
            conn.close(403u32.into(), b"unauthorized");
            return Err(NetError::UnauthorizedPeer);
        }
        let permit = Arc::clone(&self.peer_sem)
            .try_acquire_owned()
            .map_err(|_| NetError::CapacityExceeded)?;
        PeerBridge::start(self.ctx(), peer_id, conn, local_ticket, false, permit).await
    }

    fn ctx(&self) -> bridge::BridgeCtx {
        bridge::BridgeCtx {
            local_id: self.local_id,
            bus: Arc::clone(&self.bus),
            revocations: Arc::clone(&self.revocations),
            rev_rx: self.rev_tx.subscribe(),
            events_tx: self.events_tx.clone(),
            cfg: self.cfg.clone(),
        }
    }

    pub async fn close(self) {
        self.endpoint.close().await;
    }
}
