//! Layer-1 QUIC P2P & Relay bridge (`iroh`) for `skidact` buses.
//! Exposes mechanism & config knobs only; UI, bitrate presets, and routing policy belong in Layer 3.

mod bridge;
mod handshake;
mod invite;
mod link;
pub mod wire_ext;

use core::fmt;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use iroh::endpoint::{presets, QuicTransportConfig};
use iroh::{
    Endpoint, EndpointAddr, RelayConfig, RelayMap, RelayMode, RelayProtocolVersion, RelayUrl,
    SecretKey, TransportAddr,
};
use skidact_auth::{
    random_ticket_id, AuthError, NodeId, NodeKeypair, RevocationSet, UnverifiedTicket, VerifyPolicy,
};
use skidact_bus::Bus;
use tokio::sync::Semaphore;

pub use bridge::PeerBridge;
pub use invite::Invite;
#[doc(hidden)]
pub use link::SessionOutcome;
pub use link::{BackoffPolicy, LinkState, LinkStopReason, PeerLink};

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

macro_rules! impl_from {
    ($src:ty, $var:ident) => {
        impl From<$src> for NetError {
            fn from(e: $src) -> Self {
                Self::$var(e)
            }
        }
    };
}
impl_from!(skidact_wire::WireError, Wire);
impl_from!(AuthError, Auth);
impl_from!(skidact_bus::BusError, Bus);

/// Policy knobs injected by Layer 3 applications into `NetNode`.
#[derive(Debug, Clone)]
pub struct NetConfig {
    pub relay_urls: Vec<String>,
    pub relay_auth_token: Option<String>,
    pub transport_mode: TransportMode,
    pub allow_peers: Vec<NodeId>,
    pub bridge_topics: Vec<String>,
    pub ticket_issuer: Option<[u8; 32]>,
    pub verify_policy: VerifyPolicy,
    pub io_timeout: Duration,
    pub max_egress_msgs: usize,
    pub max_egress_bytes: usize,
    pub max_peers: usize,
    pub max_conns_per_peer: usize,
}

impl Default for NetConfig {
    fn default() -> Self {
        Self {
            relay_urls: Vec::new(),
            relay_auth_token: None,
            transport_mode: TransportMode::DirectAndRelay,
            allow_peers: Vec::new(),
            bridge_topics: Vec::new(),
            ticket_issuer: None,
            verify_policy: VerifyPolicy::default(),
            io_timeout: Duration::from_secs(5),
            max_egress_msgs: 64,
            max_egress_bytes: 4 * 1024 * 1024,
            max_peers: 32,
            max_conns_per_peer: 4,
        }
    }
}

impl NetConfig {
    /// Parses `relay_urls` into `iroh::RelayMode` (`Disabled` if empty, `Custom` otherwise).
    pub fn build_relay_mode(&self) -> Result<RelayMode, NetError> {
        if self.relay_urls.is_empty() {
            return Ok(RelayMode::Disabled);
        }
        if self.relay_urls.len() > 1 && self.relay_auth_token.is_some() {
            return Err(NetError::Protocol(
                "global relay_auth_token forbidden with multiple relay_urls".into(),
            ));
        }
        let mut cfgs = Vec::with_capacity(self.relay_urls.len());
        for raw in &self.relay_urls {
            let url: RelayUrl = raw.parse().map_err(|_| NetError::InvalidRelayUrl)?;
            let mut rc = RelayConfig::new(url, None);
            if let Some(t) = &self.relay_auth_token {
                rc = rc.with_auth_token(t.clone());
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

pub(crate) struct PeerSlotGuard {
    peer_id: NodeId,
    counts: Arc<Mutex<HashMap<NodeId, usize>>>,
}

impl Drop for PeerSlotGuard {
    fn drop(&mut self) {
        if let Ok(mut g) = self.counts.lock() {
            if let Some(c) = g.get_mut(&self.peer_id) {
                *c = c.saturating_sub(1);
                if *c == 0 {
                    g.remove(&self.peer_id);
                }
            }
        }
    }
}

/// Bound `iroh` P2P/Relay endpoint bridging a local `Bus` to authorized remote `skidact` nodes.
pub struct NetNode {
    local_id: NodeId,
    endpoint: Endpoint,
    bus: Arc<Bus>,
    revocations: Arc<RevocationSet>,
    peer_sem: Arc<Semaphore>,
    peer_counts: Arc<Mutex<HashMap<NodeId, usize>>>,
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
        let seed = keypair.to_bytes();
        let mut builder = Endpoint::builder(presets::Minimal)
            .secret_key(SecretKey::from_bytes(&seed))
            .alpns(vec![SKIDACT_ALPN.to_vec()])
            .relay_mode(relay_mode)
            .min_relay_protocol_version(RelayProtocolVersion::V3)
            .proxy_from_env();
        if cfg.transport_mode == TransportMode::RelayOnly {
            builder = builder.clear_ip_transports();
        }
        let tc = QuicTransportConfig::builder()
            .send_window(2 * 1024 * 1024)
            .receive_window(iroh::endpoint::VarInt::from_u32(4 * 1024 * 1024))
            .stream_receive_window(iroh::endpoint::VarInt::from_u32(1024 * 1024))
            .max_concurrent_bidi_streams(iroh::endpoint::VarInt::from_u32(16))
            .max_concurrent_uni_streams(iroh::endpoint::VarInt::from_u32(0))
            .build();
        let endpoint = builder
            .transport_config(tc)
            .bind()
            .await
            .map_err(|e| NetError::Transport(e.to_string()))?;
        let peer_sem = Arc::new(Semaphore::new(cfg.max_peers.max(1)));
        Ok(Self {
            local_id: keypair.id(),
            endpoint,
            bus,
            revocations,
            peer_sem,
            peer_counts: Arc::new(Mutex::new(HashMap::new())),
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

    pub fn invite_addr(&self, has_relay: bool) -> EndpointAddr {
        let san = self.sanitized_addr();
        if has_relay || san.ip_addrs().any(|sa| !sa.ip().is_loopback()) {
            san
        } else {
            self.loopback_addr()
        }
    }

    pub fn mint_invite(
        &self,
        kp: &NodeKeypair,
        target: NodeId,
        ttl_s: u64,
        pubs: Vec<String>,
        subs: Vec<String>,
        relay_auth_token: Option<String>,
    ) -> Result<String, NetError> {
        let tik = issue_ticket(kp, target, ttl_s, pubs, subs)?;
        Invite {
            addr: self.invite_addr(!self.cfg.relay_urls.is_empty()),
            ticket: tik,
            relay_auth_token,
        }
        .encode()
    }

    pub async fn accept_peer_fresh(
        &self,
        kp: &NodeKeypair,
        pubs: Vec<String>,
        subs: Vec<String>,
    ) -> Result<PeerBridge, NetError> {
        self.accept_peer(issue_ticket(kp, kp.id(), 3600, pubs, subs)?)
            .await
    }

    pub async fn wait_online(&self, wait: Duration) -> Result<(), NetError> {
        tokio::time::timeout(wait, self.endpoint.online())
            .await
            .map_err(|_| NetError::Timeout)?;
        Ok(())
    }

    fn try_acquire_peer_slot(&self, peer_id: NodeId) -> Result<PeerSlotGuard, NetError> {
        let cap = self.cfg.max_conns_per_peer.max(1);
        let mut g = self
            .peer_counts
            .lock()
            .map_err(|_| NetError::CapacityExceeded)?;
        let entry = g.entry(peer_id).or_insert(0);
        if *entry >= cap {
            return Err(NetError::CapacityExceeded);
        }
        *entry += 1;
        Ok(PeerSlotGuard {
            peer_id,
            counts: Arc::clone(&self.peer_counts),
        })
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
        let slot = self.try_acquire_peer_slot(peer_id)?;
        let permit = Arc::clone(&self.peer_sem)
            .try_acquire_owned()
            .map_err(|_| NetError::CapacityExceeded)?;
        let conn = tokio::time::timeout(
            self.cfg.io_timeout,
            self.endpoint.connect(clean, SKIDACT_ALPN),
        )
        .await
        .map_err(|_| NetError::Timeout)?
        .map_err(|e| NetError::Transport(e.to_string()))?;
        PeerBridge::start(self.ctx(), peer_id, conn, local_ticket, true, permit, slot).await
    }

    pub async fn accept_peer(&self, local_ticket: Vec<u8>) -> Result<PeerBridge, NetError> {
        let incoming = self
            .endpoint
            .accept()
            .await
            .ok_or_else(|| NetError::Transport("endpoint closed".into()))?;
        let conn = tokio::time::timeout(self.cfg.io_timeout, incoming)
            .await
            .map_err(|_| NetError::Timeout)?
            .map_err(|e| NetError::Transport(e.to_string()))?;
        let peer_id = NodeId(*conn.remote_id().as_bytes());
        if !self.cfg.allow_peers.contains(&peer_id) {
            conn.close(403u32.into(), b"unauthorized");
            return Err(NetError::UnauthorizedPeer);
        }
        let slot = match self.try_acquire_peer_slot(peer_id) {
            Ok(s) => s,
            Err(e) => {
                conn.close(503u32.into(), b"capacity");
                return Err(e);
            }
        };
        let Ok(permit) = Arc::clone(&self.peer_sem).try_acquire_owned() else {
            conn.close(503u32.into(), b"capacity");
            return Err(NetError::CapacityExceeded);
        };
        PeerBridge::start(self.ctx(), peer_id, conn, local_ticket, false, permit, slot).await
    }

    fn ctx(&self) -> bridge::BridgeCtx {
        bridge::BridgeCtx {
            local_id: self.local_id,
            bus: Arc::clone(&self.bus),
            revocations: Arc::clone(&self.revocations),
            cfg: self.cfg.clone(),
        }
    }

    pub async fn close(self) {
        self.endpoint.close().await;
    }
}

fn issue_ticket(
    kp: &NodeKeypair,
    target: NodeId,
    ttl_s: u64,
    pubs: Vec<String>,
    subs: Vec<String>,
) -> Result<Vec<u8>, NetError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    Ok(UnverifiedTicket::issue(
        kp,
        target.0,
        random_ticket_id(),
        now,
        now.saturating_add(ttl_s),
        0,
        pubs,
        subs,
    )?)
}
