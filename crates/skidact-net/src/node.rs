use core::fmt;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use iroh::endpoint::{presets, ConnectOptions, Connection, Incoming};
use iroh::{Endpoint, EndpointAddr, RelayProtocolVersion, SecretKey, TransportAddr};
use skidact_core::auth::{random_ticket_id, NodeId, NodeKeypair, RevocationSet, UnverifiedTicket};
use tokio::sync::{mpsc, watch, Mutex as AsyncMutex, OwnedSemaphorePermit, Semaphore};
use tokio::task::{JoinHandle, JoinSet};

use crate::config::MAX_PEERS;
use crate::{Invite, NetConfig, NetError, PeerAddr, PeerSession, TransportMode};

const SKIDACT_ALPN: &[u8] = b"skidact/net/2";
const MAX_PENDING_HANDSHAKES: usize = 32;

fn is_poisoned_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            (a == 198 && (b == 18 || b == 19)) || (a == 169 && b == 254)
        }
        IpAddr::V6(v6) => {
            (v6.segments().first().copied().unwrap_or(0) & 0xffc0) == 0xfe80
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| is_poisoned_ip(IpAddr::V4(v4)))
        }
    }
}

/// Strips local VPN/TUN (`198.18.0.0/15`) and link-local (`169.254.0.0/16`) addresses from `addr`.
pub(crate) fn sanitize_addr(addr: EndpointAddr) -> EndpointAddr {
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

fn acquire_peer_guards(
    peer_sem: &Arc<Semaphore>,
    peer_counts: &Arc<Mutex<HashMap<NodeId, usize>>>,
    max_per_peer: usize,
    peer_id: NodeId,
) -> Result<(PeerSlotGuard, OwnedSemaphorePermit), NetError> {
    // Acquire semaphore permit first so any failure cannot leak or deadlock peer_counts.
    let permit = Arc::clone(peer_sem)
        .try_acquire_owned()
        .map_err(|_| NetError::CapacityExceeded)?;
    let mut g = peer_counts.lock().map_err(|_| NetError::CapacityExceeded)?;
    let cur = g.get(&peer_id).copied().unwrap_or(0);
    if cur >= max_per_peer.max(1) {
        return Err(NetError::CapacityExceeded);
    }
    g.insert(peer_id, cur + 1);
    drop(g);
    let slot = PeerSlotGuard {
        peer_id,
        counts: Arc::clone(peer_counts),
    };
    Ok((slot, permit))
}

async fn process_incoming(
    incoming: Incoming,
    revocations: Arc<RevocationSet>,
    peer_sem: Arc<Semaphore>,
    peer_counts: Arc<Mutex<HashMap<NodeId, usize>>>,
    cfg: NetConfig,
    accept_tx: mpsc::Sender<Result<PeerSession, NetError>>,
    _hs_permit: OwnedSemaphorePermit,
) {
    let conn: Connection = match tokio::time::timeout(cfg.io_timeout, incoming).await {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            let _ = accept_tx
                .send(Err(NetError::Transport(e.to_string())))
                .await;
            return;
        }
        Err(_) => {
            let _ = accept_tx.send(Err(NetError::Timeout)).await;
            return;
        }
    };
    let peer_id = NodeId(*conn.remote_id().as_bytes());
    if !cfg.allow_peers.contains(&peer_id) {
        conn.close(403u32.into(), b"unauthorized");
        let _ = accept_tx.send(Err(NetError::UnauthorizedPeer)).await;
        return;
    }
    let (slot, permit) =
        match acquire_peer_guards(&peer_sem, &peer_counts, cfg.max_per_peer, peer_id) {
            Ok(v) => v,
            Err(e) => {
                conn.close(503u32.into(), b"capacity");
                let _ = accept_tx.send(Err(e)).await;
                return;
            }
        };
    let res = PeerSession::start_host(revocations, cfg, peer_id, conn, permit, slot).await;
    let _ = accept_tx.send(res).await;
}

async fn run_acceptor(
    endpoint: Endpoint,
    revocations: Arc<RevocationSet>,
    peer_sem: Arc<Semaphore>,
    peer_counts: Arc<Mutex<HashMap<NodeId, usize>>>,
    cfg: NetConfig,
    accept_tx: mpsc::Sender<Result<PeerSession, NetError>>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let hs_sem = Arc::new(Semaphore::new(MAX_PENDING_HANDSHAKES));
    let mut in_flight: JoinSet<()> = JoinSet::new();
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => break,
            Some(_) = in_flight.join_next(), if !in_flight.is_empty() => {}
            maybe_inc = endpoint.accept() => {
                let Some(incoming) = maybe_inc else { break; };
                if let Ok(hs_permit) = Arc::clone(&hs_sem).try_acquire_owned() {
                    in_flight.spawn(process_incoming(
                        incoming,
                        Arc::clone(&revocations),
                        Arc::clone(&peer_sem),
                        Arc::clone(&peer_counts),
                        cfg.clone(),
                        accept_tx.clone(),
                        hs_permit,
                    ));
                }
            }
        }
    }
    in_flight.abort_all();
    while in_flight.join_next().await.is_some() {}
}

/// Bound `iroh` P2P/Relay endpoint for authenticated native QUIC bidirectional RPC.
pub struct NetNode {
    endpoint: Endpoint,
    revocations: Arc<RevocationSet>,
    peer_sem: Arc<Semaphore>,
    peer_counts: Arc<Mutex<HashMap<NodeId, usize>>>,
    accept_rx: AsyncMutex<mpsc::Receiver<Result<PeerSession, NetError>>>,
    shutdown_tx: watch::Sender<bool>,
    accept_task: Option<JoinHandle<()>>,
    pub(crate) cfg: NetConfig,
}

impl fmt::Debug for NetNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetNode")
            .field("node_id", &self.node_id())
            .finish()
    }
}

impl Drop for NetNode {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(t) = self.accept_task.take() {
            t.abort();
        }
    }
}

impl NetNode {
    /// Binds a QUIC endpoint using the node's Ed25519 `NodeKeypair` (same `NodeId`!).
    pub async fn bind(
        keypair: &NodeKeypair,
        revocations: Arc<RevocationSet>,
        cfg: NetConfig,
    ) -> Result<Self, NetError> {
        let relay_mode = cfg.build_relay_mode()?;
        let max_peers = cfg.max_peers.clamp(1, MAX_PEERS);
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
        let endpoint = builder
            .transport_config(cfg.server_transport())
            .bind()
            .await
            .map_err(|e| NetError::Transport(e.to_string()))?;
        let peer_sem = Arc::new(Semaphore::new(max_peers));
        let peer_counts = Arc::new(Mutex::new(HashMap::new()));
        let (accept_tx, accept_rx) = mpsc::channel(MAX_PENDING_HANDSHAKES);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let accept_task = tokio::spawn(run_acceptor(
            endpoint.clone(),
            Arc::clone(&revocations),
            Arc::clone(&peer_sem),
            Arc::clone(&peer_counts),
            cfg.clone(),
            accept_tx,
            shutdown_rx,
        ));
        Ok(Self {
            endpoint,
            revocations,
            peer_sem,
            peer_counts,
            accept_rx: AsyncMutex::new(accept_rx),
            shutdown_tx,
            accept_task: Some(accept_task),
            cfg,
        })
    }

    pub fn node_id(&self) -> NodeId {
        NodeId(*self.endpoint.id().as_bytes())
    }

    fn loopback_addr(&self) -> EndpointAddr {
        let addr = match self.endpoint.bound_sockets().into_iter().next() {
            Some(s) if s.is_ipv4() => std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, s.port())),
            Some(s) => std::net::SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], s.port())),
            None => std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        };
        EndpointAddr::new(self.endpoint.id()).with_ip_addr(addr)
    }

    pub(crate) fn invite_addr(&self, has_relay: bool) -> EndpointAddr {
        let san = sanitize_addr(self.endpoint.addr());
        if has_relay {
            return san;
        }
        let has_direct = san
            .ip_addrs()
            .any(|sa| !sa.ip().is_loopback() && !sa.ip().is_unspecified());
        if !has_direct {
            return self.loopback_addr();
        }
        if san.ip_addrs().any(|sa| sa.ip().is_loopback()) {
            return san;
        }
        let mut addrs: Vec<TransportAddr> = san.addrs.into_iter().collect();
        for ta in self.loopback_addr().addrs {
            addrs.push(ta);
        }
        EndpointAddr::new(self.endpoint.id()).with_addrs(addrs)
    }

    pub fn mint_invite(
        &self,
        kp: &NodeKeypair,
        target: NodeId,
        ttl_s: u64,
        pubs: Vec<String>,
    ) -> Result<String, NetError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let ticket = UnverifiedTicket::issue(
            kp,
            target.0,
            random_ticket_id(),
            now,
            now.saturating_add(ttl_s),
            0,
            pubs,
        )?;
        Invite::new(
            PeerAddr(self.invite_addr(!self.cfg.relay_urls.is_empty())),
            ticket,
        )
        .encode()
    }

    pub async fn wait_online(&self, wait: Duration) -> Result<(), NetError> {
        tokio::time::timeout(wait, self.endpoint.online())
            .await
            .map_err(|_| NetError::Timeout)?;
        Ok(())
    }

    pub async fn connect_peer(
        &self,
        addr: &PeerAddr,
        local_ticket: Vec<u8>,
    ) -> Result<PeerSession, NetError> {
        let peer_id = addr.node_id();
        if !self.cfg.allow_peers.contains(&peer_id) {
            return Err(NetError::UnauthorizedPeer);
        }
        let (slot, permit) = acquire_peer_guards(
            &self.peer_sem,
            &self.peer_counts,
            self.cfg.max_per_peer,
            peer_id,
        )?;
        let opts = ConnectOptions::new().with_transport_config(self.cfg.client_transport());
        let conn = tokio::time::timeout(self.cfg.io_timeout, async {
            let connecting = self
                .endpoint
                .connect_with_opts(addr.0.clone(), SKIDACT_ALPN, opts)
                .await
                .map_err(|e| NetError::Transport(e.to_string()))?;
            connecting
                .await
                .map_err(|e| NetError::Transport(e.to_string()))
        })
        .await
        .map_err(|_| NetError::Timeout)??;
        PeerSession::start_client(
            Arc::clone(&self.revocations),
            self.cfg.clone(),
            peer_id,
            conn,
            local_ticket,
            permit,
            slot,
        )
        .await
    }

    pub async fn connect_invite(&self, invite: &Invite) -> Result<PeerSession, NetError> {
        self.connect_peer(invite.peer_addr(), invite.ticket().to_vec())
            .await
    }

    pub async fn accept_peer(&self) -> Result<PeerSession, NetError> {
        self.accept_rx
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| NetError::Transport("endpoint closed".into()))?
    }

    pub async fn close(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(t) = self.accept_task.take() {
            t.abort();
        }
        self.endpoint.close().await;
    }
}
