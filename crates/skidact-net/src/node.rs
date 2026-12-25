use core::fmt;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use iroh::endpoint::{presets, ConnectOptions, Connection, Incoming};
use iroh::{Endpoint, EndpointAddr, RelayProtocolVersion, SecretKey, TransportAddr};
use skidact_core::auth::{random_ticket_id, NodeId, NodeKeypair, RevocationSet, UnverifiedTicket};
use tokio::sync::{
    mpsc, watch, Mutex as AsyncMutex, Notify, OnceCell, OwnedSemaphorePermit, Semaphore,
};
use tokio::task::{JoinHandle, JoinSet};

use crate::config::MAX_PEERS;
use crate::error_codes::{CAPACITY_EXCEEDED, REVOKED};
use crate::node_access::{acquire_peer_guards, sanitize_addr, AcceptorCtx, AccessPolicy};
use crate::{Invite, NetConfig, NetError, PeerAddr, PeerSession, TransportMode};

const SKIDACT_ALPN: &[u8] = b"skidact/net/3";
const MAX_PENDING_HANDSHAKES: usize = 32;

async fn process_incoming(incoming: Incoming, ctx: AcceptorCtx, _hs_permit: OwnedSemaphorePermit) {
    let conn: Connection = match tokio::time::timeout(ctx.cfg.io_timeout(), incoming).await {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            let _ = ctx
                .accept_tx
                .try_send(Err(NetError::transport(e.to_string())));
            return;
        }
        Err(_) => {
            let _ = ctx.accept_tx.try_send(Err(NetError::timeout()));
            return;
        }
    };
    let peer_id = NodeId::from_bytes(*conn.remote_id().as_bytes());
    if !ctx.access.is_peer_allowed(&peer_id) {
        conn.close(REVOKED.into(), b"unauthorized");
        let _ = ctx.accept_tx.try_send(Err(NetError::unauthorized_peer()));
        return;
    }
    let issuers = ctx.access.issuers();
    match acquire_peer_guards(
        &ctx.peer_sem,
        &ctx.peer_counts,
        Some(Arc::clone(&ctx.slot_freed)),
        ctx.cfg.max_per_peer(),
        peer_id,
    ) {
        Ok((mut slot, permit)) => {
            if !slot.try_attach_conn_if_allowed(&ctx.access, conn.clone()) {
                conn.close(REVOKED.into(), b"revoked");
                let _ = ctx.accept_tx.try_send(Err(NetError::unauthorized_peer()));
                return;
            }
            let res = PeerSession::start_host(
                ctx.revocations,
                ctx.cfg,
                &issuers,
                peer_id,
                conn,
                permit,
                slot,
            )
            .await;
            match res {
                Ok(sess) => {
                    #[cfg(feature = "tracing")]
                    tracing::debug!(%peer_id, "accepted peer session");
                    let _ = ctx.accept_tx.send(Ok(sess)).await;
                }
                Err(e) => {
                    let _ = ctx.accept_tx.try_send(Err(e));
                }
            }
        }
        Err(ref e)
            if e.kind() == crate::NetErrorKind::CapacityExceeded
                && ctx.cfg.replace_oldest_on_peer_limit()
                && ctx.access.has_active_conn(&peer_id) =>
        {
            crate::node_access::accept_replacing_oldest(ctx, peer_id, conn, &issuers).await;
        }
        Err(e) => {
            conn.close(CAPACITY_EXCEEDED.into(), b"capacity");
            let _ = ctx.accept_tx.try_send(Err(e));
        }
    }
}

async fn run_acceptor(
    endpoint: Endpoint,
    ctx: AcceptorCtx,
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
                    in_flight.spawn(process_incoming(incoming, ctx.clone(), hs_permit));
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
    access: AccessPolicy,
    peer_sem: Arc<Semaphore>,
    peer_counts: Arc<Mutex<HashMap<NodeId, usize>>>,
    accept_rx: AsyncMutex<mpsc::Receiver<Result<PeerSession, NetError>>>,
    shutdown_tx: watch::Sender<bool>,
    accept_task: Mutex<Option<JoinHandle<()>>>,
    close_done: OnceCell<()>,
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
        if let Ok(mut g) = self.accept_task.lock() {
            if let Some(t) = g.take() {
                t.abort();
            }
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
        let max_peers = cfg.max_peers().clamp(1, MAX_PEERS);
        let seed_secret = keypair.to_bytes();
        let seed: &[u8; 32] = seed_secret
            .expose_bytes()
            .try_into()
            .map_err(|_| NetError::protocol("invalid keypair seed length"))?;
        let mut builder = Endpoint::builder(presets::Minimal)
            .secret_key(SecretKey::from_bytes(seed))
            .alpns(vec![SKIDACT_ALPN.to_vec()])
            .relay_mode(relay_mode)
            .min_relay_protocol_version(RelayProtocolVersion::V3);
        if cfg.transport_mode() == TransportMode::RelayOnly {
            builder = builder.clear_ip_transports();
        }
        let endpoint = builder
            .transport_config(cfg.server_transport())
            .bind()
            .await
            .map_err(|e| NetError::transport(e.to_string()))?;
        let access = AccessPolicy::from_config(&cfg);
        let peer_sem = Arc::new(Semaphore::new(max_peers));
        let peer_counts = Arc::new(Mutex::new(HashMap::new()));
        let (accept_tx, accept_rx) = mpsc::channel(MAX_PENDING_HANDSHAKES);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let accept_task = tokio::spawn(run_acceptor(
            endpoint.clone(),
            AcceptorCtx {
                revocations: Arc::clone(&revocations),
                access: access.clone(),
                peer_sem: Arc::clone(&peer_sem),
                peer_counts: Arc::clone(&peer_counts),
                slot_freed: Arc::new(Notify::new()),
                cfg: cfg.clone(),
                accept_tx,
            },
            shutdown_rx,
        ));
        #[cfg(feature = "tracing")]
        tracing::info!(node_id = %NodeId::from_bytes(*endpoint.id().as_bytes()), "NetNode bound");
        Ok(Self {
            endpoint,
            revocations,
            access,
            peer_sem,
            peer_counts,
            accept_rx: AsyncMutex::new(accept_rx),
            shutdown_tx,
            accept_task: Mutex::new(Some(accept_task)),
            close_done: OnceCell::new(),
            cfg,
        })
    }

    pub fn allow_peer(&self, peer_id: NodeId) {
        self.access.allow_peer(peer_id);
    }

    pub fn revoke_peer(&self, peer_id: &NodeId) {
        self.access.revoke_peer_and_close(peer_id);
    }

    /// Returns this node's current sanitized `PeerAddr` for out-of-band address refresh.
    pub fn peer_addr(&self) -> PeerAddr {
        PeerAddr(self.invite_addr(!self.cfg.relay_urls().is_empty()))
    }

    pub fn add_ticket_issuer(&self, issuer: NodeId) {
        self.access.add_issuer(issuer);
    }

    pub fn remove_ticket_issuer(&self, issuer: &NodeId) {
        self.access.remove_issuer(issuer);
    }

    /// Signals the underlying QUIC endpoint that the host's network interfaces changed.
    pub async fn network_change(&self) {
        self.endpoint.network_change().await;
    }

    pub fn node_id(&self) -> NodeId {
        NodeId::from_bytes(*self.endpoint.id().as_bytes())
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
        let now = crate::codec::now_unix_s()?;
        let ticket = UnverifiedTicket::issue(
            kp,
            target,
            random_ticket_id()?,
            now,
            now.saturating_add(ttl_s),
            0,
            pubs,
        )?;
        Invite::new(
            PeerAddr(self.invite_addr(!self.cfg.relay_urls().is_empty())),
            ticket,
        )
        .encode_with_options(self.cfg.allow_private_relays())
    }

    pub async fn wait_online(&self, wait: Duration) -> Result<(), NetError> {
        tokio::time::timeout(wait, self.endpoint.online())
            .await
            .map_err(|_| NetError::timeout())?;
        Ok(())
    }

    pub async fn connect_peer(
        &self,
        addr: &PeerAddr,
        local_ticket: Vec<u8>,
    ) -> Result<PeerSession, NetError> {
        let peer_id = addr.node_id();
        if !self.access.is_peer_allowed(&peer_id) {
            return Err(NetError::unauthorized_peer());
        }
        let (mut slot, permit) = acquire_peer_guards(
            &self.peer_sem,
            &self.peer_counts,
            None,
            self.cfg.max_per_peer(),
            peer_id,
        )?;
        let opts = ConnectOptions::new().with_transport_config(self.cfg.client_transport());
        let conn = tokio::time::timeout(self.cfg.io_timeout(), async {
            let connecting = self
                .endpoint
                .connect_with_opts(addr.0.clone(), SKIDACT_ALPN, opts)
                .await
                .map_err(|e| NetError::transport(e.to_string()))?;
            connecting
                .await
                .map_err(|e| NetError::transport(e.to_string()))
        })
        .await
        .map_err(|_| NetError::timeout())??;
        if !slot.try_attach_conn_if_allowed(&self.access, conn.clone()) {
            conn.close(REVOKED.into(), b"revoked");
            return Err(NetError::unauthorized_peer());
        }
        #[cfg(feature = "tracing")]
        tracing::debug!(%peer_id, "connecting peer session");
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
            .ok_or_else(NetError::closed)?
    }

    /// Deterministically closes the node and stops accepting new peers (concurrently idempotent).
    pub async fn close(&self) {
        self.close_done
            .get_or_init(|| async {
                let _ = self.shutdown_tx.send(true);
                let task = self.accept_task.lock().ok().and_then(|mut g| g.take());
                if let Some(t) = task {
                    t.abort();
                    let _ = t.await;
                }
                self.endpoint.close().await;
                #[cfg(feature = "tracing")]
                tracing::info!(node_id = %self.node_id(), "NetNode closed");
            })
            .await;
    }
}
