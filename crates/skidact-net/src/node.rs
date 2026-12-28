use core::fmt;
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use iroh::endpoint::ConnectOptions;
use iroh::tls::CaTlsConfig;
use iroh::{Endpoint, EndpointAddr, RelayProtocolVersion, SecretKey, TransportAddr};
use rustls_pki_types::CertificateDer;
use skidact_core::auth::{NodeId, NodeKeypair, RevocationSet, UnverifiedTicket, random_ticket_id};
use skidact_core::{SecretBytes, SecretString};
use tokio::sync::{Mutex as AsyncMutex, Notify, Semaphore, mpsc, watch};
use tokio::task::JoinHandle;

use crate::node_accept::{MAX_PENDING_HANDSHAKES, run_acceptor};
use crate::node_access::{AcceptorCtx, AccessPolicy, acquire_peer_guards, sanitize_addr};
use crate::rpc_state::ShutdownBarrier;
use crate::{Invite, NetConfig, NetError, NetErrorKind, PeerAddr, PeerSession, TransportMode};

const SKIDACT_ALPN: &[u8] = b"skidact/net/3";

/// Bound `iroh` P2P/Relay endpoint for authenticated native QUIC bidirectional RPC.
pub struct NetNode {
    endpoint: Endpoint,
    revocations: Arc<RevocationSet>,
    access: AccessPolicy,
    peer_sem: Arc<Semaphore>,
    peer_counts: Arc<Mutex<HashMap<NodeId, usize>>>,
    slot_freed: Arc<Notify>,
    accept_rx: AsyncMutex<mpsc::Receiver<PeerSession>>,
    shutdown_tx: watch::Sender<bool>,
    accept_task: Mutex<Option<JoinHandle<()>>>,
    close_barrier: ShutdownBarrier,
    rt_handle: tokio::runtime::Handle,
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
        if let Ok(mut g) = self.accept_task.lock()
            && let Some(t) = g.take()
        {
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
        let max_peers = cfg.max_peers();
        let seed_secret = keypair.to_bytes();
        let seed: &[u8; 32] = seed_secret.expose_bytes().try_into().map_err(|_| {
            NetError::with_detail(NetErrorKind::Protocol, "invalid keypair seed length")
        })?;
        let mut builder = Endpoint::builder(iroh::endpoint::presets::Minimal)
            .secret_key(SecretKey::from_bytes(seed))
            .alpns(vec![SKIDACT_ALPN.to_vec()])
            .relay_mode(relay_mode)
            .min_relay_protocol_version(RelayProtocolVersion::V3);
        if !cfg.relay_ca_certs_der().is_empty() {
            let ca_tls = CaTlsConfig::custom_roots(
                cfg.relay_ca_certs_der()
                    .iter()
                    .cloned()
                    .map(CertificateDer::from),
            );
            builder = builder.ca_tls_config(ca_tls);
        }
        if cfg.transport_mode() == TransportMode::RelayOnly {
            builder = builder.clear_ip_transports();
        }
        let endpoint = builder
            .transport_config(cfg.server_transport())
            .bind()
            .await
            .map_err(NetError::transport)?;
        let access = AccessPolicy::from_config(&cfg);
        let peer_sem = Arc::new(Semaphore::new(max_peers));
        let peer_counts = Arc::new(Mutex::new(HashMap::new()));
        let slot_freed = Arc::new(Notify::new());
        let (accept_tx, accept_rx) = mpsc::channel(MAX_PENDING_HANDSHAKES);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let accept_task = tokio::spawn(run_acceptor(
            endpoint.clone(),
            AcceptorCtx {
                revocations: Arc::clone(&revocations),
                access: access.clone(),
                peer_sem: Arc::clone(&peer_sem),
                peer_counts: Arc::clone(&peer_counts),
                slot_freed: Arc::clone(&slot_freed),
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
            slot_freed,
            accept_rx: AsyncMutex::new(accept_rx),
            shutdown_tx,
            accept_task: Mutex::new(Some(accept_task)),
            close_barrier: ShutdownBarrier::new(),
            rt_handle: tokio::runtime::Handle::current(),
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

    fn loopback_socket(&self) -> SocketAddr {
        match self.endpoint.bound_sockets().into_iter().next() {
            Some(s) if s.is_ipv4() => SocketAddr::from((Ipv4Addr::LOCALHOST, s.port())),
            Some(s) => SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], s.port())),
            None => SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        }
    }

    pub(crate) fn invite_addr(&self, has_relay: bool) -> EndpointAddr {
        let san = sanitize_addr(self.endpoint.addr());
        if has_relay {
            return san;
        }
        let has_direct = san
            .ip_addrs()
            .any(|sa| !sa.ip().is_loopback() && !sa.ip().is_unspecified());
        let lo = self.loopback_socket();
        if !has_direct {
            return EndpointAddr::new(self.endpoint.id()).with_ip_addr(lo);
        }
        if san.ip_addrs().any(|sa| sa.ip().is_loopback()) {
            return san;
        }
        let mut addrs: Vec<TransportAddr> = san.addrs.into_iter().collect();
        addrs.push(TransportAddr::Ip(lo));
        EndpointAddr::new(self.endpoint.id()).with_addrs(addrs)
    }

    pub fn mint_invite(
        &self,
        kp: &NodeKeypair,
        target: NodeId,
        ttl_s: u64,
        pubs: Vec<String>,
    ) -> Result<SecretString, NetError> {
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
            .map_err(|_| NetError::new(NetErrorKind::Timeout))?;
        Ok(())
    }

    pub async fn connect_peer(
        &self,
        addr: &PeerAddr,
        local_ticket: impl Into<SecretBytes>,
    ) -> Result<PeerSession, NetError> {
        let local_ticket = local_ticket.into();
        let peer_id = addr.node_id();
        if !self.access.is_peer_allowed(&peer_id) {
            return Err(NetError::new(NetErrorKind::UnauthorizedPeer));
        }
        for url in addr.0.relay_urls() {
            crate::ssrf::validate_relay_url(url, self.cfg.allow_private_relays())?;
        }
        let mut slot = acquire_peer_guards(
            &self.peer_sem,
            &self.peer_counts,
            Arc::clone(&self.slot_freed),
            self.cfg.max_per_peer(),
            peer_id,
        )?;
        let opts = ConnectOptions::new().with_transport_config(self.cfg.client_transport());
        let conn = tokio::time::timeout(self.cfg.io_timeout(), async {
            self.endpoint
                .connect_with_opts(addr.0.clone(), SKIDACT_ALPN, opts)
                .await
                .map_err(NetError::transport)?
                .await
                .map_err(NetError::transport)
        })
        .await
        .map_err(|_| NetError::new(NetErrorKind::Timeout))??;
        if !slot.attach_or_reject(&self.access, &conn) {
            return Err(NetError::new(NetErrorKind::UnauthorizedPeer));
        }
        #[cfg(feature = "tracing")]
        tracing::debug!(%peer_id, "connecting peer session");
        PeerSession::start_client(
            Arc::clone(&self.revocations),
            self.cfg.clone(),
            self.node_id(),
            peer_id,
            conn,
            local_ticket,
            slot,
        )
        .await
    }

    pub async fn connect_invite(&self, invite: &Invite) -> Result<PeerSession, NetError> {
        self.connect_peer(invite.peer_addr(), invite.ticket_secret().clone())
            .await
    }

    pub async fn accept_peer(&self) -> Result<PeerSession, NetError> {
        self.accept_rx
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| NetError::new(NetErrorKind::Closed))
    }

    /// Deterministically closes the node and stops accepting new peers (concurrently idempotent).
    pub async fn close(&self) {
        self.close_barrier
            .run_once(&self.rt_handle, || {
                let _ = self.shutdown_tx.send(true);
                let task = self.accept_task.lock().ok().and_then(|mut g| g.take());
                let endpoint = self.endpoint.clone();
                #[cfg(feature = "tracing")]
                let node_id = self.node_id();
                async move {
                    if let Some(t) = task {
                        t.abort();
                        let _ = t.await;
                    }
                    endpoint.close().await;
                    #[cfg(feature = "tracing")]
                    tracing::info!(%node_id, "NetNode closed");
                }
            })
            .await;
    }
}
