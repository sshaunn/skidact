use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use iroh::endpoint::Connection;
use iroh::{EndpointAddr, TransportAddr};
use skidact_core::auth::{NodeId, RevocationSet};
use tokio::sync::{mpsc, Notify, OwnedSemaphorePermit, Semaphore};

use crate::error_codes::{CAPACITY_EXCEEDED, EXPIRED, REPLACED, REVOKED};
use crate::{NetConfig, NetError, PeerSession};

fn is_poisoned_ip(ip: IpAddr) -> bool {
    if ip.is_unspecified() || ip.is_multicast() {
        return true;
    }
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

/// Strips local VPN/TUN (`198.18.0.0/15`), link-local (`169.254.0.0/16`), unspecified, multicast, and port-0 addresses from `addr`.
pub(crate) fn sanitize_addr(addr: EndpointAddr) -> EndpointAddr {
    let clean = addr.addrs.into_iter().filter(
        |ta| !matches!(ta, TransportAddr::Ip(sa) if sa.port() == 0 || is_poisoned_ip(sa.ip())),
    );
    EndpointAddr::new(addr.id).with_addrs(clean)
}

#[derive(Debug, Clone)]
struct AccessState {
    allow_peers: Vec<NodeId>,
    issuers: Vec<NodeId>,
    active_conns: HashMap<NodeId, Vec<(u64, Connection)>>,
}

/// Thread-safe dynamic peer allowlist, issuer registry, and active connection tracker for `NetNode`.
#[derive(Debug, Clone)]
pub(crate) struct AccessPolicy {
    inner: Arc<Mutex<AccessState>>,
    next_conn_id: Arc<AtomicU64>,
}

impl AccessPolicy {
    pub(crate) fn from_config(cfg: &NetConfig) -> Self {
        Self {
            inner: Arc::new(Mutex::new(AccessState {
                allow_peers: cfg.allow_peers().to_vec(),
                issuers: cfg.effective_issuers(),
                active_conns: HashMap::new(),
            })),
            next_conn_id: Arc::new(AtomicU64::new(1)),
        }
    }

    pub(crate) fn is_peer_allowed(&self, peer_id: &NodeId) -> bool {
        self.inner
            .lock()
            .is_ok_and(|g| g.allow_peers.contains(peer_id))
    }

    pub(crate) fn issuers(&self) -> Vec<NodeId> {
        self.inner
            .lock()
            .map_or_else(|_| Vec::new(), |g| g.issuers.clone())
    }

    pub(crate) fn allow_peer(&self, peer_id: NodeId) {
        if let Ok(mut g) = self.inner.lock() {
            if !g.allow_peers.contains(&peer_id) {
                g.allow_peers.push(peer_id);
            }
        }
    }

    pub(crate) fn revoke_peer_and_close(&self, peer_id: &NodeId) {
        let conns = self.inner.lock().ok().and_then(|mut g| {
            g.allow_peers.retain(|id| id != peer_id);
            g.active_conns.remove(peer_id)
        });
        if let Some(list) = conns {
            for (_, conn) in list {
                conn.close(REVOKED.into(), b"revoked");
            }
        }
    }

    pub(crate) fn register_conn_if_allowed(
        &self,
        peer_id: NodeId,
        conn: Connection,
    ) -> Option<u64> {
        let mut g = self.inner.lock().ok()?;
        if !g.allow_peers.contains(&peer_id) {
            return None;
        }
        let id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        g.active_conns.entry(peer_id).or_default().push((id, conn));
        Some(id)
    }

    pub(crate) fn unregister_conn(&self, peer_id: &NodeId, conn_id: u64) {
        if conn_id == 0 {
            return;
        }
        if let Ok(mut g) = self.inner.lock() {
            if let Some(list) = g.active_conns.get_mut(peer_id) {
                list.retain(|(id, _)| *id != conn_id);
                if list.is_empty() {
                    g.active_conns.remove(peer_id);
                }
            }
        }
    }

    pub(crate) fn has_active_conn(&self, peer_id: &NodeId) -> bool {
        self.inner
            .lock()
            .is_ok_and(|g| g.active_conns.get(peer_id).is_some_and(|v| !v.is_empty()))
    }

    pub(crate) fn evict_oldest_conn(&self, peer_id: &NodeId) -> bool {
        let evicted = self.inner.lock().ok().and_then(|mut g| {
            let list = g.active_conns.get_mut(peer_id)?;
            if list.is_empty() {
                None
            } else {
                Some(list.remove(0).1)
            }
        });
        if let Some(conn) = evicted {
            conn.close(REPLACED.into(), b"replaced");
            true
        } else {
            false
        }
    }

    pub(crate) fn add_issuer(&self, issuer: NodeId) {
        if let Ok(mut g) = self.inner.lock() {
            if !g.issuers.contains(&issuer) {
                g.issuers.push(issuer);
            }
        }
    }

    pub(crate) fn remove_issuer(&self, issuer: &NodeId) {
        if let Ok(mut g) = self.inner.lock() {
            g.issuers.retain(|id| id != issuer);
        }
    }
}

pub(crate) struct PeerSlotGuard {
    peer_id: NodeId,
    counts: Arc<Mutex<HashMap<NodeId, usize>>>,
    slot_freed: Option<Arc<Notify>>,
    access: Option<AccessPolicy>,
    conn_id: u64,
}

impl PeerSlotGuard {
    pub(crate) fn try_attach_conn_if_allowed(
        &mut self,
        access: &AccessPolicy,
        conn: Connection,
    ) -> bool {
        let Some(id) = access.register_conn_if_allowed(self.peer_id, conn) else {
            return false;
        };
        self.access = Some(access.clone());
        self.conn_id = id;
        true
    }
}

impl Drop for PeerSlotGuard {
    fn drop(&mut self) {
        if let Some(ref access) = self.access {
            access.unregister_conn(&self.peer_id, self.conn_id);
        }
        if let Ok(mut g) = self.counts.lock() {
            if let Some(c) = g.get_mut(&self.peer_id) {
                *c = c.saturating_sub(1);
                if *c == 0 {
                    g.remove(&self.peer_id);
                }
            }
        }
        if let Some(ref notify) = self.slot_freed {
            notify.notify_waiters();
        }
    }
}

pub(crate) fn acquire_peer_guards(
    peer_sem: &Arc<Semaphore>,
    peer_counts: &Arc<Mutex<HashMap<NodeId, usize>>>,
    slot_freed: Option<Arc<Notify>>,
    max_per_peer: usize,
    peer_id: NodeId,
) -> Result<(PeerSlotGuard, OwnedSemaphorePermit), NetError> {
    // Acquire semaphore permit first so any failure cannot leak or deadlock peer_counts.
    let permit = Arc::clone(peer_sem)
        .try_acquire_owned()
        .map_err(|_| NetError::capacity_exceeded())?;
    let mut g = peer_counts
        .lock()
        .map_err(|_| NetError::capacity_exceeded())?;
    let cur = g.get(&peer_id).copied().unwrap_or(0);
    if cur >= max_per_peer.max(1) {
        return Err(NetError::capacity_exceeded());
    }
    g.insert(peer_id, cur + 1);
    drop(g);
    let slot = PeerSlotGuard {
        peer_id,
        counts: Arc::clone(peer_counts),
        slot_freed,
        access: None,
        conn_id: 0,
    };
    Ok((slot, permit))
}

#[derive(Clone)]
pub(crate) struct AcceptorCtx {
    pub(crate) revocations: Arc<RevocationSet>,
    pub(crate) access: AccessPolicy,
    pub(crate) peer_sem: Arc<Semaphore>,
    pub(crate) peer_counts: Arc<Mutex<HashMap<NodeId, usize>>>,
    pub(crate) slot_freed: Arc<Notify>,
    pub(crate) cfg: NetConfig,
    pub(crate) accept_tx: mpsc::Sender<Result<PeerSession, NetError>>,
}

pub(crate) async fn accept_replacing_oldest(
    ctx: AcceptorCtx,
    peer_id: NodeId,
    conn: Connection,
    issuers: &[NodeId],
) {
    // SECURITY: authenticate incoming peer BEFORE evicting any existing session.
    let vt = match crate::handshake::host_handshake(
        &conn,
        issuers,
        peer_id,
        &ctx.revocations,
        ctx.cfg.io_timeout(),
    )
    .await
    {
        Ok(v) => v,
        Err(e) => {
            conn.close(EXPIRED.into(), b"unauthorized");
            let _ = ctx.accept_tx.try_send(Err(e));
            return;
        }
    };
    if !ctx.access.is_peer_allowed(&peer_id) {
        conn.close(REVOKED.into(), b"revoked");
        let _ = ctx.accept_tx.try_send(Err(NetError::unauthorized_peer()));
        return;
    }
    let evicted = ctx.access.evict_oldest_conn(&peer_id);
    let wait_cap = ctx.cfg.io_timeout().min(std::time::Duration::from_secs(2));
    let deadline = tokio::time::Instant::now() + wait_cap;
    loop {
        let notified = ctx.slot_freed.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if let Ok((mut slot, permit)) = acquire_peer_guards(
            &ctx.peer_sem,
            &ctx.peer_counts,
            Some(Arc::clone(&ctx.slot_freed)),
            ctx.cfg.max_per_peer(),
            peer_id,
        ) {
            if !slot.try_attach_conn_if_allowed(&ctx.access, conn.clone()) {
                conn.close(REVOKED.into(), b"revoked");
                let _ = ctx.accept_tx.try_send(Err(NetError::unauthorized_peer()));
                return;
            }
            let sess = PeerSession::start_host_verified(
                ctx.revocations,
                ctx.cfg,
                peer_id,
                vt,
                conn,
                permit,
                slot,
            );
            let _ = ctx.accept_tx.send(Ok(sess)).await;
            return;
        }
        if !evicted || tokio::time::Instant::now() >= deadline {
            conn.close(CAPACITY_EXCEEDED.into(), b"capacity");
            let _ = ctx.accept_tx.try_send(Err(NetError::capacity_exceeded()));
            return;
        }
        if tokio::time::timeout_at(deadline, notified).await.is_err() {
            conn.close(CAPACITY_EXCEEDED.into(), b"capacity");
            let _ = ctx.accept_tx.try_send(Err(NetError::capacity_exceeded()));
            return;
        }
    }
}
