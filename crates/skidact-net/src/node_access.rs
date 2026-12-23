use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};

use skidact_core::auth::{NodeId, RevocationSet};
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};

use crate::{NetConfig, NetError, PeerSession};

#[derive(Debug, Clone)]
struct AccessState {
    allow_peers: Vec<NodeId>,
    issuers: Vec<[u8; 32]>,
}

/// Thread-safe dynamic peer allowlist and ticket issuer registry for `NetNode`.
#[derive(Debug, Clone)]
pub(crate) struct AccessPolicy {
    inner: Arc<RwLock<AccessState>>,
}

impl AccessPolicy {
    pub(crate) fn from_config(cfg: &NetConfig) -> Self {
        Self {
            inner: Arc::new(RwLock::new(AccessState {
                allow_peers: cfg.allow_peers.clone(),
                issuers: cfg.effective_issuers(),
            })),
        }
    }

    pub(crate) fn is_peer_allowed(&self, peer_id: &NodeId) -> bool {
        self.inner
            .read()
            .is_ok_and(|g| g.allow_peers.contains(peer_id))
    }

    pub(crate) fn issuers(&self) -> Vec<[u8; 32]> {
        self.inner
            .read()
            .map_or_else(|_| Vec::new(), |g| g.issuers.clone())
    }

    pub(crate) fn allow_peer(&self, peer_id: NodeId) {
        if let Ok(mut g) = self.inner.write() {
            if !g.allow_peers.contains(&peer_id) {
                g.allow_peers.push(peer_id);
            }
        }
    }

    pub(crate) fn revoke_peer(&self, peer_id: &NodeId) {
        if let Ok(mut g) = self.inner.write() {
            g.allow_peers.retain(|id| id != peer_id);
        }
    }

    pub(crate) fn add_issuer(&self, issuer: [u8; 32]) {
        if let Ok(mut g) = self.inner.write() {
            if !g.issuers.contains(&issuer) {
                g.issuers.push(issuer);
            }
        }
    }

    pub(crate) fn remove_issuer(&self, issuer: &[u8; 32]) {
        if let Ok(mut g) = self.inner.write() {
            g.issuers.retain(|id| id != issuer);
        }
    }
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

pub(crate) fn acquire_peer_guards(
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

#[derive(Clone)]
pub(crate) struct AcceptorCtx {
    pub(crate) revocations: Arc<RevocationSet>,
    pub(crate) access: AccessPolicy,
    pub(crate) peer_sem: Arc<Semaphore>,
    pub(crate) peer_counts: Arc<Mutex<HashMap<NodeId, usize>>>,
    pub(crate) cfg: NetConfig,
    pub(crate) accept_tx: mpsc::Sender<Result<PeerSession, NetError>>,
}
