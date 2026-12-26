use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use iroh::endpoint::Connection;
use skidact_core::auth::{NodeId, RevocationSet, TicketId, VerifiedTicket};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinSet;

use crate::DisconnectReason;
use crate::NetConfig;
use crate::codec::now_unix_s;
use crate::datagram::DatagramDemux;
use crate::error_codes::{EXPIRED, REVOKED};
use crate::node_access::PeerSlotGuard;
use crate::rpc::PeerSession;
use crate::uni_demux::UniDemux;

struct SendTrueOnDrop(watch::Sender<bool>);

impl Drop for SendTrueOnDrop {
    fn drop(&mut self) {
        let _ = self.0.send(true);
    }
}

/// Cancel-safe one-shot shutdown barrier: once triggered, drain runs to completion on `rt`
/// even if the initiating caller is cancelled, and all callers wait until drain finishes.
pub(crate) struct ShutdownBarrier {
    started: AtomicBool,
    done_tx: watch::Sender<bool>,
    done_rx: watch::Receiver<bool>,
}

impl ShutdownBarrier {
    pub(crate) fn new() -> Self {
        let (done_tx, done_rx) = watch::channel(false);
        Self {
            started: AtomicBool::new(false),
            done_tx,
            done_rx,
        }
    }

    pub(crate) async fn run_once<F>(
        &self,
        rt: &tokio::runtime::Handle,
        spawn_drain: impl FnOnce() -> F,
    ) where
        F: Future<Output = ()> + Send + 'static,
    {
        if self
            .started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            let fut = spawn_drain();
            let guard = SendTrueOnDrop(self.done_tx.clone());
            rt.spawn(async move {
                let _guard = guard;
                fut.await;
            });
        }
        let mut rx = self.done_rx.clone();
        let _ = rx.wait_for(|&done| done).await;
    }
}

pub(crate) struct SessionGuards {
    pub(crate) permit: OwnedSemaphorePermit,
    pub(crate) slot: PeerSlotGuard,
}

pub(crate) struct SessionState {
    pub(crate) peer_id: NodeId,
    pub(crate) peer_vt: Option<VerifiedTicket>,
    pub(crate) local_vt: Option<VerifiedTicket>,
    pub(crate) revocations: Arc<RevocationSet>,
    pub(crate) conn: Connection,
    pub(crate) cfg: NetConfig,
    pub(crate) closed_tx: watch::Sender<Option<DisconnectReason>>,
    pub(crate) closed_rx: watch::Receiver<Option<DisconnectReason>>,
    pub(crate) rt_handle: tokio::runtime::Handle,
    pub(crate) uni_send_sem: Arc<Semaphore>,
    pub(crate) uni_send_bytes_sem: Arc<Semaphore>,
    pub(crate) uni_send_bytes_budget: usize,
    pub(crate) uni_seq: AtomicU64,
    pub(crate) uni_send_failures: AtomicU64,
    pub(crate) uni_demux: Arc<UniDemux>,
    pub(crate) dgram_demux: Arc<DatagramDemux>,
    pub(crate) uni_send_tasks: Mutex<JoinSet<()>>,
}

pub(crate) enum TicketCheck {
    Ok,
    Missing,
    ClockAnomaly,
    Expired,
    Revoked,
    UnauthorizedTopic,
}

impl SessionState {
    pub(crate) fn check_inbound_ticket(&self, topic: &str) -> TicketCheck {
        let Some(ref vt) = self.peer_vt else {
            return TicketCheck::Missing;
        };
        let Ok(now_s) = now_unix_s() else {
            return TicketCheck::ClockAnomaly;
        };
        if now_s.max(self.revocations.high_water_unix_s()) >= vt.expires_at_unix_s() {
            return TicketCheck::Expired;
        }
        if self.revocations.is_revoked(&vt.ticket_id()) {
            return TicketCheck::Revoked;
        }
        if !vt.can_pub(topic) {
            return TicketCheck::UnauthorizedTopic;
        }
        TicketCheck::Ok
    }

    /// Returns `Some(true)` if allowed, `Some(false)` if unauthorized topic, `None` if session closed.
    pub(crate) fn enforce_inbound_ticket(&self, topic: &str) -> Option<bool> {
        match self.check_inbound_ticket(topic) {
            TicketCheck::Ok | TicketCheck::Missing => Some(true),
            TicketCheck::ClockAnomaly | TicketCheck::Expired => {
                self.conn.close(EXPIRED.into(), b"expired");
                None
            }
            TicketCheck::Revoked => {
                self.conn.close(REVOKED.into(), b"revoked");
                None
            }
            TicketCheck::UnauthorizedTopic => Some(false),
        }
    }
}

impl PeerSession {
    fn active_vt(&self) -> Option<&VerifiedTicket> {
        self.state.peer_vt.as_ref().or(self.state.local_vt.as_ref())
    }

    #[must_use]
    pub fn peer_id(&self) -> NodeId {
        self.state.peer_id
    }

    #[must_use]
    pub fn ticket_id(&self) -> Option<TicketId> {
        self.active_vt().map(VerifiedTicket::ticket_id)
    }

    #[must_use]
    pub fn expires_at_unix_s(&self) -> Option<u64> {
        self.active_vt().map(VerifiedTicket::expires_at_unix_s)
    }

    #[must_use]
    pub fn issuer_id(&self) -> Option<NodeId> {
        self.active_vt().map(VerifiedTicket::issuer_id)
    }

    #[must_use]
    pub fn subject_id(&self) -> Option<NodeId> {
        self.active_vt().map(VerifiedTicket::subject_id)
    }

    #[must_use]
    pub fn iat_unix_s(&self) -> Option<u64> {
        self.active_vt().map(VerifiedTicket::iat_unix_s)
    }

    #[must_use]
    pub fn flags(&self) -> Option<u8> {
        self.active_vt().map(VerifiedTicket::flags)
    }

    #[must_use]
    pub fn allow_pub(&self) -> Option<&[String]> {
        self.active_vt().map(VerifiedTicket::allow_pub)
    }

    #[must_use]
    pub fn can_pub(&self, topic: &str) -> bool {
        self.active_vt().is_none_or(|vt| vt.can_pub(topic))
    }

    #[must_use]
    pub fn uni_send_failures(&self) -> u64 {
        self.state.uni_send_failures.load(Ordering::Relaxed)
    }
}
