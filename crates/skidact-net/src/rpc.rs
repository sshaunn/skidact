use core::fmt;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};

use iroh::endpoint::{Connection, RecvStream, SendStream};
use tokio::sync::{watch, OnceCell, OwnedSemaphorePermit, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;

use crate::codec::{
    abort_stream, read_response, watch_session_ttl, write_request, RPC_STATUS_APP_ERROR,
    RPC_STATUS_AUTH_EXPIRED, RPC_STATUS_AUTH_REVOKED, RPC_STATUS_OK, RPC_STATUS_PROTOCOL_ERROR,
    RPC_STATUS_UNAUTHORIZED_SERVICE,
};
use crate::config::{MAX_CONCURRENT_STREAMS, MAX_RPC_BYTES};
use crate::datagram::DatagramDemux;
use crate::error_codes::EXPIRED;
use crate::handshake::{client_handshake, host_handshake};
use crate::node_access::PeerSlotGuard;
use crate::uni_demux::UniDemux;
use crate::{DisconnectReason, NetConfig, NetError, RpcCallError};
use skidact_core::auth::{
    validate_topic_name, AuthErrorKind, NodeId, RevocationSet, TicketId, VerifiedTicket,
};
use skidact_core::SharedBytes;

pub(crate) const RPC_PRIORITY: i32 = 10;
pub(crate) const UNI_PRIORITY: i32 = -10;
pub(crate) const UNI_SEND_BYTES_BUDGET: usize = 6 * 1024 * 1024;

pub(crate) struct SessionState {
    pub(crate) peer_id: NodeId,
    pub(crate) peer_vt: Option<VerifiedTicket>,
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
    pub(crate) uni_demux: Arc<UniDemux>,
    pub(crate) dgram_demux: Arc<DatagramDemux>,
    pub(crate) uni_send_tasks: Mutex<JoinSet<()>>,
}

struct RpcStreamGuard {
    send: SendStream,
    recv: RecvStream,
    completed: bool,
}

impl Drop for RpcStreamGuard {
    fn drop(&mut self) {
        if !self.completed {
            abort_stream(&mut self.send, &mut self.recv);
        }
    }
}

/// Authenticated QUIC P2P RPC session over native bidirectional streams.
pub struct PeerSession {
    pub(crate) state: Arc<SessionState>,
    pub(crate) shutdown_tx: watch::Sender<bool>,
    pub(crate) shutdown_done: OnceCell<()>,
    pub(crate) ttl_task: Mutex<Option<JoinHandle<()>>>,
    pub(crate) serve_task: Mutex<Option<JoinHandle<()>>>,
    pub(crate) uni_task: Mutex<Option<JoinHandle<()>>>,
    pub(crate) datagram_task: Mutex<Option<JoinHandle<()>>>,
}

impl fmt::Debug for PeerSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerSession")
            .field("peer_id", &self.state.peer_id)
            .finish()
    }
}

impl PeerSession {
    pub fn peer_id(&self) -> NodeId {
        self.state.peer_id
    }

    pub fn ticket_id(&self) -> Option<TicketId> {
        self.state.peer_vt.as_ref().map(VerifiedTicket::ticket_id)
    }

    pub fn expires_at_unix_s(&self) -> Option<u64> {
        self.state
            .peer_vt
            .as_ref()
            .map(VerifiedTicket::expires_at_unix_s)
    }

    pub fn can_pub(&self, topic: &str) -> bool {
        self.state
            .peer_vt
            .as_ref()
            .is_none_or(|vt| vt.can_pub(topic))
    }

    pub(crate) async fn start_client(
        revocations: Arc<RevocationSet>,
        cfg: NetConfig,
        peer_id: NodeId,
        conn: Connection,
        local_ticket: Vec<u8>,
        permit: OwnedSemaphorePermit,
        slot: PeerSlotGuard,
    ) -> Result<Self, NetError> {
        if let Err(e) = client_handshake(&conn, &local_ticket, cfg.io_timeout()).await {
            conn.close(EXPIRED.into(), b"unauthorized");
            return Err(e);
        }
        Ok(Self::spawn_lifecycle(
            revocations,
            cfg,
            peer_id,
            None,
            conn,
            permit,
            slot,
        ))
    }

    pub(crate) async fn start_host(
        revocations: Arc<RevocationSet>,
        cfg: NetConfig,
        issuers: &[NodeId],
        peer_id: NodeId,
        conn: Connection,
        permit: OwnedSemaphorePermit,
        slot: PeerSlotGuard,
    ) -> Result<Self, NetError> {
        let vt = match host_handshake(&conn, issuers, peer_id, &revocations, cfg.io_timeout()).await
        {
            Ok(v) => v,
            Err(e) => {
                conn.close(EXPIRED.into(), b"unauthorized");
                return Err(e);
            }
        };
        Ok(Self::start_host_verified(
            revocations,
            cfg,
            peer_id,
            vt,
            conn,
            permit,
            slot,
        ))
    }

    pub(crate) fn start_host_verified(
        revocations: Arc<RevocationSet>,
        cfg: NetConfig,
        peer_id: NodeId,
        vt: VerifiedTicket,
        conn: Connection,
        permit: OwnedSemaphorePermit,
        slot: PeerSlotGuard,
    ) -> Self {
        Self::spawn_lifecycle(revocations, cfg, peer_id, Some(vt), conn, permit, slot)
    }

    fn spawn_lifecycle(
        revocations: Arc<RevocationSet>,
        cfg: NetConfig,
        peer_id: NodeId,
        peer_vt: Option<VerifiedTicket>,
        conn: Connection,
        permit: OwnedSemaphorePermit,
        slot: PeerSlotGuard,
    ) -> Self {
        let (closed_tx, closed_rx) = watch::channel(None);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let exp = peer_vt.as_ref().map(VerifiedTicket::expires_at_unix_s);
        let uni_permits = cfg.max_uni_streams().min(MAX_CONCURRENT_STREAMS) as usize;
        let bytes_budget = cfg
            .uni_send_bytes_budget()
            .unwrap_or(UNI_SEND_BYTES_BUDGET)
            .clamp(64 * 1024, 64 * 1024 * 1024);
        let state = Arc::new(SessionState {
            peer_id,
            peer_vt,
            revocations: Arc::clone(&revocations),
            conn: conn.clone(),
            cfg,
            closed_tx: closed_tx.clone(),
            closed_rx,
            rt_handle: tokio::runtime::Handle::current(),
            uni_send_sem: Arc::new(Semaphore::new(uni_permits)),
            uni_send_bytes_sem: Arc::new(Semaphore::new(bytes_budget)),
            uni_send_bytes_budget: bytes_budget,
            uni_seq: AtomicU64::new(1),
            uni_demux: Arc::new(UniDemux::default()),
            dgram_demux: Arc::new(DatagramDemux::default()),
            uni_send_tasks: Mutex::new(JoinSet::new()),
        });
        let ttl_task = tokio::spawn(watch_session_ttl(
            conn,
            exp,
            revocations,
            shutdown_rx,
            closed_tx,
            permit,
            slot,
        ));
        Self {
            state,
            shutdown_tx,
            shutdown_done: OnceCell::new(),
            ttl_task: Mutex::new(Some(ttl_task)),
            serve_task: Mutex::new(None),
            uni_task: Mutex::new(None),
            datagram_task: Mutex::new(None),
        }
    }

    /// Sends one RPC request on a fresh bidirectional QUIC stream; never retries after write starts.
    pub async fn call(
        &self,
        service: &str,
        payload: impl Into<SharedBytes>,
    ) -> Result<SharedBytes, RpcCallError> {
        let payload = payload.into();
        if !validate_topic_name(service) {
            return Err(RpcCallError::not_sent("invalid service name"));
        }
        if payload.len() > MAX_RPC_BYTES {
            return Err(RpcCallError::not_sent("payload exceeds MAX_RPC_BYTES"));
        }
        if let Some(reason) = *self.state.closed_rx.borrow() {
            return Err(RpcCallError::not_sent(format!(
                "session closed: {reason:?}"
            )));
        }
        let (send, recv) =
            match timeout(self.state.cfg.stream_timeout(), self.state.conn.open_bi()).await {
                Ok(Ok(pair)) => pair,
                Ok(Err(e)) => return Err(RpcCallError::not_sent(e.to_string())),
                Err(_) => return Err(RpcCallError::not_sent("open_bi timeout")),
            };
        let _ = send.set_priority(RPC_PRIORITY);
        let mut guard = RpcStreamGuard {
            send,
            recv,
            completed: false,
        };
        let res = timeout(self.state.cfg.stream_timeout(), async {
            write_request(&mut guard.send, service, payload).await?;
            read_response(&mut guard.recv).await
        })
        .await;
        match res {
            Ok(Ok((RPC_STATUS_OK, body))) => {
                guard.completed = true;
                Ok(body)
            }
            Ok(Ok((RPC_STATUS_APP_ERROR, err_body))) => {
                guard.completed = true;
                Err(RpcCallError::rejected(
                    String::from_utf8_lossy(&err_body).into_owned(),
                ))
            }
            Ok(Ok((RPC_STATUS_AUTH_EXPIRED, _))) => {
                guard.completed = true;
                Err(RpcCallError::auth_rejected_kind(AuthErrorKind::Expired))
            }
            Ok(Ok((RPC_STATUS_AUTH_REVOKED, _))) => {
                guard.completed = true;
                Err(RpcCallError::auth_rejected_kind(
                    AuthErrorKind::RevokedOrReplayed,
                ))
            }
            Ok(Ok((RPC_STATUS_UNAUTHORIZED_SERVICE, _))) => {
                guard.completed = true;
                Err(RpcCallError::auth_rejected_kind(
                    AuthErrorKind::PolicyDenied,
                ))
            }
            Ok(Ok((RPC_STATUS_PROTOCOL_ERROR, err_body))) => {
                guard.completed = true;
                Err(RpcCallError::protocol_error(
                    String::from_utf8_lossy(&err_body).into_owned(),
                ))
            }
            Ok(Ok((status, err_body))) => {
                guard.completed = true;
                Err(RpcCallError::protocol_error(format!(
                    "unknown rpc status {status}: {}",
                    String::from_utf8_lossy(&err_body)
                )))
            }
            Ok(Err(msg)) => Err(RpcCallError::outcome_unknown(msg)),
            Err(_) => Err(RpcCallError::outcome_unknown("stream timeout")),
        }
    }
}
