use core::fmt;
use std::future::Future;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};

use iroh::endpoint::{Connection, RecvStream, SendStream};
use tokio::sync::{OnceCell, OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;

use crate::codec::{
    RPC_STATUS_APP_ERROR, RPC_STATUS_AUTH_EXPIRED, RPC_STATUS_AUTH_REVOKED, RPC_STATUS_OK,
    RPC_STATUS_PROTOCOL_ERROR, RPC_STATUS_UNAUTHORIZED_SERVICE, abort_stream, now_unix_s,
    read_response, watch_session_ttl, write_request,
};
use crate::config::MAX_RPC_BYTES;
use crate::datagram::DatagramDemux;
use crate::error_codes::handshake_close_code;
use crate::handshake::{client_handshake, host_handshake};
use crate::node_access::PeerSlotGuard;
use crate::rpc_state::SessionGuards;
pub(crate) use crate::rpc_state::{SessionState, TicketCheck};
use crate::uni_demux::{DemuxQueue, TopicDemux, UniDemux};
use crate::{NetConfig, NetError, RpcCallError, RpcCallErrorKind};
use skidact_core::auth::{
    AuthErrorKind, NodeId, RevocationSet, UnverifiedTicket, VerifiedTicket, VerifyOptions,
    validate_topic_name,
};
use skidact_core::{SecretBytes, SharedBytes};

pub(crate) const RPC_PRIORITY: i32 = 10;
pub(crate) const UNI_PRIORITY: i32 = -10;
pub(crate) const UNI_SEND_BYTES_BUDGET: usize = 6 * 1024 * 1024;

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
    pub(crate) async fn start_client(
        revocations: Arc<RevocationSet>,
        cfg: NetConfig,
        local_node_id: NodeId,
        peer_id: NodeId,
        conn: Connection,
        local_ticket: SecretBytes,
        guards: SessionGuards,
    ) -> Result<Self, NetError> {
        if let Err(e) = client_handshake(&conn, &local_ticket, cfg.io_timeout()).await {
            let (code, reason) = handshake_close_code(&e);
            conn.close(code.into(), reason);
            return Err(e);
        }
        let local_vt = UnverifiedTicket::decode(local_ticket.expose_bytes())
            .ok()
            .and_then(|uv| {
                let now_s = now_unix_s().ok()?;
                uv.verify(
                    &uv.issuer_id(),
                    &local_node_id,
                    now_s,
                    &revocations,
                    VerifyOptions::new(),
                )
                .ok()
            });
        Ok(Self::spawn_lifecycle(
            revocations,
            cfg,
            peer_id,
            (None, local_vt),
            conn,
            guards,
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
                let (code, reason) = handshake_close_code(&e);
                conn.close(code.into(), reason);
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
        Self::spawn_lifecycle(
            revocations,
            cfg,
            peer_id,
            (Some(vt), None),
            conn,
            SessionGuards { permit, slot },
        )
    }

    fn spawn_lifecycle(
        revocations: Arc<RevocationSet>,
        cfg: NetConfig,
        peer_id: NodeId,
        tickets: (Option<VerifiedTicket>, Option<VerifiedTicket>),
        conn: Connection,
        guards: SessionGuards,
    ) -> Self {
        let (peer_vt, local_vt) = tickets;
        let (closed_tx, closed_rx) = watch::channel(None);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let exp = peer_vt
            .as_ref()
            .or(local_vt.as_ref())
            .map(VerifiedTicket::expires_at_unix_s);
        let uni_permits = cfg.max_uni_streams() as usize;
        let bytes_budget = cfg.uni_send_bytes_budget().unwrap_or(UNI_SEND_BYTES_BUDGET);
        let state = Arc::new(SessionState {
            peer_id,
            peer_vt,
            local_vt,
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
            uni_send_failures: AtomicU64::new(0),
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
            guards.permit,
            guards.slot,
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

    pub(crate) fn ensure_bg_task<Q: DemuxQueue, F, Fut>(
        &self,
        slot: &Mutex<Option<JoinHandle<()>>>,
        demux: &TopicDemux<Q>,
        make_fut: F,
    ) where
        F: FnOnce(Arc<SessionState>) -> Fut,
        Fut: Future<Output = ()> + Send + 'static,
    {
        if let Ok(mut guard) = slot.lock() {
            if *self.shutdown_tx.borrow() || self.state.closed_rx.borrow().is_some() {
                demux.close_all();
                return;
            }
            if guard.as_ref().is_none_or(JoinHandle::is_finished) {
                *guard = Some(
                    self.state
                        .rt_handle
                        .spawn(make_fut(Arc::clone(&self.state))),
                );
            }
        }
    }

    /// Sends one RPC request on a fresh bidirectional QUIC stream; never retries after write starts.
    pub async fn call(
        &self,
        service: &str,
        payload: impl Into<SharedBytes>,
    ) -> Result<SharedBytes, RpcCallError> {
        let payload = payload.into();
        let not_sent = |m: &str| RpcCallError::with_detail(RpcCallErrorKind::NotSent, m);
        if !validate_topic_name(service) {
            return Err(not_sent("invalid service name"));
        }
        if payload.len() > MAX_RPC_BYTES {
            return Err(not_sent("payload exceeds MAX_RPC_BYTES"));
        }
        if let Some(reason) = *self.state.closed_rx.borrow() {
            return Err(not_sent(&format!("session closed: {reason:?}")));
        }
        let (send, recv) =
            match timeout(self.state.cfg.stream_timeout(), self.state.conn.open_bi()).await {
                Ok(Ok(pair)) => pair,
                Ok(Err(e)) => {
                    return Err(RpcCallError::with_source(
                        RpcCallErrorKind::NotSent,
                        e.to_string(),
                        e,
                    ));
                }
                Err(_) => return Err(not_sent("open_bi timeout")),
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
                Err(RpcCallError::with_detail(
                    RpcCallErrorKind::Rejected,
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
                Err(RpcCallError::with_detail(
                    RpcCallErrorKind::ProtocolError,
                    String::from_utf8_lossy(&err_body).into_owned(),
                ))
            }
            Ok(Ok((status, err_body))) => {
                guard.completed = true;
                Err(RpcCallError::with_detail(
                    RpcCallErrorKind::ProtocolError,
                    format!(
                        "unknown rpc status {status}: {}",
                        String::from_utf8_lossy(&err_body)
                    ),
                ))
            }
            Ok(Err(msg)) => Err(RpcCallError::with_detail(
                RpcCallErrorKind::OutcomeUnknown,
                msg,
            )),
            Err(_) => Err(RpcCallError::with_detail(
                RpcCallErrorKind::OutcomeUnknown,
                "stream timeout",
            )),
        }
    }
}
