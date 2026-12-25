use core::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};

use iroh::endpoint::{Connection, RecvStream, SendStream};
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;

use crate::codec::{
    abort_stream, now_unix_s, read_request, read_response, watch_session_ttl, write_request,
    write_response,
};
use crate::config::{MAX_CONCURRENT_STREAMS, MAX_RPC_BYTES};
use crate::datagram::DatagramDemux;
use crate::handshake::{client_handshake, host_handshake};
use crate::node_access::PeerSlotGuard;
use crate::uni_demux::UniDemux;
use crate::{DisconnectReason, NetConfig, NetError};
use skidact_core::auth::{validate_topic_name, NodeId, RevocationSet, VerifiedTicket};

/// Explicit RPC failure semantics: never auto-retry `OutcomeUnknown`!
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RpcCallError {
    NotSent(String),
    OutcomeUnknown(String),
    Rejected(String),
}

impl fmt::Display for RpcCallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for RpcCallError {}

pub(crate) const RPC_PRIORITY: i32 = 10;
pub(crate) const UNI_PRIORITY: i32 = -10;
pub(crate) const UNI_SEND_BYTES_BUDGET: usize = 6 * 1024 * 1024;

type BoxFut = Pin<Box<dyn Future<Output = Result<Vec<u8>, String>> + Send>>;
type DynHandler = Arc<dyn Fn(NodeId, String, Vec<u8>) -> BoxFut + Send + Sync>;

pub(crate) struct SessionState {
    pub(crate) peer_id: NodeId,
    pub(crate) peer_vt: Option<VerifiedTicket>,
    pub(crate) revocations: Arc<RevocationSet>,
    pub(crate) conn: Connection,
    pub(crate) cfg: NetConfig,
    pub(crate) closed_rx: watch::Receiver<Option<DisconnectReason>>,
    pub(crate) rt_handle: tokio::runtime::Handle,
    pub(crate) uni_send_sem: Arc<Semaphore>,
    pub(crate) uni_send_bytes_sem: Arc<Semaphore>,
    pub(crate) uni_send_bytes_budget: usize,
    pub(crate) uni_seq: AtomicU64,
    pub(crate) uni_demux: Arc<UniDemux>,
    pub(crate) dgram_demux: Arc<DatagramDemux>,
}

/// Authenticated QUIC P2P RPC session over native bidirectional streams.
pub struct PeerSession {
    pub(crate) state: Arc<SessionState>,
    shutdown_tx: watch::Sender<bool>,
    ttl_task: Option<JoinHandle<()>>,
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

    pub fn ticket_id(&self) -> Option<[u8; 16]> {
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
        if let Err(e) = client_handshake(&conn, &local_ticket, cfg.io_timeout).await {
            conn.close(401u32.into(), b"unauthorized");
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
        issuers: &[[u8; 32]],
        peer_id: NodeId,
        conn: Connection,
        permit: OwnedSemaphorePermit,
        slot: PeerSlotGuard,
    ) -> Result<Self, NetError> {
        let vt = match host_handshake(&conn, issuers, peer_id, &revocations, cfg.io_timeout).await {
            Ok(v) => v,
            Err(e) => {
                conn.close(401u32.into(), b"unauthorized");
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
        let uni_permits = cfg.max_uni_streams.min(MAX_CONCURRENT_STREAMS) as usize;
        let bytes_budget = cfg
            .uni_send_bytes_budget
            .unwrap_or(UNI_SEND_BYTES_BUDGET)
            .clamp(64 * 1024, 64 * 1024 * 1024);
        let state = Arc::new(SessionState {
            peer_id,
            peer_vt,
            revocations: Arc::clone(&revocations),
            conn: conn.clone(),
            cfg,
            closed_rx,
            rt_handle: tokio::runtime::Handle::current(),
            uni_send_sem: Arc::new(Semaphore::new(uni_permits)),
            uni_send_bytes_sem: Arc::new(Semaphore::new(bytes_budget)),
            uni_send_bytes_budget: bytes_budget,
            uni_seq: AtomicU64::new(1),
            uni_demux: Arc::new(UniDemux::default()),
            dgram_demux: Arc::new(DatagramDemux::default()),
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
            ttl_task: Some(ttl_task),
            serve_task: Mutex::new(None),
            uni_task: Mutex::new(None),
            datagram_task: Mutex::new(None),
        }
    }

    /// Sends one RPC request on a fresh bidirectional QUIC stream; never retries after write starts.
    pub async fn call(&self, service: &str, payload: Vec<u8>) -> Result<Vec<u8>, RpcCallError> {
        if !validate_topic_name(service) {
            return Err(RpcCallError::NotSent("invalid service name".into()));
        }
        if payload.len() > MAX_RPC_BYTES {
            return Err(RpcCallError::NotSent(
                "payload exceeds MAX_RPC_BYTES".into(),
            ));
        }
        if let Some(reason) = *self.state.closed_rx.borrow() {
            return Err(RpcCallError::NotSent(format!("session closed: {reason:?}")));
        }
        let (mut send, mut recv) =
            match timeout(self.state.cfg.stream_timeout, self.state.conn.open_bi()).await {
                Ok(Ok(pair)) => pair,
                Ok(Err(e)) => return Err(RpcCallError::NotSent(e.to_string())),
                Err(_) => return Err(RpcCallError::NotSent("open_bi timeout".into())),
            };
        let _ = send.set_priority(RPC_PRIORITY);
        let res = timeout(self.state.cfg.stream_timeout, async {
            write_request(&mut send, service, &payload).await?;
            read_response(&mut recv).await
        })
        .await;
        match res {
            Ok(Ok((0, body))) => Ok(body),
            Ok(Ok((_, err_body))) => Err(RpcCallError::Rejected(
                String::from_utf8_lossy(&err_body).into_owned(),
            )),
            Ok(Err(msg)) => {
                abort_stream(&mut send, &mut recv);
                Err(RpcCallError::OutcomeUnknown(msg))
            }
            Err(_) => {
                abort_stream(&mut send, &mut recv);
                Err(RpcCallError::OutcomeUnknown("stream timeout".into()))
            }
        }
    }

    /// Starts the inbound RPC accept loop; cancels all in-flight handlers on close/expiry.
    pub fn serve<F, Fut>(&self, handler: F)
    where
        F: Fn(NodeId, String, Vec<u8>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Vec<u8>, String>> + Send + 'static,
    {
        let dyn_h: DynHandler = Arc::new(move |id, svc, body| Box::pin(handler(id, svc, body)));
        let st = Arc::clone(&self.state);
        let task = self.state.rt_handle.spawn(serve_loop(st, dyn_h));
        if let Ok(mut guard) = self.serve_task.lock() {
            if let Some(old) = guard.replace(task) {
                old.abort();
            }
        }
    }

    pub async fn wait_closed(&self) -> DisconnectReason {
        let mut rx = self.state.closed_rx.clone();
        loop {
            if let Some(reason) = *rx.borrow() {
                return reason;
            }
            if rx.changed().await.is_err() {
                return DisconnectReason::Closed;
            }
        }
    }

    pub async fn shutdown(&mut self) {
        let _ = self.shutdown_tx.send(true);
        self.state.conn.close(0u32.into(), b"shutdown");
        self.abort_tasks();
        if let Some(t) = self.ttl_task.take() {
            let _ = t.await;
        }
    }

    fn abort_tasks(&mut self) {
        if let Ok(mut guard) = self.serve_task.lock() {
            if let Some(t) = guard.take() {
                t.abort();
            }
        }
        if let Ok(mut guard) = self.uni_task.lock() {
            if let Some(t) = guard.take() {
                t.abort();
            }
        }
        if let Ok(mut guard) = self.datagram_task.lock() {
            if let Some(t) = guard.take() {
                t.abort();
            }
        }
        self.state.uni_demux.close_all();
        self.state.dgram_demux.close_all();
    }

    pub(crate) fn close_now(&self) {
        self.state.conn.close(0u32.into(), b"shutdown");
    }
}

impl Drop for PeerSession {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        self.state.conn.close(0u32.into(), b"dropped");
        self.abort_tasks();
        if let Some(t) = self.ttl_task.take() {
            t.abort();
        }
    }
}

async fn serve_loop(st: Arc<SessionState>, handler: DynHandler) {
    let mut rx = st.closed_rx.clone();
    let mut handlers: JoinSet<()> = JoinSet::new();
    loop {
        if rx.borrow().is_some() {
            break;
        }
        tokio::select! {
            biased;
            _ = rx.changed() => break,
            Some(_) = handlers.join_next(), if !handlers.is_empty() => {}
            res = st.conn.accept_bi() => {
                let Ok((send, recv)) = res else { break; };
                let st_c = Arc::clone(&st);
                let h_c = Arc::clone(&handler);
                handlers.spawn(handle_stream(st_c, h_c, send, recv));
            }
        }
    }
    handlers.abort_all();
    while handlers.join_next().await.is_some() {}
}

async fn handle_stream(
    st: Arc<SessionState>,
    handler: DynHandler,
    mut send: SendStream,
    mut recv: RecvStream,
) {
    let _ = send.set_priority(RPC_PRIORITY);
    let res = timeout(st.cfg.stream_timeout, async {
        let (service, payload) = read_request(&mut recv).await?;
        let Some(ref vt) = st.peer_vt else {
            return write_response(&mut send, 1, b"unauthorized").await;
        };
        let Ok(now_s) = now_unix_s() else {
            return write_response(&mut send, 1, b"clock anomaly").await;
        };
        let eff_now = now_s.max(st.revocations.high_water_unix_s());
        if eff_now >= vt.expires_at_unix_s() {
            st.conn.close(401u32.into(), b"expired");
            return write_response(&mut send, 1, b"ticket expired").await;
        }
        if st.revocations.is_revoked(&vt.ticket_id()) {
            st.conn.close(403u32.into(), b"revoked");
            return write_response(&mut send, 1, b"ticket revoked").await;
        }
        if !vt.can_pub(&service) {
            return write_response(&mut send, 1, b"unauthorized service").await;
        }
        match handler(st.peer_id, service, payload).await {
            Ok(out) => write_response(&mut send, 0, &out).await,
            Err(err) => write_response(&mut send, 1, err.as_bytes()).await,
        }
    })
    .await;

    if !matches!(res, Ok(Ok(()))) {
        abort_stream(&mut send, &mut recv);
    }
}
