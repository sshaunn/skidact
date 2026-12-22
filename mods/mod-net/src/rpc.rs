use core::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use iroh::endpoint::{Connection, RecvStream, SendStream};
use skidact_auth::{validate_topic_name, NodeId, RevocationSet, VerifiedTicket};
use tokio::sync::{watch, OwnedSemaphorePermit};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{interval, timeout, MissedTickBehavior};

use crate::handshake::run_handshake;
use crate::{DisconnectReason, NetConfig, NetError, PeerSlotGuard};

const WATCHDOG_POLL: Duration = Duration::from_millis(20);

/// Explicit RPC failure semantics: never auto-retry `OutcomeUnknown`!
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpcCallError {
    /// Failed before any request bytes were written to the QUIC stream (safe to retry).
    NotSent(String),
    /// Request bytes were written (or partially written); server outcome is unknown.
    OutcomeUnknown(String),
    /// Peer explicitly rejected the request (auth, size, or application error).
    Rejected(String),
}

impl fmt::Display for RpcCallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for RpcCallError {}

type BoxFut = Pin<Box<dyn Future<Output = Result<Bytes, String>> + Send>>;
type DynHandler = Arc<dyn Fn(NodeId, VerifiedTicket, String, Bytes) -> BoxFut + Send + Sync>;

struct SessionState {
    peer_id: NodeId,
    peer_vt: VerifiedTicket,
    conn: Connection,
    cfg: NetConfig,
    closed_rx: watch::Receiver<Option<DisconnectReason>>,
}

/// Authenticated QUIC P2P RPC session over native bidirectional streams.
pub struct PeerSession {
    state: Arc<SessionState>,
    shutdown_tx: watch::Sender<bool>,
    watchdog_task: JoinHandle<()>,
    serve_task: Mutex<Option<JoinHandle<()>>>,
}

pub(crate) struct StartSessionArgs {
    pub local_id: NodeId,
    pub revocations: Arc<RevocationSet>,
    pub cfg: NetConfig,
    pub peer_id: NodeId,
    pub conn: Connection,
    pub local_ticket: Vec<u8>,
    pub initiator: bool,
    pub permit: OwnedSemaphorePermit,
    pub slot: PeerSlotGuard,
}

impl PeerSession {
    pub(crate) async fn start(a: StartSessionArgs) -> Result<Self, NetError> {
        let (_s0, _r0, peer_vt) = match run_handshake(
            a.local_id,
            &a.cfg,
            &a.revocations,
            a.peer_id,
            &a.conn,
            a.local_ticket,
            a.initiator,
        )
        .await
        {
            Ok(v) => v,
            Err(e) => {
                a.conn.close(401u32.into(), b"unauthorized");
                return Err(e);
            }
        };

        let (closed_tx, closed_rx) = watch::channel(None);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let state = Arc::new(SessionState {
            peer_id: a.peer_id,
            peer_vt: peer_vt.clone(),
            conn: a.conn.clone(),
            cfg: a.cfg,
            closed_rx,
        });

        let watchdog_task = tokio::spawn(run_watchdog(
            a.conn,
            a.revocations,
            peer_vt,
            shutdown_rx,
            closed_tx,
            a.permit,
            a.slot,
        ));

        Ok(Self {
            state,
            shutdown_tx,
            watchdog_task,
            serve_task: Mutex::new(None),
        })
    }

    pub fn peer_id(&self) -> NodeId {
        self.state.peer_id
    }

    pub fn peer_ticket(&self) -> &VerifiedTicket {
        &self.state.peer_vt
    }

    /// Escape hatch for raw QUIC transport inspection or custom sub-protocols.
    pub fn conn(&self) -> &Connection {
        &self.state.conn
    }

    /// Sends one RPC request on a fresh bidirectional QUIC stream; never retries after write starts.
    pub async fn call(&self, service: &str, payload: Bytes) -> Result<Bytes, RpcCallError> {
        if !validate_topic_name(service) {
            return Err(RpcCallError::NotSent("invalid service name".into()));
        }
        if payload.len() > self.state.cfg.max_rpc_bytes {
            return Err(RpcCallError::NotSent(
                "payload exceeds max_rpc_bytes".into(),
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

        let res = timeout(self.state.cfg.stream_timeout, async {
            write_request(&mut send, service, &payload).await?;
            read_response(&mut recv, self.state.cfg.max_rpc_bytes).await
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

    /// Starts the inbound RPC accept loop; cancels all in-flight handlers on close/revocation.
    pub fn serve<F, Fut>(&self, handler: F)
    where
        F: Fn(NodeId, VerifiedTicket, String, Bytes) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Bytes, String>> + Send + 'static,
    {
        let dyn_h: DynHandler =
            Arc::new(move |id, vt, svc, body| Box::pin(handler(id, vt, svc, body)));
        let st = Arc::clone(&self.state);
        let task = tokio::spawn(serve_loop(st, dyn_h));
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
        if let Ok(mut guard) = self.serve_task.lock() {
            if let Some(t) = guard.take() {
                t.abort();
            }
        }
        let _ = (&mut self.watchdog_task).await;
    }
}

impl Drop for PeerSession {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        self.state.conn.close(0u32.into(), b"dropped");
        if let Ok(mut guard) = self.serve_task.lock() {
            if let Some(t) = guard.take() {
                t.abort();
            }
        }
        self.watchdog_task.abort();
    }
}

async fn run_watchdog(
    conn: Connection,
    revocations: Arc<RevocationSet>,
    peer_vt: VerifiedTicket,
    mut shutdown_rx: watch::Receiver<bool>,
    closed_tx: watch::Sender<Option<DisconnectReason>>,
    _permit: OwnedSemaphorePermit,
    _slot: PeerSlotGuard,
) {
    let mut tick = interval(WATCHDOG_POLL);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut last_epoch = revocations.epoch();

    let reason = loop {
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break DisconnectReason::Closed;
                }
            }
            _ = conn.closed() => break DisconnectReason::Closed,
            _ = tick.tick() => {
                let now_s = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
                if now_s >= peer_vt.expires_at_unix_s() {
                    conn.close(401u32.into(), b"expired");
                    break DisconnectReason::Expired;
                }
                let ep = revocations.epoch();
                if ep != last_epoch || revocations.is_revoked(&peer_vt.ticket_id()) || peer_vt.iat_unix_s() < revocations.min_iat_unix_s() {
                    last_epoch = ep;
                    if revocations.is_revoked(&peer_vt.ticket_id()) || peer_vt.iat_unix_s() < revocations.min_iat_unix_s() {
                        conn.close(403u32.into(), b"revoked");
                        break DisconnectReason::Revoked;
                    }
                }
            }
        }
    };
    let _ = closed_tx.send(Some(reason));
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
    let max_bytes = st.cfg.max_rpc_bytes;
    let res = timeout(st.cfg.stream_timeout, async {
        let (service, payload) = read_request(&mut recv, max_bytes).await?;
        if !st.peer_vt.can_pub(&service) {
            return write_response(&mut send, 1, b"unauthorized service").await;
        }
        match handler(st.peer_id, st.peer_vt.clone(), service, payload).await {
            Ok(out) => write_response(&mut send, 0, &out).await,
            Err(err) => write_response(&mut send, 1, err.as_bytes()).await,
        }
    })
    .await;

    if !matches!(res, Ok(Ok(()))) {
        abort_stream(&mut send, &mut recv);
    }
}

fn abort_stream(send: &mut SendStream, recv: &mut RecvStream) {
    let _ = send.reset(408u32.into());
    let _ = recv.stop(408u32.into());
}

async fn write_request(send: &mut SendStream, service: &str, payload: &[u8]) -> Result<(), String> {
    let svc_b = service.as_bytes();
    send.write_all(&(svc_b.len() as u16).to_le_bytes())
        .await
        .map_err(|e| e.to_string())?;
    send.write_all(svc_b).await.map_err(|e| e.to_string())?;
    send.write_all(&(payload.len() as u32).to_le_bytes())
        .await
        .map_err(|e| e.to_string())?;
    send.write_all(payload).await.map_err(|e| e.to_string())?;
    send.finish().map_err(|e| e.to_string())?;
    Ok(())
}

async fn read_request(recv: &mut RecvStream, max_bytes: usize) -> Result<(String, Bytes), String> {
    let mut slen_b = [0u8; 2];
    recv.read_exact(&mut slen_b)
        .await
        .map_err(|e| e.to_string())?;
    let slen = u16::from_le_bytes(slen_b) as usize;
    if slen == 0 || slen > 64 {
        return Err("invalid service length".into());
    }
    let mut sbuf = vec![0u8; slen];
    recv.read_exact(&mut sbuf)
        .await
        .map_err(|e| e.to_string())?;
    let svc = String::from_utf8(sbuf).map_err(|e| e.to_string())?;
    if !validate_topic_name(&svc) {
        return Err("invalid service name".into());
    }
    let mut plen_b = [0u8; 4];
    recv.read_exact(&mut plen_b)
        .await
        .map_err(|e| e.to_string())?;
    let plen = u32::from_le_bytes(plen_b) as usize;
    if plen > max_bytes {
        return Err("request payload too large".into());
    }
    let mut pbuf = vec![0u8; plen];
    recv.read_exact(&mut pbuf)
        .await
        .map_err(|e| e.to_string())?;
    Ok((svc, Bytes::from(pbuf)))
}

async fn write_response(send: &mut SendStream, status: u8, payload: &[u8]) -> Result<(), String> {
    send.write_all(&[status]).await.map_err(|e| e.to_string())?;
    send.write_all(&(payload.len() as u32).to_le_bytes())
        .await
        .map_err(|e| e.to_string())?;
    send.write_all(payload).await.map_err(|e| e.to_string())?;
    send.finish().map_err(|e| e.to_string())?;
    Ok(())
}

async fn read_response(recv: &mut RecvStream, max_bytes: usize) -> Result<(u8, Bytes), String> {
    let mut hdr = [0u8; 5];
    recv.read_exact(&mut hdr).await.map_err(|e| e.to_string())?;
    let status = hdr[0];
    let plen = u32::from_le_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    if plen > max_bytes {
        return Err("response payload too large".into());
    }
    let mut pbuf = vec![0u8; plen];
    recv.read_exact(&mut pbuf)
        .await
        .map_err(|e| e.to_string())?;
    Ok((status, Bytes::from(pbuf)))
}
