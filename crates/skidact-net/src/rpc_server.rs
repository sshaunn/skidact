use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::{RecvStream, SendStream};
use skidact_core::SharedBytes;
use skidact_core::auth::NodeId;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;

use crate::DisconnectReason;
use crate::codec::{
    RPC_STATUS_APP_ERROR, RPC_STATUS_AUTH_EXPIRED, RPC_STATUS_AUTH_REVOKED, RPC_STATUS_OK,
    RPC_STATUS_PROTOCOL_ERROR, RPC_STATUS_UNAUTHORIZED_SERVICE, abort_and_drain, abort_stream,
    read_request, write_response,
};
use crate::error_codes::{CLOSE_OK, EXPIRED, REVOKED};
use crate::rpc::{PeerSession, RPC_PRIORITY, SessionState, TicketCheck};

type BoxFut = Pin<Box<dyn Future<Output = Result<SharedBytes, String>> + Send>>;
type DynHandler = Arc<dyn Fn(NodeId, String, SharedBytes) -> BoxFut + Send + Sync>;

const AUTH_CLOSE_DRAIN: Duration = Duration::from_millis(200);

impl PeerSession {
    /// Starts the inbound RPC accept loop; cancels all in-flight handlers on close/expiry.
    pub fn serve<F, Fut>(&self, handler: F)
    where
        F: Fn(NodeId, String, SharedBytes) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<SharedBytes, String>> + Send + 'static,
    {
        let Ok(mut guard) = self.serve_task.lock() else {
            return;
        };
        if *self.shutdown_tx.borrow() || self.state.closed_rx.borrow().is_some() {
            return;
        }
        let dyn_h: DynHandler = Arc::new(move |id, svc, body| Box::pin(handler(id, svc, body)));
        let st = Arc::clone(&self.state);
        let task = self.state.rt_handle.spawn(serve_loop(st, dyn_h));
        if let Some(old) = guard.replace(task) {
            old.abort();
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

    fn take_tasks(&self) -> ([Option<JoinHandle<()>>; 4], JoinSet<()>) {
        let tasks = [
            self.serve_task.lock().ok().and_then(|mut g| g.take()),
            self.uni_task.lock().ok().and_then(|mut g| g.take()),
            self.datagram_task.lock().ok().and_then(|mut g| g.take()),
            self.ttl_task.lock().ok().and_then(|mut g| g.take()),
        ];
        let uni_sends = self
            .state
            .uni_send_tasks
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default();
        self.state.uni_demux.close_all();
        self.state.dgram_demux.close_all();
        (tasks, uni_sends)
    }

    /// Deterministically shuts down the session, aborts, and drains all spawned tasks (concurrently idempotent).
    pub async fn shutdown(&self) {
        self.shutdown_barrier
            .run_once(&self.state.rt_handle, || {
                let _ = self.shutdown_tx.send(true);
                self.state.closed_tx.send_if_modified(|v| {
                    if v.is_none() {
                        *v = Some(DisconnectReason::Closed);
                        true
                    } else {
                        false
                    }
                });
                self.state.conn.close(CLOSE_OK.into(), b"shutdown");
                let (tasks, mut uni_sends) = self.take_tasks();
                async move {
                    for t in tasks.into_iter().flatten() {
                        t.abort();
                        let _ = t.await;
                    }
                    abort_and_drain(&mut uni_sends).await;
                }
            })
            .await;
    }

    pub(crate) fn close_now(&self) {
        self.state.conn.close(CLOSE_OK.into(), b"shutdown");
    }
}

impl Drop for PeerSession {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        self.state.conn.close(CLOSE_OK.into(), b"dropped");
        let (tasks, mut uni_sends) = self.take_tasks();
        for t in tasks.into_iter().flatten() {
            t.abort();
        }
        uni_sends.abort_all();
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
    abort_and_drain(&mut handlers).await;
}

async fn write_auth_reject_and_close(
    st: &SessionState,
    send: &mut SendStream,
    status: u8,
    body: &'static [u8],
    close_code: u32,
    reason: &'static [u8],
) -> Result<(), String> {
    write_response(
        send,
        status,
        SharedBytes::from_static(body),
        st.cfg.max_rpc_bytes(),
    )
    .await?;
    let _ = timeout(AUTH_CLOSE_DRAIN, send.stopped()).await;
    st.conn.close(close_code.into(), reason);
    Ok(())
}

async fn handle_stream(
    st: Arc<SessionState>,
    handler: DynHandler,
    mut send: SendStream,
    mut recv: RecvStream,
) {
    let _ = send.set_priority(RPC_PRIORITY);
    let max_rpc = st.cfg.max_rpc_bytes();
    let res = timeout(st.cfg.stream_timeout(), async {
        let (service, payload) = match read_request(&mut recv, max_rpc).await {
            Ok(v) => v,
            Err(msg) => {
                return write_response(
                    &mut send,
                    RPC_STATUS_PROTOCOL_ERROR,
                    SharedBytes::from(msg.into_bytes()),
                    max_rpc,
                )
                .await;
            }
        };
        match st.check_inbound_ticket(&service) {
            TicketCheck::Ok => {}
            TicketCheck::Missing => {
                return write_response(
                    &mut send,
                    RPC_STATUS_UNAUTHORIZED_SERVICE,
                    SharedBytes::from_static(b"unauthorized"),
                    max_rpc,
                )
                .await;
            }
            check @ (TicketCheck::ClockAnomaly | TicketCheck::Expired) => {
                let msg: &'static [u8] = if matches!(check, TicketCheck::ClockAnomaly) {
                    b"clock anomaly"
                } else {
                    b"ticket expired"
                };
                return write_auth_reject_and_close(
                    &st,
                    &mut send,
                    RPC_STATUS_AUTH_EXPIRED,
                    msg,
                    EXPIRED,
                    b"expired",
                )
                .await;
            }
            TicketCheck::Revoked => {
                return write_auth_reject_and_close(
                    &st,
                    &mut send,
                    RPC_STATUS_AUTH_REVOKED,
                    b"ticket revoked",
                    REVOKED,
                    b"revoked",
                )
                .await;
            }
            TicketCheck::UnauthorizedTopic => {
                return write_response(
                    &mut send,
                    RPC_STATUS_UNAUTHORIZED_SERVICE,
                    SharedBytes::from_static(b"unauthorized service"),
                    max_rpc,
                )
                .await;
            }
        }
        match handler(st.peer_id, service, payload).await {
            Ok(out) if out.len() > max_rpc => {
                write_response(
                    &mut send,
                    RPC_STATUS_PROTOCOL_ERROR,
                    SharedBytes::from_static(b"response payload too large"),
                    max_rpc,
                )
                .await
            }
            Ok(out) => write_response(&mut send, RPC_STATUS_OK, out, max_rpc).await,
            Err(err) if err.len() > max_rpc => {
                write_response(
                    &mut send,
                    RPC_STATUS_PROTOCOL_ERROR,
                    SharedBytes::from_static(b"error detail too large"),
                    max_rpc,
                )
                .await
            }
            Err(err) => {
                write_response(
                    &mut send,
                    RPC_STATUS_APP_ERROR,
                    SharedBytes::from(err.into_bytes()),
                    max_rpc,
                )
                .await
            }
        }
    })
    .await;

    if !matches!(res, Ok(Ok(()))) {
        abort_stream(&mut send, &mut recv);
    }
}
