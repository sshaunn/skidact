use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::{RecvStream, SendStream};
use skidact_core::auth::NodeId;
use skidact_core::SharedBytes;
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::codec::{
    abort_stream, now_unix_s, read_request, write_response, RPC_STATUS_APP_ERROR,
    RPC_STATUS_AUTH_EXPIRED, RPC_STATUS_AUTH_REVOKED, RPC_STATUS_OK, RPC_STATUS_PROTOCOL_ERROR,
    RPC_STATUS_UNAUTHORIZED_SERVICE,
};
use crate::error_codes::{CLOSE_OK, EXPIRED, REVOKED};
use crate::rpc::{PeerSession, SessionState, RPC_PRIORITY};
use crate::DisconnectReason;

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

    /// Deterministically shuts down the session, aborts, and drains all spawned tasks (concurrently idempotent).
    pub async fn shutdown(&self) {
        self.shutdown_done
            .get_or_init(|| async {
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
                let serve = self.serve_task.lock().ok().and_then(|mut g| g.take());
                let uni = self.uni_task.lock().ok().and_then(|mut g| g.take());
                let dgram = self.datagram_task.lock().ok().and_then(|mut g| g.take());
                let ttl = self.ttl_task.lock().ok().and_then(|mut g| g.take());
                let mut uni_sends = self
                    .state
                    .uni_send_tasks
                    .lock()
                    .map(|mut g| std::mem::take(&mut *g))
                    .unwrap_or_default();
                self.state.uni_demux.close_all();
                self.state.dgram_demux.close_all();

                for t in [serve, uni, dgram, ttl].into_iter().flatten() {
                    t.abort();
                    let _ = t.await;
                }
                uni_sends.abort_all();
                while uni_sends.join_next().await.is_some() {}
            })
            .await;
    }

    fn abort_tasks(&self) {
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
        if let Ok(mut guard) = self.state.uni_send_tasks.lock() {
            guard.abort_all();
        }
        self.state.uni_demux.close_all();
        self.state.dgram_demux.close_all();
    }

    pub(crate) fn close_now(&self) {
        self.state.conn.close(CLOSE_OK.into(), b"shutdown");
    }
}

impl Drop for PeerSession {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        self.state.conn.close(CLOSE_OK.into(), b"dropped");
        self.abort_tasks();
        if let Ok(mut guard) = self.ttl_task.lock() {
            if let Some(t) = guard.take() {
                t.abort();
            }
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

async fn write_auth_reject_and_close(
    st: &SessionState,
    send: &mut SendStream,
    status: u8,
    body: &'static [u8],
    close_code: u32,
    reason: &'static [u8],
) -> Result<(), String> {
    write_response(send, status, SharedBytes::from_static(body)).await?;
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
    let res = timeout(st.cfg.stream_timeout(), async {
        let (service, payload) = match read_request(&mut recv).await {
            Ok(v) => v,
            Err(msg) => {
                return write_response(
                    &mut send,
                    RPC_STATUS_PROTOCOL_ERROR,
                    SharedBytes::from(msg.into_bytes()),
                )
                .await
            }
        };
        let Some(ref vt) = st.peer_vt else {
            return write_response(
                &mut send,
                RPC_STATUS_UNAUTHORIZED_SERVICE,
                SharedBytes::from_static(b"unauthorized"),
            )
            .await;
        };
        let Ok(now_s) = now_unix_s() else {
            return write_auth_reject_and_close(
                &st,
                &mut send,
                RPC_STATUS_AUTH_EXPIRED,
                b"clock anomaly",
                EXPIRED,
                b"expired",
            )
            .await;
        };
        let eff_now = now_s.max(st.revocations.high_water_unix_s());
        if eff_now >= vt.expires_at_unix_s() {
            return write_auth_reject_and_close(
                &st,
                &mut send,
                RPC_STATUS_AUTH_EXPIRED,
                b"ticket expired",
                EXPIRED,
                b"expired",
            )
            .await;
        }
        if st.revocations.is_revoked(&vt.ticket_id()) {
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
        if !vt.can_pub(&service) {
            return write_response(
                &mut send,
                RPC_STATUS_UNAUTHORIZED_SERVICE,
                SharedBytes::from_static(b"unauthorized service"),
            )
            .await;
        }
        match handler(st.peer_id, service, payload).await {
            Ok(out) => write_response(&mut send, RPC_STATUS_OK, out).await,
            Err(err) => {
                write_response(
                    &mut send,
                    RPC_STATUS_APP_ERROR,
                    SharedBytes::from(err.into_bytes()),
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
