use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::{RecvStream, SendStream};
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::codec::{
    abort_stream, now_unix_s, read_request, write_response, RPC_STATUS_APP_ERROR,
    RPC_STATUS_AUTH_EXPIRED, RPC_STATUS_AUTH_REVOKED, RPC_STATUS_OK, RPC_STATUS_PROTOCOL_ERROR,
    RPC_STATUS_UNAUTHORIZED_SERVICE,
};
use crate::error_codes::{EXPIRED, REVOKED};
use crate::rpc::{DynHandler, SessionState, RPC_PRIORITY};

const AUTH_CLOSE_DRAIN: Duration = Duration::from_millis(200);

pub(crate) async fn serve_loop(st: Arc<SessionState>, handler: DynHandler) {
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
    body: &[u8],
    close_code: u32,
    reason: &'static [u8],
) -> Result<(), String> {
    write_response(send, status, body).await?;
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
    let res = timeout(st.cfg.stream_timeout, async {
        let (service, payload) = match read_request(&mut recv).await {
            Ok(v) => v,
            Err(msg) => {
                return write_response(&mut send, RPC_STATUS_PROTOCOL_ERROR, msg.as_bytes()).await
            }
        };
        let Some(ref vt) = st.peer_vt else {
            return write_response(&mut send, RPC_STATUS_UNAUTHORIZED_SERVICE, b"unauthorized")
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
                b"unauthorized service",
            )
            .await;
        }
        match handler(st.peer_id, service, payload).await {
            Ok(out) => write_response(&mut send, RPC_STATUS_OK, &out).await,
            Err(err) => write_response(&mut send, RPC_STATUS_APP_ERROR, err.as_bytes()).await,
        }
    })
    .await;

    if !matches!(res, Ok(Ok(()))) {
        abort_stream(&mut send, &mut recv);
    }
}
