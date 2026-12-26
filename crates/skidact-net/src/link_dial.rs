use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use skidact_core::auth::AuthErrorKind;
use tokio::sync::watch;
use tokio::time::Instant;

use crate::link::LinkState;
use crate::{DisconnectReason, NetError, NetErrorKind, NetNode, PeerAddr, PeerSession};

const BACKOFF_INITIAL: Duration = Duration::from_millis(200);
const BACKOFF_MAX: Duration = Duration::from_secs(30);
const HEALTHY_RESET: Duration = Duration::from_secs(5);

async fn wait_backoff_or_cancel(delay: Duration, rx: &mut watch::Receiver<bool>) -> bool {
    if *rx.borrow() {
        return false;
    }
    tokio::time::timeout(delay, rx.changed()).await.is_err() && !*rx.borrow()
}

pub(crate) async fn dial_loop<F, Fut>(
    node: Arc<NetNode>,
    can_refresh: bool,
    mut refresh: F,
    state_tx: watch::Sender<LinkState>,
    session_tx: watch::Sender<Option<Arc<PeerSession>>>,
    mut shutdown_rx: watch::Receiver<bool>,
) where
    F: FnMut() -> Fut + Send + 'static,
    Fut: Future<Output = Result<(PeerAddr, Vec<u8>), NetError>> + Send + 'static,
{
    let mut attempt = 0u32;
    let mut expired_ticket: Option<Vec<u8>> = None;
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        attempt = attempt.saturating_add(1);
        let _ = state_tx.send(LinkState::Connecting);
        let (addr, ticket) = match tokio::select! {
            biased;
            _ = shutdown_rx.changed() => break,
            r = refresh() => r,
        } {
            Ok(pair) => pair,
            Err(err) => {
                let _ = state_tx.send(LinkState::Terminal(Arc::new(err)));
                return;
            }
        };
        if can_refresh && expired_ticket.as_ref() == Some(&ticket) {
            let _ = state_tx.send(LinkState::Terminal(Arc::new(NetError::auth_kind(
                AuthErrorKind::Expired,
            ))));
            return;
        }
        let res = tokio::select! {
            biased;
            _ = shutdown_rx.changed() => break,
            r = node.connect_peer(&addr, ticket.clone()) => r,
        };
        match res {
            Ok(session) => {
                expired_ticket = None;
                let (cont, reset) = run_connected_session(
                    session,
                    can_refresh,
                    &state_tx,
                    &session_tx,
                    &mut shutdown_rx,
                )
                .await;
                if reset {
                    attempt = 0;
                }
                match cont {
                    SessionEnd::Shutdown => break,
                    SessionEnd::Terminal => return,
                    SessionEnd::ExpiredRefresh => {
                        expired_ticket = Some(ticket);
                        if reset {
                            continue;
                        }
                    }
                    SessionEnd::Retry => {}
                }
            }
            Err(err) => {
                #[cfg(feature = "tracing")]
                tracing::debug!(kind = ?err.kind(), attempt, "PeerLink dial attempt failed");
                if err.kind() == NetErrorKind::Auth
                    && err.auth_category() == Some(AuthErrorKind::Expired)
                    && can_refresh
                    && expired_ticket.as_ref() != Some(&ticket)
                {
                    expired_ticket = Some(ticket);
                    continue;
                }
                if !matches!(
                    err.kind(),
                    NetErrorKind::Timeout
                        | NetErrorKind::Transport
                        | NetErrorKind::CapacityExceeded
                ) {
                    let _ = state_tx.send(LinkState::Terminal(Arc::new(err)));
                    return;
                }
            }
        }
        let shift = attempt.saturating_sub(1).min(20);
        let delay = BACKOFF_INITIAL
            .saturating_mul(1u32 << shift)
            .min(BACKOFF_MAX);
        if !wait_backoff_or_cancel(delay, &mut shutdown_rx).await {
            break;
        }
    }
    let _ = session_tx.send(None);
    let _ = state_tx.send(LinkState::Stopped);
}

enum SessionEnd {
    Shutdown,
    Terminal,
    ExpiredRefresh,
    Retry,
}

async fn run_connected_session(
    session: PeerSession,
    can_refresh: bool,
    state_tx: &watch::Sender<LinkState>,
    session_tx: &watch::Sender<Option<Arc<PeerSession>>>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> (SessionEnd, bool) {
    let session = Arc::new(session);
    #[cfg(feature = "tracing")]
    tracing::info!(peer_id = %session.peer_id(), "PeerLink connected");
    let connected_at = Instant::now();
    let _ = session_tx.send(Some(Arc::clone(&session)));
    let _ = state_tx.send(LinkState::Connected);
    let reason = tokio::select! {
        biased;
        _ = shutdown_rx.changed() => {
            let _ = session_tx.send(None);
            session.close_now();
            return (SessionEnd::Shutdown, false);
        }
        why = session.wait_closed() => why,
    };
    let _ = session_tx.send(None);
    let reset = connected_at.elapsed() >= HEALTHY_RESET;
    let terminal = |err: NetError| {
        let _ = state_tx.send(LinkState::Terminal(Arc::new(err)));
        (SessionEnd::Terminal, reset)
    };
    match reason {
        DisconnectReason::Revoked => {
            terminal(NetError::auth_kind(AuthErrorKind::RevokedOrReplayed))
        }
        DisconnectReason::Replaced => terminal(NetError::with_detail(
            NetErrorKind::Rejected,
            "session replaced",
        )),
        DisconnectReason::Expired if !can_refresh => {
            terminal(NetError::auth_kind(AuthErrorKind::Expired))
        }
        DisconnectReason::Expired => (SessionEnd::ExpiredRefresh, reset),
        DisconnectReason::Closed => (SessionEnd::Retry, reset),
    }
}
