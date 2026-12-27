use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use skidact_core::SecretBytes;
use skidact_core::auth::{AuthErrorKind, NodeId, random_ticket_id};
use tokio::sync::watch;
use tokio::time::Instant;

use crate::{DisconnectReason, Invite, NetError, NetErrorKind, NetNode, PeerSession};

#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum LinkState {
    Connecting,
    Connected,
    Terminal(Arc<NetError>),
    Stopped,
}

impl LinkState {
    #[must_use]
    pub fn is_connecting(&self) -> bool {
        matches!(self, Self::Connecting)
    }

    #[must_use]
    pub fn is_connected(&self) -> bool {
        matches!(self, Self::Connected)
    }

    #[must_use]
    pub fn is_stopped(&self) -> bool {
        matches!(self, Self::Stopped)
    }

    #[must_use]
    pub fn terminal_error(&self) -> Option<&NetError> {
        match self {
            Self::Terminal(err) => Some(err.as_ref()),
            _ => None,
        }
    }
}

/// Opaque watcher for [`LinkState`] transitions.
#[derive(Debug, Clone)]
pub struct LinkStateWatcher {
    pub(crate) rx: watch::Receiver<LinkState>,
}

impl LinkStateWatcher {
    /// Returns the latest observed link state.
    #[must_use]
    pub fn current(&self) -> LinkState {
        self.rx.borrow().clone()
    }

    /// Waits for the next state transition and returns the new state.
    pub async fn changed(&mut self) -> Result<LinkState, NetError> {
        self.rx
            .changed()
            .await
            .map_err(|_| NetError::new(NetErrorKind::Closed))?;
        Ok(self.rx.borrow().clone())
    }
}

const BACKOFF_INITIAL: Duration = Duration::from_millis(200);
const BACKOFF_MAX: Duration = Duration::from_secs(30);
const HEALTHY_RESET: Duration = Duration::from_secs(5);

fn jittered_backoff(attempt: u32, node_id: NodeId) -> Duration {
    let shift = attempt.saturating_sub(1).min(20);
    let max_delay = BACKOFF_INITIAL
        .saturating_mul(1u32 << shift)
        .min(BACKOFF_MAX);
    let half_ms = u64::try_from(max_delay.as_millis() / 2).unwrap_or(u64::MAX);
    let rand_u64 = random_ticket_id().map_or_else(
        |_| {
            let mut h = u64::from(attempt).wrapping_mul(0x9E37_79B9_7F4A_7C15);
            for b in node_id.as_bytes() {
                h = h.rotate_left(7) ^ u64::from(*b);
            }
            h
        },
        |tid| {
            let b = tid.as_bytes();
            u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
        },
    );
    let jitter_ms = rand_u64 % half_ms.saturating_add(1);
    Duration::from_millis(half_ms.saturating_add(jitter_ms))
}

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
    Fut: Future<Output = Result<Invite, NetError>> + Send + 'static,
{
    let mut attempt = 0u32;
    let mut expired_ticket: Option<SecretBytes> = None;
    let mut fast_expired_retried = false;
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        attempt = attempt.saturating_add(1);
        let _ = state_tx.send(LinkState::Connecting);
        let invite = match tokio::select! {
            biased;
            _ = shutdown_rx.changed() => break,
            r = refresh() => r,
        } {
            Ok(inv) => inv,
            Err(err) => {
                if err.is_retryable() {
                    let delay = jittered_backoff(attempt, node.node_id());
                    if !wait_backoff_or_cancel(delay, &mut shutdown_rx).await {
                        break;
                    }
                    continue;
                }
                let _ = state_tx.send(LinkState::Terminal(Arc::new(err)));
                return;
            }
        };
        if can_refresh && expired_ticket.as_ref() == Some(invite.ticket_secret()) {
            let _ = state_tx.send(LinkState::Terminal(Arc::new(NetError::auth_kind(
                AuthErrorKind::Expired,
            ))));
            return;
        }
        let res = tokio::select! {
            biased;
            _ = shutdown_rx.changed() => break,
            r = node.connect_invite(&invite) => r,
        };
        match res {
            Ok(session) => {
                expired_ticket = None;
                fast_expired_retried = false;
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
                        expired_ticket = Some(invite.ticket_secret().clone());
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
                let is_refreshable_expired = err.kind() == NetErrorKind::Auth
                    && err.auth_category() == Some(AuthErrorKind::Expired)
                    && can_refresh
                    && expired_ticket.as_ref() != Some(invite.ticket_secret());
                if is_refreshable_expired {
                    expired_ticket = Some(invite.ticket_secret().clone());
                    if !fast_expired_retried {
                        fast_expired_retried = true;
                        continue;
                    }
                } else if !matches!(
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
        let delay = jittered_backoff(attempt, node.node_id());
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
