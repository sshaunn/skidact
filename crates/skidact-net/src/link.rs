use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::{DisconnectReason, Invite, NetError, NetNode, PeerSession, RpcCallError};

const BACKOFF_INITIAL: Duration = Duration::from_millis(200);
const BACKOFF_MAX: Duration = Duration::from_secs(30);
const HEALTHY_RESET: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinkState {
    Connecting,
    Connected,
    Terminal,
    Stopped,
}

/// Auto-reconnecting peer link with fail-closed termination on auth/expiry errors.
pub struct PeerLink {
    session_rx: watch::Receiver<Option<Arc<PeerSession>>>,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

async fn wait_backoff_or_cancel(delay: Duration, rx: &mut watch::Receiver<bool>) -> bool {
    if *rx.borrow() {
        return false;
    }
    tokio::time::timeout(delay, rx.changed()).await.is_err() && !*rx.borrow()
}

impl PeerLink {
    /// Connects to an `Invite` and waits until the initial session is established.
    pub async fn dial_invite(node: Arc<NetNode>, invite: &Invite) -> Result<Self, NetError> {
        let io_timeout = node.cfg.io_timeout;
        let addr = invite.addr.clone();
        let ticket = invite.ticket.clone();
        let (state_tx, mut state_rx) = watch::channel(LinkState::Connecting);
        let (session_tx, session_rx) = watch::channel(None);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let task = tokio::spawn(async move {
            let mut attempt = 0u32;
            loop {
                if *shutdown_rx.borrow() {
                    break;
                }
                attempt = attempt.saturating_add(1);
                let _ = state_tx.send(LinkState::Connecting);
                let res = tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => break,
                    r = node.connect_peer(addr.clone(), ticket.clone()) => r,
                };
                match res {
                    Ok(session) => {
                        let session = Arc::new(session);
                        let connected_at = Instant::now();
                        let _ = session_tx.send(Some(Arc::clone(&session)));
                        let _ = state_tx.send(LinkState::Connected);
                        let reason = tokio::select! {
                            biased;
                            _ = shutdown_rx.changed() => {
                                let _ = session_tx.send(None);
                                session.close_now();
                                break;
                            }
                            why = session.wait_closed() => why,
                        };
                        let _ = session_tx.send(None);
                        if connected_at.elapsed() >= HEALTHY_RESET {
                            attempt = 0;
                        }
                        if reason == DisconnectReason::Expired {
                            let _ = state_tx.send(LinkState::Terminal);
                            return;
                        }
                    }
                    Err(err) => {
                        if matches!(err, NetError::Auth(_) | NetError::Rejected(_))
                            || !matches!(
                                err,
                                NetError::Timeout
                                    | NetError::Transport(_)
                                    | NetError::CapacityExceeded
                            )
                        {
                            let _ = state_tx.send(LinkState::Terminal);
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
        });

        let link = Self {
            session_rx,
            shutdown_tx,
            task,
        };
        let wait_fut = async {
            loop {
                match *state_rx.borrow() {
                    LinkState::Connected => return Ok(()),
                    LinkState::Terminal => return Err(NetError::UnauthorizedPeer),
                    LinkState::Stopped => return Err(NetError::Transport("link stopped".into())),
                    LinkState::Connecting => {}
                }
                if state_rx.changed().await.is_err() {
                    return Err(NetError::Transport("link closed".into()));
                }
            }
        };
        tokio::time::timeout(io_timeout, wait_fut)
            .await
            .map_err(|_| NetError::Timeout)??;
        Ok(link)
    }

    /// Sends one RPC over the active session; NEVER auto-retries after write starts.
    pub async fn call(&self, service: &str, payload: Vec<u8>) -> Result<Vec<u8>, RpcCallError> {
        let Some(sess) = self.session_rx.borrow().clone() else {
            return Err(RpcCallError::NotSent("link not connected".into()));
        };
        sess.call(service, payload).await
    }

    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.task.await;
    }
}
