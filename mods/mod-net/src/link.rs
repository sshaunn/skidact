use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use iroh::EndpointAddr;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::{DisconnectReason, Invite, NetError, NetNode, PeerSession, RpcCallError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackoffPolicy {
    pub initial: Duration,
    pub max: Duration,
    pub max_attempts: Option<u32>,
    pub healthy_reset: Duration,
}

impl Default for BackoffPolicy {
    fn default() -> Self {
        Self {
            initial: Duration::from_millis(200),
            max: Duration::from_secs(30),
            max_attempts: None,
            healthy_reset: Duration::from_secs(5),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkStopReason {
    Shutdown,
    MaxAttempts,
    Revoked,
    Expired,
    Terminal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkState {
    Connecting { attempt: u32 },
    Connected,
    Backoff { attempt: u32, delay: Duration },
    Stopped(LinkStopReason),
}

/// Supervised auto-reconnecting peer link with fail-closed termination on auth/revocation errors.
pub struct PeerLink {
    state_rx: watch::Receiver<LinkState>,
    session_rx: watch::Receiver<Option<Arc<PeerSession>>>,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<LinkStopReason>,
}

async fn wait_backoff_or_cancel(delay: Duration, rx: &mut watch::Receiver<bool>) -> bool {
    if *rx.borrow() {
        return false;
    }
    tokio::time::timeout(delay, rx.changed()).await.is_err() && !*rx.borrow()
}

#[doc(hidden)]
pub enum SessionOutcome {
    Session(PeerSession),
    Failed(NetError),
}

impl PeerLink {
    pub fn connect(
        node: Arc<NetNode>,
        addr: EndpointAddr,
        local_ticket: Vec<u8>,
        policy: BackoffPolicy,
    ) -> Self {
        Self::spawn_with_connector(policy, move || {
            let (n, a, t) = (Arc::clone(&node), addr.clone(), local_ticket.clone());
            async move {
                match n.connect_peer(a, t).await {
                    Ok(s) => SessionOutcome::Session(s),
                    Err(e) => SessionOutcome::Failed(e),
                }
            }
        })
    }

    pub fn from_invite(node: Arc<NetNode>, invite: &Invite, policy: BackoffPolicy) -> Self {
        Self::connect(node, invite.addr.clone(), invite.ticket.clone(), policy)
    }

    #[doc(hidden)]
    pub fn spawn_with_connector<F, Fut>(policy: BackoffPolicy, mut connector: F) -> Self
    where
        F: FnMut() -> Fut + Send + 'static,
        Fut: Future<Output = SessionOutcome> + Send,
    {
        let (state_tx, state_rx) = watch::channel(LinkState::Connecting { attempt: 1 });
        let (session_tx, session_rx) = watch::channel(None);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let task = tokio::spawn(async move {
            let mut attempt = 0u32;
            let stop = loop {
                if *shutdown_rx.borrow() {
                    break LinkStopReason::Shutdown;
                }
                attempt = attempt.saturating_add(1);
                let _ = state_tx.send(LinkState::Connecting { attempt });

                let outcome = tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => break LinkStopReason::Shutdown,
                    res = connector() => res,
                };

                let retry_err = match outcome {
                    SessionOutcome::Session(session) => {
                        let session = Arc::new(session);
                        let connected_at = Instant::now();
                        let _ = session_tx.send(Some(Arc::clone(&session)));
                        let _ = state_tx.send(LinkState::Connected);
                        let reason = tokio::select! {
                            biased;
                            _ = shutdown_rx.changed() => {
                                let _ = session_tx.send(None);
                                session.conn().close(0u32.into(), b"shutdown");
                                break LinkStopReason::Shutdown;
                            }
                            why = session.wait_closed() => why,
                        };
                        let _ = session_tx.send(None);
                        if connected_at.elapsed() >= policy.healthy_reset {
                            attempt = 0;
                        }
                        match reason {
                            DisconnectReason::Closed => true,
                            DisconnectReason::Revoked => break LinkStopReason::Revoked,
                            DisconnectReason::Expired => break LinkStopReason::Expired,
                            DisconnectReason::ProtocolViolation => break LinkStopReason::Terminal,
                        }
                    }
                    SessionOutcome::Failed(err) => matches!(
                        err,
                        NetError::Timeout | NetError::Transport(_) | NetError::CapacityExceeded
                    ),
                };

                if !retry_err {
                    break LinkStopReason::Terminal;
                }
                if policy.max_attempts.is_some_and(|m| attempt >= m) {
                    break LinkStopReason::MaxAttempts;
                }
                let shift = attempt.saturating_sub(1).min(20);
                let delay = policy.initial.saturating_mul(1u32 << shift).min(policy.max);
                let _ = state_tx.send(LinkState::Backoff { attempt, delay });
                if !wait_backoff_or_cancel(delay, &mut shutdown_rx).await {
                    break LinkStopReason::Shutdown;
                }
            };
            let _ = session_tx.send(None);
            let _ = state_tx.send(LinkState::Stopped(stop));
            stop
        });

        Self {
            state_rx,
            session_rx,
            shutdown_tx,
            task,
        }
    }

    pub fn state(&self) -> LinkState {
        *self.state_rx.borrow()
    }

    pub fn subscribe_state(&self) -> watch::Receiver<LinkState> {
        self.state_rx.clone()
    }

    pub fn session(&self) -> Option<Arc<PeerSession>> {
        self.session_rx.borrow().clone()
    }

    /// Sends one RPC over the active session; NEVER auto-retries after write starts.
    pub async fn call(&self, service: &str, payload: Bytes) -> Result<Bytes, RpcCallError> {
        let Some(sess) = self.session() else {
            return Err(RpcCallError::NotSent("link not connected".into()));
        };
        sess.call(service, payload).await
    }

    pub async fn dial_invite(
        node: Arc<NetNode>,
        invite: &Invite,
        policy: BackoffPolicy,
    ) -> Result<Self, NetError> {
        let timeout = node.cfg.io_timeout;
        let link = Self::from_invite(node, invite, policy);
        let mut rx = link.subscribe_state();
        let fut = async {
            loop {
                match *rx.borrow() {
                    LinkState::Connected => return Ok(()),
                    LinkState::Stopped(LinkStopReason::Terminal) => {
                        return Err(NetError::UnauthorizedPeer);
                    }
                    LinkState::Stopped(_) => {
                        return Err(NetError::Transport("link stopped".into()))
                    }
                    _ => {}
                }
                if rx.changed().await.is_err() {
                    return Err(NetError::Transport("link closed".into()));
                }
            }
        };
        tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| NetError::Timeout)??;
        Ok(link)
    }

    pub async fn shutdown(self) -> LinkStopReason {
        let _ = self.shutdown_tx.send(true);
        self.task.await.unwrap_or(LinkStopReason::Shutdown)
    }

    pub async fn wait_stopped(self) -> LinkStopReason {
        self.task.await.unwrap_or(LinkStopReason::Terminal)
    }
}
