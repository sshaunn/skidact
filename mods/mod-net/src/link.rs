use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use iroh::EndpointAddr;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::{DisconnectReason, Invite, NetError, NetNode, PeerBridge};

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
    Bridge(PeerBridge),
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
                    Ok(b) => SessionOutcome::Bridge(b),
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
                    SessionOutcome::Bridge(mut bridge) => {
                        let connected_at = Instant::now();
                        let _ = state_tx.send(LinkState::Connected);
                        let reason = tokio::select! {
                            biased;
                            _ = shutdown_rx.changed() => {
                                bridge.shutdown().await;
                                break LinkStopReason::Shutdown;
                            }
                            why = bridge.wait_closed() => why,
                        };
                        if connected_at.elapsed() >= policy.healthy_reset {
                            attempt = 0;
                        }
                        match reason {
                            DisconnectReason::Closed | DisconnectReason::WriteStall => true,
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
            let _ = state_tx.send(LinkState::Stopped(stop));
            stop
        });

        Self {
            state_rx,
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

    pub async fn connect_invite(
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
