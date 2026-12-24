use core::fmt;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use skidact_core::auth::AuthError;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::uni_queue::UniQueue;
use crate::{
    DisconnectReason, Invite, NetError, NetNode, PeerAddr, PeerSession, RpcCallError,
    TransportStats, UniBackpressure, UniReceiver, UniSendError,
};

const BACKOFF_INITIAL: Duration = Duration::from_millis(200);
const BACKOFF_MAX: Duration = Duration::from_secs(30);
const HEALTHY_RESET: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LinkState {
    Connecting,
    Connected,
    Terminal(NetError),
    Stopped,
}

/// Auto-reconnecting peer link with fail-closed termination on auth/expiry errors.
pub struct PeerLink {
    session_rx: watch::Receiver<Option<Arc<PeerSession>>>,
    state_rx: watch::Receiver<LinkState>,
    shutdown_tx: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl fmt::Debug for PeerLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let connected = self.session_rx.borrow().is_some();
        f.debug_struct("PeerLink")
            .field("connected", &connected)
            .finish()
    }
}

impl Drop for PeerLink {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(t) = self.task.take() {
            t.abort();
        }
    }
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
        let ticket = invite.ticket().to_vec();
        Self::dial_inner(node, invite.peer_addr().clone(), false, move || {
            let t = ticket.clone();
            async move { Ok(t) }
        })
        .await
    }

    /// Connects to `addr` using a caller-supplied ticket refresher on each dial/reconnect.
    pub async fn dial_with_refresh<F, Fut>(
        node: Arc<NetNode>,
        addr: PeerAddr,
        refresh: F,
    ) -> Result<Self, NetError>
    where
        F: FnMut() -> Fut + Send + 'static,
        Fut: Future<Output = Result<Vec<u8>, NetError>> + Send,
    {
        Self::dial_inner(node, addr, true, refresh).await
    }

    async fn dial_inner<F, Fut>(
        node: Arc<NetNode>,
        addr: PeerAddr,
        can_refresh: bool,
        mut refresh: F,
    ) -> Result<Self, NetError>
    where
        F: FnMut() -> Fut + Send + 'static,
        Fut: Future<Output = Result<Vec<u8>, NetError>> + Send,
    {
        let dial_timeout = node
            .cfg
            .io_timeout
            .saturating_add(Duration::from_millis(250));
        let (state_tx, state_rx) = watch::channel(LinkState::Connecting);
        let (session_tx, session_rx) = watch::channel(None);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let task = tokio::spawn(async move {
            let mut attempt = 0u32;
            let mut last_ticket: Option<Vec<u8>> = None;
            let mut expired_once = false;
            loop {
                if *shutdown_rx.borrow() {
                    break;
                }
                attempt = attempt.saturating_add(1);
                let _ = state_tx.send(LinkState::Connecting);
                let ticket = match tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => break,
                    r = refresh() => r,
                } {
                    Ok(t) => t,
                    Err(err) => {
                        let _ = state_tx.send(LinkState::Terminal(err));
                        return;
                    }
                };
                if can_refresh && expired_once && last_ticket.as_ref() == Some(&ticket) {
                    let _ = state_tx.send(LinkState::Terminal(NetError::Auth(AuthError::Expired)));
                    return;
                }
                last_ticket = Some(ticket.clone());
                let res = tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => break,
                    r = node.connect_peer(&addr, ticket) => r,
                };
                match res {
                    Ok(session) => {
                        expired_once = false;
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
                        if reason == DisconnectReason::Revoked {
                            let _ = state_tx.send(LinkState::Terminal(NetError::Auth(
                                AuthError::RevokedOrReplayed,
                            )));
                            return;
                        }
                        if reason == DisconnectReason::Expired {
                            if !can_refresh {
                                let _ = state_tx
                                    .send(LinkState::Terminal(NetError::Auth(AuthError::Expired)));
                                return;
                            }
                            expired_once = true;
                            continue;
                        }
                    }
                    Err(err) => {
                        if matches!(err, NetError::Auth(AuthError::Expired))
                            && can_refresh
                            && !expired_once
                        {
                            expired_once = true;
                            continue;
                        }
                        if matches!(err, NetError::Auth(_) | NetError::Rejected(_))
                            || !matches!(
                                err,
                                NetError::Timeout
                                    | NetError::Transport(_)
                                    | NetError::CapacityExceeded
                            )
                        {
                            let _ = state_tx.send(LinkState::Terminal(err));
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

        let mut wait_rx = state_rx.clone();
        let link = Self {
            session_rx,
            state_rx,
            shutdown_tx,
            task: Some(task),
        };
        let wait_fut = async {
            loop {
                match &*wait_rx.borrow() {
                    LinkState::Connected => return Ok(()),
                    LinkState::Terminal(err) => return Err(err.clone()),
                    LinkState::Stopped => return Err(NetError::Transport("link stopped".into())),
                    LinkState::Connecting => {}
                }
                if wait_rx.changed().await.is_err() {
                    return Err(NetError::Transport("link closed".into()));
                }
            }
        };
        tokio::time::timeout(dial_timeout, wait_fut)
            .await
            .map_err(|_| NetError::Timeout)??;
        Ok(link)
    }

    pub fn state(&self) -> LinkState {
        self.state_rx.borrow().clone()
    }

    pub fn watch_state(&self) -> watch::Receiver<LinkState> {
        self.state_rx.clone()
    }

    pub fn path_rtt(&self) -> Option<Duration> {
        self.session_rx.borrow().as_ref().and_then(|s| s.path_rtt())
    }

    pub fn transport_stats(&self) -> Option<TransportStats> {
        self.session_rx
            .borrow()
            .as_ref()
            .and_then(|s| s.transport_stats())
    }

    /// Sends one unreliable QUIC datagram over the active session.
    pub fn send_datagram(&self, topic: &str, payload: &[u8]) -> Result<(), UniSendError> {
        let Some(sess) = self.session_rx.borrow().clone() else {
            return Err(UniSendError::NotSent("link not connected".into()));
        };
        sess.send_datagram(topic, payload)
    }

    /// Opens a `UniReceiver` that automatically rebinds across `PeerLink` reconnects.
    pub fn open_uni_receiver(&self, backpressure: UniBackpressure) -> UniReceiver {
        let queue = Arc::new(UniQueue::new(backpressure));
        let mut session_rx = self.session_rx.clone();
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        let q_weak = Arc::downgrade(&queue);
        tokio::spawn(async move {
            loop {
                if *shutdown_rx.borrow() || q_weak.strong_count() == 0 {
                    break;
                }
                let sess_opt = session_rx.borrow_and_update().clone();
                if let Some(sess) = sess_opt {
                    let Some(q) = q_weak.upgrade() else {
                        break;
                    };
                    q.reset_seq_tracking();
                    drop(q);
                    let mut rx = sess.open_uni_receiver(backpressure);
                    let mut last_dropped = 0u64;
                    let mut need_wait_change = false;
                    loop {
                        tokio::select! {
                            biased;
                            _ = shutdown_rx.changed() => return,
                            _ = session_rx.changed() => break,
                            maybe_frame = rx.recv() => {
                                let cur_dropped = rx.dropped_count();
                                let delta = cur_dropped.saturating_sub(last_dropped);
                                last_dropped = cur_dropped;
                                let Some(q) = q_weak.upgrade() else { return; };
                                if delta > 0 {
                                    q.add_dropped(delta);
                                }
                                let Some(frame) = maybe_frame else {
                                    need_wait_change = true;
                                    break;
                                };
                                let _ = q.push(frame);
                            }
                        }
                    }
                    if !need_wait_change {
                        continue;
                    }
                }
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => break,
                    res = session_rx.changed() => {
                        if res.is_err() { break; }
                    }
                }
            }
            if let Some(q) = q_weak.upgrade() {
                q.close();
            }
        });
        UniReceiver { queue }
    }

    /// Sends one RPC over the active session; NEVER auto-retries after write starts.
    pub async fn call(&self, service: &str, payload: Vec<u8>) -> Result<Vec<u8>, RpcCallError> {
        let Some(sess) = self.session_rx.borrow().clone() else {
            return Err(RpcCallError::NotSent("link not connected".into()));
        };
        sess.call(service, payload).await
    }

    /// Sends one unidirectional frame over the active session; never replays stale frames.
    pub async fn send_uni(&self, topic: &str, payload: Vec<u8>) -> Result<(), UniSendError> {
        let Some(sess) = self.session_rx.borrow().clone() else {
            return Err(UniSendError::NotSent("link not connected".into()));
        };
        sess.send_uni(topic, payload).await
    }

    /// Non-blocking unidirectional frame send over the active session; never replays stale frames.
    pub fn try_send_uni(&self, topic: &str, payload: Vec<u8>) -> Result<(), UniSendError> {
        let Some(sess) = self.session_rx.borrow().clone() else {
            return Err(UniSendError::NotSent("link not connected".into()));
        };
        sess.try_send_uni(topic, payload)
    }

    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(t) = self.task.take() {
            let _ = t.await;
        }
    }
}
