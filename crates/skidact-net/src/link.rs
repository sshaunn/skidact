use core::fmt;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use skidact_core::auth::AuthError;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::{
    DisconnectReason, Invite, NetError, NetNode, PeerAddr, PeerSession, RpcCallError,
    TransportStats, UniSendError,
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
    pub(crate) session_rx: watch::Receiver<Option<Arc<PeerSession>>>,
    state_rx: watch::Receiver<LinkState>,
    pub(crate) shutdown_tx: watch::Sender<bool>,
    pub(crate) rt_handle: tokio::runtime::Handle,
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
        let addr = invite.peer_addr().clone();
        let ticket = invite.ticket().to_vec();
        Self::dial_inner(node, false, move || {
            let a = addr.clone();
            let t = ticket.clone();
            async move { Ok((a, t)) }
        })
        .await
    }

    /// Connects to `addr` using a caller-supplied ticket refresher on each dial/reconnect.
    pub async fn dial_with_refresh<F, Fut>(
        node: Arc<NetNode>,
        addr: PeerAddr,
        mut refresh: F,
    ) -> Result<Self, NetError>
    where
        F: FnMut() -> Fut + Send + 'static,
        Fut: Future<Output = Result<Vec<u8>, NetError>> + Send + 'static,
    {
        Self::dial_inner(node, true, move || {
            let a = addr.clone();
            let fut = refresh();
            async move { Ok((a, fut.await?)) }
        })
        .await
    }

    /// Connects using a caller-supplied `(PeerAddr, ticket)` refresher on each dial/reconnect.
    pub async fn dial_with_addr_refresh<F, Fut>(
        node: Arc<NetNode>,
        refresh: F,
    ) -> Result<Self, NetError>
    where
        F: FnMut() -> Fut + Send + 'static,
        Fut: Future<Output = Result<(PeerAddr, Vec<u8>), NetError>> + Send + 'static,
    {
        Self::dial_inner(node, true, refresh).await
    }

    async fn dial_inner<F, Fut>(
        node: Arc<NetNode>,
        can_refresh: bool,
        refresh: F,
    ) -> Result<Self, NetError>
    where
        F: FnMut() -> Fut + Send + 'static,
        Fut: Future<Output = Result<(PeerAddr, Vec<u8>), NetError>> + Send + 'static,
    {
        let dial_timeout = node
            .cfg
            .io_timeout
            .saturating_add(Duration::from_millis(250));
        let (state_tx, state_rx) = watch::channel(LinkState::Connecting);
        let (session_tx, session_rx) = watch::channel(None);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let task = tokio::spawn(dial_loop(
            node,
            can_refresh,
            refresh,
            state_tx.clone(),
            session_tx,
            shutdown_rx,
        ));

        let mut wait_rx = state_rx.clone();
        let link = Self {
            session_rx,
            state_rx,
            shutdown_tx,
            rt_handle: tokio::runtime::Handle::current(),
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

    pub fn max_datagram_size(&self) -> Option<usize> {
        self.session_rx
            .borrow()
            .as_ref()
            .and_then(|s| s.max_datagram_size())
    }

    pub fn max_datagram_payload_size(&self, topic: &str) -> Option<usize> {
        self.session_rx
            .borrow()
            .as_ref()
            .and_then(|s| s.max_datagram_payload_size(topic))
    }

    /// Sends one unreliable QUIC datagram over the active session.
    pub fn send_datagram(&self, topic: &str, payload: &[u8]) -> Result<(), UniSendError> {
        let Some(sess) = self.session_rx.borrow().clone() else {
            return Err(UniSendError::NotSent("link not connected".into()));
        };
        sess.send_datagram(topic, payload)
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

    /// Sends one unidirectional frame with explicit priority over the active session.
    pub async fn send_uni_with_priority(
        &self,
        topic: &str,
        payload: Vec<u8>,
        priority: i32,
    ) -> Result<(), UniSendError> {
        let Some(sess) = self.session_rx.borrow().clone() else {
            return Err(UniSendError::NotSent("link not connected".into()));
        };
        sess.send_uni_with_priority(topic, payload, priority).await
    }

    /// Non-blocking unidirectional frame send over the active session; never replays stale frames.
    pub fn try_send_uni(&self, topic: &str, payload: Vec<u8>) -> Result<(), UniSendError> {
        let Some(sess) = self.session_rx.borrow().clone() else {
            return Err(UniSendError::NotSent("link not connected".into()));
        };
        sess.try_send_uni(topic, payload)
    }

    /// Non-blocking unidirectional frame send with explicit priority over the active session.
    pub fn try_send_uni_with_priority(
        &self,
        topic: &str,
        payload: Vec<u8>,
        priority: i32,
    ) -> Result<(), UniSendError> {
        let Some(sess) = self.session_rx.borrow().clone() else {
            return Err(UniSendError::NotSent("link not connected".into()));
        };
        sess.try_send_uni_with_priority(topic, payload, priority)
    }

    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(t) = self.task.take() {
            let _ = t.await;
        }
    }
}

async fn dial_loop<F, Fut>(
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
                let _ = state_tx.send(LinkState::Terminal(err));
                return;
            }
        };
        if can_refresh && expired_ticket.as_ref() == Some(&ticket) {
            let _ = state_tx.send(LinkState::Terminal(NetError::Auth(AuthError::Expired)));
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
                if matches!(err, NetError::Auth(AuthError::Expired))
                    && can_refresh
                    && expired_ticket.as_ref() != Some(&ticket)
                {
                    expired_ticket = Some(ticket);
                    continue;
                }
                if !matches!(
                    err,
                    NetError::Timeout | NetError::Transport(_) | NetError::CapacityExceeded
                ) {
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
        let _ = state_tx.send(LinkState::Terminal(err));
        (SessionEnd::Terminal, reset)
    };
    match reason {
        DisconnectReason::Revoked => terminal(NetError::Auth(AuthError::RevokedOrReplayed)),
        DisconnectReason::Replaced => terminal(NetError::Rejected("session replaced".into())),
        DisconnectReason::Expired if !can_refresh => terminal(NetError::Auth(AuthError::Expired)),
        DisconnectReason::Expired => (SessionEnd::ExpiredRefresh, reset),
        DisconnectReason::Closed => (SessionEnd::Retry, reset),
    }
}
