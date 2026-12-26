use core::fmt;
use std::future::Future;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use skidact_core::{SecretBytes, SharedBytes};
use tokio::sync::{OnceCell, watch};
use tokio::task::{JoinHandle, JoinSet};

use crate::datagram_rx::DatagramQueue;
use crate::link_dial::dial_loop;
use crate::link_recv::RebindQueue;
use crate::rpc::UNI_PRIORITY;
use crate::uni_queue::UniQueue;
use crate::{
    Invite, NetError, NetErrorKind, NetNode, PeerAddr, PeerSession, RpcCallError, RpcCallErrorKind,
    TransportStats, UniSendError, UniSendErrorKind,
};

fn close_weak_queues<Q: RebindQueue>(queues: &Mutex<Vec<Weak<Q>>>) {
    if let Ok(mut g) = queues.lock() {
        for w in g.drain(..) {
            if let Some(q) = w.upgrade() {
                q.close_queue();
            }
        }
    }
}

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
    rx: watch::Receiver<LinkState>,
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

/// Auto-reconnecting peer link with fail-closed termination on auth/expiry errors.
pub struct PeerLink {
    pub(crate) session_rx: watch::Receiver<Option<Arc<PeerSession>>>,
    state_rx: watch::Receiver<LinkState>,
    pub(crate) shutdown_tx: watch::Sender<bool>,
    shutdown_done: OnceCell<()>,
    pub(crate) rt_handle: tokio::runtime::Handle,
    task: Mutex<Option<JoinHandle<()>>>,
    pub(crate) recv_tasks: Mutex<JoinSet<()>>,
    pub(crate) uni_queues: Mutex<Vec<Weak<UniQueue>>>,
    pub(crate) dgram_queues: Mutex<Vec<Weak<DatagramQueue>>>,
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
        self.close_queues();
        if let Ok(mut g) = self.recv_tasks.lock() {
            g.abort_all();
        }
        if let Ok(mut g) = self.task.lock()
            && let Some(t) = g.take()
        {
            t.abort();
        }
    }
}

impl PeerLink {
    /// Connects to an `Invite` and waits until the initial session is established.
    pub async fn dial_invite(node: Arc<NetNode>, invite: &Invite) -> Result<Self, NetError> {
        let inv = invite.clone();
        Self::dial_inner(node, false, move || {
            let i = inv.clone();
            async move { Ok(i) }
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
        Fut: Future<Output = Result<SecretBytes, NetError>> + Send + 'static,
    {
        Self::dial_inner(node, true, move || {
            let a = addr.clone();
            let fut = refresh();
            async move { Ok(Invite::new(a, fut.await?)) }
        })
        .await
    }

    /// Connects using a caller-supplied [`Invite`] refresher on each dial/reconnect.
    pub async fn dial_with_addr_refresh<F, Fut>(
        node: Arc<NetNode>,
        refresh: F,
    ) -> Result<Self, NetError>
    where
        F: FnMut() -> Fut + Send + 'static,
        Fut: Future<Output = Result<Invite, NetError>> + Send + 'static,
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
        Fut: Future<Output = Result<Invite, NetError>> + Send + 'static,
    {
        let dial_timeout = node
            .cfg
            .io_timeout()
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
            shutdown_done: OnceCell::new(),
            rt_handle: tokio::runtime::Handle::current(),
            task: Mutex::new(Some(task)),
            recv_tasks: Mutex::new(JoinSet::new()),
            uni_queues: Mutex::new(Vec::new()),
            dgram_queues: Mutex::new(Vec::new()),
        };
        let wait_fut = async {
            loop {
                match &*wait_rx.borrow() {
                    LinkState::Connected => return Ok(()),
                    LinkState::Terminal(err) => return Err(err.clone_shallow()),
                    LinkState::Stopped => {
                        return Err(NetError::with_detail(
                            NetErrorKind::Transport,
                            "link stopped",
                        ));
                    }
                    LinkState::Connecting => {}
                }
                if wait_rx.changed().await.is_err() {
                    return Err(NetError::with_detail(
                        NetErrorKind::Transport,
                        "link closed",
                    ));
                }
            }
        };
        tokio::time::timeout(dial_timeout, wait_fut)
            .await
            .map_err(|_| NetError::new(NetErrorKind::Timeout))??;
        Ok(link)
    }

    #[must_use]
    pub fn state(&self) -> LinkState {
        self.state_rx.borrow().clone()
    }

    #[must_use]
    pub fn watch_state(&self) -> LinkStateWatcher {
        LinkStateWatcher {
            rx: self.state_rx.clone(),
        }
    }

    fn active_session(&self) -> Option<Arc<PeerSession>> {
        self.session_rx.borrow().clone()
    }

    fn require_uni_session(&self) -> Result<Arc<PeerSession>, UniSendError> {
        self.active_session().ok_or_else(|| {
            UniSendError::with_detail(UniSendErrorKind::NotSent, "link not connected")
        })
    }

    #[must_use]
    pub fn path_rtt(&self) -> Option<Duration> {
        self.active_session().and_then(|s| s.path_rtt())
    }

    #[must_use]
    pub fn transport_stats(&self) -> Option<TransportStats> {
        self.active_session().and_then(|s| s.transport_stats())
    }

    #[must_use]
    pub fn uni_send_failures(&self) -> u64 {
        self.active_session().map_or(0, |s| s.uni_send_failures())
    }

    #[must_use]
    pub fn max_datagram_size(&self) -> Option<usize> {
        self.active_session().and_then(|s| s.max_datagram_size())
    }

    #[must_use]
    pub fn max_datagram_payload_size(&self, topic: &str) -> Option<usize> {
        self.active_session()
            .and_then(|s| s.max_datagram_payload_size(topic))
    }

    /// Sends one unreliable QUIC datagram over the active session.
    pub fn send_datagram(&self, topic: &str, payload: &[u8]) -> Result<(), UniSendError> {
        self.require_uni_session()?.send_datagram(topic, payload)
    }

    /// Sends one RPC over the active session; NEVER auto-retries after write starts.
    pub async fn call(
        &self,
        service: &str,
        payload: impl Into<SharedBytes>,
    ) -> Result<SharedBytes, RpcCallError> {
        let sess = self.active_session().ok_or_else(|| {
            RpcCallError::with_detail(RpcCallErrorKind::NotSent, "link not connected")
        })?;
        sess.call(service, payload).await
    }

    /// Sends one unidirectional frame over the active session; never replays stale frames.
    pub async fn send_uni(
        &self,
        topic: &str,
        payload: impl Into<SharedBytes>,
    ) -> Result<(), UniSendError> {
        self.send_uni_with_priority(topic, payload, UNI_PRIORITY)
            .await
    }

    /// Sends one unidirectional frame with explicit priority over the active session.
    pub async fn send_uni_with_priority(
        &self,
        topic: &str,
        payload: impl Into<SharedBytes>,
        priority: i32,
    ) -> Result<(), UniSendError> {
        self.require_uni_session()?
            .send_uni_with_priority(topic, payload, priority)
            .await
    }

    /// Non-blocking unidirectional frame send over the active session; never replays stale frames.
    pub fn try_send_uni(
        &self,
        topic: &str,
        payload: impl Into<SharedBytes>,
    ) -> Result<(), UniSendError> {
        self.try_send_uni_with_priority(topic, payload, UNI_PRIORITY)
    }

    /// Non-blocking unidirectional frame send with explicit priority over the active session.
    pub fn try_send_uni_with_priority(
        &self,
        topic: &str,
        payload: impl Into<SharedBytes>,
        priority: i32,
    ) -> Result<(), UniSendError> {
        self.require_uni_session()?
            .try_send_uni_with_priority(topic, payload, priority)
    }

    fn close_queues(&self) {
        close_weak_queues(&self.uni_queues);
        close_weak_queues(&self.dgram_queues);
    }

    /// Deterministically shuts down the link, aborts, and drains all spawned tasks (concurrently idempotent).
    pub async fn shutdown(&self) {
        self.shutdown_done
            .get_or_init(|| async {
                let _ = self.shutdown_tx.send(true);
                self.close_queues();
                let mut recv_tasks = self
                    .recv_tasks
                    .lock()
                    .map(|mut g| std::mem::take(&mut *g))
                    .unwrap_or_default();
                recv_tasks.abort_all();
                while recv_tasks.join_next().await.is_some() {}
                let task = self.task.lock().ok().and_then(|mut g| g.take());
                if let Some(t) = task {
                    let _ = t.await;
                }
            })
            .await;
    }
}
