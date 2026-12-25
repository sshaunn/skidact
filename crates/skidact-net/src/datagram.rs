use core::fmt;
use std::collections::{HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};

use skidact_core::auth::{validate_topic_name, NodeId, MAX_TOPIC_LEN};
use tokio::sync::Notify;

use crate::codec::now_unix_s;
use crate::error_codes::{EXPIRED, REVOKED};
use crate::rpc::{PeerSession, SessionState};
use crate::UniSendError;

const DGRAM_WIRE_VERSION: u8 = 1;
const MAX_DGRAM_QUEUE_CAPACITY: usize = 4096;

/// One received unreliable QUIC datagram frame (RFC 9221).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatagramFrame {
    pub peer_id: NodeId,
    pub topic: String,
    pub payload: Vec<u8>,
}

struct DatagramQueueInner {
    buf: VecDeque<DatagramFrame>,
    closed: bool,
}

pub(crate) struct DatagramQueue {
    inner: Mutex<DatagramQueueInner>,
    capacity: usize,
    dropped: AtomicU64,
    dropped_flag: AtomicBool,
    notify: Notify,
    drop_notify: Notify,
}

impl DatagramQueue {
    pub(crate) fn new(capacity: usize) -> Self {
        let cap = capacity.clamp(1, MAX_DGRAM_QUEUE_CAPACITY);
        Self {
            inner: Mutex::new(DatagramQueueInner {
                buf: VecDeque::with_capacity(cap.min(256)),
                closed: false,
            }),
            capacity: cap,
            dropped: AtomicU64::new(0),
            dropped_flag: AtomicBool::new(false),
            notify: Notify::new(),
            drop_notify: Notify::new(),
        }
    }

    pub(crate) fn mark_dropped(&self) {
        self.dropped_flag.store(true, Ordering::Release);
        self.drop_notify.notify_waiters();
    }

    pub(crate) fn is_dropped(&self) -> bool {
        self.dropped_flag.load(Ordering::Acquire)
    }

    pub(crate) fn dropped_notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.drop_notify.notified()
    }

    pub(crate) fn push(&self, frame: DatagramFrame) {
        let Ok(mut g) = self.inner.lock() else {
            return;
        };
        if g.closed {
            return;
        }
        if g.buf.len() >= self.capacity {
            let _ = g.buf.pop_front();
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
        g.buf.push_back(frame);
        drop(g);
        self.notify.notify_one();
    }

    pub(crate) fn close(&self) {
        if let Ok(mut g) = self.inner.lock() {
            g.closed = true;
        }
        self.notify.notify_waiters();
    }
}

struct DgramSub {
    allowed: Option<HashSet<String>>,
    queue: Weak<DatagramQueue>,
    close_on_session_end: bool,
}

impl DgramSub {
    fn matches(&self, topic: &str) -> bool {
        self.allowed.as_ref().is_none_or(|set| set.contains(topic))
    }
}

#[derive(Default)]
pub(crate) struct DatagramDemux {
    subs: Mutex<Vec<DgramSub>>,
}

impl DatagramDemux {
    fn subscribe(&self, capacity: usize, allowed: Option<HashSet<String>>) -> DatagramReceiver {
        let queue = Arc::new(DatagramQueue::new(capacity));
        self.push_sub(Arc::downgrade(&queue), allowed, true);
        DatagramReceiver { queue }
    }

    pub(crate) fn subscribe_existing(
        &self,
        queue: Weak<DatagramQueue>,
        allowed: Option<HashSet<String>>,
    ) {
        self.push_sub(queue, allowed, false);
    }

    fn push_sub(
        &self,
        queue: Weak<DatagramQueue>,
        allowed: Option<HashSet<String>>,
        close_on_session_end: bool,
    ) {
        if let Ok(mut g) = self.subs.lock() {
            g.retain(|s| s.queue.strong_count() > 0 && !Weak::ptr_eq(&s.queue, &queue));
            g.push(DgramSub {
                allowed,
                queue,
                close_on_session_end,
            });
        }
    }

    fn dispatch(&self, frame: DatagramFrame) {
        let targets: Vec<Arc<DatagramQueue>> = {
            let Ok(mut g) = self.subs.lock() else {
                return;
            };
            g.retain(|s| s.queue.strong_count() > 0);
            g.iter()
                .filter(|s| s.matches(&frame.topic))
                .filter_map(|s| s.queue.upgrade())
                .collect()
        };
        let mut iter = targets.into_iter().peekable();
        while let Some(q) = iter.next() {
            if iter.peek().is_none() {
                q.push(frame);
                break;
            }
            q.push(frame.clone());
        }
    }

    pub(crate) fn close_all(&self) {
        let Ok(mut g) = self.subs.lock() else {
            return;
        };
        for s in g.drain(..) {
            if s.close_on_session_end {
                if let Some(q) = s.queue.upgrade() {
                    q.close();
                }
            }
        }
    }
}

/// Bounded receiver for inbound unreliable QUIC datagrams.
pub struct DatagramReceiver {
    pub(crate) queue: Arc<DatagramQueue>,
}

impl fmt::Debug for DatagramReceiver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatagramReceiver")
            .field("dropped_count", &self.dropped_count())
            .finish()
    }
}

impl DatagramReceiver {
    pub async fn recv(&mut self) -> Option<DatagramFrame> {
        loop {
            let notified = self.queue.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let Ok(mut g) = self.queue.inner.lock() else {
                    return None;
                };
                if let Some(frame) = g.buf.pop_front() {
                    return Some(frame);
                }
                if g.closed {
                    return None;
                }
            }
            notified.await;
        }
    }

    pub fn try_recv(&mut self) -> Option<DatagramFrame> {
        self.queue.inner.lock().ok()?.buf.pop_front()
    }

    pub fn dropped_count(&self) -> u64 {
        self.queue.dropped.load(Ordering::Relaxed)
    }
}

impl Drop for DatagramReceiver {
    fn drop(&mut self) {
        self.queue.mark_dropped();
    }
}

fn encode_datagram(topic: &str, payload: &[u8], max_wire: usize) -> Result<Vec<u8>, UniSendError> {
    if !validate_topic_name(topic) {
        return Err(UniSendError::NotSent("invalid topic name".into()));
    }
    let topic_b = topic.as_bytes();
    let topic_len =
        u16::try_from(topic_b.len()).map_err(|_| UniSendError::NotSent("topic too long".into()))?;
    let total = 1usize
        .saturating_add(2)
        .saturating_add(topic_b.len())
        .saturating_add(payload.len());
    if total > max_wire {
        return Err(UniSendError::NotSent(
            "datagram exceeds max_datagram_size".into(),
        ));
    }
    let mut out = Vec::with_capacity(total);
    out.push(DGRAM_WIRE_VERSION);
    out.extend_from_slice(&topic_len.to_le_bytes());
    out.extend_from_slice(topic_b);
    out.extend_from_slice(payload);
    Ok(out)
}

fn decode_datagram(raw: &[u8]) -> Option<(String, Vec<u8>)> {
    if raw.len() < 3 || *raw.first()? != DGRAM_WIRE_VERSION {
        return None;
    }
    let len_hi = *raw.get(2)?;
    let len_lo = *raw.get(1)?;
    let topic_len = u16::from_le_bytes([len_lo, len_hi]) as usize;
    if topic_len == 0 || topic_len > MAX_TOPIC_LEN {
        return None;
    }
    let topic_end = 3usize.checked_add(topic_len)?;
    let topic_bytes = raw.get(3..topic_end)?;
    let topic = std::str::from_utf8(topic_bytes).ok()?.to_owned();
    if !validate_topic_name(&topic) {
        return None;
    }
    let payload = raw.get(topic_end..)?.to_vec();
    Some((topic, payload))
}

impl PeerSession {
    /// Returns the peer's maximum raw QUIC datagram payload size, if datagrams are enabled.
    pub fn max_datagram_size(&self) -> Option<usize> {
        self.state.conn.max_datagram_size()
    }

    /// Returns the maximum application payload size for a datagram sent on `topic`.
    pub fn max_datagram_payload_size(&self, topic: &str) -> Option<usize> {
        if !validate_topic_name(topic) {
            return None;
        }
        let header = 1usize.saturating_add(2).saturating_add(topic.len());
        self.state
            .conn
            .max_datagram_size()
            .map(|mtu| mtu.saturating_sub(header))
    }

    /// Sends one unreliable QUIC datagram (RFC 9221) on `topic`.
    pub fn send_datagram(&self, topic: &str, payload: &[u8]) -> Result<(), UniSendError> {
        if self.state.closed_rx.borrow().is_some() {
            return Err(UniSendError::Closed);
        }
        let max_wire = self
            .state
            .conn
            .max_datagram_size()
            .ok_or_else(|| UniSendError::NotSent("datagrams unsupported by peer".into()))?;
        let wire = encode_datagram(topic, payload, max_wire)?;
        self.state
            .conn
            .send_datagram(wire.into())
            .map_err(|e| UniSendError::NotSent(e.to_string()))
    }

    /// Opens a bounded receiver for inbound unreliable QUIC datagrams (supports multiple filtered
    /// subscribers per session without evicting each other).
    pub fn open_datagram_receiver(
        &self,
        capacity: usize,
        allowed_topics: Option<Vec<String>>,
    ) -> DatagramReceiver {
        let allowed = allowed_topics.map(|v| v.into_iter().collect::<HashSet<String>>());
        let rx = self.state.dgram_demux.subscribe(capacity, allowed);
        self.ensure_datagram_task();
        rx
    }

    pub(crate) fn attach_datagram_queue(
        &self,
        queue: Weak<DatagramQueue>,
        allowed_topics: Option<HashSet<String>>,
    ) {
        self.state
            .dgram_demux
            .subscribe_existing(queue, allowed_topics);
        self.ensure_datagram_task();
    }

    fn ensure_datagram_task(&self) {
        if let Ok(mut guard) = self.datagram_task.lock() {
            let needs_spawn = guard
                .as_ref()
                .is_none_or(tokio::task::JoinHandle::is_finished);
            if needs_spawn {
                *guard = Some(
                    self.state
                        .rt_handle
                        .spawn(accept_datagrams(Arc::clone(&self.state))),
                );
            }
        }
    }
}

struct CloseDemuxOnDrop(Arc<DatagramDemux>);

impl Drop for CloseDemuxOnDrop {
    fn drop(&mut self) {
        self.0.close_all();
    }
}

async fn accept_datagrams(st: Arc<SessionState>) {
    let _close_guard = CloseDemuxOnDrop(Arc::clone(&st.dgram_demux));
    let mut rx = st.closed_rx.clone();
    loop {
        if rx.borrow().is_some() {
            break;
        }
        tokio::select! {
            biased;
            _ = rx.changed() => break,
            res = st.conn.read_datagram() => {
                let Ok(raw) = res else { break; };
                let Some((topic, payload)) = decode_datagram(&raw) else {
                    continue;
                };
                if let Some(ref vt) = st.peer_vt {
                    let Ok(now_s) = now_unix_s() else {
                        st.conn.close(EXPIRED.into(), b"expired");
                        break;
                    };
                    if now_s.max(st.revocations.high_water_unix_s()) >= vt.expires_at_unix_s() {
                        st.conn.close(EXPIRED.into(), b"expired");
                        break;
                    }
                    if st.revocations.is_revoked(&vt.ticket_id()) {
                        st.conn.close(REVOKED.into(), b"revoked");
                        break;
                    }
                    if !vt.can_pub(&topic) {
                        continue;
                    }
                }
                st.dgram_demux.dispatch(DatagramFrame {
                    peer_id: st.peer_id,
                    topic,
                    payload,
                });
            }
        }
    }
    st.dgram_demux.close_all();
}
