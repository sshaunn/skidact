use core::fmt;
use std::collections::{HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use skidact_core::auth::{validate_topic_name, NodeId, MAX_TOPIC_LEN};
use tokio::sync::Notify;

use crate::codec::now_unix_s;
use crate::rpc::{PeerSession, SessionState};
use crate::UniSendError;

const DGRAM_WIRE_VERSION: u8 = 1;

/// One received unreliable QUIC datagram frame (RFC 9221).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatagramFrame {
    pub peer_id: NodeId,
    pub topic: String,
    pub payload: Vec<u8>,
}

struct DatagramQueue {
    buf: Mutex<VecDeque<DatagramFrame>>,
    capacity: usize,
    dropped: AtomicU64,
    closed: Mutex<bool>,
    notify: Notify,
}

impl DatagramQueue {
    fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            buf: Mutex::new(VecDeque::with_capacity(cap.min(256))),
            capacity: cap,
            dropped: AtomicU64::new(0),
            closed: Mutex::new(false),
            notify: Notify::new(),
        }
    }

    fn push(&self, frame: DatagramFrame) {
        let Ok(mut g) = self.buf.lock() else {
            return;
        };
        if g.len() >= self.capacity {
            let _ = g.pop_front();
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
        g.push_back(frame);
        drop(g);
        self.notify.notify_one();
    }

    fn close(&self) {
        if let Ok(mut c) = self.closed.lock() {
            *c = true;
        }
        self.notify.notify_waiters();
    }
}

/// Bounded receiver for inbound unreliable QUIC datagrams.
pub struct DatagramReceiver {
    queue: Arc<DatagramQueue>,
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
            {
                let Ok(mut g) = self.queue.buf.lock() else {
                    return None;
                };
                if let Some(frame) = g.pop_front() {
                    return Some(frame);
                }
                if self.queue.closed.lock().map_or(true, |c| *c) {
                    return None;
                }
            }
            notified.await;
        }
    }

    pub fn dropped_count(&self) -> u64 {
        self.queue.dropped.load(Ordering::Relaxed)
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

    /// Opens a bounded receiver for inbound unreliable QUIC datagrams.
    pub fn open_datagram_receiver(
        &self,
        capacity: usize,
        allowed_topics: Option<Vec<String>>,
    ) -> DatagramReceiver {
        let queue = Arc::new(DatagramQueue::new(capacity));
        let allowed = allowed_topics.map(|v| v.into_iter().collect::<HashSet<String>>());
        let task = tokio::spawn(accept_datagrams(
            Arc::clone(&self.state),
            Arc::clone(&queue),
            allowed,
        ));
        if let Ok(mut guard) = self.datagram_task.lock() {
            if let Some(old) = guard.replace(task) {
                old.abort();
            }
        }
        DatagramReceiver { queue }
    }
}

struct CloseDgramOnDrop(Arc<DatagramQueue>);

impl Drop for CloseDgramOnDrop {
    fn drop(&mut self) {
        self.0.close();
    }
}

async fn accept_datagrams(
    st: Arc<SessionState>,
    queue: Arc<DatagramQueue>,
    allowed: Option<HashSet<String>>,
) {
    let _close_guard = CloseDgramOnDrop(Arc::clone(&queue));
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
                    if now_unix_s().max(st.revocations.high_water_unix_s())
                        >= vt.expires_at_unix_s()
                    {
                        st.conn.close(401u32.into(), b"expired");
                        break;
                    }
                    if st.revocations.is_revoked(&vt.ticket_id()) {
                        st.conn.close(403u32.into(), b"revoked");
                        break;
                    }
                    if !vt.can_pub(&topic) {
                        continue;
                    }
                }
                if allowed.as_ref().is_some_and(|set| !set.contains(&topic)) {
                    continue;
                }
                queue.push(DatagramFrame {
                    peer_id: st.peer_id,
                    topic,
                    payload,
                });
            }
        }
    }
    queue.close();
}
