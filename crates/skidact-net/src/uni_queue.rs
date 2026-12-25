use core::fmt;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use skidact_core::SharedBytes;
use skidact_core::auth::NodeId;
use tokio::sync::Notify;

/// One received unidirectional stream frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UniFrame {
    peer_id: NodeId,
    topic: String,
    seq: u64,
    payload: SharedBytes,
}

impl UniFrame {
    pub(crate) fn new(peer_id: NodeId, topic: String, seq: u64, payload: SharedBytes) -> Self {
        Self {
            peer_id,
            topic,
            seq,
            payload,
        }
    }

    #[must_use]
    pub fn peer_id(&self) -> NodeId {
        self.peer_id
    }

    #[must_use]
    pub fn topic(&self) -> &str {
        &self.topic
    }

    #[must_use]
    pub fn seq(&self) -> u64 {
        self.seq
    }

    #[must_use]
    pub fn payload(&self) -> &SharedBytes {
        &self.payload
    }

    #[must_use]
    pub fn into_payload(self) -> SharedBytes {
        self.payload
    }
}

/// Bounded backpressure policy for `UniReceiver`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum UniBackpressure {
    DropOldest { capacity: usize },
    DropNewest { capacity: usize },
}

const MAX_TRACKED_TOPICS: usize = 256;
const MAX_UNI_QUEUE_CAPACITY: usize = 4096;

struct UniQueueInner {
    buf: VecDeque<UniFrame>,
    max_seen: HashMap<String, u64>,
    topic_order: VecDeque<String>,
    closed: bool,
}

pub(crate) struct UniQueue {
    inner: Mutex<UniQueueInner>,
    backpressure: UniBackpressure,
    capacity: usize,
    dropped_count: AtomicU64,
    dropped: AtomicBool,
    notify: Notify,
    drop_notify: Notify,
}

impl UniQueue {
    pub(crate) fn new(backpressure: UniBackpressure) -> Self {
        let capacity = match backpressure {
            UniBackpressure::DropOldest { capacity } | UniBackpressure::DropNewest { capacity } => {
                capacity.clamp(1, MAX_UNI_QUEUE_CAPACITY)
            }
        };
        Self {
            inner: Mutex::new(UniQueueInner {
                buf: VecDeque::with_capacity(capacity.min(256)),
                max_seen: HashMap::new(),
                topic_order: VecDeque::new(),
                closed: false,
            }),
            backpressure,
            capacity,
            dropped_count: AtomicU64::new(0),
            dropped: AtomicBool::new(false),
            notify: Notify::new(),
            drop_notify: Notify::new(),
        }
    }

    pub(crate) fn mark_dropped(&self) {
        self.dropped.store(true, Ordering::Release);
        self.drop_notify.notify_waiters();
    }

    pub(crate) fn is_dropped(&self) -> bool {
        self.dropped.load(Ordering::Acquire)
    }

    pub(crate) fn dropped_notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.drop_notify.notified()
    }

    pub(crate) fn inc_dropped(&self) {
        self.dropped_count.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn is_drop_newest_full(&self) -> bool {
        matches!(self.backpressure, UniBackpressure::DropNewest { .. })
            && self
                .inner
                .lock()
                .map_or(true, |g| g.buf.len() >= self.capacity)
    }

    pub(crate) fn push(&self, frame: UniFrame) -> bool {
        let Ok(mut g) = self.inner.lock() else {
            return false;
        };
        if g.closed {
            return false;
        }
        match self.backpressure {
            UniBackpressure::DropOldest { .. } => {
                if g.max_seen.get(&frame.topic).is_some_and(|&m| {
                    frame.seq == m || (frame.seq < m && g.buf.len() >= self.capacity)
                }) {
                    self.inc_dropped();
                    return true;
                }
                if let Some(prev) = g.max_seen.get_mut(&frame.topic) {
                    *prev = (*prev).max(frame.seq);
                } else {
                    if g.max_seen.len() >= MAX_TRACKED_TOPICS
                        && let Some(oldest) = g.topic_order.pop_front()
                    {
                        g.max_seen.remove(&oldest);
                    }
                    g.topic_order.push_back(frame.topic.clone());
                    g.max_seen.insert(frame.topic.clone(), frame.seq);
                }
                if g.buf.len() >= self.capacity {
                    let _ = g.buf.pop_front();
                    self.inc_dropped();
                }
                g.buf.push_back(frame);
                drop(g);
                self.notify.notify_one();
                true
            }
            UniBackpressure::DropNewest { .. } => {
                if g.buf.len() >= self.capacity {
                    self.inc_dropped();
                    return false;
                }
                g.buf.push_back(frame);
                drop(g);
                self.notify.notify_one();
                true
            }
        }
    }

    pub(crate) fn reset_seq_tracking(&self) {
        if let Ok(mut g) = self.inner.lock() {
            g.max_seen.clear();
            g.topic_order.clear();
        }
    }

    pub(crate) fn close(&self) {
        if let Ok(mut g) = self.inner.lock() {
            g.closed = true;
        }
        self.notify.notify_waiters();
    }
}

/// Bounded receiver for inbound unidirectional stream frames.
pub struct UniReceiver {
    pub(crate) queue: Arc<UniQueue>,
}

impl fmt::Debug for UniReceiver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UniReceiver")
            .field("dropped_count", &self.dropped_count())
            .finish()
    }
}

impl UniReceiver {
    pub async fn recv(&mut self) -> Option<UniFrame> {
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

    pub fn try_recv(&mut self) -> Option<UniFrame> {
        self.queue.inner.lock().ok()?.buf.pop_front()
    }

    pub fn dropped_count(&self) -> u64 {
        self.queue.dropped_count.load(Ordering::Relaxed)
    }
}

impl Drop for UniReceiver {
    fn drop(&mut self) {
        self.queue.mark_dropped();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_frame(topic: &str, seq: u64) -> UniFrame {
        UniFrame {
            peer_id: NodeId::from_bytes([1u8; 32]),
            topic: topic.to_string(),
            seq,
            payload: vec![seq as u8].into(),
        }
    }

    #[test]
    fn drop_oldest_tracks_max_seen_per_topic() {
        let q = Arc::new(UniQueue::new(UniBackpressure::DropOldest { capacity: 16 }));
        let mut rx = UniReceiver {
            queue: Arc::clone(&q),
        };

        assert!(q.push(mk_frame("topic.b", 2)));
        // Topic A's seq=1 must NOT be dropped even though topic B already saw seq=2.
        assert!(q.push(mk_frame("topic.a", 1)));
        // Duplicate/stale seq on topic A IS dropped.
        assert!(q.push(mk_frame("topic.a", 1)));
        assert_eq!(rx.dropped_count(), 1);

        let f1 = rx.try_recv();
        let f2 = rx.try_recv();
        assert_eq!(
            f1.as_ref().map(|f| (f.topic.as_str(), f.seq)),
            Some(("topic.b", 2))
        );
        assert_eq!(
            f2.as_ref().map(|f| (f.topic.as_str(), f.seq)),
            Some(("topic.a", 1))
        );
        assert!(rx.try_recv().is_none());
    }

    #[test]
    fn drop_oldest_topic_map_is_bounded() {
        let q = Arc::new(UniQueue::new(UniBackpressure::DropOldest { capacity: 512 }));
        for i in 0..300usize {
            assert!(q.push(mk_frame(&format!("t.{i}"), 10)));
        }
        // Evicted topic "t.0" can be accepted again with seq=1 without panicking or unbounded growth.
        assert!(q.push(mk_frame("t.0", 1)));
        let g = q.inner.lock().ok();
        assert!(
            g.as_ref()
                .is_some_and(|inner| inner.max_seen.len() <= MAX_TRACKED_TOPICS)
        );
    }

    #[test]
    fn drop_oldest_accepts_out_of_order_earlier_frame_when_capacity_allows() {
        let q = Arc::new(UniQueue::new(UniBackpressure::DropOldest { capacity: 4 }));
        let mut rx = UniReceiver {
            queue: Arc::clone(&q),
        };
        assert!(q.push(mk_frame("v.frame", 2)));
        assert!(q.push(mk_frame("v.frame", 1)));
        assert_eq!(rx.dropped_count(), 0);
        assert_eq!(rx.try_recv().map(|f| f.seq), Some(2));
        assert_eq!(rx.try_recv().map(|f| f.seq), Some(1));
    }
}
