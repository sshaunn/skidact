use core::fmt;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use skidact_core::SharedBytes;
use skidact_core::auth::NodeId;

use crate::datagram_rx::FrameQueue;
use crate::uni_demux::DemuxQueue;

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

/// Bounded backpressure policy for [`UniReceiver`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum UniBackpressure {
    #[non_exhaustive]
    DropOldest { capacity: usize },
    #[non_exhaustive]
    DropNewest { capacity: usize },
}

impl UniBackpressure {
    /// Creates a drop-oldest policy with capacity clamped to `1..=4096` by [`UniReceiver`].
    #[must_use]
    pub fn drop_oldest(capacity: usize) -> Self {
        Self::DropOldest { capacity }
    }

    /// Creates a drop-newest policy with capacity clamped to `1..=4096` by [`UniReceiver`].
    #[must_use]
    pub fn drop_newest(capacity: usize) -> Self {
        Self::DropNewest { capacity }
    }

    /// Returns the configured queue capacity before clamping.
    #[must_use]
    pub fn capacity(&self) -> usize {
        match *self {
            Self::DropOldest { capacity } | Self::DropNewest { capacity } => capacity,
        }
    }
}

const MAX_TRACKED_TOPICS: usize = 256;

#[derive(Default)]
struct UniSeqState {
    max_seen: HashMap<String, u64>,
    topic_order: VecDeque<String>,
}

pub(crate) struct UniQueue {
    inner: FrameQueue<UniFrame, UniSeqState>,
    backpressure: UniBackpressure,
}

impl UniQueue {
    pub(crate) fn new(backpressure: UniBackpressure) -> Self {
        let capacity = match backpressure {
            UniBackpressure::DropOldest { capacity } | UniBackpressure::DropNewest { capacity } => {
                capacity
            }
        };
        Self {
            inner: FrameQueue::new(capacity, UniSeqState::default()),
            backpressure,
        }
    }

    pub(crate) fn is_dropped(&self) -> bool {
        self.inner.is_dropped()
    }

    pub(crate) fn dropped_notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.inner.dropped_notified()
    }

    pub(crate) fn inc_dropped(&self) {
        self.inner.inc_dropped();
    }

    pub(crate) fn is_drop_newest_full(&self) -> bool {
        matches!(self.backpressure, UniBackpressure::DropNewest { .. })
            && self
                .inner
                .with_inner(|g, cap| g.buf.len() >= cap)
                .unwrap_or(true)
    }

    pub(crate) fn push(&self, frame: UniFrame) -> bool {
        self.inner
            .push_with(|g, cap, dropped| match self.backpressure {
                UniBackpressure::DropOldest { .. } => {
                    if g.ext
                        .max_seen
                        .get(&frame.topic)
                        .is_some_and(|&m| frame.seq == m || (frame.seq < m && g.buf.len() >= cap))
                    {
                        dropped.fetch_add(1, Ordering::Relaxed);
                        return Some(false);
                    }
                    if let Some(prev) = g.ext.max_seen.get_mut(&frame.topic) {
                        *prev = (*prev).max(frame.seq);
                    } else {
                        if g.ext.max_seen.len() >= MAX_TRACKED_TOPICS
                            && let Some(oldest) = g.ext.topic_order.pop_front()
                        {
                            g.ext.max_seen.remove(&oldest);
                        }
                        g.ext.topic_order.push_back(frame.topic.clone());
                        g.ext.max_seen.insert(frame.topic.clone(), frame.seq);
                    }
                    if g.buf.len() >= cap {
                        let _ = g.buf.pop_front();
                        dropped.fetch_add(1, Ordering::Relaxed);
                    }
                    g.buf.push_back(frame);
                    Some(true)
                }
                UniBackpressure::DropNewest { .. } => {
                    if g.buf.len() >= cap {
                        dropped.fetch_add(1, Ordering::Relaxed);
                        return None;
                    }
                    g.buf.push_back(frame);
                    Some(true)
                }
            })
    }

    pub(crate) fn reset_seq_tracking(&self) {
        self.inner.with_inner(|g, _| {
            g.ext.max_seen.clear();
            g.ext.topic_order.clear();
        });
    }

    pub(crate) fn close(&self) {
        self.inner.close();
    }
}

/// Bounded receiver for inbound unidirectional stream frames (capacity clamped to `1..=4096`).
pub struct UniReceiver {
    pub(crate) queue: Arc<UniQueue>,
}

impl fmt::Debug for UniReceiver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UniReceiver")
            .field("capacity", &self.capacity())
            .field("dropped_count", &self.dropped_count())
            .finish()
    }
}

impl UniReceiver {
    pub async fn recv(&mut self) -> Option<UniFrame> {
        self.queue.inner.recv().await
    }

    pub fn try_recv(&mut self) -> Option<UniFrame> {
        self.queue.inner.try_recv()
    }

    /// Returns the bounded queue capacity (clamped to `1..=4096`).
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.queue.inner.capacity()
    }

    #[must_use]
    pub fn dropped_count(&self) -> u64 {
        self.queue.inner.dropped_count()
    }
}

impl Drop for UniReceiver {
    fn drop(&mut self) {
        self.queue.inner.mark_dropped();
    }
}

impl DemuxQueue for UniQueue {
    type Frame = UniFrame;
    fn push_frame(&self, frame: UniFrame) -> bool {
        self.push(frame)
    }
    fn close_queue(&self) {
        self.close();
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
        assert_eq!(
            q.inner
                .with_inner(|g, _| g.ext.max_seen.len() <= MAX_TRACKED_TOPICS),
            Some(true)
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
