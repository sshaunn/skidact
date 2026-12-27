use core::fmt;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use skidact_core::SharedBytes;
use skidact_core::auth::NodeId;

use crate::datagram_rx::{FrameQueue, QueuedSize, impl_frame_receiver};
use crate::uni_demux::DemuxQueue;

/// One received unidirectional stream frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UniFrame {
    peer_id: NodeId,
    topic: String,
    seq: u64,
    payload: SharedBytes,
}

impl QueuedSize for UniFrame {
    fn byte_len(&self) -> usize {
        self.payload.len()
    }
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

pub(crate) struct UniSeqState {
    backpressure: UniBackpressure,
    max_seen: HashMap<String, u64>,
    topic_order: VecDeque<String>,
}

pub(crate) type UniQueue = FrameQueue<UniFrame, UniSeqState>;

impl UniQueue {
    pub(crate) fn new_uni(backpressure: UniBackpressure, max_bytes: usize) -> Self {
        let capacity = backpressure.capacity();
        Self::new(
            capacity,
            max_bytes,
            UniSeqState {
                backpressure,
                max_seen: HashMap::new(),
                topic_order: VecDeque::new(),
            },
        )
    }

    pub(crate) fn is_drop_newest_full(&self) -> bool {
        let max_bytes = self.max_bytes();
        self.with_inner(|g, cap| {
            matches!(g.ext.backpressure, UniBackpressure::DropNewest { .. })
                && (g.buf.len() >= cap || g.queued_bytes >= max_bytes)
        })
        .unwrap_or(true)
    }

    pub(crate) fn push(&self, frame: UniFrame) -> bool {
        let flen = frame.payload.len();
        self.push_with(|g, cap, max_bytes, dropped| {
            if flen > max_bytes {
                dropped.fetch_add(1, Ordering::Relaxed);
                return match g.ext.backpressure {
                    UniBackpressure::DropOldest { .. } => Some(false),
                    UniBackpressure::DropNewest { .. } => None,
                };
            }
            match g.ext.backpressure {
                UniBackpressure::DropOldest { .. } => {
                    if g.ext.max_seen.get(&frame.topic).is_some_and(|&m| {
                        frame.seq == m
                            || (frame.seq < m
                                && (g.buf.len() >= cap
                                    || g.queued_bytes.saturating_add(flen) > max_bytes))
                    }) {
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
                    while g.buf.len() >= cap || g.queued_bytes.saturating_add(flen) > max_bytes {
                        if let Some(old) = g.buf.pop_front() {
                            g.queued_bytes = g.queued_bytes.saturating_sub(old.byte_len());
                        }
                        dropped.fetch_add(1, Ordering::Relaxed);
                    }
                    g.queued_bytes = g.queued_bytes.saturating_add(flen);
                    g.buf.push_back(frame);
                    Some(true)
                }
                UniBackpressure::DropNewest { .. } => {
                    if g.buf.len() >= cap || g.queued_bytes.saturating_add(flen) > max_bytes {
                        dropped.fetch_add(1, Ordering::Relaxed);
                        return None;
                    }
                    g.queued_bytes = g.queued_bytes.saturating_add(flen);
                    g.buf.push_back(frame);
                    Some(true)
                }
            }
        })
    }

    pub(crate) fn reset_seq_tracking(&self) {
        self.with_inner(|g, _| {
            g.ext.max_seen.clear();
            g.ext.topic_order.clear();
        });
    }
}

/// Bounded receiver for inbound unidirectional stream frames (capacity clamped to `1..=4096`).
pub struct UniReceiver {
    pub(crate) queue: Arc<UniQueue>,
}

impl_frame_receiver!(UniReceiver, UniFrame, UniQueue);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DEFAULT_MAX_UNI_QUEUE_BYTES;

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
        let q = Arc::new(UniQueue::new_uni(
            UniBackpressure::DropOldest { capacity: 16 },
            DEFAULT_MAX_UNI_QUEUE_BYTES,
        ));
        let mut rx = UniReceiver {
            queue: Arc::clone(&q),
        };

        assert!(q.push(mk_frame("topic.b", 2)));
        assert!(q.push(mk_frame("topic.a", 1)));
        assert!(q.push(mk_frame("topic.a", 1)));
        assert_eq!(rx.dropped_count(), 1);

        let (f1, f2) = (rx.try_recv(), rx.try_recv());
        assert_eq!(
            f1.as_ref().map(|f| (&*f.topic, f.seq)),
            Some(("topic.b", 2))
        );
        assert_eq!(
            f2.as_ref().map(|f| (&*f.topic, f.seq)),
            Some(("topic.a", 1))
        );
        assert!(rx.try_recv().is_none());
    }

    #[test]
    fn drop_oldest_topic_map_is_bounded() {
        let q = Arc::new(UniQueue::new_uni(
            UniBackpressure::DropOldest { capacity: 512 },
            DEFAULT_MAX_UNI_QUEUE_BYTES,
        ));
        for i in 0..300usize {
            assert!(q.push(mk_frame(&format!("t.{i}"), 10)));
        }
        assert!(q.push(mk_frame("t.0", 1)));
        assert_eq!(
            q.with_inner(|g, _| g.ext.max_seen.len() <= MAX_TRACKED_TOPICS),
            Some(true)
        );
    }

    #[test]
    fn drop_oldest_accepts_out_of_order_earlier_frame_when_capacity_allows() {
        let q = Arc::new(UniQueue::new_uni(
            UniBackpressure::DropOldest { capacity: 4 },
            DEFAULT_MAX_UNI_QUEUE_BYTES,
        ));
        let mut rx = UniReceiver {
            queue: Arc::clone(&q),
        };
        assert!(q.push(mk_frame("v.frame", 2)));
        assert!(q.push(mk_frame("v.frame", 1)));
        assert_eq!(rx.dropped_count(), 0);
        assert_eq!(rx.try_recv().map(|f| f.seq), Some(2));
        assert_eq!(rx.try_recv().map(|f| f.seq), Some(1));
    }

    #[test]
    fn drop_oldest_rejects_stale_seq_when_byte_limit_exceeded() {
        let q = Arc::new(UniQueue::new_uni(
            UniBackpressure::DropOldest { capacity: 16 },
            10,
        ));
        let mut rx = UniReceiver {
            queue: Arc::clone(&q),
        };
        let big = UniFrame {
            peer_id: NodeId::from_bytes([1u8; 32]),
            topic: "t".to_string(),
            seq: 2,
            payload: vec![0u8; 8].into(),
        };
        let stale_big = UniFrame {
            peer_id: NodeId::from_bytes([1u8; 32]),
            topic: "t".to_string(),
            seq: 1,
            payload: vec![1u8; 8].into(),
        };
        assert!(q.push(big));
        assert!(q.push(stale_big));
        assert_eq!(rx.dropped_count(), 1);
        assert_eq!(rx.try_recv().map(|f| f.seq), Some(2));
        assert!(rx.try_recv().is_none());
    }
}
