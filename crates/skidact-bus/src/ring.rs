use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use skidact_wire::TopicId;
use tokio::sync::watch;

use crate::BusError;

/// Frame delivered from `TopicRing` preserving wire `flags` and `ext_len` for bridges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BusFrame {
    pub topic_id: TopicId,
    pub seq: u64,
    pub flags: u16,
    pub ext_len: u16,
    pub payload: Bytes,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecvEvent {
    Frame(BusFrame),
    Lagged(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubMode {
    Latest,
}

struct RingState {
    slots: VecDeque<BusFrame>,
    retained_bytes: usize,
    next_seq: u64,
}

/// Bounded zero-copy SPMC ring for a single topic.
pub struct TopicRing {
    topic_id: TopicId,
    cap_slots: usize,
    max_bytes: usize,
    state: Mutex<RingState>,
    tx: watch::Sender<()>,
}

/// Non-blocking subscriber cursor into a `TopicRing`.
pub struct Subscription {
    ring: Arc<TopicRing>,
    cursor: u64,
    rx: watch::Receiver<()>,
}

impl TopicRing {
    pub fn new(topic_id: TopicId, cap_slots: usize, max_bytes: usize) -> Self {
        let (tx, _) = watch::channel(());
        Self {
            topic_id,
            cap_slots: cap_slots.max(1),
            max_bytes,
            state: Mutex::new(RingState {
                slots: VecDeque::with_capacity(cap_slots.min(1024)),
                retained_bytes: 0,
                next_seq: 1,
            }),
            tx,
        }
    }

    /// Publishes `payload` with zero-copy `Bytes`, evicting oldest slots outside lock.
    pub fn publish(&self, flags: u16, ext_len: u16, payload: Bytes) -> Result<u64, BusError> {
        let plen = payload.len();
        if plen > self.max_bytes {
            return Err(BusError::PayloadTooLarge);
        }
        let mut stack_drop: [Option<Bytes>; 4] = [None, None, None, None];
        let mut spill_drop: Vec<Bytes> = Vec::new();
        let mut drop_idx = 0usize;
        let seq = {
            let Ok(mut st) = self.state.lock() else {
                return Err(BusError::InvalidConfig);
            };
            while !st.slots.is_empty()
                && (st.slots.len() >= self.cap_slots || st.retained_bytes + plen > self.max_bytes)
            {
                if let Some(old) = st.slots.pop_front() {
                    st.retained_bytes = st.retained_bytes.saturating_sub(old.payload.len());
                    if let Some(slot) = stack_drop.get_mut(drop_idx) {
                        *slot = Some(old.payload);
                        drop_idx += 1;
                    } else {
                        spill_drop.push(old.payload);
                    }
                }
            }
            let seq = st.next_seq;
            st.next_seq = st.next_seq.saturating_add(1);
            st.retained_bytes += plen;
            st.slots.push_back(BusFrame {
                topic_id: self.topic_id,
                seq,
                flags,
                ext_len,
                payload,
            });
            seq
        };
        drop(stack_drop);
        drop(spill_drop);
        self.tx.send_modify(|_| {});
        Ok(seq)
    }

    /// Creates a `Subscription` positioned at `Latest`.
    pub fn subscribe(self: &Arc<Self>, _mode: SubMode) -> Subscription {
        let cursor = self.state.lock().map_or(1, |st| st.next_seq);
        Subscription {
            ring: Arc::clone(self),
            cursor,
            rx: self.tx.subscribe(),
        }
    }
}

impl Subscription {
    /// Non-blocking poll for the next `RecvEvent` (usable from sync FFI & benches).
    pub fn try_recv(&mut self) -> Option<RecvEvent> {
        let st = self.ring.state.lock().ok()?;
        let head_seq = st.slots.front().map_or(st.next_seq, |s| s.seq);
        if self.cursor < head_seq {
            let dropped = head_seq - self.cursor;
            self.cursor = head_seq;
            return Some(RecvEvent::Lagged(dropped));
        }
        let slot = st
            .slots
            .get(usize::try_from(self.cursor - head_seq).ok()?)?;
        self.cursor = slot.seq.saturating_add(1);
        Some(RecvEvent::Frame(slot.clone()))
    }

    /// Async receive using `mark_unchanged()` before locking to guarantee 0 lost wakeups.
    pub async fn recv(&mut self) -> Option<RecvEvent> {
        loop {
            self.rx.mark_unchanged();
            if let Some(ev) = self.try_recv() {
                return Some(ev);
            }
            self.rx.changed().await.ok()?;
        }
    }
}
