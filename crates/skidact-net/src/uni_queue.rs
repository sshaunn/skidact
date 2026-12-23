use core::fmt;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use skidact_core::auth::NodeId;
use tokio::sync::Notify;

/// One received unidirectional stream frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UniFrame {
    pub peer_id: NodeId,
    pub topic: String,
    pub seq: u64,
    pub payload: Vec<u8>,
}

/// Bounded backpressure policy for `UniReceiver`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum UniBackpressure {
    DropOldest { capacity: usize },
    DropNewest { capacity: usize },
}

struct UniQueueInner {
    buf: VecDeque<UniFrame>,
    max_seen: Option<u64>,
    closed: bool,
}

pub(crate) struct UniQueue {
    inner: Mutex<UniQueueInner>,
    backpressure: UniBackpressure,
    capacity: usize,
    dropped_count: AtomicU64,
    notify: Notify,
}

impl UniQueue {
    pub(crate) fn new(backpressure: UniBackpressure) -> Self {
        let capacity = match backpressure {
            UniBackpressure::DropOldest { capacity } | UniBackpressure::DropNewest { capacity } => {
                capacity.max(1)
            }
        };
        Self {
            inner: Mutex::new(UniQueueInner {
                buf: VecDeque::with_capacity(capacity.min(256)),
                max_seen: None,
                closed: false,
            }),
            backpressure,
            capacity,
            dropped_count: AtomicU64::new(0),
            notify: Notify::new(),
        }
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
                if g.max_seen.is_some_and(|m| frame.seq <= m) {
                    self.inc_dropped();
                    return true;
                }
                g.max_seen = Some(frame.seq);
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
