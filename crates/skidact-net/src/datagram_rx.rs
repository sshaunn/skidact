use core::fmt;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use skidact_core::auth::NodeId;
use skidact_core::SharedBytes;
use tokio::sync::Notify;

const MAX_DGRAM_QUEUE_CAPACITY: usize = 4096;

/// One received unreliable QUIC datagram frame (RFC 9221).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatagramFrame {
    peer_id: NodeId,
    topic: String,
    payload: SharedBytes,
}

impl DatagramFrame {
    pub(crate) fn new(peer_id: NodeId, topic: String, payload: SharedBytes) -> Self {
        Self {
            peer_id,
            topic,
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
    pub fn payload(&self) -> &SharedBytes {
        &self.payload
    }

    #[must_use]
    pub fn into_payload(self) -> SharedBytes {
        self.payload
    }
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
