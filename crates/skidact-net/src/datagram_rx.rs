use core::fmt;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use skidact_core::SharedBytes;
use skidact_core::auth::NodeId;
use tokio::sync::Notify;

use crate::uni_demux::DemuxQueue;

const MAX_QUEUE_CAPACITY: usize = 4096;

pub(crate) struct FrameQueueInner<T, E = ()> {
    pub(crate) buf: VecDeque<T>,
    pub(crate) closed: bool,
    pub(crate) ext: E,
}

pub(crate) struct FrameQueue<T, E = ()> {
    inner: Mutex<FrameQueueInner<T, E>>,
    capacity: usize,
    dropped: AtomicU64,
    dropped_flag: AtomicBool,
    notify: Notify,
    drop_notify: Notify,
}

impl<T, E> FrameQueue<T, E> {
    pub(crate) fn new(capacity: usize, ext: E) -> Self {
        let cap = capacity.clamp(1, MAX_QUEUE_CAPACITY);
        Self {
            inner: Mutex::new(FrameQueueInner {
                buf: VecDeque::with_capacity(cap.min(256)),
                closed: false,
                ext,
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

    pub(crate) fn inc_dropped(&self) {
        self.dropped.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn capacity(&self) -> usize {
        self.capacity
    }

    pub(crate) fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    pub(crate) fn with_inner<R>(
        &self,
        f: impl FnOnce(&mut FrameQueueInner<T, E>, usize) -> R,
    ) -> Option<R> {
        self.inner.lock().ok().map(|mut g| f(&mut g, self.capacity))
    }

    /// Runs `f` under the single queue lock; returns `false` if closed or rejected, and notifies when `f` returns `Some(true)`.
    pub(crate) fn push_with(
        &self,
        f: impl FnOnce(&mut FrameQueueInner<T, E>, usize, &AtomicU64) -> Option<bool>,
    ) -> bool {
        let Ok(mut g) = self.inner.lock() else {
            return false;
        };
        if g.closed {
            return false;
        }
        match f(&mut g, self.capacity, &self.dropped) {
            Some(notify) => {
                drop(g);
                if notify {
                    self.notify.notify_one();
                }
                true
            }
            None => false,
        }
    }

    pub(crate) fn close(&self) {
        if let Ok(mut g) = self.inner.lock() {
            g.closed = true;
        }
        self.notify.notify_waiters();
    }

    pub(crate) async fn recv(&self) -> Option<T> {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let Ok(mut g) = self.inner.lock() else {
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

    pub(crate) fn try_recv(&self) -> Option<T> {
        self.inner.lock().ok()?.buf.pop_front()
    }
}

impl<T> FrameQueue<T, ()> {
    pub(crate) fn push_drop_oldest(&self, frame: T) -> bool {
        self.push_with(|g, cap, dropped| {
            if g.buf.len() >= cap {
                let _ = g.buf.pop_front();
                dropped.fetch_add(1, Ordering::Relaxed);
            }
            g.buf.push_back(frame);
            Some(true)
        })
    }
}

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

pub(crate) type DatagramQueue = FrameQueue<DatagramFrame>;

/// Bounded receiver for inbound unreliable QUIC datagrams (capacity clamped to `1..=4096`).
pub struct DatagramReceiver {
    pub(crate) queue: Arc<DatagramQueue>,
}

impl fmt::Debug for DatagramReceiver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatagramReceiver")
            .field("capacity", &self.capacity())
            .field("dropped_count", &self.dropped_count())
            .finish()
    }
}

impl DatagramReceiver {
    pub async fn recv(&mut self) -> Option<DatagramFrame> {
        self.queue.recv().await
    }

    pub fn try_recv(&mut self) -> Option<DatagramFrame> {
        self.queue.try_recv()
    }

    /// Returns the bounded queue capacity (clamped to `1..=4096`).
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.queue.capacity()
    }

    #[must_use]
    pub fn dropped_count(&self) -> u64 {
        self.queue.dropped_count()
    }
}

impl Drop for DatagramReceiver {
    fn drop(&mut self) {
        self.queue.mark_dropped();
    }
}

impl DemuxQueue for DatagramQueue {
    type Frame = DatagramFrame;
    fn push_frame(&self, frame: DatagramFrame) -> bool {
        self.push_drop_oldest(frame)
    }
    fn close_queue(&self) {
        self.close();
    }
}
