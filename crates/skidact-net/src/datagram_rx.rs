use core::fmt;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use skidact_core::SharedBytes;
use skidact_core::auth::NodeId;
use tokio::sync::Notify;

use crate::uni_demux::DemuxQueue;

const MAX_QUEUE_CAPACITY: usize = 4096;

pub(crate) trait QueuedSize {
    fn byte_len(&self) -> usize;
}

pub(crate) struct FrameQueueInner<T, E = ()> {
    pub(crate) buf: VecDeque<T>,
    pub(crate) queued_bytes: usize,
    pub(crate) closed: bool,
    pub(crate) ext: E,
}

impl<T: QueuedSize, E> FrameQueueInner<T, E> {
    pub(crate) fn pop_front(&mut self) -> Option<T> {
        let frame = self.buf.pop_front()?;
        self.queued_bytes = self.queued_bytes.saturating_sub(frame.byte_len());
        Some(frame)
    }

    pub(crate) fn push_back(&mut self, frame: T) {
        self.queued_bytes = self.queued_bytes.saturating_add(frame.byte_len());
        self.buf.push_back(frame);
    }
}

pub(crate) struct FrameQueue<T, E = ()> {
    inner: Mutex<FrameQueueInner<T, E>>,
    capacity: usize,
    max_bytes: usize,
    dropped: AtomicU64,
    dropped_flag: AtomicBool,
    notify: Notify,
    drop_notify: Notify,
}

impl<T: QueuedSize, E> FrameQueue<T, E> {
    pub(crate) fn new(capacity: usize, max_bytes: usize, ext: E) -> Self {
        let cap = capacity.clamp(1, MAX_QUEUE_CAPACITY);
        Self {
            inner: Mutex::new(FrameQueueInner {
                buf: VecDeque::with_capacity(cap.min(256)),
                queued_bytes: 0,
                closed: false,
                ext,
            }),
            capacity: cap,
            max_bytes,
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

    pub(crate) fn max_bytes(&self) -> usize {
        self.max_bytes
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
        f: impl FnOnce(&mut FrameQueueInner<T, E>, usize, usize, &AtomicU64) -> Option<bool>,
    ) -> bool {
        let Ok(mut g) = self.inner.lock() else {
            return false;
        };
        if g.closed {
            return false;
        }
        match f(&mut g, self.capacity, self.max_bytes, &self.dropped) {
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
                if let Some(frame) = g.pop_front() {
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
        self.inner.lock().ok()?.pop_front()
    }
}

impl<T: QueuedSize> FrameQueue<T, ()> {
    pub(crate) fn push_drop_oldest(&self, frame: T) -> bool {
        self.push_with(|g, cap, _, dropped| {
            if g.buf.len() >= cap {
                let _ = g.pop_front();
                dropped.fetch_add(1, Ordering::Relaxed);
            }
            g.push_back(frame);
            Some(true)
        })
    }
}

macro_rules! impl_frame_receiver {
    ($name:ident, $frame:ty, $queue:ty) => {
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name))
                    .field("capacity", &self.capacity())
                    .field("dropped_count", &self.dropped_count())
                    .finish()
            }
        }

        impl $name {
            pub async fn recv(&mut self) -> Option<$frame> {
                self.queue.recv().await
            }

            pub fn try_recv(&mut self) -> Option<$frame> {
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

        impl Drop for $name {
            fn drop(&mut self) {
                self.queue.mark_dropped();
            }
        }

        impl DemuxQueue for $queue {
            type Frame = $frame;
            fn push_frame(&self, frame: $frame) -> bool {
                self.push(frame)
            }
            fn close_queue(&self) {
                self.close();
            }
        }
    };
}
pub(crate) use impl_frame_receiver;

/// One received unreliable QUIC datagram frame (RFC 9221).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatagramFrame {
    peer_id: NodeId,
    topic: String,
    payload: SharedBytes,
}

impl QueuedSize for DatagramFrame {
    fn byte_len(&self) -> usize {
        self.payload.len()
    }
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

impl DatagramQueue {
    fn push(&self, frame: DatagramFrame) -> bool {
        self.push_drop_oldest(frame)
    }
}

/// Bounded receiver for inbound unreliable QUIC datagrams (capacity clamped to `1..=4096`).
pub struct DatagramReceiver {
    pub(crate) queue: Arc<DatagramQueue>,
}

impl_frame_receiver!(DatagramReceiver, DatagramFrame, DatagramQueue);
