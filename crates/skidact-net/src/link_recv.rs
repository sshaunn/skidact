use std::collections::HashSet;
use std::sync::{Arc, Mutex, Weak};

use crate::datagram_rx::{DatagramQueue, DatagramReceiver};
use crate::uni_queue::UniQueue;
use crate::{PeerLink, PeerSession, UniBackpressure, UniReceiver};

pub(crate) trait RebindQueue: Send + Sync + Sized + 'static {
    fn is_dropped(&self) -> bool;
    fn dropped_notified(&self) -> tokio::sync::futures::Notified<'_>;
    fn close_queue(&self);
    fn attach(q: Weak<Self>, sess: &PeerSession, allowed: Option<HashSet<String>>);
}

impl RebindQueue for UniQueue {
    fn is_dropped(&self) -> bool {
        self.is_dropped()
    }
    fn dropped_notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.dropped_notified()
    }
    fn close_queue(&self) {
        self.close();
    }
    fn attach(q: Weak<Self>, sess: &PeerSession, allowed: Option<HashSet<String>>) {
        if let Some(strong) = q.upgrade() {
            strong.reset_seq_tracking();
        }
        sess.attach_uni_queue(q, allowed);
    }
}

impl RebindQueue for DatagramQueue {
    fn is_dropped(&self) -> bool {
        self.is_dropped()
    }
    fn dropped_notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.dropped_notified()
    }
    fn close_queue(&self) {
        self.close();
    }
    fn attach(q: Weak<Self>, sess: &PeerSession, allowed: Option<HashSet<String>>) {
        sess.attach_datagram_queue(q, allowed);
    }
}

struct CloseQueueOnDrop<Q: RebindQueue>(Weak<Q>);

impl<Q: RebindQueue> Drop for CloseQueueOnDrop<Q> {
    fn drop(&mut self) {
        if let Some(q) = self.0.upgrade() {
            q.close_queue();
        }
    }
}

impl PeerLink {
    /// Opens a `UniReceiver` that automatically rebinds across `PeerLink` reconnects.
    pub fn open_uni_receiver(&self, backpressure: UniBackpressure) -> UniReceiver {
        self.open_uni_receiver_impl(backpressure, None)
    }

    /// Opens a topic-filtered `UniReceiver` that automatically rebinds across `PeerLink` reconnects.
    pub fn open_uni_receiver_filtered(
        &self,
        backpressure: UniBackpressure,
        allowed_topics: Vec<String>,
    ) -> UniReceiver {
        self.open_uni_receiver_impl(backpressure, Some(allowed_topics))
    }

    fn open_uni_receiver_impl(
        &self,
        backpressure: UniBackpressure,
        allowed_topics: Option<Vec<String>>,
    ) -> UniReceiver {
        let queue = Arc::new(UniQueue::new_uni(backpressure, self.max_uni_queue_bytes));
        self.spawn_rebind_receiver(&self.uni_queues, &queue, allowed_topics);
        UniReceiver { queue }
    }

    /// Opens an auto-rebinding `DatagramReceiver` across `PeerLink` reconnects.
    pub fn open_datagram_receiver(
        &self,
        capacity: usize,
        allowed_topics: Option<Vec<String>>,
    ) -> DatagramReceiver {
        let queue = Arc::new(DatagramQueue::new(capacity, usize::MAX, ()));
        self.spawn_rebind_receiver(&self.dgram_queues, &queue, allowed_topics);
        DatagramReceiver { queue }
    }

    fn spawn_rebind_receiver<Q: RebindQueue>(
        &self,
        registry: &Mutex<Vec<Weak<Q>>>,
        queue: &Arc<Q>,
        allowed_topics: Option<Vec<String>>,
    ) {
        let q_weak = Arc::downgrade(queue);
        if let Ok(mut g) = registry.lock() {
            g.retain(|w| w.strong_count() > 0);
            g.push(q_weak.clone());
        }
        let allowed_set: Option<HashSet<String>> = allowed_topics.map(|v| v.into_iter().collect());
        let mut session_rx = self.session_rx.clone();
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        if let Ok(mut tasks) = self.recv_tasks.lock() {
            if *self.shutdown_tx.borrow() {
                if let Some(q) = q_weak.upgrade() {
                    q.close_queue();
                }
                return;
            }
            while tasks.try_join_next().is_some() {}
            tasks.spawn_on(
                async move {
                    let _close_guard = CloseQueueOnDrop(q_weak.clone());
                    loop {
                        if *shutdown_rx.borrow_and_update() {
                            break;
                        }
                        let Some(q) = q_weak.upgrade() else {
                            break;
                        };
                        let dropped = q.dropped_notified();
                        tokio::pin!(dropped);
                        dropped.as_mut().enable();
                        if q.is_dropped() {
                            break;
                        }
                        if let Some(sess) = session_rx.borrow_and_update().clone() {
                            Q::attach(q_weak.clone(), &sess, allowed_set.clone());
                        }
                        tokio::select! {
                            biased;
                            _ = shutdown_rx.changed() => break,
                            _ = &mut dropped => break,
                            res = session_rx.changed() => {
                                if res.is_err() { break; }
                            }
                        }
                    }
                },
                &self.rt_handle,
            );
        }
    }
}
