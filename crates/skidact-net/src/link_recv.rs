use std::collections::HashSet;
use std::sync::{Arc, Weak};

use crate::datagram_rx::{DatagramQueue, DatagramReceiver};
use crate::uni_queue::UniQueue;
use crate::{PeerLink, UniBackpressure, UniReceiver};

struct CloseUniOnDrop(Weak<UniQueue>);
impl Drop for CloseUniOnDrop {
    fn drop(&mut self) {
        if let Some(q) = self.0.upgrade() {
            q.close();
        }
    }
}

struct CloseDgramOnDrop(Weak<DatagramQueue>);
impl Drop for CloseDgramOnDrop {
    fn drop(&mut self) {
        if let Some(q) = self.0.upgrade() {
            q.close();
        }
    }
}

impl PeerLink {
    /// Opens a `UniReceiver` that automatically rebinds across `PeerLink` reconnects.
    pub fn open_uni_receiver(&self, backpressure: UniBackpressure) -> UniReceiver {
        self.spawn_link_uni_receiver(backpressure, None)
    }

    /// Opens a topic-filtered `UniReceiver` that automatically rebinds across `PeerLink` reconnects.
    pub fn open_uni_receiver_filtered(
        &self,
        backpressure: UniBackpressure,
        allowed_topics: Vec<String>,
    ) -> UniReceiver {
        self.spawn_link_uni_receiver(backpressure, Some(allowed_topics))
    }

    fn spawn_link_uni_receiver(
        &self,
        backpressure: UniBackpressure,
        allowed_topics: Option<Vec<String>>,
    ) -> UniReceiver {
        let queue = Arc::new(UniQueue::new(backpressure));
        let q_weak = Arc::downgrade(&queue);
        if let Ok(mut g) = self.uni_queues.lock() {
            g.retain(|w| w.strong_count() > 0);
            g.push(q_weak.clone());
        }
        let receiver = UniReceiver { queue };
        let allowed_set: Option<HashSet<String>> = allowed_topics.map(|v| v.into_iter().collect());
        let mut session_rx = self.session_rx.clone();
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        if let Ok(mut tasks) = self.recv_tasks.lock() {
            if *self.shutdown_tx.borrow() {
                if let Some(q) = q_weak.upgrade() {
                    q.close();
                }
                return receiver;
            }
            while tasks.try_join_next().is_some() {}
            tasks.spawn_on(
                async move {
                    let _close_guard = CloseUniOnDrop(q_weak.clone());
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
                            q.reset_seq_tracking();
                            sess.attach_uni_queue(q_weak.clone(), allowed_set.clone());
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
        receiver
    }

    /// Opens an auto-rebinding `DatagramReceiver` across `PeerLink` reconnects.
    pub fn open_datagram_receiver(
        &self,
        capacity: usize,
        allowed_topics: Option<Vec<String>>,
    ) -> DatagramReceiver {
        let queue = Arc::new(DatagramQueue::new(capacity));
        let q_weak = Arc::downgrade(&queue);
        if let Ok(mut g) = self.dgram_queues.lock() {
            g.retain(|w| w.strong_count() > 0);
            g.push(q_weak.clone());
        }
        let receiver = DatagramReceiver { queue };
        let allowed_set: Option<HashSet<String>> = allowed_topics.map(|v| v.into_iter().collect());
        let mut session_rx = self.session_rx.clone();
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        if let Ok(mut tasks) = self.recv_tasks.lock() {
            if *self.shutdown_tx.borrow() {
                if let Some(q) = q_weak.upgrade() {
                    q.close();
                }
                return receiver;
            }
            while tasks.try_join_next().is_some() {}
            tasks.spawn_on(
                async move {
                    let _close_guard = CloseDgramOnDrop(q_weak.clone());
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
                            sess.attach_datagram_queue(q_weak.clone(), allowed_set.clone());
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
        receiver
    }
}
