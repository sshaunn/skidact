use std::sync::Arc;

use crate::datagram::DatagramReceiver;
use crate::uni_demux::UniDemux;
use crate::{PeerLink, UniBackpressure, UniReceiver};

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
        let demux = UniDemux::default();
        let receiver = demux.subscribe(backpressure, None);
        let q_weak = Arc::downgrade(&receiver.queue);
        let mut session_rx = self.session_rx.clone();
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        tokio::spawn(async move {
            loop {
                if *shutdown_rx.borrow() || q_weak.strong_count() == 0 {
                    break;
                }
                let sess_opt = session_rx.borrow_and_update().clone();
                if let Some(sess) = sess_opt {
                    let Some(q) = q_weak.upgrade() else {
                        break;
                    };
                    q.reset_seq_tracking();
                    drop(q);
                    let mut rx = match &allowed_topics {
                        Some(topics) => {
                            sess.open_uni_receiver_filtered(backpressure, topics.clone())
                        }
                        None => sess.open_uni_receiver(backpressure),
                    };
                    let mut last_dropped = 0u64;
                    let mut need_wait_change = false;
                    loop {
                        tokio::select! {
                            biased;
                            _ = shutdown_rx.changed() => return,
                            _ = session_rx.changed() => break,
                            maybe_frame = rx.recv() => {
                                let cur_dropped = rx.dropped_count();
                                let delta = cur_dropped.saturating_sub(last_dropped);
                                last_dropped = cur_dropped;
                                let Some(q) = q_weak.upgrade() else { return; };
                                if delta > 0 {
                                    q.add_dropped(delta);
                                }
                                let Some(frame) = maybe_frame else {
                                    need_wait_change = true;
                                    break;
                                };
                                let _ = q.push(frame);
                            }
                        }
                    }
                    if !need_wait_change {
                        continue;
                    }
                }
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => break,
                    res = session_rx.changed() => {
                        if res.is_err() { break; }
                    }
                }
            }
            if let Some(q) = q_weak.upgrade() {
                q.close();
            }
        });
        receiver
    }

    /// Opens an auto-rebinding `DatagramReceiver` across `PeerLink` reconnects.
    pub fn open_datagram_receiver(
        &self,
        capacity: usize,
        allowed_topics: Option<Vec<String>>,
    ) -> DatagramReceiver {
        let dummy_demux = crate::uni_demux::UniDemux::default();
        drop(dummy_demux);
        let mut session_rx = self.session_rx.clone();
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        let (rx, q_weak) = crate::datagram::DatagramDemux::standalone_receiver(capacity);
        tokio::spawn(async move {
            loop {
                if *shutdown_rx.borrow() || q_weak.strong_count() == 0 {
                    break;
                }
                let sess_opt = session_rx.borrow_and_update().clone();
                if let Some(sess) = sess_opt {
                    let mut inner_rx =
                        sess.open_datagram_receiver(capacity, allowed_topics.clone());
                    let mut need_wait_change = false;
                    loop {
                        tokio::select! {
                            biased;
                            _ = shutdown_rx.changed() => return,
                            _ = session_rx.changed() => break,
                            maybe_frame = inner_rx.recv() => {
                                let Some(q) = q_weak.upgrade() else { return; };
                                let Some(frame) = maybe_frame else {
                                    need_wait_change = true;
                                    break;
                                };
                                q.push(frame);
                            }
                        }
                    }
                    if !need_wait_change {
                        continue;
                    }
                }
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => break,
                    res = session_rx.changed() => {
                        if res.is_err() { break; }
                    }
                }
            }
            if let Some(q) = q_weak.upgrade() {
                q.close();
            }
        });
        rx
    }
}
