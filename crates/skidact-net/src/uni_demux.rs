use std::collections::HashSet;
use std::sync::{Arc, Mutex, Weak};

use crate::uni_queue::{UniBackpressure, UniFrame, UniQueue, UniReceiver};

struct UniSub {
    allowed: Option<HashSet<String>>,
    queue: Weak<UniQueue>,
    close_on_session_end: bool,
}

impl UniSub {
    fn matches(&self, topic: &str) -> bool {
        self.allowed.as_ref().is_none_or(|set| set.contains(topic))
    }
}

/// Multi-subscriber per-topic demultiplexer for inbound unidirectional QUIC streams.
#[derive(Default)]
pub(crate) struct UniDemux {
    subs: Mutex<Vec<UniSub>>,
}

impl UniDemux {
    pub(crate) fn subscribe(
        &self,
        backpressure: UniBackpressure,
        allowed: Option<HashSet<String>>,
    ) -> UniReceiver {
        let queue = Arc::new(UniQueue::new(backpressure));
        self.push_sub(Arc::downgrade(&queue), allowed, true);
        UniReceiver { queue }
    }

    pub(crate) fn subscribe_existing(
        &self,
        queue: Weak<UniQueue>,
        allowed: Option<HashSet<String>>,
    ) {
        self.push_sub(queue, allowed, false);
    }

    fn push_sub(
        &self,
        queue: Weak<UniQueue>,
        allowed: Option<HashSet<String>>,
        close_on_session_end: bool,
    ) {
        if let Ok(mut g) = self.subs.lock() {
            g.retain(|s| s.queue.strong_count() > 0 && !Weak::ptr_eq(&s.queue, &queue));
            g.push(UniSub {
                allowed,
                queue,
                close_on_session_end,
            });
        }
    }

    pub(crate) fn has_interest(&self, topic: &str) -> bool {
        let Ok(mut g) = self.subs.lock() else {
            return false;
        };
        g.retain(|s| s.queue.strong_count() > 0);
        g.iter().any(|s| s.matches(topic))
    }

    pub(crate) fn try_reject_if_all_drop_newest_full(&self, topic: &str) -> bool {
        let Ok(mut g) = self.subs.lock() else {
            return false;
        };
        g.retain(|s| s.queue.strong_count() > 0);
        let mut matched = Vec::new();
        for s in g.iter() {
            if !s.matches(topic) {
                continue;
            }
            if let Some(q) = s.queue.upgrade() {
                if !q.is_drop_newest_full() {
                    return false;
                }
                matched.push(q);
            }
        }
        if matched.is_empty() {
            return false;
        }
        for q in matched {
            q.inc_dropped();
        }
        true
    }

    pub(crate) fn dispatch(&self, frame: UniFrame) -> bool {
        let targets: Vec<Arc<UniQueue>> = {
            let Ok(mut g) = self.subs.lock() else {
                return false;
            };
            g.retain(|s| s.queue.strong_count() > 0);
            g.iter()
                .filter(|s| s.matches(frame.topic()))
                .filter_map(|s| s.queue.upgrade())
                .collect()
        };
        if targets.is_empty() {
            return false;
        }
        let mut accepted = false;
        let mut iter = targets.into_iter().peekable();
        while let Some(q) = iter.next() {
            if iter.peek().is_none() {
                accepted |= q.push(frame);
                break;
            }
            accepted |= q.push(frame.clone());
        }
        accepted
    }

    pub(crate) fn close_all(&self) {
        let Ok(mut g) = self.subs.lock() else {
            return;
        };
        for s in g.drain(..) {
            if s.close_on_session_end {
                if let Some(q) = s.queue.upgrade() {
                    q.close();
                }
            }
        }
    }
}
