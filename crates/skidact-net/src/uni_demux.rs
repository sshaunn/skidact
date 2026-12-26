use std::collections::HashSet;
use std::sync::{Arc, Mutex, Weak};

use crate::uni_queue::{UniBackpressure, UniQueue, UniReceiver};

pub(crate) trait DemuxQueue: Sized {
    type Frame: Clone;
    fn push_frame(&self, frame: Self::Frame) -> bool;
    fn close_queue(&self);
}

struct Sub<Q> {
    allowed: Option<HashSet<String>>,
    queue: Weak<Q>,
    close_on_session_end: bool,
}

impl<Q> Sub<Q> {
    fn matches(&self, topic: &str) -> bool {
        self.allowed.as_ref().is_none_or(|set| set.contains(topic))
    }
}

pub(crate) struct TopicDemux<Q> {
    subs: Mutex<Vec<Sub<Q>>>,
}

impl<Q> Default for TopicDemux<Q> {
    fn default() -> Self {
        Self {
            subs: Mutex::new(Vec::new()),
        }
    }
}

impl<Q: DemuxQueue> TopicDemux<Q> {
    pub(crate) fn subscribe_queue(&self, queue: &Arc<Q>, allowed: Option<HashSet<String>>) {
        self.push_sub(Arc::downgrade(queue), allowed, true);
    }

    pub(crate) fn subscribe_existing(&self, queue: Weak<Q>, allowed: Option<HashSet<String>>) {
        self.push_sub(queue, allowed, false);
    }

    fn push_sub(
        &self,
        queue: Weak<Q>,
        allowed: Option<HashSet<String>>,
        close_on_session_end: bool,
    ) {
        if let Ok(mut g) = self.subs.lock() {
            g.retain(|s| s.queue.strong_count() > 0 && !Weak::ptr_eq(&s.queue, &queue));
            g.push(Sub {
                allowed,
                queue,
                close_on_session_end,
            });
        }
    }

    fn live_targets(&self, topic: &str) -> Vec<Arc<Q>> {
        let Ok(mut g) = self.subs.lock() else {
            return Vec::new();
        };
        g.retain(|s| s.queue.strong_count() > 0);
        g.iter()
            .filter(|s| s.matches(topic))
            .filter_map(|s| s.queue.upgrade())
            .collect()
    }

    pub(crate) fn dispatch(&self, topic: &str, frame: Q::Frame) -> bool {
        let targets = self.live_targets(topic);
        if targets.is_empty() {
            return false;
        }
        let mut accepted = false;
        let mut iter = targets.into_iter().peekable();
        while let Some(q) = iter.next() {
            if iter.peek().is_none() {
                accepted |= q.push_frame(frame);
                break;
            }
            accepted |= q.push_frame(frame.clone());
        }
        accepted
    }

    pub(crate) fn close_all(&self) {
        let Ok(mut g) = self.subs.lock() else { return };
        for s in g.drain(..) {
            if s.close_on_session_end
                && let Some(q) = s.queue.upgrade()
            {
                q.close_queue();
            }
        }
    }
}

pub(crate) struct CloseDemuxOnDrop<Q: DemuxQueue>(pub(crate) Arc<TopicDemux<Q>>);

impl<Q: DemuxQueue> Drop for CloseDemuxOnDrop<Q> {
    fn drop(&mut self) {
        self.0.close_all();
    }
}

pub(crate) type UniDemux = TopicDemux<UniQueue>;

impl UniDemux {
    pub(crate) fn subscribe(
        &self,
        bp: UniBackpressure,
        allowed: Option<HashSet<String>>,
        max_bytes: usize,
    ) -> UniReceiver {
        let queue = Arc::new(UniQueue::new_uni(bp, max_bytes));
        self.subscribe_queue(&queue, allowed);
        UniReceiver { queue }
    }

    pub(crate) fn has_interest(&self, topic: &str) -> bool {
        !self.live_targets(topic).is_empty()
    }

    pub(crate) fn try_reject_if_all_drop_newest_full(&self, topic: &str) -> bool {
        let matched = self.live_targets(topic);
        if matched.is_empty() || matched.iter().any(|q| !q.is_drop_newest_full()) {
            return false;
        }
        for q in matched {
            q.inc_dropped();
        }
        true
    }
}
