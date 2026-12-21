use std::sync::{Arc, RwLock};

use skidact_wire::{validate_topic_name, TopicId};

use crate::{BusConfig, BusError, TopicRing};

type TopicList = Arc<RwLock<Vec<(String, Arc<TopicRing>)>>>;

/// Concurrent topic registry mapping validated topic names to monotonic `TopicId(u32)` rings.
#[derive(Clone)]
pub struct Bus {
    cfg: BusConfig,
    topics: TopicList,
}

impl Bus {
    /// Creates a new `Bus` after validating `cfg`.
    pub fn new(cfg: BusConfig) -> Result<Self, BusError> {
        cfg.validate()?;
        Ok(Self {
            cfg,
            topics: Arc::new(RwLock::new(Vec::new())),
        })
    }

    /// Returns an existing `(TopicId, Arc<TopicRing>)` or allocates the next monotonic ID.
    pub fn get_or_create_topic(&self, topic: &str) -> Result<(TopicId, Arc<TopicRing>), BusError> {
        if !validate_topic_name(topic) {
            return Err(BusError::InvalidTopic);
        }
        if let Some(hit) = self.lookup_topic(topic) {
            return Ok(hit);
        }
        let Ok(mut w) = self.topics.write() else {
            return Err(BusError::InvalidConfig);
        };
        if let Some((idx, (_, ring))) = w.iter().enumerate().find(|(_, (n, _))| n == topic) {
            return Ok((TopicId((idx + 1) as u32), Arc::clone(ring)));
        }
        if w.len() >= self.cfg.max_topics {
            return Err(BusError::TooManyTopics);
        }
        let tid = TopicId((w.len() + 1) as u32);
        let ring = Arc::new(TopicRing::new(
            tid,
            self.cfg.default_topic_slots,
            self.cfg.default_topic_bytes,
        ));
        w.push((topic.to_string(), Arc::clone(&ring)));
        Ok((tid, ring))
    }

    /// Looks up a registered topic without allocating.
    pub fn lookup_topic(&self, topic: &str) -> Option<(TopicId, Arc<TopicRing>)> {
        let r = self.topics.read().ok()?;
        let (idx, (_, ring)) = r.iter().enumerate().find(|(_, (n, _))| n == topic)?;
        Some((TopicId((idx + 1) as u32), Arc::clone(ring)))
    }
}
