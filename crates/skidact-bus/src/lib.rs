//! Zero-copy SPMC ring bus with time-cursor replay and slow-consumer isolation.

mod registry;
mod ring;

use core::fmt;

pub use registry::Bus;
pub use ring::{BusFrame, RecvEvent, SubMode, Subscription, TopicRing};
use skidact_wire::MAX_PAYLOAD_LEN;

/// Runtime configuration for `Bus` and per-topic `TopicRing` bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BusConfig {
    pub default_topic_slots: usize,
    pub default_topic_bytes: usize,
    pub max_topics: usize,
}

impl Default for BusConfig {
    fn default() -> Self {
        Self {
            default_topic_slots: 1024,
            default_topic_bytes: 4 * 1024 * 1024,
            max_topics: 256,
        }
    }
}

/// Bus configuration and publish errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BusError {
    InvalidConfig,
    InvalidTopic,
    TooManyTopics,
    PayloadTooLarge,
}

impl fmt::Display for BusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for BusError {}

impl BusConfig {
    /// Validates that slot/byte limits are non-zero and `default_topic_bytes >= MAX_PAYLOAD_LEN`.
    pub fn validate(&self) -> Result<(), BusError> {
        if self.default_topic_slots == 0
            || self.default_topic_bytes < MAX_PAYLOAD_LEN as usize
            || self.max_topics == 0
        {
            return Err(BusError::InvalidConfig);
        }
        Ok(())
    }
}
