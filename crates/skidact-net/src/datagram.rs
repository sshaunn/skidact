use std::collections::HashSet;
use std::sync::{Arc, Weak};

use skidact_core::SharedBytes;
use skidact_core::auth::{MAX_TOPIC_LEN, validate_topic_name};

use crate::bytes_bridge::from_bytes;
use crate::datagram_rx::DatagramQueue;
use crate::error_codes::{EXPIRED, REVOKED};
use crate::rpc::{PeerSession, SessionState, TicketCheck};
use crate::uni_demux::{CloseDemuxOnDrop, TopicDemux};
use crate::{UniSendError, UniSendErrorKind};

pub use crate::datagram_rx::{DatagramFrame, DatagramReceiver};

const DGRAM_WIRE_VERSION: u8 = 1;

pub(crate) type DatagramDemux = TopicDemux<DatagramQueue>;

fn encode_datagram(topic: &str, payload: &[u8], max_wire: usize) -> Result<Vec<u8>, UniSendError> {
    if !validate_topic_name(topic) {
        return Err(UniSendError::with_detail(
            UniSendErrorKind::NotSent,
            "invalid topic name",
        ));
    }
    let topic_b = topic.as_bytes();
    let topic_len = u16::try_from(topic_b.len())
        .map_err(|_| UniSendError::with_detail(UniSendErrorKind::NotSent, "topic too long"))?;
    let total = 1usize
        .saturating_add(2)
        .saturating_add(topic_b.len())
        .saturating_add(payload.len());
    if total > max_wire {
        return Err(UniSendError::new(UniSendErrorKind::PayloadTooLarge));
    }
    let mut out = Vec::with_capacity(total);
    out.push(DGRAM_WIRE_VERSION);
    out.extend_from_slice(&topic_len.to_le_bytes());
    out.extend_from_slice(topic_b);
    out.extend_from_slice(payload);
    Ok(out)
}

fn decode_datagram(raw: bytes::Bytes) -> Option<(String, SharedBytes)> {
    if raw.len() < 3 || *raw.first()? != DGRAM_WIRE_VERSION {
        return None;
    }
    let len_hi = *raw.get(2)?;
    let len_lo = *raw.get(1)?;
    let topic_len = u16::from_le_bytes([len_lo, len_hi]) as usize;
    if topic_len == 0 || topic_len > MAX_TOPIC_LEN {
        return None;
    }
    let topic_end = 3usize.checked_add(topic_len)?;
    let topic_bytes = raw.get(3..topic_end)?;
    let topic = std::str::from_utf8(topic_bytes).ok()?.to_owned();
    if !validate_topic_name(&topic) {
        return None;
    }
    let total_len = raw.len();
    let payload = from_bytes(raw).try_slice(topic_end..total_len)?;
    Some((topic, payload))
}

impl PeerSession {
    /// Returns the peer's maximum raw QUIC datagram payload size, if datagrams are enabled.
    pub fn max_datagram_size(&self) -> Option<usize> {
        self.state.conn.max_datagram_size()
    }

    /// Returns the maximum application payload size for a datagram sent on `topic`.
    pub fn max_datagram_payload_size(&self, topic: &str) -> Option<usize> {
        if !validate_topic_name(topic) {
            return None;
        }
        let header = 1usize.saturating_add(2).saturating_add(topic.len());
        self.state
            .conn
            .max_datagram_size()
            .map(|mtu| mtu.saturating_sub(header))
    }

    /// Sends one unreliable QUIC datagram (RFC 9221) on `topic`.
    pub fn send_datagram(&self, topic: &str, payload: &[u8]) -> Result<(), UniSendError> {
        if self.state.closed_rx.borrow().is_some() {
            return Err(UniSendError::new(UniSendErrorKind::Closed));
        }
        let max_wire = self.state.conn.max_datagram_size().ok_or_else(|| {
            UniSendError::with_detail(UniSendErrorKind::NotSent, "datagrams unsupported by peer")
        })?;
        let wire = encode_datagram(topic, payload, max_wire)?;
        self.state
            .conn
            .send_datagram(wire.into())
            .map_err(|e| UniSendError::with_detail(UniSendErrorKind::Transport, e.to_string()))
    }

    /// Opens a bounded receiver for inbound unreliable QUIC datagrams (supports multiple filtered
    /// subscribers per session without evicting each other).
    pub fn open_datagram_receiver(
        &self,
        capacity: usize,
        allowed_topics: Option<Vec<String>>,
    ) -> DatagramReceiver {
        let allowed = allowed_topics.map(|v| v.into_iter().collect::<HashSet<String>>());
        let queue = Arc::new(DatagramQueue::new(capacity, ()));
        self.state.dgram_demux.subscribe_queue(&queue, allowed);
        self.ensure_bg_task(
            &self.datagram_task,
            &self.state.dgram_demux,
            accept_datagrams,
        );
        DatagramReceiver { queue }
    }

    pub(crate) fn attach_datagram_queue(
        &self,
        queue: Weak<DatagramQueue>,
        allowed_topics: Option<HashSet<String>>,
    ) {
        self.state
            .dgram_demux
            .subscribe_existing(queue, allowed_topics);
        self.ensure_bg_task(
            &self.datagram_task,
            &self.state.dgram_demux,
            accept_datagrams,
        );
    }
}

async fn accept_datagrams(st: Arc<SessionState>) {
    let _close_guard = CloseDemuxOnDrop(Arc::clone(&st.dgram_demux));
    let mut rx = st.closed_rx.clone();
    loop {
        if rx.borrow().is_some() {
            break;
        }
        tokio::select! {
            biased;
            _ = rx.changed() => break,
            res = st.conn.read_datagram() => {
                let Ok(raw) = res else { break; };
                let Some((topic, payload)) = decode_datagram(raw) else {
                    continue;
                };
                match st.check_inbound_ticket(&topic) {
                    TicketCheck::Ok | TicketCheck::Missing => {}
                    TicketCheck::ClockAnomaly | TicketCheck::Expired => {
                        st.conn.close(EXPIRED.into(), b"expired");
                        break;
                    }
                    TicketCheck::Revoked => {
                        st.conn.close(REVOKED.into(), b"revoked");
                        break;
                    }
                    TicketCheck::UnauthorizedTopic => continue,
                }
                st.dgram_demux.dispatch(&topic, DatagramFrame::new(
                    st.peer_id,
                    topic.clone(),
                    payload,
                ));
            }
        }
    }
    st.dgram_demux.close_all();
}
