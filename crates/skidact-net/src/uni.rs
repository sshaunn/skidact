use core::fmt;
use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::{ConnectionError, RecvStream, SendStream};
use skidact_core::auth::validate_topic_name;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, TryAcquireError};
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::codec::now_unix_s;
use crate::config::{MAX_ALLOWED_UNI_BYTES, MAX_CONCURRENT_STREAMS};
use crate::error_codes::{
    BAD_REQUEST, EXPIRED, PAYLOAD_TOO_LARGE, RATE_LIMITED, REVOKED, TIMEOUT_OR_CANCEL,
};
use crate::rpc::{PeerSession, SessionState, UNI_PRIORITY};
use crate::uni_codec::{
    read_uni_header, read_uni_payload, write_uni_frame, UniHeaderError, UniWriteError,
};
use crate::uni_demux::UniDemux;

pub use crate::uni_queue::{UniBackpressure, UniFrame, UniReceiver};

/// Explicit unidirectional stream send error.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum UniSendError {
    NotSent(String),
    Saturated,
    Rejected(u32),
    Timeout,
    Closed,
}

impl fmt::Display for UniSendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for UniSendError {}

/// Live QUIC path statistics snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct TransportStats {
    pub rtt: Duration,
    pub is_relay: bool,
    pub cwnd: u64,
    pub lost_bytes: u64,
    pub sent_bytes: u64,
    pub congestion_events: u64,
    pub bandwidth_estimate: Option<u64>,
    pub lost_packets: u64,
    pub sent_packets: u64,
    pub path_id: u64,
    pub current_mtu: u16,
}

struct ResetOnDrop(Option<SendStream>);

impl Drop for ResetOnDrop {
    fn drop(&mut self) {
        if let Some(mut s) = self.0.take() {
            let _ = s.reset(TIMEOUT_OR_CANCEL.into());
        }
    }
}

fn validate_send_args(st: &SessionState, topic: &str, payload: &[u8]) -> Result<u32, UniSendError> {
    if !validate_topic_name(topic) {
        return Err(UniSendError::NotSent("invalid topic name".into()));
    }
    if st.cfg.max_uni_streams == 0 {
        return Err(UniSendError::NotSent("uni streams disabled".into()));
    }
    let max_bytes = st.cfg.max_uni_bytes.clamp(1, MAX_ALLOWED_UNI_BYTES);
    if payload.len() > max_bytes {
        return Err(UniSendError::NotSent(
            "payload exceeds max_uni_bytes".into(),
        ));
    }
    if st.closed_rx.borrow().is_some() {
        return Err(UniSendError::Closed);
    }
    let budget = payload.len().clamp(1, st.uni_send_bytes_budget);
    Ok(u32::try_from(budget).unwrap_or(u32::MAX))
}

fn map_conn_err(err: ConnectionError) -> UniSendError {
    match err {
        ConnectionError::LocallyClosed | ConnectionError::ApplicationClosed(_) => {
            UniSendError::Closed
        }
        other => UniSendError::NotSent(other.to_string()),
    }
}

async fn send_uni_with_permits(
    st: Arc<SessionState>,
    topic: &str,
    seq: u64,
    payload: &[u8],
    priority: i32,
    _stream_permit: OwnedSemaphorePermit,
    _bytes_permit: OwnedSemaphorePermit,
) -> Result<(), UniSendError> {
    if st.closed_rx.borrow().is_some() {
        return Err(UniSendError::Closed);
    }
    let send = match timeout(st.cfg.stream_timeout, st.conn.open_uni()).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(map_conn_err(e)),
        Err(_) => return Err(UniSendError::Timeout),
    };
    let _ = send.set_priority(priority);
    let mut guard = ResetOnDrop(Some(send));
    let Some(send_ref) = guard.0.as_mut() else {
        return Err(UniSendError::Closed);
    };
    match timeout(
        st.cfg.stream_timeout,
        write_uni_frame(send_ref, topic, seq, payload),
    )
    .await
    {
        Ok(Ok(())) => {
            guard.0 = None;
            Ok(())
        }
        Ok(Err(UniWriteError::Stopped(code))) => {
            guard.0 = None;
            Err(UniSendError::Rejected(code))
        }
        Ok(Err(UniWriteError::Closed)) => Err(UniSendError::Closed),
        Ok(Err(UniWriteError::Other(msg))) => Err(UniSendError::NotSent(msg)),
        Err(_) => Err(UniSendError::Timeout),
    }
}

impl PeerSession {
    /// Sends one unidirectional frame with bounded stream and byte-budget backpressure.
    pub async fn send_uni(&self, topic: &str, payload: Vec<u8>) -> Result<(), UniSendError> {
        self.send_uni_with_priority(topic, payload, UNI_PRIORITY)
            .await
    }

    /// Sends one unidirectional frame with an explicit QUIC stream priority.
    pub async fn send_uni_with_priority(
        &self,
        topic: &str,
        payload: Vec<u8>,
        priority: i32,
    ) -> Result<(), UniSendError> {
        let budget = validate_send_args(&self.state, topic, &payload)?;
        let st = Arc::clone(&self.state);
        let mut closed_rx = st.closed_rx.clone();
        let (sp, bp) = timeout(st.cfg.stream_timeout, async {
            // Acquire byte budget BEFORE stream slot so large frames cannot starve small high-priority frames.
            let bp = tokio::select! {
                biased;
                _ = closed_rx.changed() => return Err(UniSendError::Closed),
                r = Arc::clone(&st.uni_send_bytes_sem).acquire_many_owned(budget) => r.map_err(|_| UniSendError::Closed)?,
            };
            let sp = tokio::select! {
                biased;
                _ = closed_rx.changed() => return Err(UniSendError::Closed),
                r = Arc::clone(&st.uni_send_sem).acquire_owned() => r.map_err(|_| UniSendError::Closed)?,
            };
            Ok((sp, bp))
        })
        .await
        .map_err(|_| UniSendError::Timeout)??;
        let seq = st.uni_seq.fetch_add(1, Ordering::Relaxed);
        send_uni_with_permits(st, topic, seq, &payload, priority, sp, bp).await
    }

    /// Non-blocking unidirectional frame send; returns `Saturated` immediately if budget is full.
    pub fn try_send_uni(&self, topic: &str, payload: Vec<u8>) -> Result<(), UniSendError> {
        self.try_send_uni_with_priority(topic, payload, UNI_PRIORITY)
    }

    /// Non-blocking unidirectional frame send with an explicit QUIC stream priority.
    pub fn try_send_uni_with_priority(
        &self,
        topic: &str,
        payload: Vec<u8>,
        priority: i32,
    ) -> Result<(), UniSendError> {
        let budget = validate_send_args(&self.state, topic, &payload)?;
        let bp = match Arc::clone(&self.state.uni_send_bytes_sem).try_acquire_many_owned(budget) {
            Ok(p) => p,
            Err(TryAcquireError::NoPermits) => return Err(UniSendError::Saturated),
            Err(TryAcquireError::Closed) => return Err(UniSendError::Closed),
        };
        let sp = match Arc::clone(&self.state.uni_send_sem).try_acquire_owned() {
            Ok(p) => p,
            Err(TryAcquireError::NoPermits) => return Err(UniSendError::Saturated),
            Err(TryAcquireError::Closed) => return Err(UniSendError::Closed),
        };
        let st = Arc::clone(&self.state);
        let seq = st.uni_seq.fetch_add(1, Ordering::Relaxed);
        let topic_owned = topic.to_owned();
        let rt = st.rt_handle.clone();
        rt.spawn(async move {
            let _ = send_uni_with_permits(st, &topic_owned, seq, &payload, priority, sp, bp).await;
        });
        Ok(())
    }

    pub fn open_uni_receiver(&self, backpressure: UniBackpressure) -> UniReceiver {
        self.spawn_uni_receiver(backpressure, None)
    }

    pub fn open_uni_receiver_filtered(
        &self,
        backpressure: UniBackpressure,
        allowed_topics: Vec<String>,
    ) -> UniReceiver {
        self.spawn_uni_receiver(backpressure, Some(allowed_topics.into_iter().collect()))
    }

    fn spawn_uni_receiver(
        &self,
        backpressure: UniBackpressure,
        allowed_topics: Option<HashSet<String>>,
    ) -> UniReceiver {
        let rx = self.state.uni_demux.subscribe(backpressure, allowed_topics);
        self.ensure_uni_task();
        rx
    }

    pub(crate) fn attach_uni_queue(
        &self,
        queue: std::sync::Weak<crate::uni_queue::UniQueue>,
        allowed_topics: Option<HashSet<String>>,
    ) {
        self.state
            .uni_demux
            .subscribe_existing(queue, allowed_topics);
        self.ensure_uni_task();
    }

    fn ensure_uni_task(&self) {
        if let Ok(mut guard) = self.uni_task.lock() {
            let needs_spawn = guard
                .as_ref()
                .is_none_or(tokio::task::JoinHandle::is_finished);
            if needs_spawn {
                *guard = Some(
                    self.state
                        .rt_handle
                        .spawn(accept_uni_loop(Arc::clone(&self.state))),
                );
            }
        }
    }

    pub fn path_rtt(&self) -> Option<Duration> {
        let paths = self.state.conn.paths();
        paths
            .iter()
            .find(|p| p.is_selected())
            .or_else(|| paths.iter().next())
            .map(|p| p.rtt())
    }

    pub fn transport_stats(&self) -> Option<TransportStats> {
        let paths = self.state.conn.paths();
        let p = paths
            .iter()
            .find(|p| p.is_selected())
            .or_else(|| paths.iter().next())?;
        let ps = p.stats();
        let path_id = p.id().to_string().parse::<u64>().unwrap_or(0);
        Some(TransportStats {
            rtt: ps.rtt,
            is_relay: p.is_relay(),
            cwnd: ps.cwnd,
            lost_bytes: ps.lost_bytes,
            sent_bytes: ps.sent_bytes,
            congestion_events: ps.congestion_events,
            bandwidth_estimate: ps.bandwidth_estimate,
            lost_packets: ps.lost_packets,
            sent_packets: ps.sent_packets,
            path_id,
            current_mtu: ps.current_mtu,
        })
    }
}

struct CloseOnDrop(Arc<UniDemux>);

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        self.0.close_all();
    }
}

async fn accept_uni_loop(st: Arc<SessionState>) {
    let _close_guard = CloseOnDrop(Arc::clone(&st.uni_demux));
    let max_streams = st.cfg.max_uni_streams.clamp(1, MAX_CONCURRENT_STREAMS) as usize;
    let stream_sem = Arc::new(Semaphore::new(max_streams));
    let mut handlers: JoinSet<()> = JoinSet::new();
    let mut rx = st.closed_rx.clone();
    loop {
        if rx.borrow().is_some() {
            break;
        }
        tokio::select! {
            biased;
            _ = rx.changed() => break,
            Some(_) = handlers.join_next(), if !handlers.is_empty() => {}
            res = st.conn.accept_uni() => {
                let Ok(mut recv) = res else { break; };
                let Ok(permit) = Arc::clone(&stream_sem).try_acquire_owned() else {
                    let _ = recv.stop(RATE_LIMITED.into());
                    continue;
                };
                handlers.spawn(handle_uni_stream(Arc::clone(&st), recv, permit));
            }
        }
    }
    handlers.abort_all();
    while handlers.join_next().await.is_some() {}
    st.uni_demux.close_all();
}

async fn handle_uni_stream(
    st: Arc<SessionState>,
    mut recv: RecvStream,
    _permit: OwnedSemaphorePermit,
) {
    let max_bytes = st.cfg.max_uni_bytes.clamp(1, MAX_ALLOWED_UNI_BYTES);
    let res = timeout(st.cfg.stream_timeout, async {
        let hdr = match read_uni_header(&mut recv, max_bytes).await {
            Ok(h) => h,
            Err(UniHeaderError::TooLarge) => return drop(recv.stop(PAYLOAD_TOO_LARGE.into())),
            Err(_) => return drop(recv.stop(BAD_REQUEST.into())),
        };
        if let Some(ref vt) = st.peer_vt {
            let Ok(now_s) = now_unix_s() else {
                st.conn.close(EXPIRED.into(), b"expired");
                return;
            };
            if now_s.max(st.revocations.high_water_unix_s()) >= vt.expires_at_unix_s() {
                st.conn.close(EXPIRED.into(), b"expired");
                return;
            }
            if st.revocations.is_revoked(&vt.ticket_id()) {
                st.conn.close(REVOKED.into(), b"revoked");
                return;
            }
            if !vt.can_pub(&hdr.topic) {
                let _ = recv.stop(REVOKED.into());
                return;
            }
        }
        if !st.uni_demux.has_interest(&hdr.topic) {
            let _ = recv.stop(REVOKED.into());
            return;
        }
        if st.uni_demux.try_reject_if_all_drop_newest_full(&hdr.topic) {
            let _ = recv.stop(RATE_LIMITED.into());
            return;
        }
        let Ok(payload) = read_uni_payload(&mut recv, hdr.payload_len).await else {
            let _ = recv.stop(TIMEOUT_OR_CANCEL.into());
            return;
        };
        let frame = UniFrame {
            peer_id: st.peer_id,
            topic: hdr.topic,
            seq: hdr.seq,
            payload,
        };
        if !st.uni_demux.dispatch(frame) {
            let _ = recv.stop(RATE_LIMITED.into());
        }
    })
    .await;
    if res.is_err() {
        let _ = recv.stop(TIMEOUT_OR_CANCEL.into());
    }
}
