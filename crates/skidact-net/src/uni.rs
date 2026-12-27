use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use iroh::endpoint::{ConnectionError, RecvStream, SendStream};
use skidact_core::SharedBytes;
use skidact_core::auth::validate_topic_name;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, TryAcquireError, watch};
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::codec::abort_and_drain;
use crate::config::MAX_CONCURRENT_STREAMS;
use crate::error::{UniSendError, UniSendErrorKind};
use crate::error_codes::{
    BAD_REQUEST, PAYLOAD_TOO_LARGE, RATE_LIMITED, REVOKED, TIMEOUT_OR_CANCEL,
};
use crate::rpc::{PeerSession, SessionState, UNI_PRIORITY};

fn map_try_acquire<T>(res: Result<T, TryAcquireError>) -> Result<T, UniSendError> {
    res.map_err(|e| match e {
        TryAcquireError::NoPermits => UniSendError::new(UniSendErrorKind::QueueFull),
        TryAcquireError::Closed => UniSendError::new(UniSendErrorKind::Closed),
    })
}

async fn acquire_or_closed<T, E>(
    closed_rx: &mut watch::Receiver<Option<crate::DisconnectReason>>,
    fut: impl std::future::Future<Output = Result<T, E>>,
) -> Result<T, UniSendError> {
    tokio::select! {
        biased;
        _ = closed_rx.changed() => Err(UniSendError::new(UniSendErrorKind::Closed)),
        r = fut => r.map_err(|_| UniSendError::new(UniSendErrorKind::Closed)),
    }
}
use crate::uni_codec::{
    UniHeaderError, UniWriteError, read_uni_header, read_uni_payload, write_uni_frame,
};
use crate::uni_demux::CloseDemuxOnDrop;

pub use crate::uni_queue::{UniBackpressure, UniFrame, UniReceiver};

struct ResetOnDrop(Option<SendStream>);

impl Drop for ResetOnDrop {
    fn drop(&mut self) {
        if let Some(mut s) = self.0.take() {
            let _ = s.reset(TIMEOUT_OR_CANCEL.into());
        }
    }
}

fn not_sent(msg: impl Into<String>) -> UniSendError {
    UniSendError::with_detail(UniSendErrorKind::NotSent, msg)
}

fn validate_send_args(st: &SessionState, topic: &str, payload: &[u8]) -> Result<u32, UniSendError> {
    if !validate_topic_name(topic) {
        return Err(not_sent("invalid topic name"));
    }
    if st.cfg.max_uni_streams() == 0 {
        return Err(not_sent("uni streams disabled"));
    }
    if payload.len() > st.cfg.max_uni_bytes() {
        return Err(UniSendError::new(UniSendErrorKind::PayloadTooLarge));
    }
    if st.closed_rx.borrow().is_some() {
        return Err(UniSendError::new(UniSendErrorKind::Closed));
    }
    let budget = payload.len().clamp(1, st.uni_send_bytes_budget);
    Ok(u32::try_from(budget).unwrap_or(u32::MAX))
}

fn map_conn_err(err: ConnectionError) -> UniSendError {
    match err {
        ConnectionError::LocallyClosed | ConnectionError::ApplicationClosed(_) => {
            UniSendError::new(UniSendErrorKind::Closed)
        }
        other => UniSendError::with_source(UniSendErrorKind::Transport, other.to_string(), other),
    }
}

async fn send_uni_with_permits(
    st: Arc<SessionState>,
    topic: &str,
    seq: u64,
    payload: SharedBytes,
    priority: i32,
    _stream_permit: OwnedSemaphorePermit,
    _bytes_permit: OwnedSemaphorePermit,
) -> Result<(), UniSendError> {
    if st.closed_rx.borrow().is_some() {
        return Err(UniSendError::new(UniSendErrorKind::Closed));
    }
    let send = match timeout(st.cfg.stream_timeout(), st.conn.open_uni()).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(map_conn_err(e)),
        Err(_) => return Err(UniSendError::new(UniSendErrorKind::Timeout)),
    };
    let _ = send.set_priority(priority);
    let mut guard = ResetOnDrop(Some(send));
    let Some(send_ref) = guard.0.as_mut() else {
        return Err(UniSendError::new(UniSendErrorKind::Closed));
    };
    match timeout(
        st.cfg.stream_timeout(),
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
            let kind = match code {
                REVOKED => UniSendErrorKind::UnauthorizedTopic,
                RATE_LIMITED => UniSendErrorKind::QueueFull,
                PAYLOAD_TOO_LARGE => UniSendErrorKind::PayloadTooLarge,
                _ => UniSendErrorKind::Transport,
            };
            Err(UniSendError::with_detail(kind, format!("stopped: {code}")))
        }
        Ok(Err(UniWriteError::Closed)) => Err(UniSendError::new(UniSendErrorKind::Closed)),
        Ok(Err(UniWriteError::Other(msg))) => Err(not_sent(msg)),
        Err(_) => Err(UniSendError::new(UniSendErrorKind::Timeout)),
    }
}

impl PeerSession {
    /// Sends one unidirectional frame with bounded stream and byte-budget backpressure.
    pub async fn send_uni(
        &self,
        topic: &str,
        payload: impl Into<SharedBytes>,
    ) -> Result<(), UniSendError> {
        self.send_uni_with_priority(topic, payload, UNI_PRIORITY)
            .await
    }

    /// Sends one unidirectional frame with an explicit QUIC stream priority.
    pub async fn send_uni_with_priority(
        &self,
        topic: &str,
        payload: impl Into<SharedBytes>,
        priority: i32,
    ) -> Result<(), UniSendError> {
        let payload = payload.into();
        let budget = validate_send_args(&self.state, topic, &payload)?;
        let st = Arc::clone(&self.state);
        let mut closed_rx = st.closed_rx.clone();
        let (sp, bp) = timeout(st.cfg.stream_timeout(), async {
            // Acquire byte budget BEFORE stream slot so large frames cannot starve small high-priority frames.
            let bp = acquire_or_closed(
                &mut closed_rx,
                Arc::clone(&st.uni_send_bytes_sem).acquire_many_owned(budget),
            )
            .await?;
            let sp =
                acquire_or_closed(&mut closed_rx, Arc::clone(&st.uni_send_sem).acquire_owned())
                    .await?;
            Ok((sp, bp))
        })
        .await
        .map_err(|_| UniSendError::new(UniSendErrorKind::Timeout))??;
        let seq = st.uni_seq.fetch_add(1, Ordering::Relaxed);
        send_uni_with_permits(st, topic, seq, payload, priority, sp, bp).await
    }

    /// Non-blocking unidirectional frame send; returns `QueueFull` immediately if budget is full.
    pub fn try_send_uni(
        &self,
        topic: &str,
        payload: impl Into<SharedBytes>,
    ) -> Result<(), UniSendError> {
        self.try_send_uni_with_priority(topic, payload, UNI_PRIORITY)
    }

    /// Non-blocking unidirectional frame send with an explicit QUIC stream priority.
    pub fn try_send_uni_with_priority(
        &self,
        topic: &str,
        payload: impl Into<SharedBytes>,
        priority: i32,
    ) -> Result<(), UniSendError> {
        let payload = payload.into();
        let budget = validate_send_args(&self.state, topic, &payload)?;
        let bp = map_try_acquire(
            Arc::clone(&self.state.uni_send_bytes_sem).try_acquire_many_owned(budget),
        )?;
        let sp = map_try_acquire(Arc::clone(&self.state.uni_send_sem).try_acquire_owned())?;
        let st = Arc::clone(&self.state);
        let seq = st.uni_seq.fetch_add(1, Ordering::Relaxed);
        let topic_owned = topic.to_owned();
        let rt = st.rt_handle.clone();
        if let Ok(mut tasks) = self.state.uni_send_tasks.lock() {
            if *self.shutdown_tx.borrow() || self.state.closed_rx.borrow().is_some() {
                return Err(UniSendError::new(UniSendErrorKind::Closed));
            }
            while tasks.try_join_next().is_some() {}
            tasks.spawn_on(
                async move {
                    if send_uni_with_permits(
                        Arc::clone(&st),
                        &topic_owned,
                        seq,
                        payload,
                        priority,
                        sp,
                        bp,
                    )
                    .await
                    .is_err()
                    {
                        st.uni_send_failures.fetch_add(1, Ordering::Relaxed);
                    }
                },
                &rt,
            );
        }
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
        let rx = self.state.uni_demux.subscribe(
            backpressure,
            allowed_topics,
            self.state.cfg.max_uni_queue_bytes(),
        );
        self.ensure_bg_task(&self.uni_task, &self.state.uni_demux, accept_uni_loop);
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
        self.ensure_bg_task(&self.uni_task, &self.state.uni_demux, accept_uni_loop);
    }
}

async fn accept_uni_loop(st: Arc<SessionState>) {
    let _close_guard = CloseDemuxOnDrop(Arc::clone(&st.uni_demux));
    let max_streams = st.cfg.max_uni_streams().clamp(1, MAX_CONCURRENT_STREAMS) as usize;
    let stream_sem = Arc::new(Semaphore::new(max_streams));
    let max_bytes = st.cfg.max_uni_queue_bytes();
    let byte_sem = Arc::new(Semaphore::new(max_bytes));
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
                let Ok(recv) = res else { break; };
                let Ok(permit) = Arc::clone(&stream_sem).try_acquire_owned() else {
                    let mut recv = recv;
                    let _ = recv.stop(RATE_LIMITED.into());
                    continue;
                };
                handlers.spawn(handle_uni_stream(
                    Arc::clone(&st),
                    recv,
                    permit,
                    Arc::clone(&byte_sem),
                    max_bytes,
                ));
            }
        }
    }
    abort_and_drain(&mut handlers).await;
    st.uni_demux.close_all();
}

async fn handle_uni_stream(
    st: Arc<SessionState>,
    mut recv: RecvStream,
    _permit: OwnedSemaphorePermit,
    byte_sem: Arc<Semaphore>,
    max_bytes: usize,
) {
    let res = timeout(st.cfg.stream_timeout(), async {
        let hdr = match read_uni_header(&mut recv, st.cfg.max_uni_bytes()).await {
            Ok(h) => h,
            Err(UniHeaderError::TooLarge) => return drop(recv.stop(PAYLOAD_TOO_LARGE.into())),
            Err(_) => return drop(recv.stop(BAD_REQUEST.into())),
        };
        if hdr.payload_len > max_bytes {
            let _ = recv.stop(PAYLOAD_TOO_LARGE.into());
            return;
        }
        match st.enforce_inbound_ticket(&hdr.topic) {
            Some(true) => {}
            Some(false) => {
                let _ = recv.stop(REVOKED.into());
                return;
            }
            None => return,
        }
        if !st.uni_demux.has_interest(&hdr.topic) {
            let _ = recv.stop(REVOKED.into());
            return;
        }
        if st.uni_demux.try_reject_if_all_drop_newest_full(&hdr.topic) {
            let _ = recv.stop(RATE_LIMITED.into());
            return;
        }
        let need = u32::try_from(hdr.payload_len.min(max_bytes)).unwrap_or(u32::MAX);
        let Ok(_byte_permit) = byte_sem.acquire_many_owned(need).await else {
            return;
        };
        let Ok(payload) = read_uni_payload(&mut recv, hdr.payload_len).await else {
            let _ = recv.stop(TIMEOUT_OR_CANCEL.into());
            return;
        };
        let topic = hdr.topic;
        let frame = UniFrame::new(st.peer_id, topic.clone(), hdr.seq, payload);
        if !st.uni_demux.dispatch(&topic, frame) {
            let _ = recv.stop(RATE_LIMITED.into());
        }
    })
    .await;
    if res.is_err() {
        let _ = recv.stop(TIMEOUT_OR_CANCEL.into());
    }
}
