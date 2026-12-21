use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use skidact_bus::{RecvEvent, SubMode, Subscription, TopicRing};
use skidact_wire::{
    decode_bind_pub, decode_sub_req, encode_err, encode_lagged, FrameHeader, FrameKind, TopicId,
    MAX_PING_PAYLOAD_LEN,
};
use tokio::sync::{mpsc, Semaphore};

use crate::session::{BrokerState, EgressMsg, SessionCtx};

pub(crate) async fn send_ctrl(
    tx: &mpsc::Sender<EgressMsg>,
    kind: FrameKind,
    topic_id: TopicId,
    seq: u64,
    payload: Bytes,
) -> bool {
    let hdr = FrameHeader::ctrl(kind, topic_id, seq, payload.len() as u32);
    tx.send((hdr, payload, None)).await.is_ok()
}

async fn reject(tx: &mpsc::Sender<EgressMsg>, seq: u64, code: u16, msg: &str) -> bool {
    let mut buf = [0u8; 128];
    if let Ok(n) = encode_err(code, msg, &mut buf) {
        let _ = send_ctrl(
            tx,
            FrameKind::Err,
            TopicId::CONTROL,
            seq,
            Bytes::copy_from_slice(buf.get(..n).unwrap_or(&[])),
        )
        .await;
    }
    false
}

async fn open_topic(
    state: &BrokerState,
    ctx: &SessionCtx,
    seq: u64,
    topic: &str,
    allowed: bool,
    at_cap: bool,
    cap_msg: &str,
) -> Option<(TopicId, Arc<TopicRing>)> {
    if !allowed {
        reject(&ctx.egress_tx, seq, 403, "forbidden").await;
        return None;
    }
    if at_cap {
        reject(&ctx.egress_tx, seq, 429, cap_msg).await;
        return None;
    }
    match state.bus.get_or_create_topic(topic) {
        Ok(pair) => Some(pair),
        Err(_) => {
            reject(&ctx.egress_tx, seq, 503, "bus limit").await;
            None
        }
    }
}

pub(crate) async fn dispatch_frame(
    state: &BrokerState,
    ctx: &mut SessionCtx,
    hdr: FrameHeader,
    payload: Bytes,
) -> bool {
    match hdr.kind {
        FrameKind::Data => {
            if hdr.ext_len != 0 {
                return reject(&ctx.egress_tx, hdr.seq, 403, "ext not allowed on uds").await;
            }
            let Ok(idx) = ctx
                .bound_pubs
                .binary_search_by_key(&hdr.topic_id, |(id, _)| *id)
            else {
                return reject(&ctx.egress_tx, hdr.seq, 403, "unbound topic").await;
            };
            if let Some((_, ring)) = ctx.bound_pubs.get(idx) {
                if ring.publish(hdr.flags, hdr.ext_len, payload).is_err() {
                    return reject(&ctx.egress_tx, hdr.seq, 413, "payload too large").await;
                }
            }
            true
        }
        FrameKind::BindPub => {
            let Ok(topic) = decode_bind_pub(&payload) else {
                return reject(&ctx.egress_tx, hdr.seq, 400, "bad topic").await;
            };
            let Some((tid, ring)) = open_topic(
                state,
                ctx,
                hdr.seq,
                topic,
                ctx.ticket.can_pub(topic),
                ctx.bound_pubs.len() >= state.cfg.max_bound_pubs,
                "too many bound pubs",
            )
            .await
            else {
                return false;
            };
            if let Err(pos) = ctx.bound_pubs.binary_search_by_key(&tid, |(id, _)| *id) {
                ctx.bound_pubs.insert(pos, (tid, ring));
            }
            send_ctrl(&ctx.egress_tx, FrameKind::Ack, tid, hdr.seq, Bytes::new()).await
        }
        FrameKind::Sub => {
            let Ok((topic, since_ms)) = decode_sub_req(&payload) else {
                return reject(&ctx.egress_tx, hdr.seq, 400, "bad sub").await;
            };
            let Some((tid, ring)) = open_topic(
                state,
                ctx,
                hdr.seq,
                topic,
                ctx.ticket.can_sub(topic),
                ctx.subs.len() >= state.cfg.max_subs,
                "too many subs",
            )
            .await
            else {
                return false;
            };
            if !ctx.subs.iter().any(|(id, _)| *id == tid) {
                let mode = if since_ms == 0 {
                    SubMode::Latest
                } else {
                    SubMode::Since(Duration::from_millis(since_ms))
                };
                let handle = tokio::spawn(forward_sub(
                    ring.subscribe(mode),
                    tid,
                    ctx.egress_tx.clone(),
                    Arc::clone(&ctx.egress_sem),
                ));
                ctx.subs.push((tid, handle));
            }
            send_ctrl(&ctx.egress_tx, FrameKind::Ack, tid, hdr.seq, Bytes::new()).await
        }
        FrameKind::Unsub => {
            if let Some(pos) = ctx.subs.iter().position(|(id, _)| *id == hdr.topic_id) {
                ctx.subs.swap_remove(pos).1.abort();
            }
            send_ctrl(
                &ctx.egress_tx,
                FrameKind::Ack,
                hdr.topic_id,
                hdr.seq,
                Bytes::new(),
            )
            .await
        }
        FrameKind::Ping => {
            if payload.len() > MAX_PING_PAYLOAD_LEN {
                return reject(&ctx.egress_tx, hdr.seq, 413, "ping too large").await;
            }
            send_ctrl(
                &ctx.egress_tx,
                FrameKind::Pong,
                TopicId::CONTROL,
                hdr.seq,
                payload,
            )
            .await
        }
        _ => false,
    }
}

async fn forward_sub(
    mut sub: Subscription,
    tid: TopicId,
    tx: mpsc::Sender<EgressMsg>,
    sem: Arc<Semaphore>,
) {
    while let Some(ev) = sub.recv().await {
        let msg = match ev {
            RecvEvent::Frame(f) => {
                let cost = u32::try_from(f.payload.len().max(1)).unwrap_or(u32::MAX);
                let Ok(permit) = sem.clone().acquire_many_owned(cost).await else {
                    break;
                };
                let out = FrameHeader {
                    kind: FrameKind::Data,
                    flags: f.flags,
                    ext_len: f.ext_len,
                    topic_id: tid,
                    payload_len: f.payload.len() as u32,
                    seq: f.seq,
                };
                (out, f.payload, Some(permit))
            }
            RecvEvent::Lagged(dropped) => (
                FrameHeader::ctrl(FrameKind::Lagged, tid, 0, 8),
                Bytes::copy_from_slice(&encode_lagged(dropped)),
                None,
            ),
        };
        if tx.send(msg).await.is_err() {
            break;
        }
    }
}
