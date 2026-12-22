use std::collections::HashMap;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::{Bytes, BytesMut};
use iroh::endpoint::{Connection, RecvStream, SendStream};
use skidact_auth::{NodeId, RevocationSet, VerifiedTicket};
use skidact_bus::{Bus, RecvEvent, SubMode, Subscription, TopicRing};
use skidact_wire::{FrameHeader, FrameKind, TopicId, HEADER_LEN};
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::{timeout, timeout_at, Instant};

use crate::handshake::run_handshake;
use crate::wire_ext::{extract_origin_tlv, pack_origin_tlv};
use crate::{DisconnectReason, NetConfig, NetError, PeerSlotGuard};

const CLOSE_NORMAL: u8 = 0;
const CLOSE_WRITE_STALL: u8 = 1;
const CLOSE_PROTOCOL: u8 = 2;
const CLOSE_LAGGED: u8 = 3;

pub(crate) struct BridgeCtx {
    pub local_id: NodeId,
    pub bus: Arc<Bus>,
    pub revocations: Arc<RevocationSet>,
    pub cfg: NetConfig,
}

type LaneMsg = (FrameHeader, Bytes, Option<OwnedSemaphorePermit>);

struct AbortOnDrop(Vec<JoinHandle<()>>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        for h in &self.0 {
            h.abort();
        }
    }
}

/// Active bidirectional QUIC bridge to an authenticated remote `skidact` peer.
pub struct PeerBridge {
    peer_id: NodeId,
    conn: Connection,
    supervisor: JoinHandle<DisconnectReason>,
}

impl PeerBridge {
    pub fn peer_id(&self) -> NodeId {
        self.peer_id
    }
    pub fn conn(&self) -> &Connection {
        &self.conn
    }
    pub async fn wait_closed(&mut self) -> DisconnectReason {
        (&mut self.supervisor)
            .await
            .unwrap_or(DisconnectReason::Closed)
    }

    pub async fn shutdown(self) {
        self.supervisor.abort();
        self.conn.close(0u32.into(), b"shutdown");
    }

    pub(crate) async fn start(
        ctx: BridgeCtx,
        peer_id: NodeId,
        conn: Connection,
        local_ticket: Vec<u8>,
        initiator: bool,
        peer_permit: OwnedSemaphorePermit,
        peer_slot: PeerSlotGuard,
    ) -> Result<Self, NetError> {
        let mut local_entries = Vec::with_capacity(ctx.cfg.bridge_topics.len());
        for name in &ctx.cfg.bridge_topics {
            let (tid, ring) = ctx.bus.get_or_create_topic(name)?;
            local_entries.push((tid, name.clone(), ring));
        }

        let (s0, r0, hs) = run_handshake(
            &ctx,
            peer_id,
            &conn,
            local_ticket,
            &local_entries,
            initiator,
        )
        .await?;

        let (lane0_tx, lane0_rx) = mpsc::channel::<LaneMsg>(ctx.cfg.max_egress_msgs);
        let lane0_sem = Arc::new(Semaphore::new(ctx.cfg.max_egress_bytes));
        let close_reason = Arc::new(AtomicU8::new(CLOSE_NORMAL));
        let inbound_arc = Arc::new(hs.inbound);

        let mut tasks = Vec::with_capacity(hs.outbound.len() + 3);
        tasks.push(tokio::spawn(run_writer(
            s0,
            lane0_rx,
            conn.clone(),
            ctx.cfg.io_timeout,
            Arc::clone(&close_reason),
        )));
        for (rtid, ring) in hs.outbound {
            tasks.push(tokio::spawn(pump_outbound(
                ctx.local_id,
                rtid,
                ring.subscribe(SubMode::Latest),
                conn.clone(),
                lane0_tx.clone(),
                Arc::clone(&lane0_sem),
                Arc::clone(&close_reason),
            )));
        }
        tasks.push(tokio::spawn(pump_inbound_stream(
            peer_id,
            r0,
            conn.clone(),
            inbound_arc,
            ctx.cfg.io_timeout,
            Arc::clone(&close_reason),
        )));

        let supervisor = tokio::spawn(supervise(
            ctx,
            hs.peer_vt,
            conn.clone(),
            tasks,
            close_reason,
            peer_permit,
            peer_slot,
        ));
        Ok(Self {
            peer_id,
            conn,
            supervisor,
        })
    }
}

fn close_local(conn: &Connection, cell: &AtomicU8, code: u32, kind: u8, msg: &[u8]) {
    let _ = cell.compare_exchange(CLOSE_NORMAL, kind, Ordering::AcqRel, Ordering::Acquire);
    conn.close(code.into(), msg);
}

async fn run_writer(
    mut send: SendStream,
    mut rx: mpsc::Receiver<LaneMsg>,
    conn: Connection,
    stall: Duration,
    close_reason: Arc<AtomicU8>,
) {
    while let Some((hdr, payload, permit)) = rx.recv().await {
        let mut raw_hdr = [0u8; HEADER_LEN];
        if hdr.encode(&mut raw_hdr).is_err() {
            continue;
        }
        let write_fut = async {
            send.write_all(&raw_hdr).await?;
            send.write_all(&payload).await?;
            Ok::<_, iroh::endpoint::WriteError>(())
        };
        if timeout(stall, write_fut).await.is_err() {
            close_local(&conn, &close_reason, 408, CLOSE_WRITE_STALL, b"write stall");
            break;
        }
        drop(permit);
    }
}

async fn pump_outbound(
    local_id: NodeId,
    remote_tid: TopicId,
    mut sub: Subscription,
    conn: Connection,
    tx: mpsc::Sender<LaneMsg>,
    sem: Arc<Semaphore>,
    close_reason: Arc<AtomicU8>,
) {
    while let Some(ev) = sub.recv().await {
        let f = match ev {
            RecvEvent::Frame(f) => f,
            RecvEvent::Lagged(_) => {
                close_local(&conn, &close_reason, 429, CLOSE_LAGGED, b"control lagged");
                break;
            }
        };
        let Ok((origin, _)) = extract_origin_tlv(f.ext_len, &f.payload) else {
            continue;
        };
        if origin.is_some() {
            continue;
        }
        let Ok((new_ext, packed)) = pack_origin_tlv(&local_id, f.ext_len, &f.payload) else {
            continue;
        };
        let hdr = FrameHeader {
            kind: FrameKind::Data,
            flags: f.flags,
            ext_len: new_ext,
            topic_id: remote_tid,
            payload_len: packed.len() as u32,
            seq: f.seq,
        };
        let cost = u32::try_from(packed.len().max(1)).unwrap_or(u32::MAX);
        let Ok(permit) = Arc::clone(&sem).acquire_many_owned(cost).await else {
            break;
        };
        if tx.send((hdr, packed, Some(permit))).await.is_err() {
            break;
        }
    }
}

fn deliver_inbound(
    peer_id: NodeId,
    conn: &Connection,
    close_reason: &AtomicU8,
    hdr: FrameHeader,
    payload: Bytes,
    inbound: &HashMap<TopicId, Arc<TopicRing>>,
) -> bool {
    let Ok((origin, _)) = extract_origin_tlv(hdr.ext_len, &payload) else {
        close_local(conn, close_reason, 403, CLOSE_PROTOCOL, b"bad tlv");
        return false;
    };
    if origin != Some(peer_id) {
        close_local(conn, close_reason, 403, CLOSE_PROTOCOL, b"forged origin");
        return false;
    }
    let Some(ring) = inbound.get(&hdr.topic_id) else {
        close_local(
            conn,
            close_reason,
            403,
            CLOSE_PROTOCOL,
            b"unauthorized topic",
        );
        return false;
    };
    let _ = ring.publish(hdr.flags, hdr.ext_len, payload);
    true
}

async fn pump_inbound_stream(
    peer_id: NodeId,
    mut recv: RecvStream,
    conn: Connection,
    inbound: Arc<HashMap<TopicId, Arc<TopicRing>>>,
    partial_timeout: Duration,
    close_reason: Arc<AtomicU8>,
) {
    let mut hdr_buf = [0u8; HEADER_LEN];
    while recv.read_exact(&mut hdr_buf).await.is_ok() {
        let Ok(hdr) = FrameHeader::decode(&hdr_buf) else {
            close_local(&conn, &close_reason, 400, CLOSE_PROTOCOL, b"bad header");
            break;
        };
        if hdr.kind != FrameKind::Data || !inbound.contains_key(&hdr.topic_id) {
            close_local(
                &conn,
                &close_reason,
                403,
                CLOSE_PROTOCOL,
                b"unauthorized topic",
            );
            break;
        }
        let mut pl = BytesMut::zeroed(hdr.payload_len as usize);
        if timeout(partial_timeout, recv.read_exact(&mut pl))
            .await
            .map_or(true, |r| r.is_err())
        {
            close_local(&conn, &close_reason, 408, CLOSE_PROTOCOL, b"frame timeout");
            break;
        }
        if !deliver_inbound(peer_id, &conn, &close_reason, hdr, pl.freeze(), &inbound) {
            break;
        }
    }
}

async fn supervise(
    ctx: BridgeCtx,
    vt: VerifiedTicket,
    conn: Connection,
    tasks: Vec<JoinHandle<()>>,
    close_reason: Arc<AtomicU8>,
    _permit: OwnedSemaphorePermit,
    _peer_slot: PeerSlotGuard,
) -> DisconnectReason {
    let _task_guard = AbortOnDrop(tasks);
    let now_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let exp_unix_s = vt.expires_at_unix_s();
    let iat_unix_s = vt.iat_unix_s();
    let exp = Instant::now() + Duration::from_secs(exp_unix_s.saturating_sub(now_s));
    let tid = vt.ticket_id();
    let mut last_epoch = ctx.revocations.epoch();
    let rev_watch = async {
        let mut wall_tick = tokio::time::interval(Duration::from_secs(1));
        loop {
            wall_tick.tick().await;
            let ep = ctx.revocations.epoch();
            if ep != last_epoch {
                last_epoch = ep;
                if iat_unix_s < ctx.revocations.min_iat_unix_s() || ctx.revocations.is_revoked(&tid)
                {
                    return DisconnectReason::Revoked;
                }
            }
            let cur_s = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            if cur_s >= exp_unix_s {
                return DisconnectReason::Expired;
            }
        }
    };

    let reason = tokio::select! {
        _ = conn.closed() => match close_reason.load(Ordering::Acquire) {
            CLOSE_WRITE_STALL => DisconnectReason::WriteStall,
            CLOSE_PROTOCOL => DisconnectReason::ProtocolViolation,
            _ => DisconnectReason::Closed,
        },
        r = timeout_at(exp, rev_watch) => match r {
            Ok(why) => why,
            Err(_) => DisconnectReason::Expired,
        },
    };
    conn.close(0u32.into(), b"bridge closed");
    reason
}
