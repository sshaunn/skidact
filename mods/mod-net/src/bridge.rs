use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::{Bytes, BytesMut};
use iroh::endpoint::{Connection, RecvStream, SendStream};
use skidact_auth::{NodeId, RevocationSet, VerifiedTicket};
use skidact_bus::{Bus, RecvEvent, SubMode, Subscription, TopicRing};
use skidact_wire::{
    FrameHeader, FrameKind, TopicId, FLAG_UNRELIABLE_OK, HEADER_LEN, MAX_PAYLOAD_LEN,
};
use tokio::sync::{broadcast, mpsc, watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::{timeout, timeout_at, Instant};

use crate::handshake::run_handshake;
use crate::wire_ext::{
    decode_datagram_frame, encode_datagram_frame, extract_origin_tlv, pack_origin_tlv,
};
use crate::{DisconnectReason, NetConfig, NetError, PeerEvent, PeerSlotGuard};

const PRIO_BULK: i32 = 0;
const CLOSE_NORMAL: u8 = 0;
const CLOSE_WRITE_STALL: u8 = 1;
const CLOSE_PROTOCOL: u8 = 2;

pub(crate) struct BridgeCtx {
    pub local_id: NodeId,
    pub bus: Arc<Bus>,
    pub revocations: Arc<RevocationSet>,
    pub rev_rx: watch::Receiver<u64>,
    pub events_tx: broadcast::Sender<PeerEvent>,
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
    dropped_datagrams: Arc<AtomicU64>,
    supervisor: JoinHandle<DisconnectReason>,
}

impl PeerBridge {
    pub fn peer_id(&self) -> NodeId {
        self.peer_id
    }
    pub fn dropped_datagrams(&self) -> u64 {
        self.dropped_datagrams.load(Ordering::Relaxed)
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
        let lane1_sem = Arc::new(Semaphore::new(ctx.cfg.max_egress_bytes));
        let dropped_datagrams = Arc::new(AtomicU64::new(0));
        let close_reason = Arc::new(AtomicU8::new(CLOSE_NORMAL));
        let inbound_arc = Arc::new(hs.inbound);

        let mut tasks = Vec::with_capacity(hs.outbound.len() + 6);
        tasks.push(tokio::spawn(run_writer(
            s0,
            lane0_rx,
            conn.clone(),
            ctx.cfg.io_timeout,
            Arc::clone(&close_reason),
        )));

        let lane1_tx = if hs.use_bulk {
            let (s1, r1) = timeout(ctx.cfg.io_timeout, open_bulk_stream(&conn, initiator))
                .await
                .map_err(|_| NetError::Timeout)??;
            let (tx1, rx1) = mpsc::channel::<LaneMsg>(ctx.cfg.max_egress_msgs);
            tasks.push(tokio::spawn(run_writer(
                s1,
                rx1,
                conn.clone(),
                ctx.cfg.io_timeout,
                Arc::clone(&close_reason),
            )));
            tasks.push(tokio::spawn(pump_inbound_stream(
                peer_id,
                r1,
                conn.clone(),
                Arc::clone(&inbound_arc),
                ctx.cfg.io_timeout,
                Arc::clone(&close_reason),
            )));
            Some(tx1)
        } else {
            None
        };

        for (rtid, _name, ring, is_bulk) in hs.outbound {
            let (tx, sem) = if is_bulk {
                (
                    lane1_tx.as_ref().unwrap_or(&lane0_tx).clone(),
                    Arc::clone(&lane1_sem),
                )
            } else {
                (lane0_tx.clone(), Arc::clone(&lane0_sem))
            };
            tasks.push(tokio::spawn(pump_outbound(
                ctx.local_id,
                rtid,
                ring.subscribe(SubMode::Latest),
                conn.clone(),
                tx,
                sem,
                Arc::clone(&dropped_datagrams),
                is_bulk,
                Arc::clone(&close_reason),
            )));
        }
        tasks.push(tokio::spawn(pump_inbound_stream(
            peer_id,
            r0,
            conn.clone(),
            Arc::clone(&inbound_arc),
            ctx.cfg.io_timeout,
            Arc::clone(&close_reason),
        )));
        tasks.push(tokio::spawn(pump_inbound_datagrams(
            peer_id,
            conn.clone(),
            inbound_arc,
            Arc::clone(&close_reason),
        )));

        let _ = ctx.events_tx.send(PeerEvent::Connected(peer_id));
        let supervisor = tokio::spawn(supervise(
            ctx,
            peer_id,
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
            dropped_datagrams,
            supervisor,
        })
    }
}

async fn open_bulk_stream(
    conn: &Connection,
    initiator: bool,
) -> Result<(SendStream, RecvStream), NetError> {
    let (s1, r1) = if initiator {
        let (mut s, r) = conn
            .open_bi()
            .await
            .map_err(|e| NetError::Transport(e.to_string()))?;
        s.write_all(&[1u8])
            .await
            .map_err(|e| NetError::Transport(e.to_string()))?;
        (s, r)
    } else {
        let (s, mut r) = conn
            .accept_bi()
            .await
            .map_err(|e| NetError::Transport(e.to_string()))?;
        let mut b = [0u8; 1];
        r.read_exact(&mut b)
            .await
            .map_err(|e| NetError::Transport(e.to_string()))?;
        (s, r)
    };
    let _ = s1.set_priority(PRIO_BULK);
    Ok((s1, r1))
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

#[allow(
    clippy::too_many_arguments,
    reason = "explicit lane and close-reason handles"
)]
async fn pump_outbound(
    local_id: NodeId,
    remote_tid: TopicId,
    mut sub: Subscription,
    conn: Connection,
    tx: mpsc::Sender<LaneMsg>,
    sem: Arc<Semaphore>,
    dropped_dgrams: Arc<AtomicU64>,
    is_bulk: bool,
    close_reason: Arc<AtomicU8>,
) {
    while let Some(ev) = sub.recv().await {
        let f = match ev {
            RecvEvent::Frame(f) => f,
            RecvEvent::Lagged(_) => {
                if !is_bulk {
                    close_local(&conn, &close_reason, 503, CLOSE_PROTOCOL, b"control lagged");
                    break;
                }
                continue;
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
        if (f.flags & FLAG_UNRELIABLE_OK) != 0 {
            let fit = conn
                .max_datagram_size()
                .is_some_and(|m| m >= HEADER_LEN + packed.len());
            if !fit
                || encode_datagram_frame(&hdr, &packed)
                    .map_or(true, |dg| conn.send_datagram(dg).is_err())
            {
                dropped_dgrams.fetch_add(1, Ordering::Relaxed);
            }
            continue;
        }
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
        let plen = hdr.payload_len as usize;
        if plen > MAX_PAYLOAD_LEN as usize {
            close_local(
                &conn,
                &close_reason,
                413,
                CLOSE_PROTOCOL,
                b"payload too large",
            );
            break;
        }
        let mut pl = BytesMut::zeroed(plen);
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

async fn pump_inbound_datagrams(
    peer_id: NodeId,
    conn: Connection,
    inbound: Arc<HashMap<TopicId, Arc<TopicRing>>>,
    close_reason: Arc<AtomicU8>,
) {
    while let Ok(dgram) = conn.read_datagram().await {
        let Ok((hdr, payload)) = decode_datagram_frame(dgram) else {
            continue;
        };
        if hdr.kind == FrameKind::Data
            && !deliver_inbound(peer_id, &conn, &close_reason, hdr, payload, &inbound)
        {
            break;
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "explicit bridge supervision handles"
)]
async fn supervise(
    mut ctx: BridgeCtx,
    peer_id: NodeId,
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
    let exp = Instant::now() + Duration::from_secs(exp_unix_s.saturating_sub(now_s));
    let tid = vt.ticket_id();
    let mut paths = conn.paths_stream();
    let rev_watch = async {
        let mut wall_tick = tokio::time::interval(Duration::from_secs(1));
        loop {
            tokio::select! {
                changed = ctx.rev_rx.changed() => {
                    if changed.is_err() {
                        return DisconnectReason::Closed;
                    }
                    if ctx.revocations.is_revoked(&tid) {
                        return DisconnectReason::Revoked;
                    }
                }
                _ = wall_tick.tick() => {
                    let cur_s = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs());
                    if cur_s >= exp_unix_s {
                        return DisconnectReason::Expired;
                    }
                }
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
        res = async {
            let mut last_direct: Option<bool> = None;
            while let Some(p) = paths
                .wait_any(|p| p.is_selected() && last_direct != Some(p.is_ip()))
                .await
            {
                let is_direct = p.is_ip();
                last_direct = Some(is_direct);
                let _ = ctx.events_tx.send(PeerEvent::PathChanged {
                    peer_id,
                    is_direct,
                    rtt_ms: p.rtt().as_millis().min(u32::MAX as u128) as u32,
                });
            }
        } => { let () = res; DisconnectReason::Closed }
    };

    drop(_task_guard);
    conn.close(0u32.into(), b"closed");
    let _ = ctx.events_tx.send(PeerEvent::Disconnected(peer_id, reason));
    reason
}
