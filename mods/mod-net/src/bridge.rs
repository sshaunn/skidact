use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::{Bytes, BytesMut};
use iroh::endpoint::{Connection, RecvStream, SendStream};
use skidact_auth::{NodeId, RevocationSet, UnverifiedTicket, VerifiedTicket};
use skidact_bus::{Bus, RecvEvent, SubMode, Subscription, TopicRing};
use skidact_wire::{
    FrameHeader, FrameKind, TopicId, FLAG_UNRELIABLE_OK, HEADER_LEN, MAX_PAYLOAD_LEN,
};
use tokio::sync::{broadcast, mpsc, watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::{timeout, timeout_at, Instant};

use crate::wire_ext::{
    decode_datagram_frame, decode_hello, encode_datagram_frame, encode_hello, extract_origin_tlv,
    pack_origin_tlv, BridgeHello, PERM_PUB, PERM_SUB,
};
use crate::{DisconnectReason, NetConfig, NetError, PeerEvent};

const MAX_HANDSHAKE_LEN: usize = 64 * 1024;
const PRIO_CONTROL: i32 = 10;
const PRIO_BULK: i32 = 0;

pub(crate) struct BridgeCtx {
    pub local_id: NodeId,
    pub bus: Arc<Bus>,
    pub revocations: Arc<RevocationSet>,
    pub rev_rx: watch::Receiver<u64>,
    pub events_tx: broadcast::Sender<PeerEvent>,
    pub cfg: NetConfig,
}

type LaneMsg = (FrameHeader, Bytes, Option<OwnedSemaphorePermit>);

/// Active bidirectional QUIC bridge to an authenticated remote `skidact` peer.
pub struct PeerBridge {
    peer_id: NodeId,
    conn: Connection,
    dropped_datagrams: Arc<AtomicU64>,
    supervisor: JoinHandle<()>,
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
    ) -> Result<Self, NetError> {
        let mut local_entries = Vec::with_capacity(ctx.cfg.bridge_topics.len());
        for name in &ctx.cfg.bridge_topics {
            let (tid, ring) = ctx.bus.get_or_create_topic(name)?;
            local_entries.push((tid, name.clone(), ring));
        }

        let hs = timeout(ctx.cfg.handshake_timeout, async {
            let (mut s0, mut r0) = if initiator {
                conn.open_bi().await
            } else {
                conn.accept_bi().await
            }
            .map_err(|e| NetError::Transport(e.to_string()))?;
            let _ = s0.set_priority(PRIO_CONTROL);
            if initiator {
                negotiate_initiator(
                    &ctx,
                    peer_id,
                    &mut s0,
                    &mut r0,
                    local_ticket,
                    &local_entries,
                )
                .await
                .map(|x| (s0, r0, x))
            } else {
                negotiate_acceptor(
                    &ctx,
                    peer_id,
                    &mut s0,
                    &mut r0,
                    local_ticket,
                    &local_entries,
                )
                .await
                .map(|x| (s0, r0, x))
            }
        })
        .await
        .map_err(|_| NetError::Timeout)??;

        let (s0, r0, (peer_vt, inbound_map, outbound)) = hs;
        let has_bulk = outbound
            .iter()
            .any(|(_, n, _)| ctx.cfg.bulk_topics.contains(n));
        let (bulk_send, bulk_recv) = if has_bulk || !ctx.cfg.bulk_topics.is_empty() {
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
            (Some(s1), Some(r1))
        } else {
            (None, None)
        };

        let (lane0_tx, lane0_rx) = mpsc::channel::<LaneMsg>(ctx.cfg.max_egress_msgs);
        let (lane1_tx, lane1_rx) = mpsc::channel::<LaneMsg>(ctx.cfg.max_egress_msgs);
        let egress_sem = Arc::new(Semaphore::new(ctx.cfg.max_egress_bytes));
        let dropped_datagrams = Arc::new(AtomicU64::new(0));
        let inbound_arc = Arc::new(inbound_map);

        let mut tasks = Vec::with_capacity(outbound.len() + 6);
        tasks.push(tokio::spawn(run_writer(
            s0,
            lane0_rx,
            conn.clone(),
            ctx.cfg.write_stall_timeout,
            ctx.events_tx.clone(),
            peer_id,
        )));
        if let Some(s1) = bulk_send {
            tasks.push(tokio::spawn(run_writer(
                s1,
                lane1_rx,
                conn.clone(),
                ctx.cfg.write_stall_timeout,
                ctx.events_tx.clone(),
                peer_id,
            )));
        }
        for (rtid, name, ring) in outbound {
            let tx = if ctx.cfg.bulk_topics.contains(&name) {
                lane1_tx.clone()
            } else {
                lane0_tx.clone()
            };
            tasks.push(tokio::spawn(pump_outbound(
                ctx.local_id,
                rtid,
                ring.subscribe(SubMode::Latest),
                conn.clone(),
                tx,
                Arc::clone(&egress_sem),
                Arc::clone(&dropped_datagrams),
            )));
        }
        tasks.push(tokio::spawn(pump_inbound_stream(
            peer_id,
            r0,
            conn.clone(),
            Arc::clone(&inbound_arc),
            ctx.cfg.partial_frame_timeout,
        )));
        if let Some(r1) = bulk_recv {
            tasks.push(tokio::spawn(pump_inbound_stream(
                peer_id,
                r1,
                conn.clone(),
                Arc::clone(&inbound_arc),
                ctx.cfg.partial_frame_timeout,
            )));
        }
        tasks.push(tokio::spawn(pump_inbound_datagrams(
            peer_id,
            conn.clone(),
            inbound_arc,
        )));

        let _ = ctx.events_tx.send(PeerEvent::Connected(peer_id));
        let supervisor = tokio::spawn(supervise(
            ctx,
            peer_id,
            peer_vt,
            conn.clone(),
            tasks,
            peer_permit,
        ));
        Ok(Self {
            peer_id,
            conn,
            dropped_datagrams,
            supervisor,
        })
    }
}

fn verify_peer_ticket(
    ctx: &BridgeCtx,
    peer_id: NodeId,
    raw: &[u8],
) -> Result<VerifiedTicket, NetError> {
    let issuer = ctx.cfg.ticket_issuer.unwrap_or(ctx.local_id.0);
    let now_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let uv = UnverifiedTicket::decode(raw)?;
    Ok(uv.verify(
        &issuer,
        &peer_id.0,
        now_s,
        &ctx.cfg.verify_policy,
        &ctx.revocations,
    )?)
}

async fn write_frame_raw(send: &mut SendStream, bytes: &[u8]) -> Result<(), NetError> {
    send.write_all(&(bytes.len() as u32).to_le_bytes())
        .await
        .map_err(|e| NetError::Transport(e.to_string()))?;
    send.write_all(bytes)
        .await
        .map_err(|e| NetError::Transport(e.to_string()))?;
    Ok(())
}

async fn read_hello(recv: &mut RecvStream) -> Result<BridgeHello, NetError> {
    let mut len_b = [0u8; 4];
    recv.read_exact(&mut len_b)
        .await
        .map_err(|e| NetError::Transport(e.to_string()))?;
    let len = u32::from_le_bytes(len_b) as usize;
    if len > MAX_HANDSHAKE_LEN {
        return Err(NetError::Protocol("hello too large".into()));
    }
    let mut buf = vec![0u8; len];
    recv.read_exact(&mut buf)
        .await
        .map_err(|e| NetError::Transport(e.to_string()))?;
    decode_hello(&buf)
}

type HandshakeResult = (
    VerifiedTicket,
    HashMap<TopicId, Arc<TopicRing>>,
    Vec<(TopicId, String, Arc<TopicRing>)>,
);

async fn negotiate_initiator(
    ctx: &BridgeCtx,
    peer_id: NodeId,
    send: &mut SendStream,
    recv: &mut RecvStream,
    local_ticket: Vec<u8>,
    local_entries: &[(TopicId, String, Arc<TopicRing>)],
) -> Result<HandshakeResult, NetError> {
    let topics = local_entries
        .iter()
        .map(|(tid, n, _)| (*tid, PERM_PUB | PERM_SUB, n.clone()))
        .collect();
    write_frame_raw(
        send,
        &encode_hello(&BridgeHello {
            ticket: local_ticket,
            topics,
        })?,
    )
    .await?;
    let reply = read_hello(recv).await?;
    let vt = verify_peer_ticket(ctx, peer_id, &reply.ticket)?;

    let local_by_name: HashMap<&str, (TopicId, &Arc<TopicRing>)> = local_entries
        .iter()
        .map(|(tid, n, r)| (n.as_str(), (*tid, r)))
        .collect();
    let mut inbound = HashMap::new();
    let mut outbound = Vec::new();
    for (rtid, perms, name) in reply.topics {
        if let Some(&(ltid, ring)) = local_by_name.get(name.as_str()) {
            let allow_in =
                (perms & PERM_SUB) != 0 && (!ctx.cfg.require_mutual_ticket || vt.can_pub(&name));
            let allow_out =
                (perms & PERM_PUB) != 0 && (!ctx.cfg.require_mutual_ticket || vt.can_sub(&name));
            if allow_in {
                inbound.insert(ltid, Arc::clone(ring));
            }
            if allow_out {
                outbound.push((rtid, name, Arc::clone(ring)));
            }
        }
    }
    Ok((vt, inbound, outbound))
}

async fn negotiate_acceptor(
    ctx: &BridgeCtx,
    peer_id: NodeId,
    send: &mut SendStream,
    recv: &mut RecvStream,
    local_ticket: Vec<u8>,
    local_entries: &[(TopicId, String, Arc<TopicRing>)],
) -> Result<HandshakeResult, NetError> {
    let req = read_hello(recv).await?;
    let vt = verify_peer_ticket(ctx, peer_id, &req.ticket)?;
    let local_by_name: HashMap<&str, (TopicId, &Arc<TopicRing>)> = local_entries
        .iter()
        .map(|(tid, n, r)| (n.as_str(), (*tid, r)))
        .collect();

    let mut inbound = HashMap::new();
    let mut outbound = Vec::new();
    let mut granted = Vec::new();
    for (rtid, _req_perms, name) in req.topics {
        if let Some(&(ltid, ring)) = local_by_name.get(name.as_str()) {
            let mut perms = 0u8;
            if vt.can_pub(&name) {
                perms |= PERM_PUB;
                inbound.insert(ltid, Arc::clone(ring));
            }
            if vt.can_sub(&name) {
                perms |= PERM_SUB;
                outbound.push((rtid, name.clone(), Arc::clone(ring)));
            }
            if perms != 0 {
                granted.push((ltid, perms, name));
            }
        }
    }
    write_frame_raw(
        send,
        &encode_hello(&BridgeHello {
            ticket: local_ticket,
            topics: granted,
        })?,
    )
    .await?;
    Ok((vt, inbound, outbound))
}

async fn run_writer(
    mut send: SendStream,
    mut rx: mpsc::Receiver<LaneMsg>,
    conn: Connection,
    stall: Duration,
    events_tx: broadcast::Sender<PeerEvent>,
    peer_id: NodeId,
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
            let _ = events_tx.send(PeerEvent::Disconnected(
                peer_id,
                DisconnectReason::WriteStall,
            ));
            conn.close(408u32.into(), b"write stall");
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
    dropped_dgrams: Arc<AtomicU64>,
) {
    while let Some(ev) = sub.recv().await {
        let RecvEvent::Frame(f) = ev else { continue };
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
    hdr: FrameHeader,
    payload: Bytes,
    inbound: &HashMap<TopicId, Arc<TopicRing>>,
) -> bool {
    let Ok((origin, _)) = extract_origin_tlv(hdr.ext_len, &payload) else {
        conn.close(403u32.into(), b"bad tlv");
        return false;
    };
    if origin != Some(peer_id) {
        conn.close(403u32.into(), b"forged origin");
        return false;
    }
    let Some(ring) = inbound.get(&hdr.topic_id) else {
        conn.close(403u32.into(), b"unauthorized topic");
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
) {
    let mut hdr_buf = [0u8; HEADER_LEN];
    while recv.read_exact(&mut hdr_buf).await.is_ok() {
        let Ok(hdr) = FrameHeader::decode(&hdr_buf) else {
            conn.close(400u32.into(), b"bad header");
            break;
        };
        if hdr.kind != FrameKind::Data || !inbound.contains_key(&hdr.topic_id) {
            conn.close(403u32.into(), b"unauthorized topic");
            break;
        }
        let plen = hdr.payload_len as usize;
        if plen > MAX_PAYLOAD_LEN as usize {
            conn.close(413u32.into(), b"payload too large");
            break;
        }
        let mut pl = BytesMut::zeroed(plen);
        if timeout(partial_timeout, recv.read_exact(&mut pl))
            .await
            .map_or(true, |r| r.is_err())
        {
            conn.close(408u32.into(), b"frame timeout");
            break;
        }
        if !deliver_inbound(peer_id, &conn, hdr, pl.freeze(), &inbound) {
            break;
        }
    }
}

async fn pump_inbound_datagrams(
    peer_id: NodeId,
    conn: Connection,
    inbound: Arc<HashMap<TopicId, Arc<TopicRing>>>,
) {
    while let Ok(dgram) = conn.read_datagram().await {
        let Ok((hdr, payload)) = decode_datagram_frame(dgram) else {
            continue;
        };
        if hdr.kind == FrameKind::Data && !deliver_inbound(peer_id, &conn, hdr, payload, &inbound) {
            break;
        }
    }
}

async fn supervise(
    mut ctx: BridgeCtx,
    peer_id: NodeId,
    vt: VerifiedTicket,
    conn: Connection,
    tasks: Vec<JoinHandle<()>>,
    _permit: OwnedSemaphorePermit,
) {
    let now_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let exp = Instant::now() + Duration::from_secs(vt.expires_at_unix_s().saturating_sub(now_s));
    let tid = vt.ticket_id();
    let mut paths = conn.paths_stream();
    let rev_watch = async {
        while ctx.rev_rx.changed().await.is_ok() {
            if ctx.revocations.is_revoked(&tid) {
                return DisconnectReason::Revoked;
            }
        }
        DisconnectReason::Closed
    };

    let reason = tokio::select! {
        _ = conn.closed() => DisconnectReason::Closed,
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

    for h in tasks {
        h.abort();
    }
    conn.close(0u32.into(), b"closed");
    let _ = ctx.events_tx.send(PeerEvent::Disconnected(peer_id, reason));
}
