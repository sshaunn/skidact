use std::collections::HashMap;
use std::sync::Arc;

use bytes::{Bytes, BytesMut};
use iroh::endpoint::{Connection, RecvStream, SendStream};
use skidact_auth::NodeId;
use skidact_bus::{Bus, RecvEvent, SubMode, Subscription, TopicRing};
use skidact_wire::{FrameHeader, FrameKind, TopicId, FLAG_UNRELIABLE_OK, HEADER_LEN};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

use crate::wire_ext::{
    decode_datagram_frame, decode_topic_map, encode_datagram_frame, encode_topic_map,
    extract_origin_tlv, pack_origin_tlv, ORIGIN_TLV_LEN,
};
use crate::NetError;

const MAX_HANDSHAKE_MAP_BYTES: usize = 64 * 1024;

/// Active bidirectional QUIC bridge to an authenticated remote `skidact` peer.
pub struct PeerBridge {
    peer_id: NodeId,
    conn: Connection,
    tasks: Vec<JoinHandle<()>>,
}

impl PeerBridge {
    pub fn peer_id(&self) -> NodeId {
        self.peer_id
    }

    pub async fn shutdown(self) {
        for h in self.tasks {
            h.abort();
        }
        self.conn.close(0u32.into(), b"shutdown");
    }

    pub(crate) async fn start(
        local_id: NodeId,
        peer_id: NodeId,
        conn: Connection,
        bus: Arc<Bus>,
        bridge_topics: &[String],
        initiator: bool,
    ) -> Result<Self, NetError> {
        let mut local_entries = Vec::with_capacity(bridge_topics.len());
        let mut map_pairs = Vec::with_capacity(bridge_topics.len());
        for name in bridge_topics {
            let (tid, ring) = bus.get_or_create_topic(name)?;
            local_entries.push((tid, name.clone(), ring));
            map_pairs.push((tid, name.clone()));
        }
        let (mut send, mut recv) = if initiator {
            conn.open_bi()
                .await
                .map_err(|e| NetError::Transport(e.to_string()))?
        } else {
            conn.accept_bi()
                .await
                .map_err(|e| NetError::Transport(e.to_string()))?
        };
        let encoded_map = encode_topic_map(&map_pairs)?;
        let remote_map = exchange_maps(&mut send, &mut recv, &encoded_map, initiator).await?;

        let mut remote_by_name: HashMap<String, TopicId> = HashMap::new();
        for (rtid, name) in remote_map {
            remote_by_name.insert(name, rtid);
        }
        let mut inbound_map: HashMap<TopicId, Arc<TopicRing>> = HashMap::new();
        let mut bridged_subs: Vec<(TopicId, Subscription)> = Vec::new();
        for (ltid, name, ring) in local_entries {
            if let Some(&rtid) = remote_by_name.get(&name) {
                inbound_map.insert(ltid, Arc::clone(&ring));
                bridged_subs.push((rtid, ring.subscribe(SubMode::Latest)));
            }
        }

        let shared_send = Arc::new(Mutex::new(send));
        let inbound_arc = Arc::new(inbound_map);
        let mut tasks = Vec::with_capacity(bridged_subs.len() + 2);
        for (remote_tid, sub) in bridged_subs {
            tasks.push(tokio::spawn(pump_outbound(
                local_id,
                peer_id,
                remote_tid,
                sub,
                conn.clone(),
                Arc::clone(&shared_send),
            )));
        }
        tasks.push(tokio::spawn(pump_inbound_stream(
            local_id,
            recv,
            Arc::clone(&inbound_arc),
        )));
        tasks.push(tokio::spawn(pump_inbound_datagrams(
            local_id,
            conn.clone(),
            inbound_arc,
        )));
        Ok(Self {
            peer_id,
            conn,
            tasks,
        })
    }
}

async fn write_map(send: &mut SendStream, bytes: &[u8]) -> Result<(), NetError> {
    let len_b = (bytes.len() as u32).to_le_bytes();
    send.write_all(&len_b)
        .await
        .map_err(|e| NetError::Transport(e.to_string()))?;
    send.write_all(bytes)
        .await
        .map_err(|e| NetError::Transport(e.to_string()))?;
    Ok(())
}

async fn read_map(recv: &mut RecvStream) -> Result<Vec<(TopicId, String)>, NetError> {
    let mut len_b = [0u8; 4];
    recv.read_exact(&mut len_b)
        .await
        .map_err(|e| NetError::Transport(e.to_string()))?;
    let len = u32::from_le_bytes(len_b) as usize;
    if len > MAX_HANDSHAKE_MAP_BYTES {
        return Err(NetError::Protocol("topic map too large".into()));
    }
    let mut buf = vec![0u8; len];
    recv.read_exact(&mut buf)
        .await
        .map_err(|e| NetError::Transport(e.to_string()))?;
    decode_topic_map(&buf)
}

async fn exchange_maps(
    send: &mut SendStream,
    recv: &mut RecvStream,
    local: &[u8],
    initiator: bool,
) -> Result<Vec<(TopicId, String)>, NetError> {
    if initiator {
        write_map(send, local).await?;
        read_map(recv).await
    } else {
        let remote = read_map(recv).await?;
        write_map(send, local).await?;
        Ok(remote)
    }
}

async fn pump_outbound(
    local_id: NodeId,
    peer_id: NodeId,
    remote_tid: TopicId,
    mut sub: Subscription,
    conn: Connection,
    send: Arc<Mutex<SendStream>>,
) {
    while let Some(ev) = sub.recv().await {
        let RecvEvent::Frame(f) = ev else { continue };
        let Ok((origin, user_pl)) = extract_origin_tlv(f.ext_len, &f.payload) else {
            continue;
        };
        if origin == Some(peer_id) {
            continue;
        }
        let stamp = origin.unwrap_or(local_id);
        let packed = pack_origin_tlv(&stamp, &user_pl);
        let hdr = FrameHeader {
            kind: FrameKind::Data,
            flags: f.flags,
            ext_len: ORIGIN_TLV_LEN,
            topic_id: remote_tid,
            payload_len: packed.len() as u32,
            seq: f.seq,
        };
        if (f.flags & FLAG_UNRELIABLE_OK) != 0
            && conn
                .max_datagram_size()
                .is_some_and(|m| m >= HEADER_LEN + packed.len())
        {
            if let Ok(dgram) = encode_datagram_frame(&hdr, &packed) {
                if conn.send_datagram(dgram).is_ok() {
                    continue;
                }
            }
        }
        let mut raw_hdr = [0u8; HEADER_LEN];
        if hdr.encode(&mut raw_hdr).is_err() {
            continue;
        }
        let mut guard = send.lock().await;
        if guard.write_all(&raw_hdr).await.is_err() || guard.write_all(&packed).await.is_err() {
            break;
        }
    }
}

fn deliver_inbound(
    local_id: NodeId,
    hdr: FrameHeader,
    payload: Bytes,
    inbound: &HashMap<TopicId, Arc<TopicRing>>,
) {
    let Ok((origin, _)) = extract_origin_tlv(hdr.ext_len, &payload) else {
        return;
    };
    if origin == Some(local_id) {
        return;
    }
    if let Some(ring) = inbound.get(&hdr.topic_id) {
        let _ = ring.publish(hdr.flags, hdr.ext_len, payload);
    }
}

async fn pump_inbound_stream(
    local_id: NodeId,
    mut recv: RecvStream,
    inbound: Arc<HashMap<TopicId, Arc<TopicRing>>>,
) {
    let mut hdr_buf = [0u8; HEADER_LEN];
    loop {
        if recv.read_exact(&mut hdr_buf).await.is_err() {
            break;
        }
        let Ok(hdr) = FrameHeader::decode(&hdr_buf) else {
            break;
        };
        let plen = hdr.payload_len as usize;
        let mut pl = BytesMut::zeroed(plen);
        if recv.read_exact(&mut pl).await.is_err() {
            break;
        }
        deliver_inbound(local_id, hdr, pl.freeze(), &inbound);
    }
}

async fn pump_inbound_datagrams(
    local_id: NodeId,
    conn: Connection,
    inbound: Arc<HashMap<TopicId, Arc<TopicRing>>>,
) {
    while let Ok(dgram) = conn.read_datagram().await {
        if let Ok((hdr, payload)) = decode_datagram_frame(dgram) {
            deliver_inbound(local_id, hdr, payload, &inbound);
        }
    }
}
