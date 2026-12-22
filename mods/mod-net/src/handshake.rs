use std::collections::HashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use iroh::endpoint::{Connection, RecvStream, SendStream};
use skidact_auth::{NodeId, UnverifiedTicket, VerifiedTicket};
use skidact_bus::TopicRing;
use skidact_wire::TopicId;
use tokio::time::timeout;

use crate::bridge::BridgeCtx;
use crate::wire_ext::{
    decode_hello, encode_hello, BridgeHello, MAX_HELLO_BYTES, PERM_PUB, PERM_SUB,
};
use crate::NetError;

const PRIO_CONTROL: i32 = 10;

pub(crate) struct HandshakeResult {
    pub peer_vt: VerifiedTicket,
    pub inbound: HashMap<TopicId, Arc<TopicRing>>,
    pub outbound: Vec<(TopicId, Arc<TopicRing>)>,
}

pub(crate) async fn run_handshake(
    ctx: &BridgeCtx,
    peer_id: NodeId,
    conn: &Connection,
    local_ticket: Vec<u8>,
    local_entries: &[(TopicId, String, Arc<TopicRing>)],
    initiator: bool,
) -> Result<(SendStream, RecvStream, HandshakeResult), NetError> {
    timeout(ctx.cfg.io_timeout, async {
        let (mut s0, mut r0) = if initiator {
            conn.open_bi().await
        } else {
            conn.accept_bi().await
        }
        .map_err(|e| NetError::Transport(e.to_string()))?;
        let _ = s0.set_priority(PRIO_CONTROL);
        let res = negotiate(
            ctx,
            peer_id,
            &mut s0,
            &mut r0,
            local_ticket,
            local_entries,
            initiator,
        )
        .await?;
        Ok((s0, r0, res))
    })
    .await
    .map_err(|_| NetError::Timeout)?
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
    if len > MAX_HELLO_BYTES {
        return Err(NetError::Protocol("hello too large".into()));
    }
    let mut buf = vec![0u8; len];
    recv.read_exact(&mut buf)
        .await
        .map_err(|e| NetError::Transport(e.to_string()))?;
    decode_hello(&buf)
}

async fn negotiate(
    ctx: &BridgeCtx,
    peer_id: NodeId,
    send: &mut SendStream,
    recv: &mut RecvStream,
    local_ticket: Vec<u8>,
    local_entries: &[(TopicId, String, Arc<TopicRing>)],
    initiator: bool,
) -> Result<HandshakeResult, NetError> {
    let local_by_name: HashMap<&str, (TopicId, &Arc<TopicRing>)> = local_entries
        .iter()
        .map(|(tid, n, r)| (n.as_str(), (*tid, r)))
        .collect();
    let mut inbound = HashMap::new();
    let mut outbound = Vec::new();

    if initiator {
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
        for (rtid, perms, name) in reply.topics {
            if let Some(&(ltid, ring)) = local_by_name.get(name.as_str()) {
                if (perms & PERM_SUB) != 0 && vt.can_pub(&name) {
                    inbound.insert(ltid, Arc::clone(ring));
                }
                if (perms & PERM_PUB) != 0 && vt.can_sub(&name) {
                    outbound.push((rtid, Arc::clone(ring)));
                }
            }
        }
        return Ok(HandshakeResult {
            peer_vt: vt,
            inbound,
            outbound,
        });
    }

    let req = read_hello(recv).await?;
    let vt = verify_peer_ticket(ctx, peer_id, &req.ticket)?;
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
                outbound.push((rtid, Arc::clone(ring)));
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
    Ok(HandshakeResult {
        peer_vt: vt,
        inbound,
        outbound,
    })
}
