use std::time::{SystemTime, UNIX_EPOCH};

use iroh::endpoint::{Connection, RecvStream, SendStream};
use skidact_auth::{NodeId, RevocationSet, UnverifiedTicket, VerifiedTicket};
use tokio::time::timeout;

use crate::{NetConfig, NetError};

const PRIO_CONTROL: i32 = 10;
const MAX_HELLO_BYTES: usize = 8192;

pub(crate) async fn run_handshake(
    local_id: NodeId,
    cfg: &NetConfig,
    revocations: &RevocationSet,
    peer_id: NodeId,
    conn: &Connection,
    local_ticket: Vec<u8>,
    initiator: bool,
) -> Result<(SendStream, RecvStream, VerifiedTicket), NetError> {
    timeout(cfg.io_timeout, async {
        let (mut s0, mut r0) = if initiator {
            conn.open_bi().await
        } else {
            conn.accept_bi().await
        }
        .map_err(|e| NetError::Transport(e.to_string()))?;
        let _ = s0.set_priority(PRIO_CONTROL);

        let peer_raw = if initiator {
            write_ticket(&mut s0, &local_ticket).await?;
            read_ticket(&mut r0).await?
        } else {
            let raw = read_ticket(&mut r0).await?;
            write_ticket(&mut s0, &local_ticket).await?;
            raw
        };

        let vt = verify_peer_ticket(local_id, cfg, revocations, peer_id, &peer_raw)?;
        Ok((s0, r0, vt))
    })
    .await
    .map_err(|_| NetError::Timeout)?
}

fn verify_peer_ticket(
    local_id: NodeId,
    cfg: &NetConfig,
    revocations: &RevocationSet,
    peer_id: NodeId,
    raw: &[u8],
) -> Result<VerifiedTicket, NetError> {
    let issuer = cfg.ticket_issuer.unwrap_or(local_id.0);
    let now_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let uv = UnverifiedTicket::decode(raw)?;
    Ok(uv.verify(&issuer, &peer_id.0, now_s, &cfg.verify_policy, revocations)?)
}

async fn write_ticket(send: &mut SendStream, bytes: &[u8]) -> Result<(), NetError> {
    if bytes.len() > MAX_HELLO_BYTES {
        return Err(NetError::Protocol("ticket too large".into()));
    }
    send.write_all(&(bytes.len() as u32).to_le_bytes())
        .await
        .map_err(|e| NetError::Transport(e.to_string()))?;
    send.write_all(bytes)
        .await
        .map_err(|e| NetError::Transport(e.to_string()))?;
    Ok(())
}

async fn read_ticket(recv: &mut RecvStream) -> Result<Vec<u8>, NetError> {
    let mut len_b = [0u8; 4];
    recv.read_exact(&mut len_b)
        .await
        .map_err(|e| NetError::Transport(e.to_string()))?;
    let len = u32::from_le_bytes(len_b) as usize;
    if len == 0 || len > MAX_HELLO_BYTES {
        return Err(NetError::Protocol("invalid handshake ticket length".into()));
    }
    let mut buf = vec![0u8; len];
    recv.read_exact(&mut buf)
        .await
        .map_err(|e| NetError::Transport(e.to_string()))?;
    Ok(buf)
}
