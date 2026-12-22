use std::time::{Duration, SystemTime, UNIX_EPOCH};

use iroh::endpoint::Connection;
use tokio::time::timeout;

use crate::auth::{NodeId, RevocationSet, UnverifiedTicket, VerifiedTicket};
use crate::net::NetError;

const MAX_HELLO_BYTES: usize = 8192;

/// Client-side stream-#0 capability presentation (`SKTK`).
pub(crate) async fn client_handshake(
    conn: &Connection,
    ticket_bytes: &[u8],
    io_timeout: Duration,
) -> Result<(), NetError> {
    if ticket_bytes.is_empty() || ticket_bytes.len() > MAX_HELLO_BYTES {
        return Err(NetError::Protocol("invalid ticket length".into()));
    }
    timeout(io_timeout, async {
        let (mut s0, _r0) = conn
            .open_bi()
            .await
            .map_err(|e| NetError::Transport(e.to_string()))?;
        s0.write_all(&(ticket_bytes.len() as u32).to_le_bytes())
            .await
            .map_err(|e| NetError::Transport(e.to_string()))?;
        s0.write_all(ticket_bytes)
            .await
            .map_err(|e| NetError::Transport(e.to_string()))?;
        s0.finish()
            .map_err(|e| NetError::Transport(e.to_string()))?;
        Ok(())
    })
    .await
    .map_err(|_| NetError::Timeout)?
}

/// Host-side stream-#0 verification of the client's `SKTK` capability ticket.
pub(crate) async fn host_handshake(
    conn: &Connection,
    issuer: &[u8; 32],
    peer_id: NodeId,
    revocations: &RevocationSet,
    io_timeout: Duration,
) -> Result<VerifiedTicket, NetError> {
    timeout(io_timeout, async {
        let (_s0, mut r0) = conn
            .accept_bi()
            .await
            .map_err(|e| NetError::Transport(e.to_string()))?;
        let mut len_b = [0u8; 4];
        r0.read_exact(&mut len_b)
            .await
            .map_err(|e| NetError::Transport(e.to_string()))?;
        let len = u32::from_le_bytes(len_b) as usize;
        if len == 0 || len > MAX_HELLO_BYTES {
            return Err(NetError::Protocol("invalid handshake ticket length".into()));
        }
        let mut buf = vec![0u8; len];
        r0.read_exact(&mut buf)
            .await
            .map_err(|e| NetError::Transport(e.to_string()))?;
        let now_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let uv = UnverifiedTicket::decode(&buf)?;
        Ok(uv.verify(issuer, &peer_id.0, now_s, false, revocations, true)?)
    })
    .await
    .map_err(|_| NetError::Timeout)?
}
