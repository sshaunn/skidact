use std::time::{Duration, SystemTime, UNIX_EPOCH};

use iroh::endpoint::Connection;
use skidact_core::auth::{AuthError, NodeId, RevocationSet, UnverifiedTicket, VerifiedTicket};
use tokio::time::timeout;

use crate::NetError;

const MAX_HELLO_BYTES: usize = 8192;
const ACK_OK: u8 = 0;
const ACK_REJECTED: u8 = 1;
const ACK_EXPIRED: u8 = 2;

/// Client-side stream-#0 capability presentation (`SKTK`) with 1-byte host ACK.
pub(crate) async fn client_handshake(
    conn: &Connection,
    ticket_bytes: &[u8],
    io_timeout: Duration,
) -> Result<(), NetError> {
    if ticket_bytes.is_empty() || ticket_bytes.len() > MAX_HELLO_BYTES {
        return Err(NetError::Protocol("invalid ticket length".into()));
    }
    timeout(io_timeout, async {
        let (mut s0, mut r0) = conn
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

        let mut ack = [0u8; 1];
        match r0.read_exact(&mut ack).await {
            Ok(()) => match ack[0] {
                ACK_OK => Ok(()),
                ACK_EXPIRED => Err(NetError::Auth(AuthError::Expired)),
                _ => Err(NetError::Rejected("handshake rejected".into())),
            },
            Err(e) => Err(NetError::Rejected(format!("handshake rejected: {e}"))),
        }
    })
    .await
    .map_err(|_| NetError::Timeout)?
}

/// Host-side stream-#0 verification of the client's `SKTK` capability ticket with 1-byte ACK.
pub(crate) async fn host_handshake(
    conn: &Connection,
    issuer: &[u8; 32],
    peer_id: NodeId,
    revocations: &RevocationSet,
    io_timeout: Duration,
) -> Result<VerifiedTicket, NetError> {
    timeout(io_timeout, async {
        let (mut s0, mut r0) = conn
            .accept_bi()
            .await
            .map_err(|e| NetError::Transport(e.to_string()))?;
        let mut len_b = [0u8; 4];
        if let Err(e) = r0.read_exact(&mut len_b).await {
            let _ = s0.write_all(&[ACK_REJECTED]).await;
            let _ = s0.finish();
            return Err(NetError::Transport(e.to_string()));
        }
        let len = u32::from_le_bytes(len_b) as usize;
        if len == 0 || len > MAX_HELLO_BYTES {
            let _ = s0.write_all(&[ACK_REJECTED]).await;
            let _ = s0.finish();
            return Err(NetError::Protocol("invalid handshake ticket length".into()));
        }
        let mut buf = vec![0u8; len];
        if let Err(e) = r0.read_exact(&mut buf).await {
            let _ = s0.write_all(&[ACK_REJECTED]).await;
            let _ = s0.finish();
            return Err(NetError::Transport(e.to_string()));
        }
        let now_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let uv = match UnverifiedTicket::decode(&buf) {
            Ok(uv) => uv,
            Err(e) => {
                let _ = s0.write_all(&[ACK_REJECTED]).await;
                let _ = s0.finish();
                return Err(NetError::Auth(e));
            }
        };
        match uv.verify(issuer, &peer_id.0, now_s, false, revocations, true) {
            Ok(vt) => {
                s0.write_all(&[ACK_OK])
                    .await
                    .map_err(|e| NetError::Transport(e.to_string()))?;
                s0.finish()
                    .map_err(|e| NetError::Transport(e.to_string()))?;
                Ok(vt)
            }
            Err(e) => {
                let code = if matches!(e, AuthError::Expired) {
                    ACK_EXPIRED
                } else {
                    ACK_REJECTED
                };
                let _ = s0.write_all(&[code]).await;
                let _ = s0.finish();
                Err(NetError::Auth(e))
            }
        }
    })
    .await
    .map_err(|_| NetError::Timeout)?
}
