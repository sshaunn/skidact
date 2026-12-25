use std::time::Duration;

use iroh::endpoint::{ApplicationClose, Connection, ConnectionError, SendStream, VarInt};
use skidact_core::auth::{
    AuthError, NodeId, RevocationSet, UnverifiedTicket, VerifiedTicket, FLAG_ONE_TIME,
    MAX_TICKET_BYTES,
};
use tokio::time::timeout;

use crate::rpc::RPC_PRIORITY;
use crate::NetError;

const ACK_OK: u8 = 0;
const ACK_REJECTED: u8 = 1;
const ACK_EXPIRED: u8 = 2;
const ACK_DRAIN_WAIT: Duration = Duration::from_millis(200);

async fn send_ack_and_wait(mut s0: SendStream, code: u8) {
    if s0.write_all(&[code]).await.is_ok() && s0.finish().is_ok() {
        let _ = timeout(ACK_DRAIN_WAIT, s0.stopped()).await;
    }
}

/// Client-side stream-#0 capability presentation (`SKTK`) with 1-byte host ACK.
pub(crate) async fn client_handshake(
    conn: &Connection,
    ticket_bytes: &[u8],
    io_timeout: Duration,
) -> Result<(), NetError> {
    if ticket_bytes.is_empty() || ticket_bytes.len() > MAX_TICKET_BYTES {
        return Err(NetError::Protocol("invalid ticket length".into()));
    }
    timeout(io_timeout, async {
        let (mut s0, mut r0) = conn
            .open_bi()
            .await
            .map_err(|e| NetError::Transport(e.to_string()))?;
        let _ = s0.set_priority(RPC_PRIORITY);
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
            Err(e) => match conn.close_reason() {
                Some(ConnectionError::ApplicationClosed(ApplicationClose {
                    error_code, ..
                })) if error_code == VarInt::from_u32(503) => Err(NetError::CapacityExceeded),
                Some(ConnectionError::ApplicationClosed(ApplicationClose {
                    error_code, ..
                })) if error_code == VarInt::from_u32(401) => {
                    Err(NetError::Auth(AuthError::Expired))
                }
                Some(ConnectionError::ApplicationClosed(ApplicationClose {
                    error_code, ..
                })) if error_code == VarInt::from_u32(403) => {
                    Err(NetError::Rejected(format!("handshake rejected: {e}")))
                }
                _ => Err(NetError::Transport(format!("handshake read failed: {e}"))),
            },
        }
    })
    .await
    .map_err(|_| NetError::Timeout)?
}

/// Host-side stream-#0 verification of the client's `SKTK` capability ticket with 1-byte ACK.
pub(crate) async fn host_handshake(
    conn: &Connection,
    issuers: &[[u8; 32]],
    peer_id: NodeId,
    revocations: &RevocationSet,
    io_timeout: Duration,
) -> Result<VerifiedTicket, NetError> {
    timeout(io_timeout, async {
        let (mut s0, mut r0) = conn
            .accept_bi()
            .await
            .map_err(|e| NetError::Transport(e.to_string()))?;
        let _ = s0.set_priority(RPC_PRIORITY);
        let mut len_b = [0u8; 4];
        if let Err(e) = r0.read_exact(&mut len_b).await {
            send_ack_and_wait(s0, ACK_REJECTED).await;
            return Err(NetError::Transport(e.to_string()));
        }
        let len = u32::from_le_bytes(len_b) as usize;
        if len == 0 || len > MAX_TICKET_BYTES {
            send_ack_and_wait(s0, ACK_REJECTED).await;
            return Err(NetError::Protocol("invalid handshake ticket length".into()));
        }
        let mut buf = vec![0u8; len];
        if let Err(e) = r0.read_exact(&mut buf).await {
            send_ack_and_wait(s0, ACK_REJECTED).await;
            return Err(NetError::Transport(e.to_string()));
        }
        let now_s = match crate::codec::now_unix_s() {
            Ok(s) => s,
            Err(e) => {
                send_ack_and_wait(s0, ACK_REJECTED).await;
                return Err(NetError::Auth(e));
            }
        };
        let uv = match UnverifiedTicket::decode(&buf) {
            Ok(uv) => uv,
            Err(e) => {
                send_ack_and_wait(s0, ACK_REJECTED).await;
                return Err(NetError::Auth(e));
            }
        };
        if (uv.flags() & FLAG_ONE_TIME) != 0 {
            send_ack_and_wait(s0, ACK_REJECTED).await;
            return Err(NetError::Auth(AuthError::PolicyDenied));
        }
        let issuer = uv.issuer_pk();
        let res = if issuers.contains(&issuer) {
            uv.verify(&issuer, &peer_id.0, now_s, false, revocations, false)
        } else {
            Err(AuthError::WrongIssuer)
        };
        match res {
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
                send_ack_and_wait(s0, code).await;
                Err(NetError::Auth(e))
            }
        }
    })
    .await
    .map_err(|_| NetError::Timeout)?
}
