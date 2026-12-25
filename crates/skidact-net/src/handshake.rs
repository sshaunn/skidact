use std::time::Duration;

use iroh::endpoint::{
    ApplicationClose, Connection, ConnectionError, RecvStream, SendStream, VarInt,
};
use skidact_core::auth::{
    AuthError, NodeId, RevocationSet, UnverifiedTicket, VerifiedTicket, FLAG_ONE_TIME,
    MAX_TICKET_BYTES,
};
use tokio::time::timeout;

use crate::error_codes::{CAPACITY_EXCEEDED, EXPIRED, REVOKED};
use crate::rpc::RPC_PRIORITY;
use crate::NetError;

const HANDSHAKE_VER: u8 = 1;
const TAG_TICKET: u16 = 0x8001;
const CRITICAL_TAG_BIT: u16 = 0x8000;
const MAX_HANDSHAKE_TLVS: usize = 16;
const MAX_HANDSHAKE_BYTES: usize = MAX_TICKET_BYTES + 4096;

const ACK_OK: u8 = 0;
const ACK_REJECTED: u8 = 1;
const ACK_EXPIRED: u8 = 2;
const ACK_UNSUPPORTED_VERSION: u8 = 3;
const ACK_UNSUPPORTED_CRITICAL_TLV: u8 = 4;
const ACK_DRAIN_WAIT: Duration = Duration::from_millis(200);
const SKIP_CHUNK_BYTES: usize = 1024;

async fn send_ack_and_wait(mut s0: SendStream, code: u8) {
    if s0.write_all(&[HANDSHAKE_VER, code]).await.is_ok() && s0.finish().is_ok() {
        let _ = timeout(ACK_DRAIN_WAIT, s0.stopped()).await;
    }
}

async fn skip_bounded_bytes(recv: &mut RecvStream, mut len: usize) -> Result<(), NetError> {
    let mut chunk = [0u8; SKIP_CHUNK_BYTES];
    while len > 0 {
        let want = len.min(SKIP_CHUNK_BYTES);
        let slice = chunk
            .get_mut(..want)
            .ok_or_else(|| NetError::Protocol("skip bounds".into()))?;
        recv.read_exact(slice)
            .await
            .map_err(|e| NetError::Transport(e.to_string()))?;
        len -= want;
    }
    Ok(())
}

/// Client-side stream-#0 capability presentation (`SKTK`) via TLV v1 with 2-byte host ACK.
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
        let mut frame = Vec::with_capacity(6 + ticket_bytes.len());
        frame.push(HANDSHAKE_VER);
        frame.push(1); // tlv_count
        frame.extend_from_slice(&TAG_TICKET.to_le_bytes());
        frame.extend_from_slice(&(ticket_bytes.len() as u16).to_le_bytes());
        frame.extend_from_slice(ticket_bytes);
        s0.write_all(&frame)
            .await
            .map_err(|e| NetError::Transport(e.to_string()))?;
        s0.finish()
            .map_err(|e| NetError::Transport(e.to_string()))?;

        let mut ack = [0u8; 2];
        match r0.read_exact(&mut ack).await {
            Ok(()) => {
                if ack[0] != HANDSHAKE_VER {
                    return Err(NetError::Protocol(
                        "unsupported handshake ack version".into(),
                    ));
                }
                match ack[1] {
                    ACK_OK => Ok(()),
                    ACK_EXPIRED => Err(NetError::Auth(AuthError::Expired)),
                    ACK_UNSUPPORTED_VERSION => {
                        Err(NetError::Protocol("unsupported handshake version".into()))
                    }
                    ACK_UNSUPPORTED_CRITICAL_TLV => Err(NetError::Protocol(
                        "unsupported critical handshake TLV".into(),
                    )),
                    _ => Err(NetError::Rejected("handshake rejected".into())),
                }
            }
            Err(e) => match conn.close_reason() {
                Some(ConnectionError::ApplicationClosed(ApplicationClose {
                    error_code, ..
                })) if error_code == VarInt::from_u32(CAPACITY_EXCEEDED) => {
                    Err(NetError::CapacityExceeded)
                }
                Some(ConnectionError::ApplicationClosed(ApplicationClose {
                    error_code, ..
                })) if error_code == VarInt::from_u32(EXPIRED) => {
                    Err(NetError::Auth(AuthError::Expired))
                }
                Some(ConnectionError::ApplicationClosed(ApplicationClose {
                    error_code, ..
                })) if error_code == VarInt::from_u32(REVOKED) => {
                    Err(NetError::Rejected(format!("handshake rejected: {e}")))
                }
                _ => Err(NetError::Transport(format!("handshake read failed: {e}"))),
            },
        }
    })
    .await
    .map_err(|_| NetError::Timeout)?
}

async fn read_handshake_ticket(r0: &mut RecvStream) -> Result<Vec<u8>, (u8, NetError)> {
    let mut hdr = [0u8; 2];
    r0.read_exact(&mut hdr)
        .await
        .map_err(|e| (ACK_REJECTED, NetError::Transport(e.to_string())))?;
    if hdr[0] != HANDSHAKE_VER {
        return Err((
            ACK_UNSUPPORTED_VERSION,
            NetError::Protocol("unsupported handshake version".into()),
        ));
    }
    let count = hdr[1] as usize;
    if count == 0 || count > MAX_HANDSHAKE_TLVS {
        return Err((
            ACK_REJECTED,
            NetError::Protocol("invalid handshake TLV count".into()),
        ));
    }
    let mut total_bytes = 2usize;
    let mut seen_tags = [0u16; MAX_HANDSHAKE_TLVS];
    let mut seen_len = 0usize;
    let mut ticket_buf: Option<Vec<u8>> = None;

    for _ in 0..count {
        let mut tlv_hdr = [0u8; 4];
        r0.read_exact(&mut tlv_hdr)
            .await
            .map_err(|e| (ACK_REJECTED, NetError::Transport(e.to_string())))?;
        let tag = u16::from_le_bytes([tlv_hdr[0], tlv_hdr[1]]);
        let len = u16::from_le_bytes([tlv_hdr[2], tlv_hdr[3]]) as usize;
        total_bytes = total_bytes
            .checked_add(4 + len)
            .filter(|&n| n <= MAX_HANDSHAKE_BYTES)
            .ok_or_else(|| {
                (
                    ACK_REJECTED,
                    NetError::Protocol("handshake exceeds max bytes".into()),
                )
            })?;
        if seen_tags.get(..seen_len).is_some_and(|s| s.contains(&tag)) {
            return Err((
                ACK_REJECTED,
                NetError::Protocol("duplicate handshake TLV tag".into()),
            ));
        }
        if let Some(slot) = seen_tags.get_mut(seen_len) {
            *slot = tag;
            seen_len += 1;
        }
        if tag == TAG_TICKET {
            if len == 0 || len > MAX_TICKET_BYTES {
                return Err((
                    ACK_REJECTED,
                    NetError::Protocol("invalid handshake ticket length".into()),
                ));
            }
            let mut buf = vec![0u8; len];
            r0.read_exact(&mut buf)
                .await
                .map_err(|e| (ACK_REJECTED, NetError::Transport(e.to_string())))?;
            ticket_buf = Some(buf);
        } else if (tag & CRITICAL_TAG_BIT) != 0 {
            return Err((
                ACK_UNSUPPORTED_CRITICAL_TLV,
                NetError::Protocol("unsupported critical handshake TLV".into()),
            ));
        } else {
            skip_bounded_bytes(r0, len)
                .await
                .map_err(|e| (ACK_REJECTED, e))?;
        }
    }

    ticket_buf.ok_or_else(|| {
        (
            ACK_REJECTED,
            NetError::Protocol("missing ticket TLV".into()),
        )
    })
}

/// Host-side stream-#0 verification of the client's `SKTK` capability ticket with TLV v1 + ACK.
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
        let buf = match read_handshake_ticket(&mut r0).await {
            Ok(b) => b,
            Err((ack_code, err)) => {
                send_ack_and_wait(s0, ack_code).await;
                return Err(err);
            }
        };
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
                s0.write_all(&[HANDSHAKE_VER, ACK_OK])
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
