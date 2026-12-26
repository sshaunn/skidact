use std::time::Duration;

use iroh::endpoint::{ApplicationClose, Connection, ConnectionError, RecvStream, SendStream};
use skidact_core::SecretBytes;
use skidact_core::auth::{
    AuthErrorKind, FLAG_ONE_TIME, MAX_TICKET_BYTES, NodeId, RevocationSet, UnverifiedTicket,
    VerifiedTicket, VerifyOptions,
};
use tokio::time::timeout;

use crate::error_codes::{BAD_REQUEST, CAPACITY_EXCEEDED, EXPIRED, REVOKED, TIMEOUT_OR_CANCEL};
use crate::rpc::RPC_PRIORITY;
use crate::{NetError, NetErrorKind};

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
            .ok_or_else(|| NetError::with_detail(NetErrorKind::Protocol, "skip bounds"))?;
        recv.read_exact(slice)
            .await
            .map_err(|e| NetError::with_detail(NetErrorKind::Transport, e.to_string()))?;
        len -= want;
    }
    Ok(())
}

/// Client-side stream-#0 capability presentation (`SKTK`) via TLV v1 with 2-byte host ACK.
pub(crate) async fn client_handshake(
    conn: &Connection,
    ticket: &SecretBytes,
    io_timeout: Duration,
) -> Result<(), NetError> {
    let ticket_bytes = ticket.expose_bytes();
    if ticket_bytes.is_empty() || ticket_bytes.len() > MAX_TICKET_BYTES {
        return Err(NetError::with_detail(
            NetErrorKind::Protocol,
            "invalid ticket length",
        ));
    }
    timeout(io_timeout, async {
        let (mut s0, mut r0) = conn
            .open_bi()
            .await
            .map_err(|e| NetError::with_detail(NetErrorKind::Transport, e.to_string()))?;
        let _ = s0.set_priority(RPC_PRIORITY);
        let mut frame = Vec::with_capacity(6 + ticket_bytes.len());
        frame.push(HANDSHAKE_VER);
        frame.push(1); // tlv_count
        frame.extend_from_slice(&TAG_TICKET.to_le_bytes());
        frame.extend_from_slice(&(ticket_bytes.len() as u16).to_le_bytes());
        frame.extend_from_slice(ticket_bytes);
        s0.write_all(&frame)
            .await
            .map_err(|e| NetError::with_detail(NetErrorKind::Transport, e.to_string()))?;
        s0.finish()
            .map_err(|e| NetError::with_detail(NetErrorKind::Transport, e.to_string()))?;

        let mut ack = [0u8; 2];
        match r0.read_exact(&mut ack).await {
            Ok(()) => {
                if ack[0] != HANDSHAKE_VER {
                    return Err(NetError::with_detail(
                        NetErrorKind::Protocol,
                        "unsupported handshake ack version",
                    ));
                }
                match ack[1] {
                    ACK_OK => Ok(()),
                    ACK_EXPIRED => Err(NetError::auth_kind(AuthErrorKind::Expired)),
                    ACK_UNSUPPORTED_VERSION => Err(NetError::with_detail(
                        NetErrorKind::Protocol,
                        "unsupported handshake version",
                    )),
                    ACK_UNSUPPORTED_CRITICAL_TLV => Err(NetError::with_detail(
                        NetErrorKind::Protocol,
                        "unsupported critical handshake TLV",
                    )),
                    _ => Err(NetError::with_detail(
                        NetErrorKind::Rejected,
                        "handshake rejected",
                    )),
                }
            }
            Err(e) => match conn.close_reason() {
                Some(ConnectionError::ApplicationClosed(ApplicationClose {
                    error_code, ..
                })) => match u32::try_from(error_code.into_inner()).ok() {
                    Some(CAPACITY_EXCEEDED) => Err(NetError::new(NetErrorKind::CapacityExceeded)),
                    Some(EXPIRED) => Err(NetError::auth_kind(AuthErrorKind::Expired)),
                    Some(REVOKED) => Err(NetError::with_detail(
                        NetErrorKind::Rejected,
                        format!("handshake rejected: {e}"),
                    )),
                    Some(BAD_REQUEST) => Err(NetError::with_detail(
                        NetErrorKind::Protocol,
                        format!("handshake protocol error: {e}"),
                    )),
                    Some(TIMEOUT_OR_CANCEL) => Err(NetError::new(NetErrorKind::Timeout)),
                    _ => Err(NetError::with_detail(
                        NetErrorKind::Transport,
                        format!("handshake read failed: {e}"),
                    )),
                },
                _ => Err(NetError::with_detail(
                    NetErrorKind::Transport,
                    format!("handshake read failed: {e}"),
                )),
            },
        }
    })
    .await
    .map_err(|_| NetError::new(NetErrorKind::Timeout))?
}

async fn read_handshake_ticket(r0: &mut RecvStream) -> Result<Vec<u8>, (u8, NetError)> {
    let mut hdr = [0u8; 2];
    r0.read_exact(&mut hdr).await.map_err(|e| {
        (
            ACK_REJECTED,
            NetError::with_detail(NetErrorKind::Transport, e.to_string()),
        )
    })?;
    if hdr[0] != HANDSHAKE_VER {
        return Err((
            ACK_UNSUPPORTED_VERSION,
            NetError::with_detail(NetErrorKind::Protocol, "unsupported handshake version"),
        ));
    }
    let count = hdr[1] as usize;
    if count == 0 || count > MAX_HANDSHAKE_TLVS {
        return Err((
            ACK_REJECTED,
            NetError::with_detail(NetErrorKind::Protocol, "invalid handshake TLV count"),
        ));
    }
    let mut total_bytes = 2usize;
    let mut seen_tags = [0u16; MAX_HANDSHAKE_TLVS];
    let mut seen_len = 0usize;
    let mut ticket_buf: Option<Vec<u8>> = None;

    for _ in 0..count {
        let mut tlv_hdr = [0u8; 4];
        r0.read_exact(&mut tlv_hdr).await.map_err(|e| {
            (
                ACK_REJECTED,
                NetError::with_detail(NetErrorKind::Transport, e.to_string()),
            )
        })?;
        let tag = u16::from_le_bytes([tlv_hdr[0], tlv_hdr[1]]);
        let len = u16::from_le_bytes([tlv_hdr[2], tlv_hdr[3]]) as usize;
        total_bytes = total_bytes
            .checked_add(4 + len)
            .filter(|&n| n <= MAX_HANDSHAKE_BYTES)
            .ok_or_else(|| {
                (
                    ACK_REJECTED,
                    NetError::with_detail(NetErrorKind::Protocol, "handshake exceeds max bytes"),
                )
            })?;
        if seen_tags.get(..seen_len).is_some_and(|s| s.contains(&tag)) {
            return Err((
                ACK_REJECTED,
                NetError::with_detail(NetErrorKind::Protocol, "duplicate handshake TLV tag"),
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
                    NetError::with_detail(
                        NetErrorKind::Protocol,
                        "invalid handshake ticket length",
                    ),
                ));
            }
            let mut buf = vec![0u8; len];
            r0.read_exact(&mut buf).await.map_err(|e| {
                (
                    ACK_REJECTED,
                    NetError::with_detail(NetErrorKind::Transport, e.to_string()),
                )
            })?;
            ticket_buf = Some(buf);
        } else if (tag & CRITICAL_TAG_BIT) != 0 {
            return Err((
                ACK_UNSUPPORTED_CRITICAL_TLV,
                NetError::with_detail(NetErrorKind::Protocol, "unsupported critical handshake TLV"),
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
            NetError::with_detail(NetErrorKind::Protocol, "missing ticket TLV"),
        )
    })
}

fn verify_handshake_ticket(
    buf: &[u8],
    issuers: &[NodeId],
    peer_id: &NodeId,
    revocations: &RevocationSet,
) -> Result<VerifiedTicket, (u8, NetError)> {
    let now_s = crate::codec::now_unix_s().map_err(|e| (ACK_REJECTED, e))?;
    let uv = UnverifiedTicket::decode(buf).map_err(|e| (ACK_REJECTED, NetError::auth(e)))?;
    if (uv.flags() & FLAG_ONE_TIME) != 0 {
        return Err((
            ACK_REJECTED,
            NetError::auth_kind(AuthErrorKind::PolicyDenied),
        ));
    }
    let issuer = uv.issuer_id();
    if !issuers.contains(&issuer) {
        return Err((
            ACK_REJECTED,
            NetError::auth_kind(AuthErrorKind::WrongIssuer),
        ));
    }
    uv.verify(&issuer, peer_id, now_s, revocations, VerifyOptions::new())
        .map_err(|e| {
            #[cfg(feature = "tracing")]
            tracing::warn!(%peer_id, kind = ?e.kind(), "host handshake rejected");
            let code = if e.is_expired() {
                ACK_EXPIRED
            } else {
                ACK_REJECTED
            };
            (code, NetError::auth(e))
        })
}

/// Host-side stream-#0 verification of the client's `SKTK` capability ticket with TLV v1 + ACK.
pub(crate) async fn host_handshake(
    conn: &Connection,
    issuers: &[NodeId],
    peer_id: NodeId,
    revocations: &RevocationSet,
    io_timeout: Duration,
) -> Result<VerifiedTicket, NetError> {
    timeout(io_timeout, async {
        let (mut s0, mut r0) = conn
            .accept_bi()
            .await
            .map_err(|e| NetError::with_detail(NetErrorKind::Transport, e.to_string()))?;
        let _ = s0.set_priority(RPC_PRIORITY);
        let buf = match read_handshake_ticket(&mut r0).await {
            Ok(b) => b,
            Err((ack_code, err)) => {
                send_ack_and_wait(s0, ack_code).await;
                return Err(err);
            }
        };
        match verify_handshake_ticket(&buf, issuers, &peer_id, revocations) {
            Ok(vt) => {
                s0.write_all(&[HANDSHAKE_VER, ACK_OK])
                    .await
                    .map_err(|e| NetError::with_detail(NetErrorKind::Transport, e.to_string()))?;
                s0.finish()
                    .map_err(|e| NetError::with_detail(NetErrorKind::Transport, e.to_string()))?;
                #[cfg(feature = "tracing")]
                tracing::debug!(%peer_id, "host handshake accepted");
                Ok(vt)
            }
            Err((code, err)) => {
                send_ack_and_wait(s0, code).await;
                Err(err)
            }
        }
    })
    .await
    .map_err(|_| NetError::new(NetErrorKind::Timeout))?
}
