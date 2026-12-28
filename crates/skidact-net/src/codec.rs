use iroh::endpoint::{Connection, RecvStream, SendStream, WriteError};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::DisconnectReason;
use crate::error_codes::{EXPIRED, REVOKED, TIMEOUT_OR_CANCEL, close_reason};
use crate::node_access::PeerSlotGuard;
use skidact_core::SharedBytes;
use skidact_core::auth::{MAX_TOPIC_LEN, RevocationSet, TicketId, validate_topic_name};

const READ_CHUNK_BYTES: usize = 8192;
const WATCH_TICK: Duration = Duration::from_millis(250);
pub(crate) const RPC_VER: u8 = 1;
pub(crate) const RPC_FLAGS_NONE: u8 = 0;
pub(crate) const RPC_STATUS_OK: u8 = 0;
pub(crate) const RPC_STATUS_APP_ERROR: u8 = 1;
pub(crate) const RPC_STATUS_AUTH_EXPIRED: u8 = 2;
pub(crate) const RPC_STATUS_AUTH_REVOKED: u8 = 3;
pub(crate) const RPC_STATUS_UNAUTHORIZED_SERVICE: u8 = 4;
pub(crate) const RPC_STATUS_PROTOCOL_ERROR: u8 = 5;

pub(crate) fn now_unix_s() -> Result<u64, crate::NetError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| crate::NetError::auth_kind(skidact_core::auth::AuthErrorKind::ClockAnomaly))
}

pub(crate) async fn abort_and_drain(tasks: &mut JoinSet<()>) {
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}

/// Zero-poll session lifecycle task: monitors `shutdown_rx`, `conn.closed()`, TTL, and `RevocationSet`.
pub(crate) async fn watch_session_ttl(
    conn: Connection,
    ticket_meta: (Option<TicketId>, Option<u64>),
    revocations: Arc<RevocationSet>,
    mut shutdown_rx: watch::Receiver<bool>,
    closed_tx: watch::Sender<Option<DisconnectReason>>,
    _slot: PeerSlotGuard,
) {
    let (ticket_id, exp_unix_s) = ticket_meta;
    let mut last_epoch = revocations.revocation_epoch();
    let mut first_check = true;
    let reason = loop {
        if let Some(tid) = ticket_id {
            let epoch = revocations.revocation_epoch();
            if (first_check || epoch != last_epoch) && revocations.is_revoked(&tid) {
                conn.close(REVOKED.into(), b"revoked");
                break DisconnectReason::Revoked;
            }
            last_epoch = epoch;
        }
        first_check = false;
        let step = match exp_unix_s {
            Some(exp) => {
                let Ok(now_s) = now_unix_s() else {
                    conn.close(EXPIRED.into(), b"expired");
                    break DisconnectReason::Expired;
                };
                let eff_now = now_s.max(revocations.high_water_unix_s());
                if eff_now >= exp {
                    conn.close(EXPIRED.into(), b"expired");
                    break DisconnectReason::Expired;
                }
                Duration::from_secs(exp - eff_now).min(WATCH_TICK)
            }
            None => WATCH_TICK,
        };
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => break DisconnectReason::Closed,
            why = tokio::time::timeout(step, conn.closed()) => {
                if let Ok(err) = why {
                    break close_reason(&err);
                }
            }
        }
    };
    let _ = closed_tx.send(Some(reason));
}

pub(crate) fn abort_stream(send: &mut SendStream, recv: &mut RecvStream) {
    let _ = send.reset(TIMEOUT_OR_CANCEL.into());
    let _ = recv.stop(TIMEOUT_OR_CANCEL.into());
}

pub(crate) async fn write_framed_stream(
    send: &mut SendStream,
    hdr: &[u8],
    payload: SharedBytes,
) -> Result<(), WriteError> {
    send.write_all(hdr).await?;
    if !payload.is_empty() {
        send.write_chunk(to_bytes(payload)).await?;
    }
    send.finish().map_err(|_| WriteError::ClosedStream)?;
    Ok(())
}

pub(crate) async fn read_bounded_bytes(
    recv: &mut RecvStream,
    plen: usize,
    chunk_bytes: usize,
    initial_cap: usize,
) -> Result<Vec<u8>, String> {
    if plen == 0 {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity(plen.min(initial_cap));
    let mut chunk = vec![0u8; plen.min(chunk_bytes)];
    let mut remaining = plen;
    while remaining > 0 {
        let want = remaining.min(chunk_bytes);
        let slice = chunk
            .get_mut(..want)
            .ok_or_else(|| "chunk bounds".to_string())?;
        recv.read_exact(slice).await.map_err(|e| e.to_string())?;
        out.extend_from_slice(slice);
        remaining -= want;
    }
    Ok(out)
}

pub(crate) async fn read_topic(recv: &mut RecvStream, len: usize) -> Result<String, String> {
    if len == 0 || len > MAX_TOPIC_LEN {
        return Err("invalid topic length".into());
    }
    let mut buf = vec![0u8; len];
    recv.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
    let topic = String::from_utf8(buf).map_err(|e| e.to_string())?;
    if !validate_topic_name(&topic) {
        return Err("invalid topic name".into());
    }
    Ok(topic)
}

pub(crate) fn write_topic_prefix(buf: &mut Vec<u8>, ver: u8, flags: u8, topic_b: &[u8]) {
    buf.push(ver);
    buf.push(flags);
    buf.extend_from_slice(&(topic_b.len() as u16).to_le_bytes());
    buf.extend_from_slice(topic_b);
}

pub(crate) async fn write_request(
    send: &mut SendStream,
    service: &str,
    payload: SharedBytes,
) -> Result<(), String> {
    let svc_b = service.as_bytes();
    let mut hdr = Vec::with_capacity(4 + svc_b.len() + 4);
    write_topic_prefix(&mut hdr, RPC_VER, RPC_FLAGS_NONE, svc_b);
    hdr.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    write_framed_stream(send, &hdr, payload)
        .await
        .map_err(|e| e.to_string())
}

pub(crate) async fn read_request(
    recv: &mut RecvStream,
    max_rpc_bytes: usize,
) -> Result<(String, SharedBytes), String> {
    let mut pre = [0u8; 4];
    recv.read_exact(&mut pre).await.map_err(|e| e.to_string())?;
    if pre[0] != RPC_VER {
        return Err("unsupported rpc version".into());
    }
    if pre[1] != RPC_FLAGS_NONE {
        return Err("unsupported rpc flags".into());
    }
    let slen = u16::from_le_bytes([pre[2], pre[3]]) as usize;
    let svc = read_topic(recv, slen)
        .await
        .map_err(|e| e.replace("topic", "service"))?;
    let mut plen_b = [0u8; 4];
    recv.read_exact(&mut plen_b)
        .await
        .map_err(|e| e.to_string())?;
    let plen = u32::from_le_bytes(plen_b) as usize;
    if plen > max_rpc_bytes {
        return Err("request payload too large".into());
    }
    let pbuf = read_bounded_bytes(recv, plen, READ_CHUNK_BYTES, 4096).await?;
    Ok((svc, SharedBytes::from(pbuf)))
}

pub(crate) async fn write_response(
    send: &mut SendStream,
    status: u8,
    payload: SharedBytes,
    max_rpc_bytes: usize,
) -> Result<(), String> {
    if payload.len() > max_rpc_bytes {
        return Err("response payload too large".into());
    }
    let mut hdr = [0u8; 7];
    hdr[0] = RPC_VER;
    hdr[1] = status;
    hdr[2] = RPC_FLAGS_NONE;
    hdr[3..7].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    write_framed_stream(send, &hdr, payload)
        .await
        .map_err(|e| e.to_string())
}

pub(crate) async fn read_response(
    recv: &mut RecvStream,
    max_rpc_bytes: usize,
) -> Result<(u8, SharedBytes), String> {
    let mut hdr = [0u8; 7];
    recv.read_exact(&mut hdr).await.map_err(|e| e.to_string())?;
    if hdr[0] != RPC_VER {
        return Err("unsupported rpc response version".into());
    }
    if hdr[2] != RPC_FLAGS_NONE {
        return Err("unsupported rpc response flags".into());
    }
    let status = hdr[1];
    let plen = u32::from_le_bytes([hdr[3], hdr[4], hdr[5], hdr[6]]) as usize;
    if plen > max_rpc_bytes {
        return Err("response payload too large".into());
    }
    let pbuf = read_bounded_bytes(recv, plen, READ_CHUNK_BYTES, 4096).await?;
    Ok((status, SharedBytes::from(pbuf)))
}

/// Zero-copy bridge from `skidact_core::SharedBytes` to `bytes::Bytes`.
#[inline]
pub(crate) fn to_bytes(sb: SharedBytes) -> bytes::Bytes {
    bytes::Bytes::from_owner(sb)
}

/// Zero-copy bridge from `bytes::Bytes` to `skidact_core::SharedBytes`.
#[inline]
pub(crate) fn from_bytes(b: bytes::Bytes) -> SharedBytes {
    SharedBytes::from_owner(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_copy_pointer_identity_preserved() {
        let v = vec![10u8, 20, 30, 40, 50];
        let orig_ptr = v.as_ptr();
        let sb = SharedBytes::from(v);
        assert_eq!(sb.as_ptr(), orig_ptr);

        let b = to_bytes(sb);
        assert_eq!(b.as_ptr(), orig_ptr);

        let sb2 = from_bytes(b);
        assert_eq!(sb2.as_ptr(), orig_ptr);

        let b2 = bytes::Bytes::from_static(b"hello-world");
        let sliced = b2.slice(2..7);
        let sliced_ptr = sliced.as_ptr();
        let sb_sliced = from_bytes(sliced);
        assert_eq!(sb_sliced.as_ptr(), sliced_ptr);
        assert_eq!(sb_sliced.as_slice(), b"llo-w");
    }
}
