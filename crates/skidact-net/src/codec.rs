use iroh::endpoint::{
    ApplicationClose, Connection, ConnectionError, RecvStream, SendStream, VarInt,
};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{watch, OwnedSemaphorePermit};
use tokio::time::timeout;

use crate::config::MAX_RPC_BYTES;
use crate::node_access::PeerSlotGuard;
use crate::DisconnectReason;
use skidact_core::auth::{validate_topic_name, RevocationSet, MAX_TOPIC_LEN};

const READ_CHUNK_BYTES: usize = 8192;

pub(crate) fn now_unix_s() -> Result<u64, skidact_core::auth::AuthError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| skidact_core::auth::AuthError::ClockAnomaly)
}

fn close_reason(err: &ConnectionError) -> DisconnectReason {
    match err {
        ConnectionError::ApplicationClosed(ApplicationClose { error_code, .. })
            if *error_code == VarInt::from_u32(401) =>
        {
            DisconnectReason::Expired
        }
        ConnectionError::ApplicationClosed(ApplicationClose { error_code, .. })
            if *error_code == VarInt::from_u32(403) =>
        {
            DisconnectReason::Revoked
        }
        ConnectionError::ApplicationClosed(ApplicationClose { error_code, .. })
            if *error_code == VarInt::from_u32(409) =>
        {
            DisconnectReason::Replaced
        }
        _ => DisconnectReason::Closed,
    }
}

/// Zero-poll session lifecycle task: waits on `shutdown_rx`, `conn.closed()`, and single TTL timer.
pub(crate) async fn watch_session_ttl(
    conn: Connection,
    exp_unix_s: Option<u64>,
    revocations: Arc<RevocationSet>,
    mut shutdown_rx: watch::Receiver<bool>,
    closed_tx: watch::Sender<Option<DisconnectReason>>,
    _permit: OwnedSemaphorePermit,
    _slot: PeerSlotGuard,
) {
    let reason = match exp_unix_s {
        Some(exp) => {
            let Ok(now_s) = now_unix_s() else {
                conn.close(401u32.into(), b"expired");
                let _ = closed_tx.send(Some(DisconnectReason::Expired));
                return;
            };
            let eff_now = now_s.max(revocations.high_water_unix_s());
            let rem = Duration::from_secs(exp.saturating_sub(eff_now));
            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => DisconnectReason::Closed,
                why = timeout(rem, conn.closed()) => {
                    match why {
                        Err(_) => {
                            conn.close(401u32.into(), b"expired");
                            DisconnectReason::Expired
                        }
                        Ok(err) => close_reason(&err),
                    }
                }
            }
        }
        None => tokio::select! {
            biased;
            _ = shutdown_rx.changed() => DisconnectReason::Closed,
            err = conn.closed() => close_reason(&err),
        },
    };
    let _ = closed_tx.send(Some(reason));
}

pub(crate) fn abort_stream(send: &mut SendStream, recv: &mut RecvStream) {
    let _ = send.reset(408u32.into());
    let _ = recv.stop(408u32.into());
}

async fn read_bounded_payload(recv: &mut RecvStream, plen: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(plen.min(4096));
    let mut chunk = [0u8; READ_CHUNK_BYTES];
    let mut remaining = plen;
    while remaining > 0 {
        let want = remaining.min(READ_CHUNK_BYTES);
        let slice = chunk
            .get_mut(..want)
            .ok_or_else(|| "chunk bounds".to_string())?;
        recv.read_exact(slice).await.map_err(|e| e.to_string())?;
        out.extend_from_slice(slice);
        remaining -= want;
    }
    Ok(out)
}

pub(crate) async fn write_request(
    send: &mut SendStream,
    service: &str,
    payload: &[u8],
) -> Result<(), String> {
    let svc_b = service.as_bytes();
    let mut hdr = Vec::with_capacity(2 + svc_b.len() + 4);
    hdr.extend_from_slice(&(svc_b.len() as u16).to_le_bytes());
    hdr.extend_from_slice(svc_b);
    hdr.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    send.write_all(&hdr).await.map_err(|e| e.to_string())?;
    send.write_all(payload).await.map_err(|e| e.to_string())?;
    send.finish().map_err(|e| e.to_string())?;
    Ok(())
}

pub(crate) async fn read_request(recv: &mut RecvStream) -> Result<(String, Vec<u8>), String> {
    let mut slen_b = [0u8; 2];
    recv.read_exact(&mut slen_b)
        .await
        .map_err(|e| e.to_string())?;
    let slen = u16::from_le_bytes(slen_b) as usize;
    if slen == 0 || slen > MAX_TOPIC_LEN {
        return Err("invalid service length".into());
    }
    let mut sbuf = vec![0u8; slen];
    recv.read_exact(&mut sbuf)
        .await
        .map_err(|e| e.to_string())?;
    let svc = String::from_utf8(sbuf).map_err(|e| e.to_string())?;
    if !validate_topic_name(&svc) {
        return Err("invalid service name".into());
    }
    let mut plen_b = [0u8; 4];
    recv.read_exact(&mut plen_b)
        .await
        .map_err(|e| e.to_string())?;
    let plen = u32::from_le_bytes(plen_b) as usize;
    if plen > MAX_RPC_BYTES {
        return Err("request payload too large".into());
    }
    let pbuf = read_bounded_payload(recv, plen).await?;
    Ok((svc, pbuf))
}

pub(crate) async fn write_response(
    send: &mut SendStream,
    status: u8,
    payload: &[u8],
) -> Result<(), String> {
    if payload.len() > MAX_RPC_BYTES {
        return Err("response payload too large".into());
    }
    let mut hdr = [0u8; 5];
    hdr[0] = status;
    hdr[1..5].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    send.write_all(&hdr).await.map_err(|e| e.to_string())?;
    send.write_all(payload).await.map_err(|e| e.to_string())?;
    send.finish().map_err(|e| e.to_string())?;
    Ok(())
}

pub(crate) async fn read_response(recv: &mut RecvStream) -> Result<(u8, Vec<u8>), String> {
    let mut hdr = [0u8; 5];
    recv.read_exact(&mut hdr).await.map_err(|e| e.to_string())?;
    let status = hdr[0];
    let plen = u32::from_le_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    if plen > MAX_RPC_BYTES {
        return Err("response payload too large".into());
    }
    let pbuf = read_bounded_payload(recv, plen).await?;
    Ok((status, pbuf))
}
