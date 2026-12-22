use iroh::endpoint::{Connection, RecvStream, SendStream};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{watch, OwnedSemaphorePermit};
use tokio::time::timeout;

use crate::auth::validate_topic_name;
use crate::net::config::MAX_RPC_BYTES;
use crate::net::node::PeerSlotGuard;
use crate::net::DisconnectReason;

pub(crate) fn now_unix_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Zero-poll session lifecycle task: waits on `shutdown_rx`, `conn.closed()`, and single TTL timer.
pub(crate) async fn watch_session_ttl(
    conn: Connection,
    exp_unix_s: Option<u64>,
    mut shutdown_rx: watch::Receiver<bool>,
    closed_tx: watch::Sender<Option<DisconnectReason>>,
    _permit: OwnedSemaphorePermit,
    _slot: PeerSlotGuard,
) {
    let reason = match exp_unix_s {
        Some(exp) => {
            let rem = Duration::from_secs(exp.saturating_sub(now_unix_s()));
            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => DisconnectReason::Closed,
                why = timeout(rem, conn.closed()) => {
                    if why.is_err() {
                        conn.close(401u32.into(), b"expired");
                        DisconnectReason::Expired
                    } else {
                        DisconnectReason::Closed
                    }
                }
            }
        }
        None => tokio::select! {
            biased;
            _ = shutdown_rx.changed() => DisconnectReason::Closed,
            _ = conn.closed() => DisconnectReason::Closed,
        },
    };
    let _ = closed_tx.send(Some(reason));
}

pub(crate) fn abort_stream(send: &mut SendStream, recv: &mut RecvStream) {
    let _ = send.reset(408u32.into());
    let _ = recv.stop(408u32.into());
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
    if slen == 0 || slen > 68 {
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
    let mut pbuf = vec![0u8; plen];
    recv.read_exact(&mut pbuf)
        .await
        .map_err(|e| e.to_string())?;
    Ok((svc, pbuf))
}

pub(crate) async fn write_response(
    send: &mut SendStream,
    status: u8,
    payload: &[u8],
) -> Result<(), String> {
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
    let mut pbuf = vec![0u8; plen];
    recv.read_exact(&mut pbuf)
        .await
        .map_err(|e| e.to_string())?;
    Ok((status, pbuf))
}
