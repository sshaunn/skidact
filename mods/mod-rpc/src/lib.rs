//! Layer-1 generic Request/Response RPC over `skidact-bus` (`<svc>.req` / `<svc>.res`).
//! Strips any leading `ext_len` TLV (e.g. from `mod-net`) and multiplexes `corr_id` cleanly.

use core::fmt;
use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use rand_core::{OsRng, RngCore};
use skidact_bus::{Bus, BusError, RecvEvent, SubMode};
use skidact_wire::parse_origin_tlv;
use tokio::sync::{oneshot, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::timeout;

const HDR_LEN: usize = 17; // 16B corr_id + 1B status
const STATUS_REQ: u8 = 0;
const STATUS_OK: u8 = 1;
const STATUS_ERR: u8 = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpcError {
    Bus(BusError),
    Timeout,
    Overloaded,
    Lagged(u64),
    Remote(String),
    Protocol,
    Closed,
}

impl fmt::Display for RpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for RpcError {}

impl From<BusError> for RpcError {
    fn from(e: BusError) -> Self {
        Self::Bus(e)
    }
}

fn encode_rpc_frame(corr: &[u8; 16], status: u8, body: &[u8]) -> Bytes {
    let mut buf = BytesMut::with_capacity(HDR_LEN + body.len());
    buf.put_slice(corr);
    buf.put_u8(status);
    buf.put_slice(body);
    buf.freeze()
}

fn decode_rpc_frame(ext_len: u16, payload: &Bytes) -> Option<(Bytes, [u8; 16], u8, Bytes)> {
    let ext = usize::from(ext_len);
    if ext + HDR_LEN > payload.len() {
        return None;
    }
    let ext_bytes = payload.slice(..ext);
    let body = payload.slice(ext..);
    let corr: [u8; 16] = body.get(..16)?.try_into().ok()?;
    let status = *body.get(16)?;
    Some((ext_bytes, corr, status, body.slice(HDR_LEN..)))
}

/// Deterministic per-peer reply topic `<service>.res.<peer_hex16>` to isolate multi-peer responses.
pub fn peer_reply_topic(service: &str, peer_pk: &[u8; 32]) -> String {
    let mut hex16 = String::with_capacity(16);
    if let Some(prefix) = peer_pk.first_chunk::<8>() {
        for &b in prefix {
            hex16.push(char::from_digit(u32::from(b >> 4), 16).unwrap_or('0'));
            hex16.push(char::from_digit(u32::from(b & 0x0f), 16).unwrap_or('0'));
        }
    }
    format!("{service}.res.{hex16}")
}

type InflightMap = Arc<Mutex<HashMap<[u8; 16], oneshot::Sender<Result<(u8, Bytes), RpcError>>>>>;

struct InflightGuard {
    id: [u8; 16],
    map: InflightMap,
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        if let Ok(mut g) = self.map.lock() {
            g.remove(&self.id);
        }
    }
}

/// Async RPC caller over `<service>.req` / `<service>.res` on a `Bus`.
/// Note: `<service>.res` is broadcast within the local trust domain; use a 1:1 link or
/// per-caller `<svc>.<id>` topic when multi-tenant response privacy is required.
pub struct RpcClient {
    req_ring: Arc<skidact_bus::TopicRing>,
    inflight: InflightMap,
    max_inflight: usize,
    nonce: [u8; 8],
    seq: AtomicU64,
    demux_task: JoinHandle<()>,
}

impl RpcClient {
    pub fn new(bus: &Bus, service: &str, max_inflight: usize) -> Result<Self, RpcError> {
        Self::new_with_reply_topic(bus, service, &format!("{service}.res"), max_inflight)
    }

    /// Creates an RPC client subscribing only to `<service>.res.<local_hex16>` for multi-peer isolation.
    pub fn new_for_peer(
        bus: &Bus,
        service: &str,
        local_pk: [u8; 32],
        max_inflight: usize,
    ) -> Result<Self, RpcError> {
        let reply = peer_reply_topic(service, &local_pk);
        Self::new_with_reply_topic(bus, service, &reply, max_inflight)
    }

    fn new_with_reply_topic(
        bus: &Bus,
        service: &str,
        reply_topic: &str,
        max_inflight: usize,
    ) -> Result<Self, RpcError> {
        let (_, req_ring) = bus.get_or_create_topic(&format!("{service}.req"))?;
        let (_, res_ring) = bus.get_or_create_topic(reply_topic)?;
        let inflight: InflightMap = Arc::new(Mutex::new(HashMap::new()));
        let mut sub = res_ring.subscribe(SubMode::Latest);
        let map = Arc::clone(&inflight);
        let demux_task = tokio::spawn(async move {
            while let Some(ev) = sub.recv().await {
                let f = match ev {
                    RecvEvent::Frame(f) => f,
                    RecvEvent::Lagged(dropped) => {
                        let waiters: Vec<_> = match map.lock() {
                            Ok(mut g) => g.drain().map(|(_, tx)| tx).collect(),
                            Err(_) => Vec::new(),
                        };
                        for tx in waiters {
                            let _ = tx.send(Err(RpcError::Lagged(dropped)));
                        }
                        continue;
                    }
                };
                let Some((_, id, status, body)) = decode_rpc_frame(f.ext_len, &f.payload) else {
                    continue;
                };
                if status == STATUS_REQ {
                    continue;
                }
                if let Ok(mut g) = map.lock() {
                    if let Some(tx) = g.remove(&id) {
                        let _ = tx.send(Ok((status, body)));
                    }
                }
            }
        });
        let mut nonce = [0u8; 8];
        OsRng.fill_bytes(&mut nonce);
        Ok(Self {
            req_ring,
            inflight,
            max_inflight: max_inflight.max(1),
            nonce,
            seq: AtomicU64::new(1),
            demux_task,
        })
    }

    pub fn inflight_len(&self) -> usize {
        self.inflight.lock().map_or(0, |g| g.len())
    }

    pub async fn call(&self, payload: &[u8], wait: Duration) -> Result<Bytes, RpcError> {
        let mut corr = [0u8; 16];
        let (a, b) = corr.split_at_mut(8);
        a.copy_from_slice(&self.nonce);
        b.copy_from_slice(&self.seq.fetch_add(1, Ordering::Relaxed).to_le_bytes());

        let (tx, rx) = oneshot::channel();
        {
            let mut g = self.inflight.lock().map_err(|_| RpcError::Closed)?;
            if g.len() >= self.max_inflight {
                return Err(RpcError::Overloaded);
            }
            g.insert(corr, tx);
        }
        let _guard = InflightGuard {
            id: corr,
            map: Arc::clone(&self.inflight),
        };

        self.req_ring
            .publish(0, 0, encode_rpc_frame(&corr, STATUS_REQ, payload))?;

        let (status, resp) = timeout(wait, rx)
            .await
            .map_err(|_| RpcError::Timeout)?
            .map_err(|_| RpcError::Closed)??;
        match status {
            STATUS_OK => Ok(resp),
            STATUS_ERR => Err(RpcError::Remote(
                String::from_utf8_lossy(&resp).into_owned(),
            )),
            _ => Err(RpcError::Protocol),
        }
    }
}

impl Drop for RpcClient {
    fn drop(&mut self) {
        self.demux_task.abort();
    }
}

/// Spawns a bounded-concurrency RPC server listening on `<service>.req` and replying on `<service>.res`,
/// forwarding leading `ext_len` bytes alongside the request body.
pub fn spawn_rpc_server_with_ext<F, Fut>(
    bus: &Bus,
    service: &str,
    max_concurrency: usize,
    handler: F,
) -> Result<JoinHandle<()>, RpcError>
where
    F: Fn(Bytes, Bytes) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Bytes, String>> + Send + 'static,
{
    let (_, req_ring) = bus.get_or_create_topic(&format!("{service}.req"))?;
    let (_, default_res_ring) = bus.get_or_create_topic(&format!("{service}.res"))?;
    let mut sub = req_ring.subscribe(SubMode::Latest);
    let sem = Arc::new(Semaphore::new(max_concurrency.max(1)));
    let handler = Arc::new(handler);
    let bus_owned = bus.clone();
    let svc_name = service.to_string();

    Ok(tokio::spawn(async move {
        while let Some(ev) = sub.recv().await {
            let RecvEvent::Frame(f) = ev else { continue };
            let Ok((origin, _)) = parse_origin_tlv(f.ext_len, &f.payload) else {
                continue;
            };
            let Some((ext, corr, STATUS_REQ, body)) = decode_rpc_frame(f.ext_len, &f.payload)
            else {
                continue;
            };
            let out = match origin {
                Some(peer_pk) => {
                    let topic = peer_reply_topic(&svc_name, &peer_pk);
                    match bus_owned.get_or_create_topic(&topic) {
                        Ok((_, ring)) => ring,
                        Err(_) => continue,
                    }
                }
                None => Arc::clone(&default_res_ring),
            };
            let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                let _ = out.publish(0, 0, encode_rpc_frame(&corr, STATUS_ERR, b"overloaded"));
                continue;
            };
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                let _permit = permit;
                let (status, pl) = match h(ext, body).await {
                    Ok(ok_pl) => (STATUS_OK, ok_pl),
                    Err(e) => (STATUS_ERR, Bytes::from(e.into_bytes())),
                };
                let _ = out.publish(0, 0, encode_rpc_frame(&corr, status, &pl));
            });
        }
    }))
}

/// Spawns a bounded-concurrency RPC server listening on `<service>.req` and replying on `<service>.res`.
pub fn spawn_rpc_server<F, Fut>(
    bus: &Bus,
    service: &str,
    max_concurrency: usize,
    handler: F,
) -> Result<JoinHandle<()>, RpcError>
where
    F: Fn(Bytes) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Bytes, String>> + Send + 'static,
{
    let handler = Arc::new(handler);
    spawn_rpc_server_with_ext(bus, service, max_concurrency, move |_ext, body| {
        let h = Arc::clone(&handler);
        async move { h(body).await }
    })
}
