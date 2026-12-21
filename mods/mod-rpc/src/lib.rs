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
use skidact_bus::{Bus, BusError, RecvEvent, SubMode, TopicRing};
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

type InflightMap = Arc<Mutex<HashMap<[u8; 16], oneshot::Sender<(u8, Bytes)>>>>;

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
    req_ring: Arc<TopicRing>,
    inflight: InflightMap,
    max_inflight: usize,
    nonce: [u8; 8],
    seq: AtomicU64,
    demux_task: JoinHandle<()>,
}

impl RpcClient {
    pub fn new(bus: &Bus, service: &str, max_inflight: usize) -> Result<Self, RpcError> {
        let (_, req_ring) = bus.get_or_create_topic(&format!("{service}.req"))?;
        let (_, res_ring) = bus.get_or_create_topic(&format!("{service}.res"))?;
        let inflight: InflightMap = Arc::new(Mutex::new(HashMap::new()));
        let mut sub = res_ring.subscribe(SubMode::Latest);
        let map = Arc::clone(&inflight);
        let demux_task = tokio::spawn(async move {
            while let Some(ev) = sub.recv().await {
                let RecvEvent::Frame(f) = ev else { continue };
                let ext = usize::from(f.ext_len);
                if ext + HDR_LEN > f.payload.len() {
                    continue;
                }
                let body = f.payload.slice(ext..);
                let Some(id): Option<[u8; 16]> = body.get(..16).and_then(|s| s.try_into().ok())
                else {
                    continue;
                };
                let Some(&status) = body.get(16) else {
                    continue;
                };
                if status == STATUS_REQ {
                    continue;
                }
                if let Ok(mut g) = map.lock() {
                    if let Some(tx) = g.remove(&id) {
                        let _ = tx.send((status, body.slice(HDR_LEN..)));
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

        let mut buf = BytesMut::with_capacity(HDR_LEN + payload.len());
        buf.put_slice(&corr);
        buf.put_u8(STATUS_REQ);
        buf.put_slice(payload);
        self.req_ring.publish(0, 0, buf.freeze())?;

        let (status, resp) = timeout(wait, rx)
            .await
            .map_err(|_| RpcError::Timeout)?
            .map_err(|_| RpcError::Closed)?;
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
    let (_, req_ring) = bus.get_or_create_topic(&format!("{service}.req"))?;
    let (_, res_ring) = bus.get_or_create_topic(&format!("{service}.res"))?;
    let mut sub = req_ring.subscribe(SubMode::Latest);
    let sem = Arc::new(Semaphore::new(max_concurrency.max(1)));
    let handler = Arc::new(handler);

    Ok(tokio::spawn(async move {
        while let Some(ev) = sub.recv().await {
            let RecvEvent::Frame(f) = ev else { continue };
            let ext = usize::from(f.ext_len);
            if ext + HDR_LEN > f.payload.len() {
                continue;
            }
            let msg = f.payload.slice(ext..);
            if msg.get(16) != Some(&STATUS_REQ) {
                continue;
            }
            let Some(corr): Option<[u8; 16]> = msg.get(..16).and_then(|s| s.try_into().ok()) else {
                continue;
            };
            let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                send_reply(&res_ring, &corr, STATUS_ERR, b"overloaded");
                continue;
            };
            let body = msg.slice(HDR_LEN..);
            let h = Arc::clone(&handler);
            let out = Arc::clone(&res_ring);
            tokio::spawn(async move {
                let _permit = permit;
                match h(body).await {
                    Ok(ok_pl) => send_reply(&out, &corr, STATUS_OK, &ok_pl),
                    Err(e) => send_reply(&out, &corr, STATUS_ERR, e.as_bytes()),
                }
            });
        }
    }))
}

fn send_reply(ring: &TopicRing, corr: &[u8; 16], status: u8, body: &[u8]) {
    let mut buf = BytesMut::with_capacity(HDR_LEN + body.len());
    buf.put_slice(corr);
    buf.put_u8(status);
    buf.put_slice(body);
    let _ = ring.publish(0, 0, buf.freeze());
}
