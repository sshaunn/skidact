use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use skidact_auth::{RevocationSet, UnverifiedTicket, VerifiedTicket, VerifyPolicy};
use skidact_bus::{Bus, TopicRing};
use skidact_wire::{FrameHeader, FrameKind, TopicId};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::{timeout, Instant};

use crate::codec::{write_frame, FrameReader};
use crate::handlers::{dispatch_frame, send_ctrl};
use crate::IpcError;

const MAX_BATCH_FRAMES: usize = 32;
const MAX_BATCH_BYTES: usize = 128 * 1024;
const JUMBO_YIELD_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub struct BrokerConfig {
    pub max_clients: usize,
    pub max_handshakes: usize,
    pub handshake_timeout: Duration,
    pub partial_timeout: Duration,
    pub write_stall_timeout: Duration,
    pub max_bound_pubs: usize,
    pub max_subs: usize,
    pub max_egress_msgs: usize,
    pub max_egress_bytes: usize,
    pub policy: VerifyPolicy,
}

impl Default for BrokerConfig {
    fn default() -> Self {
        Self {
            max_clients: 64,
            max_handshakes: 4,
            handshake_timeout: Duration::from_secs(3),
            partial_timeout: Duration::from_secs(5),
            write_stall_timeout: Duration::from_secs(2),
            max_bound_pubs: 32,
            max_subs: 16,
            max_egress_msgs: 32,
            max_egress_bytes: 4 * 1024 * 1024,
            policy: VerifyPolicy::default(),
        }
    }
}

/// Shared broker runtime state across connections.
pub struct BrokerState {
    pub issuer_pk: [u8; 32],
    pub bus: Arc<Bus>,
    pub revocations: Arc<RevocationSet>,
    pub cfg: BrokerConfig,
    pub handshake_sem: Arc<Semaphore>,
    pub client_sem: Arc<Semaphore>,
}

impl BrokerState {
    pub fn new(
        issuer_pk: [u8; 32],
        bus: Arc<Bus>,
        revocations: Arc<RevocationSet>,
        cfg: BrokerConfig,
    ) -> Self {
        Self {
            issuer_pk,
            bus,
            revocations,
            handshake_sem: Arc::new(Semaphore::new(cfg.max_handshakes)),
            client_sem: Arc::new(Semaphore::new(cfg.max_clients)),
            cfg,
        }
    }
}

pub(crate) type EgressMsg = (FrameHeader, Bytes, Option<OwnedSemaphorePermit>);

pub(crate) struct SessionCtx {
    pub ticket: VerifiedTicket,
    pub expires_at: Instant,
    pub last_rev_epoch: u64,
    pub bound_pubs: Vec<(TopicId, Arc<TopicRing>)>,
    pub subs: Vec<(TopicId, JoinHandle<()>)>,
    pub egress_tx: mpsc::Sender<EgressMsg>,
    pub egress_sem: Arc<Semaphore>,
}

async fn authenticate<R: AsyncRead + Unpin>(
    state: &BrokerState,
    reader: &mut FrameReader,
    rx: &mut R,
) -> Result<(VerifiedTicket, Instant, u64), IpcError> {
    let (hdr, payload) = timeout(
        state.cfg.handshake_timeout,
        reader.read_frame(rx, state.cfg.handshake_timeout),
    )
    .await
    .map_err(|_| IpcError::Timeout)??
    .ok_or(IpcError::Unauthorized)?;
    if hdr.kind != FrameKind::Auth {
        return Err(IpcError::Unauthorized);
    }
    let _permit = state
        .handshake_sem
        .acquire()
        .await
        .map_err(|_| IpcError::Unauthorized)?;
    let (issuer, policy, rev) = (
        state.issuer_pk,
        state.cfg.policy,
        Arc::clone(&state.revocations),
    );
    let now_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let vt = tokio::task::spawn_blocking(move || {
        UnverifiedTicket::decode(&payload)?.verify(&issuer, &[0u8; 32], now_s, &policy, &rev)
    })
    .await
    .map_err(|_| IpcError::Unauthorized)??;
    let exp = Instant::now() + Duration::from_secs(vt.expires_at_unix_s().saturating_sub(now_s));
    Ok((vt, exp, hdr.seq))
}

/// Serves a single framed connection over any `AsyncRead + AsyncWrite` (`Send + 'static`).
pub async fn serve_stream<R, W>(
    state: Arc<BrokerState>,
    mut rx: R,
    mut tx: W,
) -> Result<(), IpcError>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let mut reader = FrameReader::new();
    let (ticket, expires_at, auth_seq) = authenticate(&state, &mut reader, &mut rx).await?;
    let (egress_tx, mut egress_rx) = mpsc::channel::<EgressMsg>(state.cfg.max_egress_msgs);
    let stall = state.cfg.write_stall_timeout;
    let writer_task = tokio::spawn(async move {
        while let Some((hdr, payload, permit)) = egress_rx.recv().await {
            if timeout(stall, write_frame(&mut tx, &hdr, &payload))
                .await
                .is_err()
            {
                break;
            }
            drop(permit);
            if egress_rx.is_empty() && tx.flush().await.is_err() {
                break;
            }
        }
    });
    let _ = send_ctrl(
        &egress_tx,
        FrameKind::Ack,
        TopicId::CONTROL,
        auth_seq,
        Bytes::new(),
    )
    .await;
    let mut ctx = SessionCtx {
        last_rev_epoch: state.revocations.epoch(),
        ticket,
        expires_at,
        bound_pubs: Vec::new(),
        subs: Vec::new(),
        egress_tx,
        egress_sem: Arc::new(Semaphore::new(state.cfg.max_egress_bytes)),
    };
    let (mut frames, mut bytes) = (0usize, 0usize);
    while let Ok(Some((hdr, payload))) = reader.read_frame(&mut rx, state.cfg.partial_timeout).await
    {
        let now_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        if now_s >= ctx.ticket.expires_at_unix_s() || Instant::now() >= ctx.expires_at {
            break;
        }
        let ep = state.revocations.epoch();
        if ep != ctx.last_rev_epoch {
            ctx.last_rev_epoch = ep;
            if state.revocations.is_revoked(&ctx.ticket.ticket_id()) {
                break;
            }
        }
        let plen = payload.len();
        if !dispatch_frame(&state, &mut ctx, hdr, payload).await {
            break;
        }
        frames += 1;
        bytes += plen;
        if plen >= JUMBO_YIELD_BYTES || frames >= MAX_BATCH_FRAMES || bytes >= MAX_BATCH_BYTES {
            (frames, bytes) = (0, 0);
            tokio::task::yield_now().await;
        }
    }
    for (_, h) in ctx.subs {
        h.abort();
    }
    drop(ctx.egress_tx);
    let _ = writer_task.await;
    Ok(())
}
