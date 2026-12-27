use std::sync::Arc;
use std::time::Duration;

use iroh::Endpoint;
use iroh::endpoint::{Connection, Incoming};
use skidact_core::auth::{NodeId, VerifiedTicket};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinSet;

use crate::codec::abort_and_drain;
use crate::error_codes::{CAPACITY_EXCEEDED, REVOKED};
use crate::handshake::host_handshake;
use crate::node_access::{AcceptorCtx, PeerSlotGuard, acquire_peer_guards};
use crate::rpc::close_on_handshake_err;
use crate::{NetError, NetErrorKind, PeerSession};

pub(crate) const MAX_PENDING_HANDSHAKES: usize = 32;

fn log_rejected(peer_id: Option<NodeId>, err: &NetError) {
    #[cfg(feature = "tracing")]
    tracing::debug!(?peer_id, kind = ?err.kind(), detail = ?err.detail(), "rejected incoming peer");
    let _ = (peer_id, err);
}

async fn attach_and_deliver(
    ctx: &AcceptorCtx,
    peer_id: NodeId,
    conn: Connection,
    mut slot: PeerSlotGuard,
    vt: VerifiedTicket,
) {
    if !slot.attach_or_reject(&ctx.access, &conn) {
        log_rejected(
            Some(peer_id),
            &NetError::new(NetErrorKind::UnauthorizedPeer),
        );
        return;
    }
    let sess = PeerSession::start_host_verified(
        Arc::clone(&ctx.revocations),
        ctx.cfg.clone(),
        peer_id,
        vt,
        conn,
        slot,
    );
    #[cfg(feature = "tracing")]
    tracing::debug!(%peer_id, "accepted peer session");
    let _ = ctx.accept_tx.send(sess).await;
}

async fn accept_replacing_oldest(
    ctx: AcceptorCtx,
    peer_id: NodeId,
    conn: Connection,
    issuers: &[NodeId],
) {
    // SECURITY: authenticate incoming peer BEFORE evicting any existing session.
    let vt = match host_handshake(
        &conn,
        issuers,
        peer_id,
        &ctx.revocations,
        ctx.cfg.io_timeout(),
    )
    .await
    {
        Ok(v) => v,
        Err(e) => {
            close_on_handshake_err(&conn, &e);
            log_rejected(Some(peer_id), &e);
            return;
        }
    };
    if !ctx.access.is_peer_allowed(&peer_id) {
        conn.close(REVOKED.into(), b"revoked");
        return;
    }
    let evicted = ctx.access.evict_oldest_conn(&peer_id);
    let wait_cap = ctx.cfg.io_timeout().min(Duration::from_secs(2));
    let deadline = tokio::time::Instant::now() + wait_cap;
    loop {
        let notified = ctx.slot_freed.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if let Ok(slot) = acquire_peer_guards(
            &ctx.peer_sem,
            &ctx.peer_counts,
            Arc::clone(&ctx.slot_freed),
            ctx.cfg.max_per_peer(),
            peer_id,
        ) {
            attach_and_deliver(&ctx, peer_id, conn, slot, vt).await;
            return;
        }
        if !evicted
            || tokio::time::Instant::now() >= deadline
            || tokio::time::timeout_at(deadline, notified).await.is_err()
        {
            conn.close(CAPACITY_EXCEEDED.into(), b"capacity");
            return;
        }
    }
}

async fn process_incoming(incoming: Incoming, ctx: AcceptorCtx, _hs_permit: OwnedSemaphorePermit) {
    let conn: Connection = match tokio::time::timeout(ctx.cfg.io_timeout(), incoming).await {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            log_rejected(None, &NetError::transport(e));
            return;
        }
        Err(_) => {
            log_rejected(None, &NetError::new(NetErrorKind::Timeout));
            return;
        }
    };
    let peer_id = NodeId::from_bytes(*conn.remote_id().as_bytes());
    if !ctx.access.is_peer_allowed(&peer_id) {
        conn.close(REVOKED.into(), b"unauthorized");
        log_rejected(
            Some(peer_id),
            &NetError::new(NetErrorKind::UnauthorizedPeer),
        );
        return;
    }
    let issuers = ctx.access.issuers();
    match acquire_peer_guards(
        &ctx.peer_sem,
        &ctx.peer_counts,
        Arc::clone(&ctx.slot_freed),
        ctx.cfg.max_per_peer(),
        peer_id,
    ) {
        Ok(slot) => {
            match host_handshake(
                &conn,
                &issuers,
                peer_id,
                &ctx.revocations,
                ctx.cfg.io_timeout(),
            )
            .await
            {
                Ok(vt) => attach_and_deliver(&ctx, peer_id, conn, slot, vt).await,
                Err(e) => {
                    close_on_handshake_err(&conn, &e);
                    log_rejected(Some(peer_id), &e);
                }
            }
        }
        Err(ref e)
            if e.kind() == NetErrorKind::CapacityExceeded
                && ctx.cfg.replace_oldest_on_peer_limit()
                && ctx.access.has_active_conn(&peer_id) =>
        {
            accept_replacing_oldest(ctx, peer_id, conn, &issuers).await;
        }
        Err(e) => {
            conn.close(CAPACITY_EXCEEDED.into(), b"capacity");
            log_rejected(Some(peer_id), &e);
        }
    }
}

async fn reject_incoming_capacity(incoming: Incoming, wait: Duration) {
    if let Ok(Ok(conn)) = tokio::time::timeout(wait, incoming).await {
        conn.close(CAPACITY_EXCEEDED.into(), b"capacity");
    }
}

pub(crate) async fn run_acceptor(
    endpoint: Endpoint,
    ctx: AcceptorCtx,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let hs_sem = Arc::new(Semaphore::new(MAX_PENDING_HANDSHAKES));
    let mut in_flight: JoinSet<()> = JoinSet::new();
    let mut reject_tasks: JoinSet<()> = JoinSet::new();
    let reject_wait = ctx.cfg.io_timeout().min(Duration::from_secs(2));
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => break,
            Some(_) = in_flight.join_next(), if !in_flight.is_empty() => {}
            Some(_) = reject_tasks.join_next(), if !reject_tasks.is_empty() => {}
            maybe_inc = endpoint.accept() => {
                let Some(incoming) = maybe_inc else { break; };
                if let Ok(hs_permit) = Arc::clone(&hs_sem).try_acquire_owned() {
                    in_flight.spawn(process_incoming(incoming, ctx.clone(), hs_permit));
                } else if reject_tasks.len() < MAX_PENDING_HANDSHAKES {
                    reject_tasks.spawn(reject_incoming_capacity(incoming, reject_wait));
                } else {
                    incoming.refuse();
                }
            }
        }
    }
    abort_and_drain(&mut in_flight).await;
    abort_and_drain(&mut reject_tasks).await;
}
