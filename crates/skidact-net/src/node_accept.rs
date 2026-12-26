use std::sync::Arc;
use std::time::Duration;

use iroh::Endpoint;
use iroh::endpoint::{Connection, Incoming};
use skidact_core::auth::NodeId;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinSet;

use crate::error_codes::{CAPACITY_EXCEEDED, REVOKED};
use crate::node_access::{AcceptorCtx, acquire_peer_guards};
use crate::{NetError, NetErrorKind, PeerSession};

pub(crate) const MAX_PENDING_HANDSHAKES: usize = 32;

async fn process_incoming(incoming: Incoming, ctx: AcceptorCtx, _hs_permit: OwnedSemaphorePermit) {
    let try_err = |e: NetError| {
        let _ = ctx.accept_tx.try_send(Err(e));
    };
    let conn: Connection = match tokio::time::timeout(ctx.cfg.io_timeout(), incoming).await {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            return try_err(NetError::with_detail(
                NetErrorKind::Transport,
                e.to_string(),
            ));
        }
        Err(_) => return try_err(NetError::new(NetErrorKind::Timeout)),
    };
    let peer_id = NodeId::from_bytes(*conn.remote_id().as_bytes());
    if !ctx.access.is_peer_allowed(&peer_id) {
        conn.close(REVOKED.into(), b"unauthorized");
        return try_err(NetError::new(NetErrorKind::UnauthorizedPeer));
    }
    let issuers = ctx.access.issuers();
    match acquire_peer_guards(
        &ctx.peer_sem,
        &ctx.peer_counts,
        Some(Arc::clone(&ctx.slot_freed)),
        ctx.cfg.max_per_peer(),
        peer_id,
    ) {
        Ok((mut slot, permit)) => {
            if !slot.attach_or_reject(&ctx.access, &conn) {
                return try_err(NetError::new(NetErrorKind::UnauthorizedPeer));
            }
            let res = PeerSession::start_host(
                ctx.revocations,
                ctx.cfg,
                &issuers,
                peer_id,
                conn,
                permit,
                slot,
            )
            .await;
            match res {
                Ok(sess) => {
                    #[cfg(feature = "tracing")]
                    tracing::debug!(%peer_id, "accepted peer session");
                    let _ = ctx.accept_tx.send(Ok(sess)).await;
                }
                Err(e) => try_err(e),
            }
        }
        Err(ref e)
            if e.kind() == NetErrorKind::CapacityExceeded
                && ctx.cfg.replace_oldest_on_peer_limit()
                && ctx.access.has_active_conn(&peer_id) =>
        {
            crate::node_access::accept_replacing_oldest(ctx, peer_id, conn, &issuers).await;
        }
        Err(e) => {
            conn.close(CAPACITY_EXCEEDED.into(), b"capacity");
            try_err(e);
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
    in_flight.abort_all();
    reject_tasks.abort_all();
    while in_flight.join_next().await.is_some() {}
    while reject_tasks.join_next().await.is_some() {}
}
