use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use skidact_core::SharedBytes;
use skidact_core::auth::{NodeKeypair, RevocationSet, UnverifiedTicket, random_ticket_id};
use skidact_net::{Invite, NetConfig, NetNode, PeerLink, UniBackpressure};

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[tokio::test]
async fn drop_midflight_call_aborts_stream_without_poisoning_session() {
    let host_kp = NodeKeypair::generate().unwrap();
    let client_kp = NodeKeypair::generate().unwrap();
    let host = Arc::new(
        NetNode::bind(
            &host_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_allow_peers(vec![client_kp.id()])
                .with_ticket_issuer(host_kp.id())
                .with_max_uni_streams(8),
        )
        .await
        .unwrap(),
    );
    let client = Arc::new(
        NetNode::bind(
            &client_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_allow_peers(vec![host_kp.id()])
                .with_ticket_issuer(host_kp.id())
                .with_max_uni_streams(8),
        )
        .await
        .unwrap(),
    );

    let now = now_s();
    let ticket = UnverifiedTicket::issue(
        &host_kp,
        client_kp.id(),
        random_ticket_id().unwrap(),
        now.saturating_sub(5),
        now + 120,
        0,
        vec!["svc.slow".into(), "svc.fast".into(), "uni.bg".into()],
    )
    .unwrap();

    let h_accept = tokio::spawn({
        let host = Arc::clone(&host);
        async move { host.accept_peer().await.unwrap() }
    });
    let invite = Invite::new(host.peer_addr(), ticket);
    let link = Arc::new(
        PeerLink::dial_invite(Arc::clone(&client), &invite)
            .await
            .unwrap(),
    );
    let hsess = Arc::new(h_accept.await.unwrap());

    hsess.serve(|_peer, svc, body| async move {
        if svc == "svc.slow" {
            std::future::pending::<()>().await;
        }
        Ok(body)
    });

    // Drop a slow call mid-flight via timeout; session must remain healthy.
    let timed = tokio::time::timeout(
        Duration::from_millis(40),
        link.call("svc.slow", SharedBytes::from_static(b"slow")),
    )
    .await;
    assert!(timed.is_err());

    let fast = link
        .call("svc.fast", SharedBytes::from_static(b"ok"))
        .await
        .unwrap();
    assert_eq!(fast.as_slice(), b"ok");

    // Exercise try_send_uni + link receivers + LinkStateWatcher + idempotent &self shutdown.
    let watcher = link.watch_state();
    assert!(watcher.current().is_connected());
    let mut uni_rx = link.open_uni_receiver(UniBackpressure::drop_oldest(8));
    let mut dgram_rx = link.open_datagram_receiver(8, None);
    let _ = link.try_send_uni("uni.bg", SharedBytes::from_static(b"bg"));

    tokio::join!(link.shutdown(), link.shutdown());
    assert!(uni_rx.recv().await.is_none());
    assert!(dgram_rx.recv().await.is_none());
    assert!(watcher.current().is_stopped());

    tokio::join!(hsess.shutdown(), hsess.shutdown());
    assert!(matches!(
        hsess.wait_closed().await,
        skidact_net::DisconnectReason::Closed
    ));
    hsess.serve(|_peer, _svc, body| async move { Ok(body) });
    assert!(
        hsess
            .try_send_uni("uni.bg", SharedBytes::from_static(b"after"))
            .is_err()
    );
    assert!(
        hsess
            .call("svc.fast", SharedBytes::from_static(b"after"))
            .await
            .is_err()
    );
    let mut late_uni = hsess.open_uni_receiver(UniBackpressure::drop_oldest(4));
    assert!(late_uni.recv().await.is_none());
    let mut late_dgram = hsess.open_datagram_receiver(4, None);
    assert!(late_dgram.recv().await.is_none());

    tokio::join!(client.close(), client.close());
    tokio::join!(host.close(), host.close());
}

#[tokio::test]
async fn shutdown_and_close_are_cancel_safe_across_concurrent_callers() {
    let host_kp = NodeKeypair::generate().unwrap();
    let client_kp = NodeKeypair::generate().unwrap();
    let host = Arc::new(
        NetNode::bind(
            &host_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_allow_peers(vec![client_kp.id()])
                .with_ticket_issuer(host_kp.id()),
        )
        .await
        .unwrap(),
    );
    let client = Arc::new(
        NetNode::bind(
            &client_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_allow_peers(vec![host_kp.id()])
                .with_ticket_issuer(host_kp.id()),
        )
        .await
        .unwrap(),
    );
    let now = now_s();
    let ticket = UnverifiedTicket::issue(
        &host_kp,
        client_kp.id(),
        random_ticket_id().unwrap(),
        now.saturating_sub(5),
        now + 120,
        0,
        vec!["svc.ok".into()],
    )
    .unwrap();
    let h_accept = tokio::spawn({
        let host = Arc::clone(&host);
        async move { host.accept_peer().await.unwrap() }
    });
    let link = Arc::new(
        PeerLink::dial_invite(Arc::clone(&client), &Invite::new(host.peer_addr(), ticket))
            .await
            .unwrap(),
    );
    let hsess = Arc::new(h_accept.await.unwrap());

    // Cancel caller 1 mid-shutdown; caller 2 must still wait for drain and finish cleanly.
    let _ = tokio::time::timeout(Duration::from_nanos(1), hsess.shutdown()).await;
    hsess.shutdown().await;
    assert!(matches!(
        hsess.wait_closed().await,
        skidact_net::DisconnectReason::Closed
    ));

    let _ = tokio::time::timeout(Duration::from_nanos(1), link.shutdown()).await;
    link.shutdown().await;
    assert!(link.state().is_stopped());

    let _ = tokio::time::timeout(Duration::from_nanos(1), client.close()).await;
    client.close().await;
    let _ = tokio::time::timeout(Duration::from_nanos(1), host.close()).await;
    host.close().await;
}
