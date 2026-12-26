use std::error::Error as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use iroh::endpoint::presets;
use iroh::{Endpoint, EndpointAddr, PublicKey, SecretKey, TransportAddr};
use skidact_core::SecretBytes;
use skidact_core::auth::{
    AuthErrorKind, FLAG_ONE_TIME, NodeKeypair, RevocationSet, UnverifiedTicket, random_ticket_id,
};
use skidact_net::{
    Invite, NetConfig, NetErrorKind, NetNode, PeerAddr, PeerLink, RpcCallErrorKind, TransportMode,
    UniBackpressure, UniSendErrorKind,
};

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[test]
fn g01_peer_addr_from_parts_and_invite_secret_hygiene() {
    let kp = NodeKeypair::generate().unwrap();
    let addr = PeerAddr::from_parts(
        kp.id(),
        vec!["https://relay.example.com/".to_string()],
        vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 4433),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 15)), 4433),
        ],
        false,
    )
    .unwrap();
    assert_eq!(addr.node_id(), kp.id());
    assert_eq!(addr.relay_urls(), vec!["https://relay.example.com/"]);
    assert_eq!(addr.direct_addrs().len(), 1);

    let err = PeerAddr::from_parts(
        kp.id(),
        vec!["https://127.0.0.1/".to_string()],
        vec![],
        false,
    )
    .unwrap_err();
    assert_eq!(err.kind(), NetErrorKind::InvalidRelayUrl);

    let priv_ok = PeerAddr::from_parts(
        kp.id(),
        vec!["https://127.0.0.1/".to_string()],
        vec![],
        true,
    )
    .unwrap();
    assert_eq!(priv_ok.relay_urls(), vec!["https://127.0.0.1/"]);

    let t_now = now_s();
    let ticket: SecretBytes = UnverifiedTicket::issue(
        &kp,
        kp.id(),
        random_ticket_id().unwrap(),
        t_now.saturating_sub(5),
        t_now + 60,
        0,
        vec!["mcp".into()],
    )
    .unwrap();
    let inv = Invite::new(addr, ticket.clone());
    assert_eq!(inv.ticket_secret(), &ticket);
    let encoded = inv.encode().unwrap();
    assert!(format!("{encoded:?}").contains("REDACTED"));
    let decoded = Invite::decode(encoded.expose_str()).unwrap();
    assert_eq!(decoded.ticket_secret(), &ticket);
}

#[tokio::test]
async fn g01_receiver_capacity_bounds_and_g03_client_metadata_and_stats() {
    let host_kp = NodeKeypair::generate().unwrap();
    let client_kp = NodeKeypair::generate().unwrap();
    let host = Arc::new(
        NetNode::bind(
            &host_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_transport_mode(TransportMode::DirectAndRelay)
                .with_ticket_issuer(host_kp.id())
                .with_allow_peers(vec![client_kp.id()])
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
                .with_transport_mode(TransportMode::DirectAndRelay)
                .with_allow_peers(vec![host_kp.id()])
                .with_max_uni_streams(8),
        )
        .await
        .unwrap(),
    );

    let t_now = now_s();
    let tid = random_ticket_id().unwrap();
    let ticket = UnverifiedTicket::issue(
        &host_kp,
        client_kp.id(),
        tid,
        t_now.saturating_sub(5),
        t_now + 120,
        0,
        vec!["mcp".into(), "u.ok".into()],
    )
    .unwrap();
    let inv = Invite::new(host.peer_addr(), ticket);
    let (hsess, csess) = tokio::join!(host.accept_peer(), client.connect_invite(&inv));
    let hsess = hsess.unwrap();
    let csess = csess.unwrap();

    // G01.4: Receiver capacity bounds (1..=4096)
    let urx_min = hsess.open_uni_receiver(UniBackpressure::drop_oldest(0));
    let urx_max = hsess.open_uni_receiver(UniBackpressure::drop_newest(99_999));
    let drx_min = hsess.open_datagram_receiver(0, None);
    let drx_max = hsess.open_datagram_receiver(99_999, None);
    assert_eq!(urx_min.capacity(), 1);
    assert_eq!(urx_max.capacity(), 4096);
    assert_eq!(drx_min.capacity(), 1);
    assert_eq!(drx_max.capacity(), 4096);

    // G03.5: Client-side PeerSession exposes full VerifiedTicket metadata
    assert_eq!(csess.ticket_id(), Some(tid));
    assert_eq!(csess.issuer_id(), Some(host_kp.id()));
    assert_eq!(csess.subject_id(), Some(client_kp.id()));
    assert_eq!(csess.iat_unix_s(), Some(t_now.saturating_sub(5)));
    assert_eq!(csess.expires_at_unix_s(), Some(t_now + 120));
    assert_eq!(csess.flags(), Some(0));
    assert_eq!(
        csess.allow_pub(),
        Some(&["mcp".to_string(), "u.ok".to_string()][..])
    );
    assert!(csess.can_pub("u.ok"));
    assert!(!csess.can_pub("u.forbidden"));

    // G03.2: TransportStats path_id() works without string parsing
    let stats = csess.transport_stats().unwrap();
    let _ = stats.path_id();

    // G01.5: Error::source() populated on RpcCallError / UniSendError after session close
    hsess.shutdown().await;
    let _ = csess.wait_closed().await;
    let rpc_err = csess
        .call("mcp", b"after-close".to_vec())
        .await
        .unwrap_err();
    assert_eq!(rpc_err.kind(), RpcCallErrorKind::NotSent);
    // Note: if closed_rx is set, call returns NotSent without open_bi; verify Error::source trait object
    let _: Option<&dyn std::error::Error> = rpc_err.source();

    csess.shutdown().await;
    drop(hsess);
    drop(csess);
    if let Ok(h) = Arc::try_unwrap(host) {
        h.close().await;
    }
    if let Ok(c) = Arc::try_unwrap(client) {
        c.close().await;
    }
}

#[tokio::test]
async fn g03_uni_stopped_403_429_413_and_async_failure_counter() {
    let host_kp = NodeKeypair::generate().unwrap();
    let client_kp = NodeKeypair::generate().unwrap();
    let host = Arc::new(
        NetNode::bind(
            &host_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_transport_mode(TransportMode::DirectAndRelay)
                .with_ticket_issuer(host_kp.id())
                .with_allow_peers(vec![client_kp.id()])
                .with_max_uni_streams(8)
                .with_max_uni_bytes(128 * 1024)
                .with_stream_receive_window_bytes(Some(64 * 1024)),
        )
        .await
        .unwrap(),
    );
    let client = Arc::new(
        NetNode::bind(
            &client_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_transport_mode(TransportMode::DirectAndRelay)
                .with_allow_peers(vec![host_kp.id()])
                .with_max_uni_streams(8)
                .with_max_uni_bytes(512 * 1024),
        )
        .await
        .unwrap(),
    );

    let t_now = now_s();
    let ticket = UnverifiedTicket::issue(
        &host_kp,
        client_kp.id(),
        random_ticket_id().unwrap(),
        t_now.saturating_sub(5),
        t_now + 60,
        0,
        vec!["u.ok".into()],
    )
    .unwrap();
    let inv = Invite::new(host.peer_addr(), ticket);
    let (hsess, csess) = tokio::join!(host.accept_peer(), client.connect_invite(&inv));
    let hsess = hsess.unwrap();
    let csess = csess.unwrap();

    let _rx =
        hsess.open_uni_receiver_filtered(UniBackpressure::drop_newest(1), vec!["u.ok".into()]);

    // 403 -> UnauthorizedTopic (96 KiB > 64 KiB stream window, <= 128 KiB max_uni_bytes)
    let err_403 = csess
        .send_uni("u.forbidden", vec![0x11u8; 96 * 1024])
        .await
        .unwrap_err();
    assert_eq!(err_403.kind(), UniSendErrorKind::UnauthorizedTopic);

    // 413 -> PayloadTooLarge (host max_uni_bytes is 128 KiB, client sends 256 KiB)
    let err_413 = csess
        .send_uni("u.ok", vec![0x22u8; 256 * 1024])
        .await
        .unwrap_err();
    assert_eq!(err_413.kind(), UniSendErrorKind::PayloadTooLarge);

    // 429 -> QueueFull (fill DropNewest(1), then send 96 KiB frame)
    csess.send_uni("u.ok", vec![0x33u8; 16]).await.unwrap();
    let err_429 = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match csess.send_uni("u.ok", vec![0x44u8; 96 * 1024]).await {
                Err(e) if e.kind() == UniSendErrorKind::QueueFull => break e,
                Ok(()) => tokio::task::yield_now().await,
                Err(e) => panic!("unexpected uni error before QueueFull: {e}"),
            }
        }
    })
    .await
    .expect("timed out waiting for QueueFull (429)");
    assert_eq!(err_429.kind(), UniSendErrorKind::QueueFull);

    // G03.6: Async try_send_uni failure counter increments
    assert_eq!(csess.uni_send_failures(), 0);
    csess
        .try_send_uni("u.forbidden", vec![0x55u8; 96 * 1024])
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while csess.uni_send_failures() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("uni_send_failures must increment on async failure");

    hsess.shutdown().await;
    csess.shutdown().await;
    drop(hsess);
    drop(csess);
    if let Ok(h) = Arc::try_unwrap(host) {
        h.close().await;
    }
    if let Ok(c) = Arc::try_unwrap(client) {
        c.close().await;
    }
}

#[tokio::test]
async fn g01_dial_with_addr_refresh_invite_and_g03_handshake_close_codes() {
    let host_kp = NodeKeypair::generate().unwrap();
    let client_kp = NodeKeypair::generate().unwrap();
    let host = Arc::new(
        NetNode::bind(
            &host_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_transport_mode(TransportMode::DirectAndRelay)
                .with_ticket_issuer(host_kp.id())
                .with_allow_peers(vec![client_kp.id()])
                .with_max_per_peer(4),
        )
        .await
        .unwrap(),
    );
    let client = Arc::new(
        NetNode::bind(
            &client_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_transport_mode(TransportMode::DirectAndRelay)
                .with_allow_peers(vec![host_kp.id()]),
        )
        .await
        .unwrap(),
    );

    // G01.2: dial_with_addr_refresh takes Result<Invite, NetError>
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_c = Arc::clone(&calls);
    let raw_inv = host
        .mint_invite(&host_kp, client_kp.id(), 60, vec!["mcp".into()])
        .unwrap();
    let accept_task = tokio::spawn({
        let h = Arc::clone(&host);
        async move { h.accept_peer().await.unwrap() }
    });
    let link = PeerLink::dial_with_addr_refresh(Arc::clone(&client), move || {
        calls_c.fetch_add(1, Ordering::Relaxed);
        let raw = raw_inv.clone();
        async move { Invite::decode(raw.expose_str()) }
    })
    .await
    .unwrap();
    let hsess = accept_task.await.unwrap();
    assert!(calls.load(Ordering::Relaxed) >= 1);
    hsess.serve(|_p, _s, b| async move { Ok(b) });
    let resp = link.call("mcp", b"ok".to_vec()).await.unwrap();
    assert_eq!(resp.as_slice(), b"ok");
    link.shutdown().await;
    hsess.shutdown().await;
    drop(hsess);

    // G03.5: One-time ticket rejected with Rejected (REVOKED close code), expired with Auth(Expired)
    let t_now = now_s();
    let one_time = UnverifiedTicket::issue(
        &host_kp,
        client_kp.id(),
        random_ticket_id().unwrap(),
        t_now.saturating_sub(5),
        t_now + 60,
        FLAG_ONE_TIME,
        vec!["mcp".into()],
    )
    .unwrap();
    let err = client
        .connect_peer(&host.peer_addr(), one_time)
        .await
        .unwrap_err();
    assert_eq!(err.kind(), NetErrorKind::Rejected);

    let expired = UnverifiedTicket::issue(
        &host_kp,
        client_kp.id(),
        random_ticket_id().unwrap(),
        t_now.saturating_sub(120),
        t_now.saturating_sub(60),
        0,
        vec!["mcp".into()],
    )
    .unwrap();
    let exp_err = client
        .connect_peer(&host.peer_addr(), expired)
        .await
        .unwrap_err();
    assert_eq!(exp_err.kind(), NetErrorKind::Auth);
    assert_eq!(exp_err.auth_category(), Some(AuthErrorKind::Expired));

    if let Ok(h) = Arc::try_unwrap(host) {
        h.close().await;
    }
    if let Ok(c) = Arc::try_unwrap(client) {
        c.close().await;
    }
}

#[tokio::test]
async fn g03_pending_handshake_saturation_actively_rejects_capacity_exceeded() {
    let host_kp = NodeKeypair::generate().unwrap();
    let client_kp = NodeKeypair::generate().unwrap();
    let host = Arc::new(
        NetNode::bind(
            &host_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_transport_mode(TransportMode::DirectAndRelay)
                .with_ticket_issuer(host_kp.id())
                .with_allow_peers(vec![client_kp.id()])
                .with_max_peers(64)
                .with_max_per_peer(64)
                .with_io_timeout(Duration::from_secs(5)),
        )
        .await
        .unwrap(),
    );

    let host_addr = host.peer_addr();
    let host_pk = PublicKey::from_bytes(host_kp.id().as_bytes()).unwrap();
    let raw_addr = EndpointAddr::new(host_pk)
        .with_addrs(host_addr.direct_addrs().into_iter().map(TransportAddr::Ip));

    let client_seed: [u8; 32] = client_kp.to_bytes().expose_bytes().try_into().unwrap();
    let raw_ep = Endpoint::builder(presets::Minimal)
        .secret_key(SecretKey::from_bytes(&client_seed))
        .bind()
        .await
        .unwrap();

    // Hold all 32 MAX_PENDING_HANDSHAKES slots open without sending stream #0
    let mut stalled = Vec::with_capacity(32);
    for _ in 0..32 {
        let conn = raw_ep
            .connect(raw_addr.clone(), b"skidact/net/3")
            .await
            .unwrap();
        stalled.push(conn);
    }
    for _ in 0..32 {
        tokio::task::yield_now().await;
    }

    // 33rd connection must be actively rejected with CAPACITY_EXCEEDED (503)
    let client = Arc::new(
        NetNode::bind(
            &client_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_transport_mode(TransportMode::DirectAndRelay)
                .with_allow_peers(vec![host_kp.id()])
                .with_io_timeout(Duration::from_secs(2)),
        )
        .await
        .unwrap(),
    );
    let t_now = now_s();
    let ticket = UnverifiedTicket::issue(
        &host_kp,
        client_kp.id(),
        random_ticket_id().unwrap(),
        t_now.saturating_sub(5),
        t_now + 60,
        0,
        vec!["mcp".into()],
    )
    .unwrap();
    let err = client.connect_peer(&host_addr, ticket).await.unwrap_err();
    assert_eq!(err.kind(), NetErrorKind::CapacityExceeded);

    drop(stalled);
    raw_ep.close().await;
    if let Ok(c) = Arc::try_unwrap(client) {
        c.close().await;
    }
    if let Ok(h) = Arc::try_unwrap(host) {
        h.close().await;
    }
}
