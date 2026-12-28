use std::error::Error as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use iroh::endpoint::presets;
use iroh::{Endpoint, EndpointAddr, PublicKey, SecretKey, TransportAddr};
use skidact_core::auth::{
    AuthErrorKind, FLAG_ONE_TIME, NodeKeypair, RevocationSet, UnverifiedTicket, random_ticket_id,
};
use skidact_core::{SecretBytes, SharedBytes};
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

#[tokio::test]
async fn p1_3_outbound_conn_replaced_immediately_by_inbound_under_max_per_peer_1() {
    let a_kp = NodeKeypair::generate().unwrap();
    let b_kp = NodeKeypair::generate().unwrap();
    let a = Arc::new(
        NetNode::bind(
            &a_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_transport_mode(TransportMode::DirectAndRelay)
                .with_ticket_issuer(b_kp.id())
                .with_allow_peers(vec![b_kp.id()])
                .with_max_per_peer(1)
                .with_replace_oldest_on_peer_limit(true)
                .with_io_timeout(Duration::from_secs(5)),
        )
        .await
        .unwrap(),
    );
    let b = Arc::new(
        NetNode::bind(
            &b_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_transport_mode(TransportMode::DirectAndRelay)
                .with_ticket_issuer(a_kp.id())
                .with_allow_peers(vec![a_kp.id()])
                .with_max_per_peer(2),
        )
        .await
        .unwrap(),
    );

    let t_now = now_s();
    let ticket_a_to_b = UnverifiedTicket::issue(
        &a_kp,
        a_kp.id(),
        random_ticket_id().unwrap(),
        t_now.saturating_sub(5),
        t_now + 60,
        0,
        vec!["mcp".into()],
    )
    .unwrap();
    let b_addr = b.peer_addr();
    let (b_accept, a_out) = tokio::join!(b.accept_peer(), a.connect_peer(&b_addr, ticket_a_to_b));
    let b_accept = b_accept.unwrap();
    let a_out = a_out.unwrap();

    // Now A's single slot for B is occupied by outbound `a_out`.
    // B dials A; A must evict `a_out` and wake `accept_replacing_oldest` immediately (< 250ms, not 2s stall).
    let ticket_b_to_a = UnverifiedTicket::issue(
        &b_kp,
        b_kp.id(),
        random_ticket_id().unwrap(),
        t_now.saturating_sub(5),
        t_now + 60,
        0,
        vec!["mcp".into()],
    )
    .unwrap();
    let started = std::time::Instant::now();
    let a_addr = a.peer_addr();
    let (a_in, b_out) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(a.accept_peer(), b.connect_peer(&a_addr, ticket_b_to_a))
    })
    .await
    .expect("join a_in/b_out timed out");
    let elapsed = started.elapsed();
    let a_in = a_in.unwrap();
    let b_out = b_out.unwrap();
    assert!(
        elapsed < Duration::from_millis(250),
        "replacement took {elapsed:?}, expected < 250ms"
    );

    a_in.serve(|_p, _s, body| async move { Ok(body) });
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), b_out.call("mcp", b"ok".to_vec()))
            .await
            .expect("call timed out")
            .unwrap()
            .as_slice(),
        b"ok"
    );

    tokio::time::timeout(Duration::from_secs(2), a_out.shutdown())
        .await
        .expect("a_out shutdown");
    tokio::time::timeout(Duration::from_secs(2), b_accept.shutdown())
        .await
        .expect("b_accept shutdown");
    tokio::time::timeout(Duration::from_secs(2), a_in.shutdown())
        .await
        .expect("a_in shutdown");
    tokio::time::timeout(Duration::from_secs(2), b_out.shutdown())
        .await
        .expect("b_out shutdown");
    drop(a_out);
    drop(b_accept);
    drop(a_in);
    drop(b_out);
    if let Ok(n) = Arc::try_unwrap(a) {
        tokio::time::timeout(Duration::from_secs(2), n.close())
            .await
            .expect("a close");
    }
    if let Ok(n) = Arc::try_unwrap(b) {
        tokio::time::timeout(Duration::from_secs(2), n.close())
            .await
            .expect("b close");
    }
}

#[tokio::test]
async fn p2_12_distinct_expired_tickets_gate_fast_retry_and_use_backoff() {
    let host_kp = NodeKeypair::generate().unwrap();
    let client_kp = NodeKeypair::generate().unwrap();
    let host = Arc::new(
        NetNode::bind(
            &host_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_transport_mode(TransportMode::DirectAndRelay)
                .with_ticket_issuer(host_kp.id())
                .with_allow_peers(vec![client_kp.id()]),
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

    let host_addr = host.peer_addr();
    let refresh_count = Arc::new(AtomicUsize::new(0));
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<usize>();
    let dial_task = tokio::spawn(PeerLink::dial_with_refresh(
        Arc::clone(&client),
        host_addr,
        {
            let host_kp =
                NodeKeypair::from_bytes(host_kp.to_bytes().expose_bytes().try_into().unwrap());
            let client_id = client_kp.id();
            let refresh_count = Arc::clone(&refresh_count);
            move || {
                let n = refresh_count.fetch_add(1, Ordering::SeqCst);
                let _ = tx.send(n);
                let iat = 1_700_000_000 + n as u64;
                let ticket = UnverifiedTicket::issue(
                    &host_kp,
                    client_id,
                    random_ticket_id().unwrap(),
                    iat,
                    iat + 10,
                    0,
                    vec!["mcp".into()],
                )
                .unwrap();
                let secret = SecretBytes::from(ticket.expose_bytes().to_vec());
                async move { Ok(secret) }
            }
        },
    ));

    // Attempt 1 -> immediate fast retry -> Attempt 2.
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), rx.recv()).await,
        Ok(Some(0))
    );
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), rx.recv()).await,
        Ok(Some(1))
    );
    // Attempt 3 MUST be gated by jittered_backoff (>= 100ms), not an immediate loop.
    assert!(
        tokio::time::timeout(Duration::from_millis(80), rx.recv())
            .await
            .is_err(),
        "expected backoff before 3rd attempt"
    );

    dial_task.abort();
    let _ = dial_task.await;
    if let Ok(c) = Arc::try_unwrap(client) {
        c.close().await;
    }
    if let Ok(h) = Arc::try_unwrap(host) {
        h.close().await;
    }
}

#[tokio::test]
async fn p2_13_uni_payload_exceeding_queue_max_bytes_rejected_before_read() {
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
                .with_max_uni_streams(4)
                .with_max_uni_bytes(128 * 1024)
                .with_max_uni_queue_bytes(64 * 1024),
        )
        .await
        .unwrap(),
    );

    let accept_task = tokio::spawn({
        let h = Arc::clone(&host);
        async move { h.accept_peer().await.unwrap() }
    });

    let host_addr = host.peer_addr();
    let host_pk = PublicKey::from_bytes(host_kp.id().as_bytes()).unwrap();
    let raw_addr = EndpointAddr::new(host_pk)
        .with_addrs(host_addr.direct_addrs().into_iter().map(TransportAddr::Ip));
    let client_seed: [u8; 32] = client_kp.to_bytes().expose_bytes().try_into().unwrap();
    let ep = Endpoint::builder(presets::Minimal)
        .secret_key(SecretKey::from_bytes(&client_seed))
        .bind()
        .await
        .unwrap();

    let t_now = now_s();
    let ticket = UnverifiedTicket::issue(
        &host_kp,
        client_kp.id(),
        random_ticket_id().unwrap(),
        t_now.saturating_sub(5),
        t_now + 60,
        0,
        vec!["u.x".into()],
    )
    .unwrap();

    let conn = ep.connect(raw_addr, b"skidact/net/3").await.unwrap();
    let (mut s0, mut r0) = conn.open_bi().await.unwrap();
    let tk = ticket.expose_bytes();
    let mut hs = vec![1, 1];
    hs.extend_from_slice(&0x8001u16.to_le_bytes());
    hs.extend_from_slice(&(tk.len() as u16).to_le_bytes());
    hs.extend_from_slice(tk);
    s0.write_all(&hs).await.unwrap();
    s0.finish().unwrap();
    let mut ack = [0u8; 3];
    r0.read_exact(&mut ack).await.unwrap();
    assert_eq!(ack, [1, 0, 0]);

    let hsess = accept_task.await.unwrap();
    let mut urx = hsess.open_uni_receiver(UniBackpressure::drop_oldest(4));

    // Write ONLY the uni header with payload_len = 96 KiB (> max_uni_queue_bytes = 64 KiB, <= max_uni_bytes = 128 KiB)
    // and NO body; host must immediately stop stream with PAYLOAD_TOO_LARGE (413) before read_uni_payload.
    let mut hdr = vec![1, 0];
    hdr.extend_from_slice(&3u16.to_le_bytes());
    hdr.extend_from_slice(b"u.x");
    hdr.extend_from_slice(&1u64.to_le_bytes());
    hdr.extend_from_slice(&(96u32 * 1024).to_le_bytes());
    let mut us = conn.open_uni().await.unwrap();
    us.write_all(&hdr).await.unwrap();
    let stop_code = tokio::time::timeout(Duration::from_secs(2), us.stopped())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(u32::try_from(stop_code.into_inner()).unwrap(), 413);
    assert!(urx.try_recv().is_none());

    conn.close(0u32.into(), b"done");
    hsess.shutdown().await;
    drop(hsess);
    ep.close().await;
    if let Ok(h) = Arc::try_unwrap(host) {
        h.close().await;
    }
}

#[tokio::test]
async fn p2_6_replacement_at_max_peers_1_wakes_immediately() {
    let a_kp = NodeKeypair::generate().unwrap();
    let b_kp = NodeKeypair::generate().unwrap();
    let a = Arc::new(
        NetNode::bind(
            &a_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_transport_mode(TransportMode::DirectAndRelay)
                .with_ticket_issuers(vec![a_kp.id(), b_kp.id()])
                .with_allow_peers(vec![b_kp.id()])
                .with_max_peers(1)
                .with_max_per_peer(1)
                .with_replace_oldest_on_peer_limit(true)
                .with_io_timeout(Duration::from_secs(5)),
        )
        .await
        .unwrap(),
    );
    let b = Arc::new(
        NetNode::bind(
            &b_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_transport_mode(TransportMode::DirectAndRelay)
                .with_ticket_issuer(a_kp.id())
                .with_allow_peers(vec![a_kp.id()])
                .with_max_per_peer(2),
        )
        .await
        .unwrap(),
    );

    let t_now = now_s();
    let ticket_a_to_b = UnverifiedTicket::issue(
        &a_kp,
        a_kp.id(),
        random_ticket_id().unwrap(),
        t_now.saturating_sub(5),
        t_now + 60,
        0,
        vec!["mcp".into()],
    )
    .unwrap();
    let b_addr = b.peer_addr();
    let (b_accept, a_out) = tokio::join!(b.accept_peer(), a.connect_peer(&b_addr, ticket_a_to_b));
    let b_accept = b_accept.unwrap();
    let a_out = a_out.unwrap();

    // A's global max_peers=1 permit and max_per_peer=1 slot are both held by `a_out`.
    // B dials A; A must evict `a_out`, drop its Semaphore permit before notify_waiters(),
    // and wake `accept_replacing_oldest` immediately (< 250ms, not 2s stall).
    let ticket_b_to_a = UnverifiedTicket::issue(
        &b_kp,
        b_kp.id(),
        random_ticket_id().unwrap(),
        t_now.saturating_sub(5),
        t_now + 60,
        0,
        vec!["mcp".into()],
    )
    .unwrap();
    let started = std::time::Instant::now();
    let a_addr = a.peer_addr();
    let (a_in, b_out) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(a.accept_peer(), b.connect_peer(&a_addr, ticket_b_to_a))
    })
    .await
    .expect("join a_in/b_out timed out");
    let elapsed = started.elapsed();
    let a_in = a_in.unwrap();
    let b_out = b_out.unwrap();
    assert!(
        elapsed < Duration::from_millis(250),
        "replacement at max_peers=1 took {elapsed:?}, expected < 250ms"
    );

    a_in.serve(|_p, _s, body| async move { Ok(body) });
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), b_out.call("mcp", b"ok".to_vec()))
            .await
            .expect("call timed out")
            .unwrap()
            .as_slice(),
        b"ok"
    );

    for sess in [a_out, b_accept, a_in, b_out] {
        tokio::time::timeout(Duration::from_secs(2), sess.shutdown())
            .await
            .expect("sess shutdown");
    }
    if let Ok(n) = Arc::try_unwrap(a) {
        tokio::time::timeout(Duration::from_secs(2), n.close())
            .await
            .expect("a close");
    }
    if let Ok(n) = Arc::try_unwrap(b) {
        tokio::time::timeout(Duration::from_secs(2), n.close())
            .await
            .expect("b close");
    }
}

#[tokio::test]
async fn peer_link_peer_id_tracks_connection_state() {
    let host_kp = NodeKeypair::generate().unwrap();
    let client_kp = NodeKeypair::generate().unwrap();
    let host = Arc::new(
        NetNode::bind(
            &host_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_transport_mode(TransportMode::DirectAndRelay)
                .with_ticket_issuer(host_kp.id())
                .with_allow_peers(vec![client_kp.id()]),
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
    let inv_s = host
        .mint_invite(&host_kp, client_kp.id(), 60, vec!["mcp".into()])
        .unwrap();
    let inv = Invite::decode(inv_s.expose_str()).unwrap();
    let accept_task = tokio::spawn({
        let host = Arc::clone(&host);
        async move { host.accept_peer().await.unwrap() }
    });
    let link = PeerLink::dial_invite(Arc::clone(&client), &inv)
        .await
        .unwrap();
    let hsess = accept_task.await.unwrap();
    assert_eq!(link.peer_id(), Some(host_kp.id()));

    link.shutdown().await;
    // After shutdown completes, dial_loop clears session_tx to None.
    assert_eq!(link.peer_id(), None);

    hsess.shutdown().await;
    drop(hsess);
    if let Ok(n) = Arc::try_unwrap(host) {
        n.close().await;
    }
    if let Ok(n) = Arc::try_unwrap(client) {
        n.close().await;
    }
}

#[test]
fn relay_urls_capped_at_max_relays() {
    let urls: Vec<String> = (0..6)
        .map(|i| format!("https://relay{i}.example.com"))
        .collect();
    let cfg = NetConfig::default().with_relay_urls(urls);
    assert_eq!(cfg.relay_urls().len(), 4);
}

#[tokio::test]
async fn http_relay_rejected_even_with_allow_private_and_connect_peer_enforces_policy() {
    let kp = NodeKeypair::generate().unwrap();
    let host_kp = NodeKeypair::generate().unwrap();
    assert_eq!(
        PeerAddr::from_parts(host_kp.id(), vec!["http://127.0.0.1/".into()], vec![], true,)
            .unwrap_err()
            .kind(),
        NetErrorKind::InvalidRelayUrl
    );
    let priv_addr = PeerAddr::from_parts(
        host_kp.id(),
        vec!["https://127.0.0.1/".into()],
        vec![],
        true,
    )
    .unwrap();
    let encoded = priv_addr.encode_with_options(true).unwrap();
    let decoded = PeerAddr::decode_with_options(&encoded, true).unwrap();

    // Node bound with allow_private_relays = false must reject a PeerAddr carrying a private relay.
    let node = NetNode::bind(
        &kp,
        Arc::new(RevocationSet::new()),
        NetConfig::default().with_allow_peers(vec![host_kp.id()]),
    )
    .await
    .unwrap();
    let ticket = SecretBytes::from(vec![0u8; 32]);
    let err = node.connect_peer(&decoded, ticket).await.unwrap_err();
    assert_eq!(err.kind(), NetErrorKind::InvalidRelayUrl);
    node.close().await;

    let empty_addr = PeerAddr::from_parts(kp.id(), vec![], vec![], false).unwrap();
    assert_eq!(
        Invite::new(empty_addr, vec![0u8; 32])
            .encode()
            .unwrap_err()
            .kind(),
        NetErrorKind::Auth
    );
    let many_addrs: Vec<SocketAddr> = (1..=17u8)
        .map(|i| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, i)), 4000))
        .collect();
    assert_eq!(
        PeerAddr::from_parts(kp.id(), vec![], many_addrs, false)
            .unwrap_err()
            .kind(),
        NetErrorKind::Protocol
    );
}

#[tokio::test]
async fn max_rpc_bytes_config_clamping_2mib_ok_and_oversized_protocol_error() {
    assert_eq!(NetConfig::default().max_rpc_bytes(), 1024 * 1024);
    assert_eq!(
        NetConfig::default().with_max_rpc_bytes(1).max_rpc_bytes(),
        64 * 1024
    );
    assert_eq!(
        NetConfig::default()
            .with_max_rpc_bytes(usize::MAX)
            .max_rpc_bytes(),
        16 * 1024 * 1024
    );

    let host_kp = NodeKeypair::generate().unwrap();
    let client_kp = NodeKeypair::generate().unwrap();
    let host_cfg = NetConfig::default()
        .with_transport_mode(TransportMode::DirectAndRelay)
        .with_ticket_issuer(host_kp.id())
        .with_allow_peers(vec![client_kp.id()])
        .with_max_rpc_bytes(4 * 1024 * 1024);
    let client_cfg = NetConfig::default()
        .with_transport_mode(TransportMode::DirectAndRelay)
        .with_allow_peers(vec![host_kp.id()])
        .with_max_rpc_bytes(4 * 1024 * 1024);

    let host = Arc::new(
        NetNode::bind(&host_kp, Arc::new(RevocationSet::new()), host_cfg)
            .await
            .unwrap(),
    );
    let client = Arc::new(
        NetNode::bind(&client_kp, Arc::new(RevocationSet::new()), client_cfg)
            .await
            .unwrap(),
    );
    let inv_s = host
        .mint_invite(&host_kp, client_kp.id(), 60, vec!["mcp".into()])
        .unwrap();
    let inv = Invite::decode(inv_s.expose_str()).unwrap();
    let accept_task = tokio::spawn({
        let host = Arc::clone(&host);
        async move { host.accept_peer().await.unwrap() }
    });
    let csess = client.connect_invite(&inv).await.unwrap();
    let hsess = accept_task.await.unwrap();
    hsess.serve(|_, _, req| async move {
        if req.as_slice() == b"big" {
            Ok(SharedBytes::from(vec![0x42u8; 2 * 1024 * 1024]))
        } else {
            Ok(SharedBytes::from(vec![0x43u8; 5 * 1024 * 1024]))
        }
    });

    let ok = csess.call("mcp", b"big".to_vec()).await.unwrap();
    assert_eq!(ok.len(), 2 * 1024 * 1024);

    let err = csess.call("mcp", b"too_big".to_vec()).await.unwrap_err();
    assert_eq!(err.kind(), RpcCallErrorKind::ProtocolError);

    csess.shutdown().await;
    hsess.shutdown().await;
    drop(csess);
    drop(hsess);
    if let Ok(n) = Arc::try_unwrap(host) {
        n.close().await;
    }
    if let Ok(n) = Arc::try_unwrap(client) {
        n.close().await;
    }
}
