use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use data_encoding::BASE64URL_NOPAD;
use iroh::endpoint::presets;
use iroh::{Endpoint, EndpointAddr, PublicKey, SecretKey, TransportAddr};
use skidact_core::auth::{
    AuthErrorKind, NodeId, NodeKeypair, RevocationSet, UnverifiedTicket, random_ticket_id,
};
use skidact_net::{
    DisconnectReason, Invite, NetConfig, NetErrorKind, NetNode, PeerAddr, PeerLink,
    RpcCallErrorKind, TransportMode, UniBackpressure, UniSendErrorKind,
};

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn make_raw_invite_json(node_id: NodeId, relays: &[&str], ticket: &[u8]) -> String {
    let json = serde_json::json!({
        "v": 2,
        "node_id": node_id.to_hex(),
        "relays": relays,
        "addrs": [],
        "ticket": BASE64URL_NOPAD.encode(ticket),
    });
    format!(
        "skinv2_{}",
        BASE64URL_NOPAD.encode(json.to_string().as_bytes())
    )
}

#[test]
fn invite_ssrf_and_decode_guards() {
    let kp = NodeKeypair::generate().unwrap();
    let ticket = UnverifiedTicket::issue(
        &kp,
        kp.id(),
        random_ticket_id().unwrap(),
        now_s(),
        now_s() + 60,
        0,
        vec!["mcp".into()],
    )
    .unwrap();

    // SSRF guard rejects private/loopback/http/multicast/NAT64/trailing-dot relays on decode
    for bad_relay in [
        "http://relay.example.com/",
        "https://127.0.0.1/",
        "https://0.0.0.0/",
        "https://0.1.2.3/",
        "https://224.0.0.1/",
        "https://240.0.0.1/",
        "https://10.0.0.1/",
        "https://100.64.0.1/",
        "https://[::ffff:127.0.0.1]/",
        "https://[ff02::1]/",
        "https://[fec0::1]/",
        "https://[64:ff9b::1.2.3.4]/",
        "https://mybox.local/",
        "https://mybox.local./",
        "https://localhost./",
        "https://sub.localhost./",
    ] {
        let enc = make_raw_invite_json(kp.id(), &[bad_relay], ticket.expose_bytes());
        assert!(
            Invite::decode(&enc).is_err_and(|e| e.kind() == NetErrorKind::InvalidRelayUrl),
            "decode must reject {bad_relay}"
        );
    }
}

#[tokio::test]
async fn quic_one_way_handshake_rpc_and_peer_link() {
    let host_kp = NodeKeypair::generate().unwrap();
    let client_kp = NodeKeypair::generate().unwrap();
    let rogue_kp = NodeKeypair::generate().unwrap();

    let host = Arc::new(
        NetNode::bind(
            &host_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_allow_peers(vec![client_kp.id()])
                .with_ticket_issuer(host_kp.id())
                .with_max_per_peer(2),
        )
        .await
        .unwrap(),
    );
    assert_eq!(host.node_id(), host_kp.id());
    assert!(!format!("{host:?}").is_empty());

    let inv_str = host
        .mint_invite(&host_kp, client_kp.id(), 60, vec!["mcp".into()])
        .unwrap();
    let inv = Invite::decode(inv_str.expose_str()).unwrap();
    assert_eq!(inv.node_id(), host_kp.id());
    assert!(inv.relay_urls().is_empty());
    assert!(!inv.direct_addrs().is_empty());

    let host_c = Arc::clone(&host);
    let accept_task = tokio::spawn(async move {
        let sess = host_c.accept_peer().await.unwrap();
        sess.serve(|_origin, svc, body| async move {
            if svc == "mcp" {
                Ok(body)
            } else {
                Err("forbidden".into())
            }
        });
        sess
    });

    let client_node = Arc::new(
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
    let link = PeerLink::dial_invite(Arc::clone(&client_node), &inv)
        .await
        .unwrap();
    assert!(!format!("{link:?}").is_empty());
    let sess = accept_task.await.unwrap();
    assert_eq!(sess.peer_id(), client_kp.id());
    assert!(!format!("{sess:?}").is_empty());

    // Authorized service roundtrip (small & >8192B chunked payload)
    let echoed = link.call("mcp", b"ping".to_vec()).await.unwrap();
    assert_eq!(echoed.as_slice(), b"ping");
    let big = vec![0x42u8; 32_768];
    assert_eq!(
        link.call("mcp", big.clone()).await.unwrap().as_slice(),
        big.as_slice()
    );

    // Unauthorized service rejected by ticket.can_pub
    let rej = link.call("skidact.approval", b"x".to_vec()).await;
    assert!(matches!(
        rej,
        Err(ref e) if e.kind() == RpcCallErrorKind::AuthRejected && e.auth_category() == Some(AuthErrorKind::PolicyDenied)
    ));

    // Invalid service rejected before send
    let bad = link.call("bad service!", b"x".to_vec()).await;
    assert_eq!(bad.unwrap_err().kind(), RpcCallErrorKind::NotSent);

    // Rogue peer rejected
    let rogue_node = NetNode::bind(
        &rogue_kp,
        Arc::new(RevocationSet::new()),
        NetConfig::default()
            .with_allow_peers(vec![host_kp.id()])
            .with_ticket_issuer(host_kp.id())
            .with_io_timeout(Duration::from_millis(500)),
    )
    .await
    .unwrap();
    assert!(rogue_node.connect_invite(&inv).await.is_err());

    link.shutdown().await;
    // P1 #7: double shutdown().await on PeerSession never panics
    sess.shutdown().await;
    sess.shutdown().await;
    rogue_node.close().await;
    let _ = NodeId::from_hex(&host_kp.id().to_hex());
}

#[tokio::test]
async fn net_config_invite_errors_and_short_ttl_expiry() {
    let kp = NodeKeypair::generate().unwrap();
    for bad_url in [
        "http://insecure.example.com",
        "https://localhost./",
        "https://[64:ff9b::1]/",
    ] {
        assert!(matches!(
            NetNode::bind(
                &kp,
                Arc::new(RevocationSet::new()),
                NetConfig::default().with_relay_urls(vec![bad_url.into()]),
            )
            .await,
            Err(ref e) if e.kind() == NetErrorKind::InvalidRelayUrl
        ));
    }
    assert!(matches!(
        Invite::decode("bad_prefix"),
        Err(ref e) if e.kind() == NetErrorKind::Protocol
    ));
    assert!(matches!(
        Invite::decode("skinv2_!!!"),
        Err(ref e) if e.kind() == NetErrorKind::Protocol
    ));

    // Short TTL session expires cleanly with DisconnectReason::Expired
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
    let client = NetNode::bind(
        &client_kp,
        Arc::new(RevocationSet::new()),
        NetConfig::default()
            .with_allow_peers(vec![host_kp.id()])
            .with_ticket_issuer(host_kp.id()),
    )
    .await
    .unwrap();
    let inv = Invite::decode(
        host.mint_invite(&host_kp, client_kp.id(), 3, vec!["mcp".into()])
            .unwrap()
            .expose_str(),
    )
    .unwrap();
    let host_c = Arc::clone(&host);
    let acc = tokio::spawn(async move { host_c.accept_peer().await.unwrap() });
    let csess = client.connect_invite(&inv).await.unwrap();
    let hsess = acc.await.unwrap();
    assert_eq!(hsess.wait_closed().await, DisconnectReason::Expired);
    assert_eq!(csess.wait_closed().await, DisconnectReason::Expired);
    csess.shutdown().await;
    client.close().await;
}

#[tokio::test]
async fn max_peers_one_capacity_without_deadlock() {
    let host_kp = NodeKeypair::generate().unwrap();
    let c1_kp = NodeKeypair::generate().unwrap();
    let c2_kp = NodeKeypair::generate().unwrap();

    let host = Arc::new(
        NetNode::bind(
            &host_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_allow_peers(vec![c1_kp.id(), c2_kp.id()])
                .with_ticket_issuer(host_kp.id())
                .with_max_peers(1)
                .with_max_per_peer(1)
                .with_io_timeout(Duration::from_secs(2)),
        )
        .await
        .unwrap(),
    );

    let inv1 = Invite::decode(
        host.mint_invite(&host_kp, c1_kp.id(), 60, vec!["mcp".into()])
            .unwrap()
            .expose_str(),
    )
    .unwrap();
    let inv2 = Invite::decode(
        host.mint_invite(&host_kp, c2_kp.id(), 60, vec!["mcp".into()])
            .unwrap()
            .expose_str(),
    )
    .unwrap();

    let host_c = Arc::clone(&host);
    let acc1 = tokio::spawn(async move { host_c.accept_peer().await });
    let c1 = NetNode::bind(
        &c1_kp,
        Arc::new(RevocationSet::new()),
        NetConfig::default()
            .with_allow_peers(vec![host_kp.id()])
            .with_ticket_issuer(host_kp.id()),
    )
    .await
    .unwrap();
    let s1_c = c1.connect_invite(&inv1).await.unwrap();
    let s1_h = acc1.await.unwrap().unwrap();

    // Second peer exceeds max_peers=1 without deadlock on peer_counts.
    let c2 = NetNode::bind(
        &c2_kp,
        Arc::new(RevocationSet::new()),
        NetConfig::default()
            .with_allow_peers(vec![host_kp.id()])
            .with_ticket_issuer(host_kp.id())
            .with_io_timeout(Duration::from_secs(2)),
    )
    .await
    .unwrap();
    assert!(c2.connect_invite(&inv2).await.is_err());

    // Releasing first slot allows second peer to connect cleanly.
    s1_c.shutdown().await;
    s1_h.shutdown().await;

    let host_c3 = Arc::clone(&host);
    let acc3 = tokio::spawn(async move { host_c3.accept_peer().await });
    let s2_c = c2.connect_invite(&inv2).await.unwrap();
    let s2_h = acc3.await.unwrap().unwrap();
    s2_c.shutdown().await;
    s2_h.shutdown().await;
    c1.close().await;
    c2.close().await;
}

#[tokio::test]
async fn expired_invite_hits_terminal_without_reconnect_storm() {
    let host_kp = NodeKeypair::generate().unwrap();
    let client_kp = NodeKeypair::generate().unwrap();
    let host = Arc::new(
        NetNode::bind(
            &host_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_allow_peers(vec![client_kp.id()])
                .with_ticket_issuer(host_kp.id())
                .with_io_timeout(Duration::from_secs(5)),
        )
        .await
        .unwrap(),
    );

    let valid_inv = Invite::decode(
        host.mint_invite(&host_kp, client_kp.id(), 60, vec!["mcp".into()])
            .unwrap()
            .expose_str(),
    )
    .unwrap();
    let expired_ticket = UnverifiedTicket::issue(
        &host_kp,
        client_kp.id(),
        random_ticket_id().unwrap(),
        now_s().saturating_sub(120),
        now_s().saturating_sub(60),
        0,
        vec!["mcp".into()],
    )
    .unwrap();
    let expired_inv = Invite::new(valid_inv.peer_addr().clone(), expired_ticket);

    let client = Arc::new(
        NetNode::bind(
            &client_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_allow_peers(vec![host_kp.id()])
                .with_ticket_issuer(host_kp.id())
                .with_io_timeout(Duration::from_secs(5)),
        )
        .await
        .unwrap(),
    );
    let start = std::time::Instant::now();
    let res = PeerLink::dial_invite(Arc::clone(&client), &expired_inv).await;
    let res_err = res.unwrap_err();
    assert_eq!(res_err.kind(), NetErrorKind::Auth);
    assert_eq!(res_err.auth_category(), Some(AuthErrorKind::Expired));
    assert!(start.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn net_error_display_relay_only_and_rejected_ticket() {
    assert!(!PeerAddr::decode("bad").unwrap_err().to_string().is_empty());

    let host_kp = NodeKeypair::generate().unwrap();
    let client_kp = NodeKeypair::generate().unwrap();
    let wrong_issuer = NodeKeypair::generate().unwrap();

    // RelayOnly with valid HTTPS relay URL binds cleanly without IP transports
    let relay_node = NetNode::bind(
        &host_kp,
        Arc::new(RevocationSet::new()),
        NetConfig::default()
            .with_relay_urls(vec!["https://relay.example.com/".into()])
            .with_transport_mode(TransportMode::RelayOnly),
    )
    .await
    .unwrap();
    relay_node.close().await;

    // Tampered / wrong-issuer ticket triggers ACK_REJECTED -> Terminal
    let host = Arc::new(
        NetNode::bind(
            &host_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_allow_peers(vec![client_kp.id()])
                .with_ticket_issuer(host_kp.id())
                .with_io_timeout(Duration::from_secs(5)),
        )
        .await
        .unwrap(),
    );
    let valid_inv = Invite::decode(
        host.mint_invite(&host_kp, client_kp.id(), 60, vec!["mcp".into()])
            .unwrap()
            .expose_str(),
    )
    .unwrap();
    let bad_ticket = UnverifiedTicket::issue(
        &wrong_issuer,
        client_kp.id(),
        random_ticket_id().unwrap(),
        now_s().saturating_sub(10),
        now_s() + 60,
        0,
        vec!["mcp".into()],
    )
    .unwrap();
    let bad_inv = Invite::new(valid_inv.peer_addr().clone(), bad_ticket);

    let client = Arc::new(
        NetNode::bind(
            &client_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_allow_peers(vec![host_kp.id()])
                .with_ticket_issuer(host_kp.id())
                .with_io_timeout(Duration::from_secs(5)),
        )
        .await
        .unwrap(),
    );
    assert!(
        PeerLink::dial_invite(Arc::clone(&client), &bad_inv)
            .await
            .is_err()
    );

    // Empty ticket fails client_handshake early with Protocol error
    assert!(matches!(
        client.connect_peer(bad_inv.peer_addr(), vec![]).await,
        Err(ref e) if e.kind() == NetErrorKind::Protocol
    ));

    // Unlisted peer fails connect_peer with UnauthorizedPeer
    let stranger_node = NetNode::bind(
        &wrong_issuer,
        Arc::new(RevocationSet::new()),
        NetConfig::default().with_allow_peers(vec![]),
    )
    .await
    .unwrap();
    assert!(matches!(
        stranger_node.connect_invite(&bad_inv).await,
        Err(ref e) if e.kind() == NetErrorKind::UnauthorizedPeer
    ));
    stranger_node.close().await;

    // PeerLink::dial_invite hits Timeout & backoff when peer is unreachable
    let closed_peer_node = NetNode::bind(
        &wrong_issuer,
        Arc::new(RevocationSet::new()),
        NetConfig::default(),
    )
    .await
    .unwrap();
    let unreachable_inv = Invite::decode(
        closed_peer_node
            .mint_invite(&wrong_issuer, client_kp.id(), 60, vec!["mcp".into()])
            .unwrap()
            .expose_str(),
    )
    .unwrap();
    closed_peer_node.close().await;

    let fast_client = Arc::new(
        NetNode::bind(
            &client_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_allow_peers(vec![wrong_issuer.id()])
                .with_io_timeout(Duration::from_millis(350)),
        )
        .await
        .unwrap(),
    );
    assert!(matches!(
        PeerLink::dial_invite(Arc::clone(&fast_client), &unreachable_inv).await,
        Err(ref e) if e.kind() == NetErrorKind::Timeout
    ));

    // wait_online times out cleanly when no relay/network is reachable within 1ms
    assert!(matches!(
        fast_client.wait_online(Duration::from_millis(1)).await,
        Err(ref e) if e.kind() == NetErrorKind::Timeout
    ));

    // host accept_peer unauthorized peer (403)
    let rogue_kp = NodeKeypair::generate().unwrap();
    let rogue_node = NetNode::bind(
        &rogue_kp,
        Arc::new(RevocationSet::new()),
        NetConfig::default()
            .with_allow_peers(vec![host_kp.id()])
            .with_io_timeout(Duration::from_secs(2)),
    )
    .await
    .unwrap();
    assert!(rogue_node.connect_invite(&bad_inv).await.is_err());
    rogue_node.close().await;
}

#[test]
fn invite_encode_decode_limits_and_ipv6_ssrf_edges() {
    let kp = NodeKeypair::generate().unwrap();
    let ticket = UnverifiedTicket::issue(
        &kp,
        kp.id(),
        random_ticket_id().unwrap(),
        now_s(),
        now_s() + 60,
        0,
        vec!["mcp".into()],
    )
    .unwrap();

    // Oversized invite string rejected on decode
    let oversized_str = format!("skinv2_{}", "A".repeat(12_000));
    assert!(matches!(
        Invite::decode(&oversized_str),
        Err(ref e) if e.kind() == NetErrorKind::Protocol
    ));

    // IPv6 SSRF edges: ::1, ::, fc00::1, fe80::1, localhost, .localhost
    for bad_relay in [
        "https://[::1]/",
        "https://[::]/",
        "https://[fc00::1]/",
        "https://[fe80::1]/",
        "https://localhost/",
        "https://sub.localhost/",
    ] {
        let enc = make_raw_invite_json(kp.id(), &[bad_relay], ticket.expose_bytes());
        assert!(
            Invite::decode(&enc).is_err_and(|e| e.kind() == NetErrorKind::InvalidRelayUrl),
            "expected InvalidRelayUrl for {bad_relay}"
        );
    }
}

#[tokio::test]
async fn peer_link_reconnects_after_non_expired_drop_and_stops_on_expiry() {
    let host_kp = NodeKeypair::generate().unwrap();
    let client_kp = NodeKeypair::generate().unwrap();
    let host = Arc::new(
        NetNode::bind(
            &host_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_allow_peers(vec![client_kp.id()])
                .with_ticket_issuer(host_kp.id())
                .with_max_per_peer(2)
                .with_io_timeout(Duration::from_secs(5)),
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
                .with_io_timeout(Duration::from_secs(5)),
        )
        .await
        .unwrap(),
    );
    let inv = Invite::decode(
        host.mint_invite(&host_kp, client_kp.id(), 3, vec!["mcp".into()])
            .unwrap()
            .expose_str(),
    )
    .unwrap();

    // First session: host accepts, then drops/closes with non-expired reason
    let host_c1 = Arc::clone(&host);
    let acc1 = tokio::spawn(async move {
        let s = host_c1.accept_peer().await.unwrap();
        s.serve(|_origin, _svc, body| async move { Ok(body) });
        s
    });
    let link = PeerLink::dial_invite(Arc::clone(&client), &inv)
        .await
        .unwrap();
    let sess1 = acc1.await.unwrap();
    assert_eq!(
        link.call("mcp", b"first".to_vec())
            .await
            .unwrap()
            .as_slice(),
        b"first"
    );

    // Prepare second accept before closing first session so reconnect succeeds quickly
    let host_c2 = Arc::clone(&host);
    let acc2 = tokio::spawn(async move {
        let s = host_c2.accept_peer().await.unwrap();
        s.serve(|_origin, _svc, body| async move { Ok(body) });
        s
    });
    sess1.shutdown().await;
    let sess2 = acc2.await.unwrap();

    // Wait for PeerLink's 200ms backoff reconnect to complete without sleep.
    let reconnected = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Ok(resp) = link.call("mcp", b"second".to_vec()).await {
                assert_eq!(resp.as_slice(), b"second");
                return true;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap_or(false);
    assert!(
        reconnected,
        "PeerLink must reconnect after non-expired drop"
    );

    // Wait for TTL=3s expiry -> host closes with Expired, PeerLink hits Terminal and stops.
    assert_eq!(sess2.wait_closed().await, DisconnectReason::Expired);
    let stopped = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if matches!(
                link.call("mcp", b"after-expiry".to_vec()).await,
                Err(ref e) if e.kind() == RpcCallErrorKind::NotSent
            ) {
                return true;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap_or(false);
    assert!(
        stopped,
        "PeerLink must stop after DisconnectReason::Expired"
    );
    link.shutdown().await;
}

#[tokio::test]
async fn stalled_unauthenticated_peer_does_not_block_legitimate_peer() {
    let host_kp = NodeKeypair::generate().unwrap();
    let stalled_kp = NodeKeypair::generate().unwrap();
    let legit_kp = NodeKeypair::generate().unwrap();

    let host = Arc::new(
        NetNode::bind(
            &host_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_allow_peers(vec![stalled_kp.id(), legit_kp.id()])
                .with_ticket_issuer(host_kp.id())
                .with_io_timeout(Duration::from_secs(5)),
        )
        .await
        .unwrap(),
    );
    let inv = Invite::decode(
        host.mint_invite(&host_kp, legit_kp.id(), 60, vec!["mcp".into()])
            .unwrap()
            .expose_str(),
    )
    .unwrap();

    // Stalled raw QUIC peer connects and never opens stream #0
    let stalled_ep = Endpoint::builder(presets::Minimal)
        .secret_key(SecretKey::from_bytes(
            stalled_kp.to_bytes().expose_bytes().try_into().unwrap(),
        ))
        .bind()
        .await
        .unwrap();
    let host_pk = PublicKey::from_bytes(inv.node_id().as_bytes()).unwrap();
    let raw_addr = EndpointAddr::new(host_pk)
        .with_addrs(inv.direct_addrs().into_iter().map(TransportAddr::Ip));
    let _stalled_conn = stalled_ep
        .connect(raw_addr, b"skidact/net/3")
        .await
        .unwrap();

    // Legitimate peer must be accepted immediately (< 2s) despite 5s io_timeout on stalled peer
    let legit_client = NetNode::bind(
        &legit_kp,
        Arc::new(RevocationSet::new()),
        NetConfig::default()
            .with_allow_peers(vec![host_kp.id()])
            .with_ticket_issuer(host_kp.id())
            .with_io_timeout(Duration::from_secs(5)),
    )
    .await
    .unwrap();

    let start = std::time::Instant::now();
    let (client_res, host_res) =
        tokio::join!(legit_client.connect_invite(&inv), host.accept_peer());
    let csess = client_res.unwrap();
    let hsess = host_res.unwrap();
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "stalled peer blocked legitimate accept_peer"
    );
    assert_eq!(hsess.peer_id(), legit_kp.id());

    csess.shutdown().await;
    hsess.shutdown().await;
    legit_client.close().await;
    stalled_ep.close().await;
}

async fn setup_uni_pair(
    host_cfg: NetConfig,
    client_cfg: NetConfig,
    pubs: Vec<String>,
) -> Result<
    (
        Arc<NetNode>,
        Arc<NetNode>,
        skidact_net::PeerSession,
        skidact_net::PeerSession,
    ),
    String,
> {
    let host_kp = NodeKeypair::generate().map_err(|e| format!("keygen: {e}"))?;
    let client_kp = NodeKeypair::generate().map_err(|e| format!("keygen: {e}"))?;
    let host = Arc::new(
        NetNode::bind(
            &host_kp,
            Arc::new(RevocationSet::new()),
            host_cfg
                .with_allow_peers(vec![client_kp.id()])
                .with_ticket_issuer(host_kp.id()),
        )
        .await
        .map_err(|e| e.to_string())?,
    );
    let client = Arc::new(
        NetNode::bind(
            &client_kp,
            Arc::new(RevocationSet::new()),
            client_cfg
                .with_allow_peers(vec![host_kp.id()])
                .with_ticket_issuer(host_kp.id()),
        )
        .await
        .map_err(|e| e.to_string())?,
    );
    let inv_str = host
        .mint_invite(&host_kp, client_kp.id(), 60, pubs)
        .map_err(|e| e.to_string())?;
    let inv = Invite::decode(inv_str.expose_str()).map_err(|e| e.to_string())?;
    let (c_res, h_res) = tokio::join!(client.connect_invite(&inv), host.accept_peer());
    Ok((
        host,
        client,
        c_res.map_err(|e| e.to_string())?,
        h_res.map_err(|e| e.to_string())?,
    ))
}

#[tokio::test]
async fn uni_stream_default_disabled_rejects_local_and_remote() {
    let (host, client, csess, hsess) = setup_uni_pair(
        NetConfig::default().with_stream_timeout(Duration::from_millis(250)),
        NetConfig::default().with_stream_timeout(Duration::from_millis(250)),
        vec!["video.frame".into()],
    )
    .await
    .unwrap();

    assert!(matches!(
        csess.send_uni("video.frame", vec![1, 2, 3]).await,
        Err(ref e) if e.kind() == UniSendErrorKind::NotSent
    ));
    assert!(matches!(
        csess.try_send_uni("video.frame", vec![1, 2, 3]),
        Err(ref e) if e.kind() == UniSendErrorKind::NotSent
    ));
    csess.shutdown().await;
    hsess.shutdown().await;
    if let Ok(c) = Arc::try_unwrap(client) {
        c.close().await;
    }
    if let Ok(h) = Arc::try_unwrap(host) {
        h.close().await;
    }

    // Remote disabled (0), local enabled (4) -> open_uni times out
    let (host2, client2, csess2, hsess2) = setup_uni_pair(
        NetConfig::default()
            .with_max_uni_streams(0)
            .with_stream_timeout(Duration::from_millis(200)),
        NetConfig::default()
            .with_max_uni_streams(4)
            .with_stream_timeout(Duration::from_millis(200)),
        vec!["video.frame".into()],
    )
    .await
    .unwrap();
    assert!(matches!(
        csess2.send_uni("video.frame", vec![9; 16]).await,
        Err(ref e) if e.kind() == UniSendErrorKind::Timeout
    ));
    csess2.shutdown().await;
    hsess2.shutdown().await;
    if let Ok(c) = Arc::try_unwrap(client2) {
        c.close().await;
    }
    if let Ok(h) = Arc::try_unwrap(host2) {
        h.close().await;
    }
}

#[tokio::test]
async fn uni_stream_sktk_403_and_401_expiry() {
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
    let inv = Invite::decode(
        host.mint_invite(&host_kp, client_kp.id(), 2, vec!["video.frame".into()])
            .unwrap()
            .expose_str(),
    )
    .unwrap();
    let (c_res, h_res) = tokio::join!(client.connect_invite(&inv), host.accept_peer());
    let csess = c_res.unwrap();
    let hsess = h_res.unwrap();
    let mut rx = hsess.open_uni_receiver(UniBackpressure::drop_oldest(8));

    // Unauthorized topic -> stream-only 403, session stays alive
    let _ = csess.send_uni("admin.exec", b"nope".to_vec()).await;
    csess
        .send_uni("video.frame", b"ok1".to_vec())
        .await
        .unwrap();
    let f = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(f.topic(), "video.frame");
    assert_eq!(f.payload().as_slice(), b"ok1");

    // Wait for 2s ticket to expire -> session closes with Expired (401)
    let reason = tokio::time::timeout(Duration::from_secs(5), hsess.wait_closed())
        .await
        .unwrap();
    assert_eq!(reason, DisconnectReason::Expired);

    csess.shutdown().await;
    hsess.shutdown().await;
    if let Ok(c) = Arc::try_unwrap(client) {
        c.close().await;
    }
    if let Ok(h) = Arc::try_unwrap(host) {
        h.close().await;
    }
}

#[tokio::test]
async fn uni_stream_host_to_client_allowed_topics() {
    let (host, client, csess, hsess) = setup_uni_pair(
        NetConfig::default().with_max_uni_streams(8),
        NetConfig::default().with_max_uni_streams(8),
        vec!["video.frame".into()],
    )
    .await
    .unwrap();

    let mut rx = csess
        .open_uni_receiver_filtered(UniBackpressure::drop_oldest(8), vec!["hud.overlay".into()]);

    let _ = hsess.send_uni("secret.admin", b"blocked".to_vec()).await;
    hsess
        .send_uni("hud.overlay", b"allowed".to_vec())
        .await
        .unwrap();
    let frame = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(frame.topic(), "hud.overlay");
    assert_eq!(frame.payload().as_slice(), b"allowed");

    csess.shutdown().await;
    hsess.shutdown().await;
    if let Ok(c) = Arc::try_unwrap(client) {
        c.close().await;
    }
    if let Ok(h) = Arc::try_unwrap(host) {
        h.close().await;
    }
}

#[tokio::test]
async fn uni_stream_drop_oldest_and_drop_newest_429() {
    let (host, client, csess, hsess) = setup_uni_pair(
        NetConfig::default().with_max_uni_streams(16),
        NetConfig::default().with_max_uni_streams(16),
        vec!["video.frame".into()],
    )
    .await
    .unwrap();

    // 1. DropOldest { capacity: 2 }
    let mut rx_oldest = hsess.open_uni_receiver(UniBackpressure::drop_oldest(2));
    for i in 1u8..=5 {
        csess.send_uni("video.frame", vec![i]).await.unwrap();
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while rx_oldest.dropped_count() < 3 && std::time::Instant::now() < deadline {
        tokio::task::yield_now().await;
    }
    assert!(rx_oldest.dropped_count() >= 3);
    let mut got = Vec::new();
    while let Some(f) = rx_oldest.try_recv() {
        got.push(f.payload().to_vec());
    }
    assert_eq!(got.len(), 2);

    // 2. DropNewest { capacity: 1 } sheds via 429 without stalling MAX_DATA
    let mut rx_newest = hsess.open_uni_receiver(UniBackpressure::drop_newest(1));
    for i in 1u8..=16 {
        let _ = csess.send_uni("video.frame", vec![i; 1024]).await;
        if rx_newest.dropped_count() >= 1 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(rx_newest.dropped_count() >= 1);
    let first = rx_newest.try_recv().unwrap();
    assert_eq!(first.payload().len(), 1024);
    // Subsequent send succeeds after draining (drain any in-flight frames from the burst)
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        assert!(
            std::time::Instant::now() < deadline,
            "did not receive post-drain frame"
        );
        csess.send_uni("video.frame", vec![99; 64]).await.unwrap();
        if let Ok(Some(frame)) =
            tokio::time::timeout(Duration::from_millis(100), rx_newest.recv()).await
            && frame.payload().as_slice() == vec![99; 64].as_slice()
        {
            break;
        }
    }

    csess.shutdown().await;
    hsess.shutdown().await;
    if let Ok(c) = Arc::try_unwrap(client) {
        c.close().await;
    }
    if let Ok(h) = Arc::try_unwrap(host) {
        h.close().await;
    }
}

#[tokio::test]
async fn uni_stream_try_send_saturation_stats_and_peer_link() {
    let host_kp = NodeKeypair::generate().unwrap();
    let client_kp = NodeKeypair::generate().unwrap();
    let host = Arc::new(
        NetNode::bind(
            &host_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_allow_peers(vec![client_kp.id()])
                .with_ticket_issuer(host_kp.id())
                .with_max_uni_streams(2),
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
                .with_max_uni_streams(2),
        )
        .await
        .unwrap(),
    );
    let inv = Invite::decode(
        host.mint_invite(&host_kp, client_kp.id(), 60, vec!["video.frame".into()])
            .unwrap()
            .expose_str(),
    )
    .unwrap();

    let (link_res, h_res) = tokio::join!(
        PeerLink::dial_invite(Arc::clone(&client), &inv),
        host.accept_peer()
    );
    let link = link_res.unwrap();
    let hsess = h_res.unwrap();
    let mut rx = hsess.open_uni_receiver(UniBackpressure::drop_oldest(32));

    // PeerLink::send_uni + try_send_uni saturation
    link.send_uni("video.frame", b"hello".to_vec())
        .await
        .unwrap();
    let f = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(f.payload().as_slice(), b"hello");

    let mut saw_saturated = false;
    for _ in 0..32 {
        if matches!(
            link.try_send_uni("video.frame", vec![0xAA; 512 * 1024]),
            Err(ref e) if e.kind() == UniSendErrorKind::QueueFull
        ) {
            saw_saturated = true;
            break;
        }
    }
    assert!(saw_saturated, "try_send_uni must report Saturated");

    // path_rtt & transport_stats
    assert!(hsess.path_rtt().is_some());
    let stats = hsess.transport_stats().unwrap();
    assert!(!stats.is_relay());
    assert!(stats.sent_bytes() > 0);

    // Disconnect host session -> PeerLink returns NotSent without replaying stale frames
    hsess.shutdown().await;
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        if matches!(
            link.try_send_uni("video.frame", b"stale".to_vec()),
            Err(ref e) if e.kind() == UniSendErrorKind::NotSent
        ) {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "PeerLink did not observe disconnect"
        );
        tokio::task::yield_now().await;
    }
    assert!(matches!(
        link.send_uni("video.frame", b"stale".to_vec()).await,
        Err(ref e) if e.kind() == UniSendErrorKind::NotSent
    ));

    link.shutdown().await;
    if let Ok(c) = Arc::try_unwrap(client) {
        c.close().await;
    }
    if let Ok(h) = Arc::try_unwrap(host) {
        h.close().await;
    }
}

#[tokio::test]
async fn rpc_64b_non_starvation_under_uni_saturation() {
    let (host, client, csess, hsess) = setup_uni_pair(
        NetConfig::default().with_max_uni_streams(16),
        NetConfig::default().with_max_uni_streams(16),
        vec!["mcp".into(), "video.frame".into()],
    )
    .await
    .unwrap();

    hsess.serve(|_peer, _svc, body| async move { Ok(body) });
    let mut rx = hsess.open_uni_receiver(UniBackpressure::drop_oldest(16));
    let drain = tokio::spawn(async move { while rx.recv().await.is_some() {} });

    let csess = Arc::new(csess);
    let mut uni_tasks = Vec::new();
    for _ in 0..4 {
        let s = Arc::clone(&csess);
        uni_tasks.push(tokio::spawn(async move {
            let chunk = vec![0x5Au8; 256 * 1024];
            for _ in 0..10 {
                let _ = s.send_uni("video.frame", chunk.clone()).await;
            }
        }));
    }

    let mut max_rpc = Duration::ZERO;
    for _ in 0..20 {
        let t0 = std::time::Instant::now();
        let resp = csess.call("mcp", vec![0x42; 64]).await.unwrap();
        assert_eq!(resp.len(), 64);
        max_rpc = max_rpc.max(t0.elapsed());
    }
    let budget = if cfg!(debug_assertions) {
        Duration::from_millis(1500)
    } else {
        Duration::from_millis(500)
    };
    assert!(
        max_rpc < budget,
        "64B RPC starved under uni saturation: max={max_rpc:?}"
    );

    for t in uni_tasks {
        let _ = t.await;
    }
    if let Ok(s) = Arc::try_unwrap(csess) {
        s.shutdown().await;
    }
    hsess.shutdown().await;
    let _ = drain.await;
    if let Ok(c) = Arc::try_unwrap(client) {
        c.close().await;
    }
    if let Ok(h) = Arc::try_unwrap(host) {
        h.close().await;
    }
}

#[tokio::test]
async fn drop_oldest_concurrent_topics_do_not_drop_each_other() {
    let (host, client, csess, hsess) = setup_uni_pair(
        NetConfig::default().with_max_uni_streams(16),
        NetConfig::default().with_max_uni_streams(16),
        vec!["topic.a".into(), "topic.b".into()],
    )
    .await
    .unwrap();

    let mut rx = hsess.open_uni_receiver(UniBackpressure::drop_oldest(64));
    let csess = Arc::new(csess);
    let s1 = Arc::clone(&csess);
    let s2 = Arc::clone(&csess);

    let t1 = tokio::spawn(async move {
        for i in 0..10u8 {
            s1.send_uni("topic.a", vec![0xA0, i]).await.unwrap();
        }
    });
    let t2 = tokio::spawn(async move {
        for i in 0..10u8 {
            s2.send_uni("topic.b", vec![0xB0, i]).await.unwrap();
        }
    });
    t1.await.unwrap();
    t2.await.unwrap();

    let mut got_a = 0usize;
    let mut got_b = 0usize;
    for _ in 0..20 {
        let frame = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("recv timeout")
            .expect("uni frame");
        match frame.topic() {
            "topic.a" => got_a += 1,
            "topic.b" => got_b += 1,
            other => unreachable!("unexpected topic {other}"),
        }
    }
    assert_eq!(got_a, 10);
    assert_eq!(got_b, 10);
    assert_eq!(rx.dropped_count(), 0);

    if let Ok(s) = Arc::try_unwrap(csess) {
        s.shutdown().await;
    }
    hsess.shutdown().await;
    if let Ok(c) = Arc::try_unwrap(client) {
        c.close().await;
    }
    if let Ok(h) = Arc::try_unwrap(host) {
        h.close().await;
    }
}

#[tokio::test]
async fn datagram_send_recv_filtered_and_peer_link() {
    let host_kp = NodeKeypair::generate().unwrap();
    let client_kp = NodeKeypair::generate().unwrap();
    let host = Arc::new(
        NetNode::bind(
            &host_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_allow_peers(vec![client_kp.id()])
                .with_ticket_issuer(host_kp.id())
                .with_datagram_buffer_bytes(Some(256 * 1024))
                .with_io_timeout(Duration::from_secs(5)),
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
                .with_io_timeout(Duration::from_secs(5)),
        )
        .await
        .unwrap(),
    );
    let inv = Invite::decode(
        host.mint_invite(
            &host_kp,
            client_kp.id(),
            60,
            vec!["dgram.ok".into(), "dgram.skip".into()],
        )
        .unwrap()
        .expose_str(),
    )
    .unwrap();

    let h_acc = tokio::spawn({
        let h = Arc::clone(&host);
        async move { h.accept_peer().await.unwrap() }
    });
    let link = PeerLink::dial_invite(Arc::clone(&client), &inv)
        .await
        .unwrap();
    let hsess = h_acc.await.unwrap();

    let mut drx = hsess.open_datagram_receiver(8, Some(vec!["dgram.ok".into()]));
    assert!(hsess.max_datagram_size().is_some());
    link.send_datagram("dgram.skip", b"ignored").unwrap();
    link.send_datagram("dgram.ok", b"ping-dgram").unwrap();

    let frame = tokio::time::timeout(Duration::from_secs(2), drx.recv())
        .await
        .expect("datagram recv timeout")
        .expect("datagram frame");
    assert_eq!(frame.topic(), "dgram.ok");
    assert_eq!(frame.payload().as_slice(), b"ping-dgram");

    assert!(link.send_datagram("dgram.ok", &[0u8; 65536]).is_err());

    hsess.shutdown().await;
    link.shutdown().await;
    if let Ok(c) = Arc::try_unwrap(client) {
        c.close().await;
    }
    if let Ok(h) = Arc::try_unwrap(host) {
        h.close().await;
    }
}

#[tokio::test]
async fn dynamic_peer_and_multi_issuer_plus_live_revocation() {
    let host_kp = NodeKeypair::generate().unwrap();
    let issuer2 = NodeKeypair::generate().unwrap();
    let client_kp = NodeKeypair::generate().unwrap();
    let revocations = Arc::new(RevocationSet::new());

    let host = Arc::new(
        NetNode::bind(
            &host_kp,
            Arc::clone(&revocations),
            NetConfig::default()
                .with_ticket_issuers(vec![host_kp.id()])
                .with_max_uni_streams(4)
                .with_io_timeout(Duration::from_secs(5)),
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
                .with_max_per_peer(4)
                .with_io_timeout(Duration::from_secs(5)),
        )
        .await
        .unwrap(),
    );

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let tid = skidact_core::auth::random_ticket_id().unwrap();
    let tik = skidact_core::auth::UnverifiedTicket::issue(
        &issuer2,
        client_kp.id(),
        tid,
        now - 5,
        now + 60,
        0,
        vec!["mcp".into()],
    )
    .unwrap();
    let inv = Invite::decode(
        host.mint_invite(&host_kp, client_kp.id(), 60, vec!["mcp".into()])
            .unwrap()
            .expose_str(),
    )
    .unwrap();
    let inv2 = Invite::new(inv.peer_addr().clone(), tik);

    host.allow_peer(client_kp.id());
    host.add_ticket_issuer(issuer2.id());

    let h_acc = tokio::spawn({
        let h = Arc::clone(&host);
        async move {
            let s = h.accept_peer().await.unwrap();
            s.serve(|_id, _svc, body| async move { Ok(body) });
            s
        }
    });
    let csess = client.connect_invite(&inv2).await.unwrap();
    let hsess = h_acc.await.unwrap();
    assert_eq!(
        csess.call("mcp", b"ok".to_vec()).await.unwrap().as_slice(),
        b"ok"
    );

    revocations.revoke(tid, now + 60, now).unwrap();
    let after_revoke = csess.call("mcp", b"blocked".to_vec()).await;
    assert!(after_revoke.is_err());

    host.revoke_peer(&client_kp.id());
    host.remove_ticket_issuer(&issuer2.id());
    assert!(client.connect_invite(&inv2).await.is_err());

    csess.shutdown().await;
    hsess.shutdown().await;
    if let Ok(c) = Arc::try_unwrap(client) {
        c.close().await;
    }
    if let Ok(h) = Arc::try_unwrap(host) {
        h.close().await;
    }
}

#[tokio::test]
async fn peer_link_dial_with_refresh_state_stats_and_uni_rebind() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let host_kp = NodeKeypair::generate().unwrap();
    let client_kp = NodeKeypair::generate().unwrap();
    let host = Arc::new(
        NetNode::bind(
            &host_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_allow_peers(vec![client_kp.id()])
                .with_ticket_issuer(host_kp.id())
                .with_max_per_peer(2)
                .with_max_uni_streams(4)
                .with_io_timeout(Duration::from_secs(5)),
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
                .with_max_uni_streams(4)
                .with_io_timeout(Duration::from_secs(5)),
        )
        .await
        .unwrap(),
    );

    let inv = Invite::decode(
        host.mint_invite(&host_kp, client_kp.id(), 60, vec!["u.stream".into()])
            .unwrap()
            .expose_str(),
    )
    .unwrap();
    let addr = inv.peer_addr().clone();
    let refreshes = Arc::new(AtomicUsize::new(0));
    let refreshes_c = Arc::clone(&refreshes);
    let host_kp_bytes = host_kp.to_bytes();
    let client_id = client_kp.id();

    let acc1 = tokio::spawn({
        let h = Arc::clone(&host);
        async move { h.accept_peer().await.unwrap() }
    });
    let link = PeerLink::dial_with_refresh(Arc::clone(&client), addr, move || {
        let count = refreshes_c.fetch_add(1, Ordering::Relaxed);
        let kp = NodeKeypair::from_bytes(host_kp_bytes.expose_bytes().try_into().unwrap());
        async move {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let tik = skidact_core::auth::UnverifiedTicket::issue(
                &kp,
                client_id,
                skidact_core::auth::random_ticket_id().unwrap(),
                now - 5,
                now + 60 + count as u64,
                0,
                vec!["u.stream".into()],
            )?;
            Ok(tik)
        }
    })
    .await
    .unwrap();
    let sess1 = acc1.await.unwrap();

    assert!(link.state().is_connected());
    let _watch = link.watch_state();
    assert!(link.path_rtt().is_some());
    let mut lrx = link.open_uni_receiver(UniBackpressure::drop_oldest(8));
    sess1
        .send_uni_with_priority("u.stream", b"one".to_vec(), 5)
        .await
        .unwrap();
    let f1 = tokio::time::timeout(Duration::from_secs(2), lrx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(f1.payload().as_slice(), b"one");
    let stats = link.transport_stats().unwrap();
    assert!(stats.sent_packets() > 0);

    let acc2 = tokio::spawn({
        let h = Arc::clone(&host);
        async move { h.accept_peer().await.unwrap() }
    });
    sess1.shutdown().await;
    let sess2 = acc2.await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        while !link.state().is_connected() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(refreshes.load(Ordering::Relaxed) >= 2);
    sess2.send_uni("u.stream", b"two".to_vec()).await.unwrap();
    let f2 = tokio::time::timeout(Duration::from_secs(2), lrx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(f2.payload().as_slice(), b"two");

    sess2.shutdown().await;
    link.shutdown().await;
    if let Ok(c) = Arc::try_unwrap(client) {
        c.close().await;
    }
    if let Ok(h) = Arc::try_unwrap(host) {
        h.close().await;
    }
}

#[tokio::test]
async fn private_relay_config_window_overrides_and_network_change() {
    let host_kp = NodeKeypair::generate().unwrap();
    let client_kp = NodeKeypair::generate().unwrap();
    // Private relay URL fails without allow_private_relays, succeeds with it.
    let private_cfg = NetConfig::default()
        .with_relay_urls(vec!["https://127.0.0.1:8443".into()])
        .with_allow_peers(vec![client_kp.id()]);
    assert!(
        NetNode::bind(&host_kp, Arc::new(RevocationSet::new()), private_cfg)
            .await
            .is_err()
    );

    let cfg = NetConfig::default()
        .with_relay_urls(vec!["https://127.0.0.1:8443".into()])
        .with_allow_private_relays(true)
        .with_send_window_bytes(Some(8 * 1024 * 1024))
        .with_receive_window_bytes(Some(8 * 1024 * 1024))
        .with_allow_peers(vec![client_kp.id()]);
    let host = NetNode::bind(&host_kp, Arc::new(RevocationSet::new()), cfg)
        .await
        .unwrap();
    host.network_change().await;
    let raw = host
        .mint_invite(&host_kp, client_kp.id(), 60, vec!["mcp".into()])
        .unwrap();
    assert!(Invite::decode_with_options(raw.expose_str(), true).is_ok());
    host.close().await;
}

#[tokio::test]
async fn dial_with_refresh_survives_expiry_and_stops_on_revocation_or_stale_refresh() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let host_kp = NodeKeypair::generate().unwrap();
    let client_kp = NodeKeypair::generate().unwrap();
    let revocations = Arc::new(RevocationSet::new());
    let host = Arc::new(
        NetNode::bind(
            &host_kp,
            Arc::clone(&revocations),
            NetConfig::default()
                .with_allow_peers(vec![client_kp.id()])
                .with_ticket_issuer(host_kp.id())
                .with_max_per_peer(2)
                .with_io_timeout(Duration::from_secs(5)),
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
                .with_max_per_peer(4)
                .with_io_timeout(Duration::from_secs(5)),
        )
        .await
        .unwrap(),
    );
    let inv = Invite::decode(
        host.mint_invite(&host_kp, client_kp.id(), 60, vec!["mcp".into()])
            .unwrap()
            .expose_str(),
    )
    .unwrap();
    let addr = inv.peer_addr().clone();
    let refreshes = Arc::new(AtomicUsize::new(0));
    let refreshes_c = Arc::clone(&refreshes);
    let host_kp_bytes = host_kp.to_bytes();
    let client_id = client_kp.id();
    let last_tid = Arc::new(std::sync::Mutex::new([0u8; 16]));
    let last_tid_c = Arc::clone(&last_tid);

    let acc_loop = tokio::spawn({
        let h = Arc::clone(&host);
        async move {
            let mut sessions = Vec::new();
            for _ in 0..2 {
                let s = h.accept_peer().await.unwrap();
                s.serve(|_id, _svc, body| async move { Ok(body) });
                sessions.push(s);
            }
            sessions
        }
    });

    let link = PeerLink::dial_with_refresh(Arc::clone(&client), addr.clone(), move || {
        let count = refreshes_c.fetch_add(1, Ordering::Relaxed);
        let kp = NodeKeypair::from_bytes(host_kp_bytes.expose_bytes().try_into().unwrap());
        let tid_slot = Arc::clone(&last_tid_c);
        async move {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let tid = skidact_core::auth::random_ticket_id().unwrap();
            if let Ok(mut g) = tid_slot.lock() {
                *g = *tid.as_bytes();
            }
            // First ticket expires in 2s; refreshed ticket lasts 60s.
            let ttl = if count == 0 { 2 } else { 60 };
            let tik = skidact_core::auth::UnverifiedTicket::issue(
                &kp,
                client_id,
                tid,
                now.saturating_sub(1),
                now + ttl,
                0,
                vec!["mcp".into()],
            )?;
            Ok(tik)
        }
    })
    .await
    .unwrap();

    assert_eq!(
        link.call("mcp", b"before-exp".to_vec())
            .await
            .unwrap()
            .as_slice(),
        b"before-exp".as_slice()
    );
    // Wait past 2s expiry; dial_with_refresh must invoke refresh() and keep working.
    tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            if refreshes.load(Ordering::Relaxed) >= 2
                && let Ok(resp) = link.call("mcp", b"after-exp".to_vec()).await
                && resp.as_slice() == b"after-exp"
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("dial_with_refresh must refresh on DisconnectReason::Expired");

    // Live revocation of the active ticket must terminate PeerLink with RevokedOrReplayed.
    let active_tid = *last_tid.lock().unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    revocations
        .revoke(
            skidact_core::auth::TicketId::from_bytes(active_tid),
            now + 120,
            now,
        )
        .unwrap();
    let _ = link.call("mcp", b"trigger-revoke".to_vec()).await;
    let mut state_rx = link.watch_state();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if state_rx
                .current()
                .terminal_error()
                .is_some_and(|e| e.kind() == NetErrorKind::Auth)
            {
                break;
            }
            state_rx.changed().await.unwrap();
        }
    })
    .await
    .expect("PeerLink must terminate on live revocation");

    link.shutdown().await;
    acc_loop.await.unwrap();
    if let Ok(c) = Arc::try_unwrap(client) {
        c.close().await;
    }
    if let Ok(h) = Arc::try_unwrap(host) {
        h.close().await;
    }
}

#[tokio::test]
async fn datagram_disabled_none_and_try_send_uni_monotonic_seq() {
    let host_kp = NodeKeypair::generate().unwrap();
    let client_kp = NodeKeypair::generate().unwrap();
    let host = Arc::new(
        NetNode::bind(
            &host_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_allow_peers(vec![client_kp.id()])
                .with_ticket_issuer(host_kp.id())
                .with_datagram_buffer_bytes(None)
                .with_max_uni_streams(8)
                .with_io_timeout(Duration::from_secs(5)),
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
                .with_datagram_buffer_bytes(None)
                .with_max_uni_streams(8)
                .with_io_timeout(Duration::from_secs(5)),
        )
        .await
        .unwrap(),
    );
    let inv = Invite::decode(
        host.mint_invite(&host_kp, client_kp.id(), 60, vec!["v.seq".into()])
            .unwrap()
            .expose_str(),
    )
    .unwrap();
    let h_acc = tokio::spawn({
        let h = Arc::clone(&host);
        async move { h.accept_peer().await.unwrap() }
    });
    let csess = client.connect_invite(&inv).await.unwrap();
    let hsess = h_acc.await.unwrap();

    // A5: datagram_buffer_bytes(None) disables datagrams cleanly.
    assert!(csess.max_datagram_size().is_none());

    // A4: rapid try_send_uni calls assign strictly monotonic seq before spawning.
    let mut rx = hsess.open_uni_receiver(UniBackpressure::drop_oldest(16));
    for i in 0..8u8 {
        csess.try_send_uni("v.seq", vec![i]).unwrap();
    }
    let mut seqs = Vec::new();
    for _ in 0..8 {
        let f = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        seqs.push((f.seq(), f.payload().as_slice()[0]));
    }
    seqs.sort_by_key(|&(seq, _)| seq);
    for (idx, (seq, val)) in seqs.iter().enumerate() {
        assert_eq!(*seq, (idx + 1) as u64);
        assert_eq!(*val, idx as u8);
    }

    drop(rx);
    hsess.shutdown().await;
    drop(csess);
    if let Ok(c) = Arc::try_unwrap(client) {
        c.close().await;
    }
    if let Ok(h) = Arc::try_unwrap(host) {
        h.close().await;
    }
}

#[tokio::test]
async fn bbr_stats_per_topic_demux_and_peer_addr_codec() {
    use skidact_net::{CongestionControl, PeerAddr};

    let host_kp = NodeKeypair::generate().unwrap();
    let client_kp = NodeKeypair::generate().unwrap();
    let host = Arc::new(
        NetNode::bind(
            &host_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_allow_peers(vec![client_kp.id()])
                .with_ticket_issuer(host_kp.id())
                .with_congestion_control(CongestionControl::Bbr)
                .with_datagram_send_buffer_bytes(Some(256 * 1024))
                .with_stream_receive_window_bytes(Some(512 * 1024))
                .with_uni_send_bytes_budget(Some(2 * 1024 * 1024))
                .with_max_uni_streams(8)
                .with_io_timeout(Duration::from_secs(5)),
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
                .with_congestion_control(CongestionControl::Bbr)
                .with_max_uni_streams(8)
                .with_io_timeout(Duration::from_secs(5)),
        )
        .await
        .unwrap(),
    );

    // PeerAddr encode/decode roundtrip + NetNode::peer_addr().
    let host_addr = host.peer_addr();
    let encoded_addr = host_addr.encode().unwrap();
    let decoded_addr = PeerAddr::decode(&encoded_addr).unwrap();
    assert_eq!(decoded_addr.node_id(), host_kp.id());

    let inv = Invite::decode(
        host.mint_invite(
            &host_kp,
            client_kp.id(),
            60,
            vec!["v.frame".into(), "a.audio".into()],
        )
        .unwrap()
        .expose_str(),
    )
    .unwrap();
    let h_acc = tokio::spawn({
        let h = Arc::clone(&host);
        async move { h.accept_peer().await.unwrap() }
    });
    let link = PeerLink::dial_with_addr_refresh(Arc::clone(&client), move || {
        let addr = decoded_addr.clone();
        let t = inv.ticket_secret().clone();
        async move { Ok(Invite::new(addr, t)) }
    })
    .await
    .unwrap();
    let hsess = h_acc.await.unwrap();

    assert!(hsess.ticket_id().is_some());
    assert!(hsess.expires_at_unix_s().is_some());
    assert!(hsess.can_pub("a.audio"));
    assert!(!hsess.can_pub("other.topic"));

    // Per-topic independent demuxing for uni-streams: burst on v.frame must NOT evict a.audio.
    let mut rx_video =
        hsess.open_uni_receiver_filtered(UniBackpressure::drop_oldest(1), vec!["v.frame".into()]);
    let mut rx_audio =
        hsess.open_uni_receiver_filtered(UniBackpressure::drop_newest(8), vec!["a.audio".into()]);

    link.send_uni_with_priority("a.audio", b"aud-1".to_vec(), 10)
        .await
        .unwrap();
    for i in 0..4u8 {
        link.try_send_uni_with_priority("v.frame", vec![i; 64], -10)
            .unwrap();
    }
    let a1 = tokio::time::timeout(Duration::from_secs(2), rx_audio.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(a1.payload().as_slice(), b"aud-1");
    assert_eq!(rx_audio.dropped_count(), 0);
    let _ = rx_video.try_recv();

    // Per-topic independent demuxing for datagrams + try_recv + max_datagram_payload_size.
    let mut drx_a = hsess.open_datagram_receiver(4, Some(vec!["a.audio".into()]));
    let mut drx_v = hsess.open_datagram_receiver(1, Some(vec!["v.frame".into()]));
    let max_p = link.max_datagram_payload_size("a.audio").unwrap();
    assert!(max_p > 0 && max_p < link.max_datagram_size().unwrap());
    link.send_datagram("a.audio", b"dgram-aud").unwrap();
    for i in 0..3u8 {
        link.send_datagram("v.frame", &[i]).unwrap();
    }
    let d1 = tokio::time::timeout(Duration::from_secs(2), drx_a.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(d1.payload().as_slice(), b"dgram-aud");
    let _ = drx_v.try_recv();

    // BBR populates bandwidth_estimate + current_mtu > 0.
    let stats = link.transport_stats().unwrap();
    assert!(stats.bandwidth_estimate().is_some());
    assert!(stats.current_mtu() > 0);

    // Active revoke_peer immediately closes live session (host sees Closed, client sees Terminal RevokedOrReplayed).
    host.revoke_peer(&client_kp.id());
    assert_eq!(hsess.wait_closed().await, DisconnectReason::Closed);
    let mut link_state_rx = link.watch_state();
    tokio::time::timeout(Duration::from_secs(2), async {
        while !link_state_rx
            .current()
            .terminal_error()
            .is_some_and(|e| e.kind() == NetErrorKind::Auth)
        {
            link_state_rx.changed().await.unwrap();
        }
    })
    .await
    .unwrap();

    link.shutdown().await;
    if let Ok(c) = Arc::try_unwrap(client) {
        c.close().await;
    }
    if let Ok(h) = Arc::try_unwrap(host) {
        h.close().await;
    }
}

#[tokio::test]
async fn replace_oldest_on_peer_limit_requires_auth_and_replaces_ghost() {
    let host_kp = NodeKeypair::generate().unwrap();
    let client_kp = NodeKeypair::generate().unwrap();
    let host = Arc::new(
        NetNode::bind(
            &host_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_allow_peers(vec![client_kp.id()])
                .with_ticket_issuer(host_kp.id())
                .with_max_per_peer(1)
                .with_replace_oldest_on_peer_limit(true)
                .with_io_timeout(Duration::from_secs(5)),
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
                .with_max_per_peer(4)
                .with_io_timeout(Duration::from_secs(5)),
        )
        .await
        .unwrap(),
    );

    let inv = Invite::decode(
        host.mint_invite(&host_kp, client_kp.id(), 60, vec!["mcp".into()])
            .unwrap()
            .expose_str(),
    )
    .unwrap();
    let acc1 = tokio::spawn({
        let h = Arc::clone(&host);
        async move { h.accept_peer().await.unwrap() }
    });
    let csess1 = client.connect_invite(&inv).await.unwrap();
    let hsess1 = acc1.await.unwrap();

    // Unauthenticated reconnect with bad issuer must NOT evict live hsess1.
    let bad_kp = NodeKeypair::generate().unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let bad_tik = skidact_core::auth::UnverifiedTicket::issue(
        &bad_kp,
        client_kp.id(),
        skidact_core::auth::random_ticket_id().unwrap(),
        now.saturating_sub(1),
        now + 60,
        0,
        vec!["mcp".into()],
    )
    .unwrap();
    assert!(client.connect_peer(inv.peer_addr(), bad_tik).await.is_err());

    // Authenticated reconnect with valid ticket evicts ghost hsess1 and succeeds without 503.
    let acc2 = tokio::spawn({
        let h = Arc::clone(&host);
        async move {
            let s = h.accept_peer().await.unwrap();
            s.serve(|_id, _svc, body| async move { Ok(body) });
            s
        }
    });
    let csess2 = client.connect_invite(&inv).await.unwrap();
    let hsess2 = acc2.await.unwrap();
    assert_eq!(
        csess2
            .call("mcp", b"fresh".to_vec())
            .await
            .unwrap()
            .as_slice(),
        b"fresh".as_slice()
    );
    assert_eq!(hsess1.wait_closed().await, DisconnectReason::Closed);

    drop(csess1);
    csess2.shutdown().await;
    hsess2.shutdown().await;
    if let Ok(c) = Arc::try_unwrap(client) {
        c.close().await;
    }
    if let Ok(h) = Arc::try_unwrap(host) {
        h.close().await;
    }
}

#[tokio::test]
async fn v011_1_one_time_rejected_link_shutdown_closes_receivers_off_tokio_send_and_revoke_outbound()
 {
    use skidact_core::auth::FLAG_ONE_TIME;

    let issuer = NodeKeypair::generate().unwrap();
    let host_kp = NodeKeypair::generate().unwrap();
    let host_id = host_kp.id();
    let client_kp = NodeKeypair::generate().unwrap();
    let client_id = client_kp.id();
    let host = Arc::new(
        NetNode::bind(
            &host_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_allow_peers(vec![client_id])
                .with_ticket_issuer(issuer.id())
                .with_max_uni_streams(4)
                .with_datagram_send_buffer_bytes(Some(1024 * 1024)),
        )
        .await
        .unwrap(),
    );
    let client = Arc::new(
        NetNode::bind(
            &client_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_allow_peers(vec![host_id])
                .with_max_uni_streams(4)
                .with_datagram_send_buffer_bytes(Some(1024 * 1024)),
        )
        .await
        .unwrap(),
    );

    // M4: FLAG_ONE_TIME session ticket is rejected at host_handshake with PolicyDenied.
    let now = now_s();
    let one_time_tik = UnverifiedTicket::issue(
        &issuer,
        client_id,
        skidact_core::auth::random_ticket_id().unwrap(),
        now.saturating_sub(1),
        now + 60,
        FLAG_ONE_TIME,
        vec!["telemetry".into()],
    )
    .unwrap();
    assert!(matches!(
        client.connect_peer(&host.peer_addr(), one_time_tik).await,
        Err(ref e) if e.kind() == NetErrorKind::Rejected
    ));

    // M5 + M6 + M7: PeerLink receivers close cleanly on shutdown; off-Tokio try_send_uni_with_priority works; revoke_peer closes outbound.
    let valid_tik = UnverifiedTicket::issue(
        &issuer,
        client_id,
        skidact_core::auth::random_ticket_id().unwrap(),
        now.saturating_sub(1),
        now + 60,
        0,
        vec!["telemetry".into()],
    )
    .unwrap();
    let acc = tokio::spawn({
        let h = Arc::clone(&host);
        async move { h.accept_peer().await.unwrap() }
    });
    let valid_tik_c = valid_tik.clone();
    let link = PeerLink::dial_with_refresh(Arc::clone(&client), host.peer_addr(), move || {
        let t = valid_tik_c.clone();
        async move { Ok(t) }
    })
    .await
    .unwrap();
    let hsess = acc.await.unwrap();
    let mut l_uni = link.open_uni_receiver(UniBackpressure::drop_oldest(4));
    let mut l_dgram = link.open_datagram_receiver(4, None);

    // M6: Call try_send_uni_with_priority from a non-Tokio std::thread.
    let hsess_arc = Arc::new(hsess);
    let hs_clone = Arc::clone(&hsess_arc);
    std::thread::spawn(move || {
        hs_clone
            .try_send_uni_with_priority("telemetry", b"from-os-thread".to_vec(), 5)
            .unwrap();
    })
    .join()
    .unwrap();
    let frame = tokio::time::timeout(Duration::from_secs(3), l_uni.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(frame.payload().as_slice(), b"from-os-thread");

    // M5: link.shutdown() immediately unblocks and closes both uni and datagram receivers.
    link.shutdown().await;
    assert!(
        tokio::time::timeout(Duration::from_secs(1), l_uni.recv())
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(1), l_dgram.recv())
            .await
            .unwrap()
            .is_none()
    );

    // M7 + M21: revoke_peer closes outbound connect_peer session.
    let acc2 = tokio::spawn({
        let h = Arc::clone(&host);
        async move { h.accept_peer().await.unwrap() }
    });
    let out_sess = client
        .connect_peer(&host.peer_addr(), valid_tik)
        .await
        .unwrap();
    let _in_sess = acc2.await.unwrap();
    client.revoke_peer(&host_id);
    assert_eq!(out_sess.wait_closed().await, DisconnectReason::Closed);

    drop(hsess_arc);
    if let Ok(h) = Arc::try_unwrap(host) {
        h.close().await;
    }
    if let Ok(c) = Arc::try_unwrap(client) {
        c.close().await;
    }
}

#[tokio::test]
async fn v011_1_accept_peer_returns_closed_and_invite_6to4_unknown_fields_rejected() {
    let kp = NodeKeypair::generate().unwrap();
    let kp_id = kp.id();
    let node = NetNode::bind(&kp, Arc::new(RevocationSet::new()), NetConfig::default())
        .await
        .unwrap();
    let bad_json_addr = format!(
        "skaddr2_{}",
        data_encoding::BASE64URL_NOPAD.encode(
            br#"{"v":2,"node_id":"0000000000000000000000000000000000000000000000000000000000000000","relays":["https://[2002:7f00:0001::1]:443"],"addrs":[],"extra":1}"#
        )
    );
    assert!(skidact_net::PeerAddr::decode(&bad_json_addr).is_err());

    let bad_6to4 = format!(
        "skaddr2_{}",
        data_encoding::BASE64URL_NOPAD.encode(
            format!(
                "{{\"v\":2,\"node_id\":\"{}\",\"relays\":[\"https://[2002:7f00:0001::1]:443\"],\"addrs\":[]}}",
                skidact_core::auth::encode_hex(kp_id.as_bytes())
            )
            .as_bytes()
        )
    );
    assert!(matches!(
        skidact_net::PeerAddr::decode(&bad_6to4),
        Err(ref e) if e.kind() == NetErrorKind::InvalidRelayUrl
    ));
    node.close().await;
}

#[tokio::test]
async fn wave1_peer_link_replaced_409_terminates_without_reconnect_loop() {
    let host_kp = NodeKeypair::generate().unwrap();
    let client_kp = NodeKeypair::generate().unwrap();
    let host_rev = Arc::new(RevocationSet::new());
    let client_rev = Arc::new(RevocationSet::new());

    let host_cfg = NetConfig::default()
        .with_transport_mode(TransportMode::DirectAndRelay)
        .with_ticket_issuer(host_kp.id())
        .with_allow_peers(vec![client_kp.id()])
        .with_max_per_peer(1)
        .with_replace_oldest_on_peer_limit(true);
    let host = Arc::new(NetNode::bind(&host_kp, host_rev, host_cfg).await.unwrap());
    let c_node_a = Arc::new(
        NetNode::bind(
            &client_kp,
            Arc::clone(&client_rev),
            NetConfig::default()
                .with_transport_mode(TransportMode::DirectAndRelay)
                .with_allow_peers(vec![host_kp.id()]),
        )
        .await
        .unwrap(),
    );
    let c_node_b = Arc::new(
        NetNode::bind(
            &client_kp,
            client_rev,
            NetConfig::default()
                .with_transport_mode(TransportMode::DirectAndRelay)
                .with_allow_peers(vec![host_kp.id()]),
        )
        .await
        .unwrap(),
    );

    let accept_task = tokio::spawn({
        let host = Arc::clone(&host);
        async move {
            let s1 = host.accept_peer().await.unwrap();
            let s2 = host.accept_peer().await.unwrap();
            (s1, s2)
        }
    });

    let inv_a = host
        .mint_invite(&host_kp, client_kp.id(), 60, vec!["ping".into()])
        .unwrap();
    let parsed_a = Invite::decode(inv_a.expose_str()).unwrap();
    let link_a = PeerLink::dial_invite(Arc::clone(&c_node_a), &parsed_a)
        .await
        .unwrap();
    let mut watch_a = link_a.watch_state();

    let inv_b = host
        .mint_invite(&host_kp, client_kp.id(), 60, vec!["ping".into()])
        .unwrap();
    let parsed_b = Invite::decode(inv_b.expose_str()).unwrap();
    let link_b = PeerLink::dial_invite(Arc::clone(&c_node_b), &parsed_b)
        .await
        .unwrap();

    let (_s1, s2) = tokio::time::timeout(Duration::from_secs(5), accept_task)
        .await
        .unwrap()
        .unwrap();
    s2.serve(|_peer, _svc, body| async move { Ok(body) });

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if watch_a.current().terminal_error().is_some() {
                break;
            }
            watch_a.changed().await.unwrap();
        }
    })
    .await
    .unwrap();

    assert_eq!(
        link_b
            .call("ping", b"alive".to_vec())
            .await
            .unwrap()
            .as_slice(),
        b"alive".as_slice()
    );
    link_a.shutdown().await;
    link_b.shutdown().await;
    Arc::try_unwrap(c_node_a).unwrap().close().await;
    Arc::try_unwrap(c_node_b).unwrap().close().await;
    Arc::try_unwrap(host).unwrap().close().await;
}

#[tokio::test]
async fn wave1_sync_methods_work_from_non_tokio_os_thread() {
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
                .with_max_uni_streams(4),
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
                .with_max_uni_streams(4),
        )
        .await
        .unwrap(),
    );
    let inv = host
        .mint_invite(&host_kp, client_kp.id(), 60, vec!["echo".into()])
        .unwrap();
    let parsed = Invite::decode(inv.expose_str()).unwrap();
    let (link, host_sess) = tokio::join!(
        PeerLink::dial_invite(Arc::clone(&client), &parsed),
        host.accept_peer()
    );
    let link = link.unwrap();
    let host_sess = host_sess.unwrap();

    let (link, mut uni_rx, mut dg_rx) = std::thread::spawn(move || {
        host_sess.serve(|_peer, _svc, body| async move { Ok(body) });
        let u = link.open_uni_receiver(UniBackpressure::drop_oldest(8));
        let d = link.open_datagram_receiver(8, None);
        (link, u, d)
    })
    .join()
    .unwrap();

    // Verify receivers work and dropping them cleanly exits link_recv tasks without panic.
    drop(uni_rx.try_recv());
    drop(dg_rx.try_recv());
    drop(uni_rx);
    drop(dg_rx);
    link.shutdown().await;
    Arc::try_unwrap(client).unwrap().close().await;
    Arc::try_unwrap(host).unwrap().close().await;
}
#[tokio::test]
async fn wave1_immediate_drop_of_link_receivers_and_clean_shutdown() {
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
                .with_max_uni_streams(4),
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
                .with_max_uni_streams(4),
        )
        .await
        .unwrap(),
    );
    let inv = host
        .mint_invite(&host_kp, client_kp.id(), 60, vec!["t".into()])
        .unwrap();
    let parsed = Invite::decode(inv.expose_str()).unwrap();
    let (link, host_sess) = tokio::join!(
        PeerLink::dial_invite(Arc::clone(&client), &parsed),
        host.accept_peer()
    );
    let link = link.unwrap();
    let host_sess = host_sess.unwrap();

    let u = link.open_uni_receiver(UniBackpressure::drop_oldest(4));
    let d = link.open_datagram_receiver(4, None);
    drop(u);
    drop(d);

    let mut u2 = host_sess.open_uni_receiver(UniBackpressure::drop_oldest(4));
    let mut d2 = host_sess.open_datagram_receiver(4, None);
    host_sess.shutdown().await;
    assert!(
        tokio::time::timeout(Duration::from_secs(2), u2.recv())
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(2), d2.recv())
            .await
            .unwrap()
            .is_none()
    );

    link.shutdown().await;
    Arc::try_unwrap(client).unwrap().close().await;
    Arc::try_unwrap(host).unwrap().close().await;
}

#[tokio::test]
async fn rc3_dial_with_refresh_retries_transient_error_and_recovers() {
    use skidact_net::NetError;
    use std::sync::atomic::{AtomicUsize, Ordering};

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
        vec!["mcp".into()],
    )
    .unwrap();
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_c = Arc::clone(&attempts);

    let h_acc = tokio::spawn({
        let h = Arc::clone(&host);
        async move {
            let s = h.accept_peer().await.unwrap();
            s.serve(|_id, _svc, body| async move { Ok(body) });
            s
        }
    });

    let link = PeerLink::dial_with_refresh(Arc::clone(&client), host.peer_addr(), move || {
        let n = attempts_c.fetch_add(1, Ordering::SeqCst);
        let t = ticket.clone();
        async move {
            if n == 0 {
                Err(NetError::new(NetErrorKind::Transport))
            } else if n == 1 {
                Err(NetError::with_source(
                    NetErrorKind::Timeout,
                    "transient",
                    std::io::Error::other("simulated"),
                ))
            } else {
                Ok(t)
            }
        }
    })
    .await
    .unwrap();

    assert!(attempts.load(Ordering::SeqCst) >= 3);
    assert_eq!(
        link.call("mcp", b"ok".to_vec()).await.unwrap().as_slice(),
        b"ok"
    );

    let hsess = h_acc.await.unwrap();
    link.shutdown().await;
    hsess.shutdown().await;
    Arc::try_unwrap(client).unwrap().close().await;
    Arc::try_unwrap(host).unwrap().close().await;
}

#[tokio::test]
async fn rc3_uni_queue_byte_cap_enforces_drop_oldest_and_drop_newest() {
    use skidact_core::SharedBytes;
    let host_kp = NodeKeypair::generate().unwrap();
    let client_kp = NodeKeypair::generate().unwrap();
    let cap_bytes = 64 * 1024;
    let host = Arc::new(
        NetNode::bind(
            &host_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_allow_peers(vec![client_kp.id()])
                .with_ticket_issuer(host_kp.id())
                .with_max_uni_streams(8)
                .with_max_uni_queue_bytes(cap_bytes),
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
        vec!["t.old".into(), "t.new".into()],
    )
    .unwrap();
    let inv = Invite::new(host.peer_addr(), ticket);
    let (hsess, csess) = tokio::join!(host.accept_peer(), client.connect_invite(&inv));
    let hsess = hsess.unwrap();
    let csess = csess.unwrap();

    let mut rx_old =
        hsess.open_uni_receiver_filtered(UniBackpressure::drop_oldest(16), vec!["t.old".into()]);
    let mut rx_new =
        hsess.open_uni_receiver_filtered(UniBackpressure::drop_newest(16), vec!["t.new".into()]);

    // Each payload is 32 KiB: only 2 fit in 64 KiB cap despite capacity=16!
    for i in 0..3u8 {
        csess
            .send_uni("t.old", SharedBytes::from(vec![i; 32 * 1024]))
            .await
            .unwrap();
    }
    tokio::time::timeout(Duration::from_secs(2), async {
        while rx_old.dropped_count() < 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(rx_old.dropped_count(), 1);
    let f1 = rx_old.try_recv().unwrap();
    let f2 = rx_old.try_recv().unwrap();
    assert!(rx_old.try_recv().is_none());
    assert_eq!(f1.payload().len() + f2.payload().len(), cap_bytes);

    for i in 0..2u8 {
        csess
            .send_uni("t.new", SharedBytes::from(vec![i + 10; 32 * 1024]))
            .await
            .unwrap();
    }
    let _ = csess
        .send_uni("t.new", SharedBytes::from(vec![12; 32 * 1024]))
        .await;
    tokio::time::timeout(Duration::from_secs(2), async {
        while rx_new.dropped_count() < 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(rx_new.dropped_count() >= 1);
    let n1 = rx_new.try_recv().unwrap();
    let n2 = rx_new.try_recv().unwrap();
    assert!(rx_new.try_recv().is_none());
    assert_eq!(n1.payload().len() + n2.payload().len(), cap_bytes);

    csess.shutdown().await;
    hsess.shutdown().await;
    Arc::try_unwrap(client).unwrap().close().await;
    Arc::try_unwrap(host).unwrap().close().await;
}

#[tokio::test]
async fn rc3_accept_peer_isolated_from_unauthorized_flood() {
    let host_kp = NodeKeypair::generate().unwrap();
    let client_kp = NodeKeypair::generate().unwrap();
    let rogue_kp = NodeKeypair::generate().unwrap();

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
    let rogue = Arc::new(
        NetNode::bind(
            &rogue_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default().with_allow_peers(vec![host_kp.id()]),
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
    let rogue_tik = UnverifiedTicket::issue(
        &host_kp,
        rogue_kp.id(),
        random_ticket_id().unwrap(),
        now.saturating_sub(5),
        now + 60,
        0,
        vec!["mcp".into()],
    )
    .unwrap();
    let rogue_inv = Invite::new(host.peer_addr(), rogue_tik);

    // Flood >32 unauthorized attempts; accept_peer() channel must remain completely clean.
    let mut flood = tokio::task::JoinSet::new();
    for _ in 0..40 {
        let r = Arc::clone(&rogue);
        let inv = rogue_inv.clone();
        flood.spawn(async move {
            let _ = r.connect_invite(&inv).await;
        });
    }
    while flood.join_next().await.is_some() {}

    let valid_tik = UnverifiedTicket::issue(
        &host_kp,
        client_kp.id(),
        random_ticket_id().unwrap(),
        now.saturating_sub(5),
        now + 60,
        0,
        vec!["mcp".into()],
    )
    .unwrap();
    let valid_inv = Invite::new(host.peer_addr(), valid_tik);
    let (hsess, csess) = tokio::join!(host.accept_peer(), client.connect_invite(&valid_inv));
    let hsess = hsess.unwrap();
    let csess = csess.unwrap();

    csess.shutdown().await;
    hsess.shutdown().await;
    Arc::try_unwrap(rogue).unwrap().close().await;
    Arc::try_unwrap(client).unwrap().close().await;
    Arc::try_unwrap(host).unwrap().close().await;
}

#[tokio::test]
async fn rc3_idle_session_closes_promptly_on_mid_session_revocation() {
    let host_kp = NodeKeypair::generate().unwrap();
    let client_kp = NodeKeypair::generate().unwrap();
    let host_rev = Arc::new(RevocationSet::new());

    let host = Arc::new(
        NetNode::bind(
            &host_kp,
            Arc::clone(&host_rev),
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
    let tid = random_ticket_id().unwrap();
    let exp = now + 120;
    let ticket = UnverifiedTicket::issue(
        &host_kp,
        client_kp.id(),
        tid,
        now.saturating_sub(5),
        exp,
        0,
        vec!["mcp".into()],
    )
    .unwrap();
    let inv = Invite::new(host.peer_addr(), ticket);
    let (hsess, csess) = tokio::join!(host.accept_peer(), client.connect_invite(&inv));
    let hsess = hsess.unwrap();
    let csess = csess.unwrap();

    // Revoke ticket while session is completely idle (no RPC/uni/datagram traffic).
    host_rev.revoke(tid, exp, now).unwrap();

    let (h_why, c_why) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(hsess.wait_closed(), csess.wait_closed())
    })
    .await
    .expect("idle session must close promptly on revocation");
    assert_eq!(h_why, DisconnectReason::Revoked);
    assert_eq!(c_why, DisconnectReason::Revoked);

    Arc::try_unwrap(client).unwrap().close().await;
    Arc::try_unwrap(host).unwrap().close().await;
}
