use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use iroh::{EndpointAddr, PublicKey, TransportAddr};
use skidact_core::auth::{
    random_ticket_id, AuthError, NodeId, NodeKeypair, RevocationSet, UnverifiedTicket,
};
use skidact_net::{
    sanitize_addr, DisconnectReason, Invite, NetConfig, NetError, NetNode, PeerLink, RpcCallError,
    TransportMode,
};

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[test]
fn invite_ssrf_and_tun_sanitization() {
    let kp = NodeKeypair::generate();
    let pk = PublicKey::from_bytes(&kp.id().0).unwrap();
    let ticket = UnverifiedTicket::issue(
        &kp,
        kp.id().0,
        random_ticket_id(),
        now_s(),
        now_s() + 60,
        0,
        vec!["mcp".into()],
    )
    .unwrap();

    // Strips 198.18.0.15 (macOS TUN), 169.254.1.1 (link-local), and fe80::1 (v6 link-local), keeps real IP
    let addr = EndpointAddr::new(pk).with_addrs([
        TransportAddr::Ip(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 15)),
            4000,
        )),
        TransportAddr::Ip(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(169, 254, 1, 1)),
            4001,
        )),
        TransportAddr::Ip(SocketAddr::new(
            IpAddr::V6("fe80::1".parse().unwrap()),
            4003,
        )),
        TransportAddr::Ip(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            4002,
        )),
    ]);
    let clean = sanitize_addr(addr.clone());
    assert_eq!(clean.ip_addrs().count(), 1);

    let encoded = Invite {
        addr,
        ticket: ticket.clone(),
    }
    .encode()
    .unwrap();
    assert!(encoded.starts_with("skinv2_"));
    let decoded = Invite::decode(&encoded).unwrap();
    assert_eq!(decoded.addr.ip_addrs().count(), 1);
    assert_eq!(decoded.ticket, ticket);

    // SSRF guard rejects private/loopback/http relays
    for bad_relay in [
        "http://relay.example.com/",
        "https://127.0.0.1/",
        "https://10.0.0.1/",
        "https://100.64.0.1/",
        "https://[::ffff:127.0.0.1]/",
        "https://mybox.local/",
    ] {
        let bad_addr = EndpointAddr::new(pk).with_relay_url(bad_relay.parse().unwrap());
        let enc = Invite {
            addr: bad_addr,
            ticket: ticket.clone(),
        }
        .encode()
        .unwrap();
        assert!(matches!(
            Invite::decode(&enc),
            Err(NetError::InvalidRelayUrl)
        ));
    }
}

#[tokio::test]
async fn quic_one_way_handshake_rpc_and_peer_link() {
    let host_kp = NodeKeypair::generate();
    let client_kp = NodeKeypair::generate();
    let rogue_kp = NodeKeypair::generate();

    let host = Arc::new(
        NetNode::bind(
            &host_kp,
            Arc::new(RevocationSet::new()),
            NetConfig {
                allow_peers: vec![client_kp.id()],
                ticket_issuer: host_kp.id().0,
                max_per_peer: 2,
                ..Default::default()
            },
        )
        .await
        .unwrap(),
    );

    let inv_str = host
        .mint_invite(&host_kp, client_kp.id(), 60, vec!["mcp".into()])
        .unwrap();
    let inv = Invite::decode(&inv_str).unwrap();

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
            NetConfig {
                allow_peers: vec![host_kp.id()],
                ticket_issuer: host_kp.id().0,
                ..Default::default()
            },
        )
        .await
        .unwrap(),
    );
    let link = PeerLink::dial_invite(Arc::clone(&client_node), &inv)
        .await
        .unwrap();
    let mut sess = accept_task.await.unwrap();

    // Authorized service roundtrip
    let echoed = link.call("mcp", b"ping".to_vec()).await.unwrap();
    assert_eq!(echoed, b"ping");

    // Unauthorized service rejected by ticket.can_pub
    let rej = link.call("skidact.approval", b"x".to_vec()).await;
    assert!(matches!(rej, Err(RpcCallError::Rejected(_))));

    // Invalid service rejected before send
    let bad = link.call("bad service!", b"x".to_vec()).await;
    assert!(matches!(bad, Err(RpcCallError::NotSent(_))));

    // Rogue peer rejected
    let rogue_node = NetNode::bind(
        &rogue_kp,
        Arc::new(RevocationSet::new()),
        NetConfig {
            allow_peers: vec![host_kp.id()],
            ticket_issuer: host_kp.id().0,
            io_timeout: Duration::from_millis(500),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(rogue_node
        .connect_peer(inv.addr.clone(), inv.ticket.clone())
        .await
        .is_err());

    link.shutdown().await;
    sess.shutdown().await;
    rogue_node.close().await;
    let _ = NodeId::from_hex(&host_kp.id().to_hex());
}

#[tokio::test]
async fn net_config_invite_errors_and_short_ttl_expiry() {
    let kp = NodeKeypair::generate();
    assert!(matches!(
        NetNode::bind(
            &kp,
            Arc::new(RevocationSet::new()),
            NetConfig {
                relay_urls: vec!["http://insecure.example.com".into()],
                ..Default::default()
            }
        )
        .await,
        Err(NetError::InvalidRelayUrl)
    ));
    assert!(matches!(
        Invite::decode("bad_prefix"),
        Err(NetError::Protocol(_))
    ));
    assert!(matches!(
        Invite::decode("skinv2_!!!"),
        Err(NetError::Protocol(_))
    ));

    // Short TTL session expires cleanly with DisconnectReason::Expired
    let host_kp = NodeKeypair::generate();
    let client_kp = NodeKeypair::generate();
    let host = Arc::new(
        NetNode::bind(
            &host_kp,
            Arc::new(RevocationSet::new()),
            NetConfig {
                allow_peers: vec![client_kp.id()],
                ticket_issuer: host_kp.id().0,
                ..Default::default()
            },
        )
        .await
        .unwrap(),
    );
    let client = NetNode::bind(
        &client_kp,
        Arc::new(RevocationSet::new()),
        NetConfig {
            allow_peers: vec![host_kp.id()],
            ticket_issuer: host_kp.id().0,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let inv = Invite::decode(
        &host
            .mint_invite(&host_kp, client_kp.id(), 3, vec!["mcp".into()])
            .unwrap(),
    )
    .unwrap();
    let host_c = Arc::clone(&host);
    let acc = tokio::spawn(async move { host_c.accept_peer().await.unwrap() });
    let mut csess = client.connect_peer(inv.addr, inv.ticket).await.unwrap();
    let hsess = acc.await.unwrap();
    assert_eq!(hsess.wait_closed().await, DisconnectReason::Expired);
    csess.shutdown().await;
    client.close().await;
}

#[tokio::test]
async fn max_peers_one_capacity_without_deadlock() {
    let host_kp = NodeKeypair::generate();
    let c1_kp = NodeKeypair::generate();
    let c2_kp = NodeKeypair::generate();

    let host = Arc::new(
        NetNode::bind(
            &host_kp,
            Arc::new(RevocationSet::new()),
            NetConfig {
                allow_peers: vec![c1_kp.id(), c2_kp.id()],
                ticket_issuer: host_kp.id().0,
                max_peers: 1,
                max_per_peer: 1,
                io_timeout: Duration::from_secs(2),
                ..Default::default()
            },
        )
        .await
        .unwrap(),
    );

    let inv1 = Invite::decode(
        &host
            .mint_invite(&host_kp, c1_kp.id(), 60, vec!["mcp".into()])
            .unwrap(),
    )
    .unwrap();
    let inv2 = Invite::decode(
        &host
            .mint_invite(&host_kp, c2_kp.id(), 60, vec!["mcp".into()])
            .unwrap(),
    )
    .unwrap();

    let host_c = Arc::clone(&host);
    let acc1 = tokio::spawn(async move { host_c.accept_peer().await });
    let c1 = NetNode::bind(
        &c1_kp,
        Arc::new(RevocationSet::new()),
        NetConfig {
            allow_peers: vec![host_kp.id()],
            ticket_issuer: host_kp.id().0,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let mut s1_c = c1
        .connect_peer(inv1.addr.clone(), inv1.ticket)
        .await
        .unwrap();
    let mut s1_h = acc1.await.unwrap().unwrap();

    // Second peer exceeds max_peers=1 without deadlock on peer_counts.
    let host_c2 = Arc::clone(&host);
    let acc2 = tokio::spawn(async move { host_c2.accept_peer().await });
    let c2 = NetNode::bind(
        &c2_kp,
        Arc::new(RevocationSet::new()),
        NetConfig {
            allow_peers: vec![host_kp.id()],
            ticket_issuer: host_kp.id().0,
            io_timeout: Duration::from_secs(2),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(c2
        .connect_peer(inv2.addr.clone(), inv2.ticket.clone())
        .await
        .is_err());
    assert!(matches!(
        acc2.await.unwrap(),
        Err(NetError::CapacityExceeded)
    ));

    // Releasing first slot allows second peer to connect cleanly.
    s1_c.shutdown().await;
    s1_h.shutdown().await;

    let host_c3 = Arc::clone(&host);
    let acc3 = tokio::spawn(async move { host_c3.accept_peer().await });
    let mut s2_c = c2.connect_peer(inv2.addr, inv2.ticket).await.unwrap();
    let mut s2_h = acc3.await.unwrap().unwrap();
    s2_c.shutdown().await;
    s2_h.shutdown().await;
    c1.close().await;
    c2.close().await;
}

#[tokio::test]
async fn expired_invite_hits_terminal_without_reconnect_storm() {
    let host_kp = NodeKeypair::generate();
    let client_kp = NodeKeypair::generate();
    let host = Arc::new(
        NetNode::bind(
            &host_kp,
            Arc::new(RevocationSet::new()),
            NetConfig {
                allow_peers: vec![client_kp.id()],
                ticket_issuer: host_kp.id().0,
                io_timeout: Duration::from_secs(5),
                ..Default::default()
            },
        )
        .await
        .unwrap(),
    );

    let valid_inv = Invite::decode(
        &host
            .mint_invite(&host_kp, client_kp.id(), 60, vec!["mcp".into()])
            .unwrap(),
    )
    .unwrap();
    let expired_ticket = UnverifiedTicket::issue(
        &host_kp,
        client_kp.id().0,
        random_ticket_id(),
        now_s().saturating_sub(120),
        now_s().saturating_sub(60),
        0,
        vec!["mcp".into()],
    )
    .unwrap();
    let expired_inv = Invite {
        addr: valid_inv.addr,
        ticket: expired_ticket,
    };

    let host_c = Arc::clone(&host);
    let acc = tokio::spawn(async move { host_c.accept_peer().await });

    let client = Arc::new(
        NetNode::bind(
            &client_kp,
            Arc::new(RevocationSet::new()),
            NetConfig {
                allow_peers: vec![host_kp.id()],
                ticket_issuer: host_kp.id().0,
                io_timeout: Duration::from_secs(5),
                ..Default::default()
            },
        )
        .await
        .unwrap(),
    );
    let start = std::time::Instant::now();
    let res = PeerLink::dial_invite(Arc::clone(&client), &expired_inv).await;
    assert!(matches!(res, Err(NetError::UnauthorizedPeer)));
    assert!(start.elapsed() < Duration::from_secs(2));
    assert!(matches!(
        acc.await.unwrap(),
        Err(NetError::Auth(AuthError::Expired))
    ));
}

#[tokio::test]
async fn net_error_display_relay_only_and_rejected_ticket() {
    assert!(!NetError::Timeout.to_string().is_empty());
    assert!(!RpcCallError::NotSent("x".into()).to_string().is_empty());

    let host_kp = NodeKeypair::generate();
    let client_kp = NodeKeypair::generate();
    let wrong_issuer = NodeKeypair::generate();

    // RelayOnly with valid HTTPS relay URL binds cleanly without IP transports
    let relay_node = NetNode::bind(
        &host_kp,
        Arc::new(RevocationSet::new()),
        NetConfig {
            relay_urls: vec!["https://relay.example.com/".into()],
            transport_mode: TransportMode::RelayOnly,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    relay_node.close().await;

    // Tampered / wrong-issuer ticket triggers ACK_REJECTED -> Terminal
    let host = Arc::new(
        NetNode::bind(
            &host_kp,
            Arc::new(RevocationSet::new()),
            NetConfig {
                allow_peers: vec![client_kp.id()],
                ticket_issuer: host_kp.id().0,
                io_timeout: Duration::from_secs(5),
                ..Default::default()
            },
        )
        .await
        .unwrap(),
    );
    let valid_inv = Invite::decode(
        &host
            .mint_invite(&host_kp, client_kp.id(), 60, vec!["mcp".into()])
            .unwrap(),
    )
    .unwrap();
    let bad_ticket = UnverifiedTicket::issue(
        &wrong_issuer,
        client_kp.id().0,
        random_ticket_id(),
        now_s().saturating_sub(10),
        now_s() + 60,
        0,
        vec!["mcp".into()],
    )
    .unwrap();
    let bad_inv = Invite {
        addr: valid_inv.addr,
        ticket: bad_ticket,
    };

    let host_c = Arc::clone(&host);
    let acc = tokio::spawn(async move { host_c.accept_peer().await });
    let client = Arc::new(
        NetNode::bind(
            &client_kp,
            Arc::new(RevocationSet::new()),
            NetConfig {
                allow_peers: vec![host_kp.id()],
                ticket_issuer: host_kp.id().0,
                io_timeout: Duration::from_secs(5),
                ..Default::default()
            },
        )
        .await
        .unwrap(),
    );
    assert!(PeerLink::dial_invite(Arc::clone(&client), &bad_inv)
        .await
        .is_err());
    assert!(matches!(
        acc.await.unwrap(),
        Err(NetError::Auth(AuthError::WrongIssuer))
    ));

    // Empty ticket fails client_handshake early with Protocol error
    let host_c2 = Arc::clone(&host);
    let acc2 = tokio::spawn(async move { host_c2.accept_peer().await });
    assert!(matches!(
        client.connect_peer(bad_inv.addr.clone(), vec![]).await,
        Err(NetError::Protocol(_))
    ));
    let _ = tokio::time::timeout(Duration::from_millis(500), acc2).await;

    // Unlisted peer fails connect_peer with UnauthorizedPeer
    let stranger_node = NetNode::bind(
        &wrong_issuer,
        Arc::new(RevocationSet::new()),
        NetConfig {
            allow_peers: vec![],
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        stranger_node
            .connect_peer(bad_inv.addr.clone(), bad_inv.ticket.clone())
            .await,
        Err(NetError::UnauthorizedPeer)
    ));
    stranger_node.close().await;

    // PeerLink::dial_invite hits Timeout & backoff when peer is unreachable
    let fast_client = Arc::new(
        NetNode::bind(
            &client_kp,
            Arc::new(RevocationSet::new()),
            NetConfig {
                allow_peers: vec![wrong_issuer.id()],
                io_timeout: Duration::from_millis(350),
                ..Default::default()
            },
        )
        .await
        .unwrap(),
    );
    let unreachable_pk = PublicKey::from_bytes(&wrong_issuer.id().0).unwrap();
    let unreachable_inv = Invite {
        addr: EndpointAddr::new(unreachable_pk)
            .with_ip_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1)),
        ticket: bad_inv.ticket.clone(),
    };
    assert!(matches!(
        PeerLink::dial_invite(Arc::clone(&fast_client), &unreachable_inv).await,
        Err(NetError::Timeout)
    ));

    // wait_online times out cleanly when no relay/network is reachable within 1ms
    assert!(matches!(
        fast_client.wait_online(Duration::from_millis(1)).await,
        Err(NetError::Timeout)
    ));

    // PeerSession::peer_id() & host accept_peer unauthorized peer (403)
    let rogue_kp = NodeKeypair::generate();
    let rogue_node = NetNode::bind(
        &rogue_kp,
        Arc::new(RevocationSet::new()),
        NetConfig {
            allow_peers: vec![host_kp.id()],
            io_timeout: Duration::from_secs(2),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let host_c3 = Arc::clone(&host);
    let acc3 = tokio::spawn(async move { host_c3.accept_peer().await });
    let _ = rogue_node
        .connect_peer(bad_inv.addr.clone(), bad_inv.ticket.clone())
        .await;
    assert!(matches!(
        acc3.await.unwrap(),
        Err(NetError::UnauthorizedPeer)
    ));
    rogue_node.close().await;
}

#[test]
fn invite_encode_decode_limits_and_ipv6_ssrf_edges() {
    let kp = NodeKeypair::generate();
    let pk = PublicKey::from_bytes(&kp.id().0).unwrap();
    let ticket = UnverifiedTicket::issue(
        &kp,
        kp.id().0,
        random_ticket_id(),
        now_s(),
        now_s() + 60,
        0,
        vec!["mcp".into()],
    )
    .unwrap();

    // Too many IP addrs (> 16) rejected on encode
    let mut many_addrs = Vec::new();
    for i in 1..=17u8 {
        many_addrs.push(TransportAddr::Ip(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, i)),
            4000,
        )));
    }
    let too_many_ips = Invite {
        addr: EndpointAddr::new(pk).with_addrs(many_addrs),
        ticket: ticket.clone(),
    };
    assert!(matches!(too_many_ips.encode(), Err(NetError::Protocol(_))));

    // Oversized ticket (> 4096) rejected on encode
    let huge_ticket_inv = Invite {
        addr: EndpointAddr::new(pk),
        ticket: vec![0u8; 4097],
    };
    assert!(matches!(
        huge_ticket_inv.encode(),
        Err(NetError::Protocol(_))
    ));

    // Oversized invite string rejected on decode
    let oversized_str = format!("skinv2_{}", "A".repeat(12_000));
    assert!(matches!(
        Invite::decode(&oversized_str),
        Err(NetError::Protocol(_))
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
        let bad_addr = EndpointAddr::new(pk).with_relay_url(bad_relay.parse().unwrap());
        let enc = Invite {
            addr: bad_addr,
            ticket: ticket.clone(),
        }
        .encode()
        .unwrap();
        assert!(
            matches!(Invite::decode(&enc), Err(NetError::InvalidRelayUrl)),
            "expected InvalidRelayUrl for {bad_relay}"
        );
    }
}

#[tokio::test]
async fn peer_link_reconnects_after_non_expired_drop_and_stops_on_expiry() {
    let host_kp = NodeKeypair::generate();
    let client_kp = NodeKeypair::generate();
    let host = Arc::new(
        NetNode::bind(
            &host_kp,
            Arc::new(RevocationSet::new()),
            NetConfig {
                allow_peers: vec![client_kp.id()],
                ticket_issuer: host_kp.id().0,
                max_per_peer: 2,
                io_timeout: Duration::from_secs(5),
                ..Default::default()
            },
        )
        .await
        .unwrap(),
    );
    let client = Arc::new(
        NetNode::bind(
            &client_kp,
            Arc::new(RevocationSet::new()),
            NetConfig {
                allow_peers: vec![host_kp.id()],
                ticket_issuer: host_kp.id().0,
                io_timeout: Duration::from_secs(5),
                ..Default::default()
            },
        )
        .await
        .unwrap(),
    );
    let inv = Invite::decode(
        &host
            .mint_invite(&host_kp, client_kp.id(), 3, vec!["mcp".into()])
            .unwrap(),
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
    let mut sess1 = acc1.await.unwrap();
    assert_eq!(link.call("mcp", b"first".to_vec()).await.unwrap(), b"first");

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
                assert_eq!(resp, b"second");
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
                Err(RpcCallError::NotSent(_))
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
