use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use iroh::{EndpointAddr, PublicKey, TransportAddr};
use skidact::auth::{random_ticket_id, NodeId, NodeKeypair, RevocationSet, UnverifiedTicket};
use skidact::net::{
    sanitize_addr, DisconnectReason, Invite, NetConfig, NetError, NetNode, PeerLink, RpcCallError,
};

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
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

    // Strips 198.18.0.15 (macOS TUN) and 169.254.1.1 (link-local), keeps real IP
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
    let inv = Invite::decode(
        &host
            .mint_invite(&host_kp, client_kp.id(), 1, vec!["mcp".into()])
            .unwrap(),
    )
    .unwrap();
    let host_c = Arc::clone(&host);
    let acc = tokio::spawn(async move { host_c.accept_peer().await.unwrap() });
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
    let mut csess = client.connect_peer(inv.addr, inv.ticket).await.unwrap();
    let hsess = acc.await.unwrap();
    assert_eq!(hsess.wait_closed().await, DisconnectReason::Expired);
    csess.shutdown().await;
    client.close().await;
}
