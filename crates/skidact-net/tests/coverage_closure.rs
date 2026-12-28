use std::error::Error;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use data_encoding::BASE64URL_NOPAD;
use iroh::endpoint::presets;
use iroh::{Endpoint, SecretKey};
use skidact_core::SharedBytes;
use skidact_core::auth::{
    AuthError, AuthErrorKind, NodeKeypair, RevocationSet, UnverifiedTicket, random_ticket_id,
};
use skidact_net::{
    CongestionControl, DisconnectReason, Invite, NetConfig, NetError, NetErrorKind, NetNode,
    PeerAddr, RpcCallErrorKind, TransportMode, UniSendErrorKind,
};

const SKIDACT_ALPN: &[u8] = b"skidact/net/3";

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[test]
fn error_types_methods_display_debug_and_source() {
    assert_eq!(TransportMode::default(), TransportMode::DirectAndRelay);
    assert_eq!(CongestionControl::default(), CongestionControl::Default);
    assert_ne!(DisconnectReason::Closed, DisconnectReason::Replaced);
    assert!(format!("{:?}", DisconnectReason::Expired).contains("Expired"));
    assert!(format!("{:?}", DisconnectReason::Revoked).contains("Revoked"));

    let io_auth = AuthError::from(std::io::Error::other("io failure"));
    let net_auth = NetError::from(io_auth);
    assert_eq!(net_auth.kind(), NetErrorKind::Auth);
    assert_eq!(net_auth.auth_category(), Some(AuthErrorKind::Io));
    assert!(net_auth.is_auth());
    assert!(!net_auth.is_retryable());
    assert!(net_auth.detail().is_some());
    assert!(net_auth.source().is_some());
    assert!(format!("{net_auth}").contains("Auth:"));
    assert!(format!("{net_auth:?}").contains("Auth"));

    let ssrf_err = Invite::decode("bad-prefix").unwrap_err();
    assert_eq!(ssrf_err.kind(), NetErrorKind::Protocol);
    assert_eq!(ssrf_err.auth_category(), None);
    assert!(!ssrf_err.is_auth());
    assert!(!ssrf_err.is_retryable());
    assert!(ssrf_err.source().is_none());
    assert!(format!("{ssrf_err}").contains("Protocol"));
}

#[tokio::test]
async fn transport_stats_and_rpc_uni_error_paths() {
    let host_kp = NodeKeypair::generate().unwrap();
    let client_kp = NodeKeypair::generate().unwrap();
    let rev = Arc::new(RevocationSet::new());

    let host_cfg = NetConfig::default()
        .with_allow_peers(vec![client_kp.id()])
        .with_ticket_issuer(host_kp.id())
        .with_io_timeout(Duration::from_secs(5))
        .with_congestion_control(CongestionControl::Bbr);
    let host = NetNode::bind(&host_kp, Arc::clone(&rev), host_cfg)
        .await
        .unwrap();
    let client = NetNode::bind(
        &client_kp,
        Arc::new(RevocationSet::new()),
        NetConfig::default()
            .with_allow_peers(vec![host_kp.id()])
            .with_ticket_issuer(host_kp.id())
            .with_io_timeout(Duration::from_secs(5)),
    )
    .await
    .unwrap();

    let inv_str = host
        .mint_invite(
            &host_kp,
            client_kp.id(),
            120,
            vec!["mcp".into(), "uni.ok".into()],
        )
        .unwrap();
    let inv = Invite::decode(inv_str.expose_str()).unwrap();

    let host_accept = tokio::spawn(async move {
        let sess = host.accept_peer().await.unwrap();
        sess.serve(|_origin, svc, _body| async move {
            if svc == "mcp" {
                Ok(SharedBytes::from_static(b"pong"))
            } else {
                Err("handler rejected".into())
            }
        });
        let _ = sess.wait_closed().await;
        sess.shutdown().await;
        host.close().await;
    });

    let sess = client.connect_invite(&inv).await.unwrap();
    let res = sess
        .call("mcp", SharedBytes::from_static(b"ping"))
        .await
        .unwrap();
    assert_eq!(res.as_slice(), b"pong");

    // Inspect path_rtt and all TransportStats getters.
    let rtt = sess.path_rtt();
    assert!(rtt.is_some());
    let stats = sess.transport_stats().unwrap();
    let stats_clone = stats.clone();
    assert_eq!(stats, stats_clone);
    assert!(!stats.is_relay());
    let _ = (
        stats.rtt(),
        stats.cwnd(),
        stats.lost_bytes(),
        stats.sent_bytes(),
        stats.congestion_events(),
        stats.bandwidth_estimate(),
        stats.lost_packets(),
        stats.sent_packets(),
        stats.path_id(),
        stats.current_mtu(),
    );
    assert!(format!("{stats:?}").contains("TransportStats"));

    // UniSendError::NotSent on unauthorized topic & PayloadTooLarge.
    let unauth_err = sess
        .send_uni("uni.denied", SharedBytes::from_static(b"x"))
        .await
        .unwrap_err();
    assert!(
        matches!(
            unauth_err.kind(),
            UniSendErrorKind::NotSent | UniSendErrorKind::UnauthorizedTopic
        ),
        "unexpected uni err: {unauth_err:?}"
    );
    assert!(unauth_err.detail().is_some());
    assert!(unauth_err.source().is_none());
    assert!(!format!("{unauth_err}").is_empty());

    let big = vec![0u8; 2 * 1024 * 1024];
    let too_big_err = sess
        .send_uni("uni.ok", SharedBytes::from_owner(big))
        .await
        .unwrap_err();
    assert!(matches!(
        too_big_err.kind(),
        UniSendErrorKind::PayloadTooLarge | UniSendErrorKind::NotSent
    ));

    let dgram_too_big = sess
        .send_datagram("uni.ok", &vec![0u8; 64 * 1024])
        .unwrap_err();
    assert!(matches!(
        dgram_too_big.kind(),
        UniSendErrorKind::PayloadTooLarge | UniSendErrorKind::NotSent
    ));

    // RpcCallError::AuthRejected on unauthorized service.
    let auth_rej = sess
        .call("skidact.approval", SharedBytes::from_static(b"x"))
        .await
        .unwrap_err();
    assert_eq!(auth_rej.kind(), RpcCallErrorKind::AuthRejected);
    assert_eq!(auth_rej.auth_category(), Some(AuthErrorKind::PolicyDenied));
    assert!(!auth_rej.is_outcome_unknown());
    assert!(!auth_rej.is_not_sent());
    assert!(auth_rej.detail().is_some());
    assert!(auth_rej.source().is_none());
    assert!(!format!("{auth_rej}").is_empty());

    // After shutdown, call -> NotSent and send_uni -> Closed.
    sess.shutdown().await;
    let not_sent = sess
        .call("mcp", SharedBytes::from_static(b"x"))
        .await
        .unwrap_err();
    assert_eq!(not_sent.kind(), RpcCallErrorKind::NotSent);
    assert!(not_sent.is_not_sent());

    let closed_uni = sess
        .send_uni("uni.ok", SharedBytes::from_static(b"x"))
        .await
        .unwrap_err();
    assert!(matches!(
        closed_uni.kind(),
        UniSendErrorKind::Closed | UniSendErrorKind::NotSent
    ));

    client.close().await;
    host_accept.await.unwrap();
}

#[tokio::test]
async fn handshake_client_handles_all_ack_and_close_codes() {
    let server_kp = NodeKeypair::generate().unwrap();
    let client_kp = NodeKeypair::generate().unwrap();
    let server_sk = SecretKey::from_bytes(server_kp.to_bytes().expose_bytes().try_into().unwrap());

    let ep = Endpoint::builder(presets::N0)
        .secret_key(server_sk)
        .alpns(vec![SKIDACT_ALPN.to_vec()])
        .bind()
        .await
        .unwrap();
    ep.online().await;

    let addr = ep.addr();
    let nid_hex = server_kp.id().to_hex();
    let addrs: Vec<String> = addr.ip_addrs().map(|a| a.to_string()).collect();
    let addr_json = serde_json::json!({
        "v": 2,
        "node_id": nid_hex,
        "relays": [],
        "addrs": addrs,
    });
    let skaddr = format!(
        "skaddr2_{}",
        BASE64URL_NOPAD.encode(addr_json.to_string().as_bytes())
    );
    let peer_addr = PeerAddr::decode(&skaddr).unwrap();

    let now = now_s();
    let ticket = UnverifiedTicket::issue(
        &server_kp,
        client_kp.id(),
        random_ticket_id().unwrap(),
        now.saturating_sub(5),
        now + 120,
        0,
        vec!["mcp".into()],
    )
    .unwrap();
    let inv = Invite::new(peer_addr, ticket);

    #[derive(Clone, Copy)]
    enum Action {
        Ack([u8; 3]),
        Close(u32),
    }

    let cases = [
        (Action::Ack([1, 2, 0]), NetErrorKind::Auth),
        (Action::Ack([1, 3, 0]), NetErrorKind::Protocol),
        (Action::Ack([1, 4, 0]), NetErrorKind::Protocol),
        (Action::Ack([99, 0, 0]), NetErrorKind::Protocol),
        (Action::Close(503), NetErrorKind::CapacityExceeded),
        (Action::Close(401), NetErrorKind::Auth),
        (Action::Close(403), NetErrorKind::Rejected),
        (Action::Close(400), NetErrorKind::Protocol),
        (Action::Close(408), NetErrorKind::Timeout),
        (Action::Close(500), NetErrorKind::Transport),
    ];

    let server_task = tokio::spawn(async move {
        for (action, _) in cases {
            let Some(inc) = ep.accept().await else { break };
            let conn = inc.await.unwrap();
            let (mut s0, mut r0) = conn.accept_bi().await.unwrap();
            let mut buf = [0u8; 512];
            let _ = r0.read(&mut buf).await;
            match action {
                Action::Ack(bytes) => {
                    let _ = s0.write_all(&bytes).await;
                    let _ = s0.finish();
                    let _ = s0.stopped().await;
                }
                Action::Close(code) => {
                    conn.close(code.into(), b"test");
                    let _ = conn.closed().await;
                }
            }
        }
        ep.close().await;
    });

    let client = NetNode::bind(
        &client_kp,
        Arc::new(RevocationSet::new()),
        NetConfig::default()
            .with_allow_peers(vec![server_kp.id()])
            .with_io_timeout(Duration::from_secs(5)),
    )
    .await
    .unwrap();

    for (_action, expected_kind) in cases {
        let err = client.connect_invite(&inv).await.unwrap_err();
        assert_eq!(err.kind(), expected_kind, "got unexpected error: {err:?}");
    }

    client.close().await;
    server_task.await.unwrap();
}

#[test]
fn net_error_all_kinds_and_methods() {
    let kinds = [
        NetErrorKind::Auth,
        NetErrorKind::InvalidRelayUrl,
        NetErrorKind::UnauthorizedPeer,
        NetErrorKind::Rejected,
        NetErrorKind::Timeout,
        NetErrorKind::CapacityExceeded,
        NetErrorKind::Protocol,
        NetErrorKind::Transport,
        NetErrorKind::Closed,
    ];
    for kind in kinds {
        let err = NetError::new(kind);
        assert_eq!(err.kind(), kind);
        assert_eq!(err.detail(), None);
        assert!(err.source().is_none());
        assert_eq!(
            err.is_auth(),
            matches!(kind, NetErrorKind::Auth | NetErrorKind::UnauthorizedPeer)
        );
        assert_eq!(
            err.is_retryable(),
            matches!(kind, NetErrorKind::Timeout | NetErrorKind::Transport)
        );
        assert!(!format!("{err}").is_empty());
        assert!(!format!("{err:?}").is_empty());
    }

    let detailed = NetError::with_detail(NetErrorKind::Protocol, "bad frame");
    assert_eq!(detailed.kind(), NetErrorKind::Protocol);
    assert_eq!(detailed.detail(), Some("bad frame"));
    assert!(detailed.source().is_none());
    assert_eq!(format!("{detailed}"), "Protocol: bad frame");

    let sourced = NetError::with_source(
        NetErrorKind::Transport,
        "socket reset",
        std::io::Error::other("reset"),
    );
    assert_eq!(sourced.kind(), NetErrorKind::Transport);
    assert_eq!(sourced.detail(), Some("socket reset"));
    assert!(sourced.source().is_some());
    assert!(sourced.is_retryable());
}
