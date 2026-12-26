use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use data_encoding::BASE64URL_NOPAD;
use iroh::endpoint::presets;
use iroh::{Endpoint, EndpointAddr, PublicKey, SecretKey, TransportAddr};
use skidact_core::SharedBytes;
use skidact_core::auth::{
    AuthErrorKind, NodeKeypair, RevocationSet, TicketId, UnverifiedTicket, random_ticket_id,
};
use skidact_net::{
    DisconnectReason, Invite, NetConfig, NetErrorKind, NetNode, PeerAddr, RpcCallErrorKind,
    TransportMode, UniBackpressure,
};

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn encode_tlv_handshake(ver: u8, tlvs: &[(u16, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(ver);
    out.push(tlvs.len() as u8);
    for (tag, val) in tlvs {
        out.extend_from_slice(&tag.to_le_bytes());
        out.extend_from_slice(&(val.len() as u16).to_le_bytes());
        out.extend_from_slice(val);
    }
    out
}

#[test]
fn skinv2_and_skaddr2_ignore_unknown_optional_fields() {
    let kp = NodeKeypair::from_bytes(&[0x77u8; 32]);
    let nid_hex = kp.id().to_hex();
    let ticket = UnverifiedTicket::issue(
        &kp,
        kp.id(),
        TicketId::from_bytes([0x88u8; 16]),
        1_700_000_000,
        1_700_000_600,
        0,
        vec!["mcp".into()],
    )
    .unwrap();
    let tk_b64 = BASE64URL_NOPAD.encode(ticket.expose_bytes());

    let addr_json = format!(
        r#"{{"v":2,"node_id":"{nid_hex}","relays":[],"addrs":["8.8.8.8:4433"],"future_opt":{{"a":[1,2]}}}}"#
    );
    let skaddr = format!("skaddr2_{}", BASE64URL_NOPAD.encode(addr_json.as_bytes()));
    let addr = PeerAddr::decode(&skaddr).unwrap();
    assert_eq!(addr.node_id(), kp.id());
    assert_eq!(addr.direct_addrs().len(), 1);

    let inv_json = format!(
        r#"{{"v":2,"node_id":"{nid_hex}","relays":[],"addrs":["8.8.8.8:4433"],"ticket":"{tk_b64}","future_field":"ok"}}"#
    );
    let skinv = format!("skinv2_{}", BASE64URL_NOPAD.encode(inv_json.as_bytes()));
    let inv = Invite::decode(&skinv).unwrap();
    assert_eq!(inv.node_id(), kp.id());
    assert_eq!(inv.ticket(), ticket.expose_bytes());
}

#[tokio::test]
async fn stream0_tlv_v1_critical_optional_dup_oversized_and_version() {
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
                .with_max_per_peer(8),
        )
        .await
        .unwrap(),
    );
    let accept_task = {
        let h = Arc::clone(&host);
        tokio::spawn(async move {
            for _ in 0..5 {
                let _ = h.accept_peer().await;
            }
        })
    };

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

    let ticket = UnverifiedTicket::issue(
        &host_kp,
        client_kp.id(),
        random_ticket_id().unwrap(),
        now_s().saturating_sub(5),
        now_s() + 120,
        0,
        vec!["mcp".into()],
    )
    .unwrap();

    // (a) Valid ticket + unknown Optional TLV (0x0042) -> ACK [1, 0]
    let conn_ok = ep
        .connect(raw_addr.clone(), b"skidact/net/3")
        .await
        .unwrap();
    let (mut s0, mut r0) = conn_ok.open_bi().await.unwrap();
    let payload_ok = encode_tlv_handshake(
        1,
        &[(0x0042, b"optional-meta"), (0x8001, ticket.expose_bytes())],
    );
    s0.write_all(&payload_ok).await.unwrap();
    s0.finish().unwrap();
    let mut ack = [0u8; 2];
    r0.read_exact(&mut ack).await.unwrap();
    assert_eq!(ack, [1, 0]);
    conn_ok.close(0u32.into(), b"done");

    // (b) Valid ticket + unknown Critical TLV (0x8042) -> ACK [1, 4]
    let conn_crit = ep
        .connect(raw_addr.clone(), b"skidact/net/3")
        .await
        .unwrap();
    let (mut s0, mut r0) = conn_crit.open_bi().await.unwrap();
    let payload_crit =
        encode_tlv_handshake(1, &[(0x8042, b"crit"), (0x8001, ticket.expose_bytes())]);
    s0.write_all(&payload_crit).await.unwrap();
    s0.finish().unwrap();
    r0.read_exact(&mut ack).await.unwrap();
    assert_eq!(ack, [1, 4]);

    // (c) Duplicate TAG_TICKET -> ACK [1, 1]
    let conn_dup = ep
        .connect(raw_addr.clone(), b"skidact/net/3")
        .await
        .unwrap();
    let (mut s0, mut r0) = conn_dup.open_bi().await.unwrap();
    let payload_dup = encode_tlv_handshake(
        1,
        &[
            (0x8001, ticket.expose_bytes()),
            (0x8001, ticket.expose_bytes()),
        ],
    );
    s0.write_all(&payload_dup).await.unwrap();
    s0.finish().unwrap();
    r0.read_exact(&mut ack).await.unwrap();
    assert_eq!(ack, [1, 1]);

    // (d) Oversized optional TLV exceeding MAX_HANDSHAKE_BYTES -> ACK [1, 1]
    let conn_big = ep
        .connect(raw_addr.clone(), b"skidact/net/3")
        .await
        .unwrap();
    let (mut s0, mut r0) = conn_big.open_bi().await.unwrap();
    let big_opt = vec![0xABu8; 10_000];
    let payload_big =
        encode_tlv_handshake(1, &[(0x0042, &big_opt), (0x8001, ticket.expose_bytes())]);
    s0.write_all(&payload_big).await.unwrap();
    s0.finish().unwrap();
    r0.read_exact(&mut ack).await.unwrap();
    assert_eq!(ack, [1, 1]);

    // (e) Unsupported handshake version 2 -> ACK [1, 3]
    let conn_ver = ep.connect(raw_addr, b"skidact/net/3").await.unwrap();
    let (mut s0, mut r0) = conn_ver.open_bi().await.unwrap();
    let payload_ver = encode_tlv_handshake(2, &[(0x8001, ticket.expose_bytes())]);
    s0.write_all(&payload_ver).await.unwrap();
    s0.finish().unwrap();
    r0.read_exact(&mut ack).await.unwrap();
    assert_eq!(ack, [1, 3]);

    ep.close().await;
    accept_task.abort();
    if let Ok(h) = Arc::try_unwrap(host) {
        h.close().await;
    }
}

#[tokio::test]
async fn rpc_v1_error_split_cancel_reset_and_uni_dgram_roundtrip() {
    let host_kp = NodeKeypair::generate().unwrap();
    let client_kp = NodeKeypair::generate().unwrap();
    let host_rev = Arc::new(RevocationSet::new());

    let host = Arc::new(
        NetNode::bind(
            &host_kp,
            Arc::clone(&host_rev),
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

    let tid = random_ticket_id().unwrap();
    let t_now = now_s();
    let ticket = UnverifiedTicket::issue(
        &host_kp,
        client_kp.id(),
        tid,
        t_now.saturating_sub(5),
        t_now + 60,
        0,
        vec!["mcp".into(), "slow".into(), "u.x".into(), "d.x".into()],
    )
    .unwrap();
    let inv = Invite::new(host.peer_addr(), ticket);

    let (hsess, csess) = tokio::join!(host.accept_peer(), client.connect_invite(&inv));
    let hsess = hsess.unwrap();
    let csess = csess.unwrap();

    hsess.serve(|_peer, svc, _body| async move {
        if svc == "slow" {
            std::future::pending::<()>().await;
            return Ok(SharedBytes::from_static(b"late"));
        }
        Err("boom".into())
    });

    // Business error -> Rejected("boom")
    let rej = csess.call("mcp", b"hi".to_vec()).await.unwrap_err();
    assert_eq!(rej.kind(), RpcCallErrorKind::Rejected);
    assert_eq!(rej.detail(), Some("boom"));

    // Unauthorized service -> AuthRejected(PolicyDenied)
    let unauth = csess.call("other", b"hi".to_vec()).await.unwrap_err();
    assert_eq!(unauth.kind(), RpcCallErrorKind::AuthRejected);
    assert_eq!(unauth.auth_category(), Some(AuthErrorKind::PolicyDenied));

    // Cancel mid-flight call() -> ResetOnDrop resets stream and session stays healthy
    let cancel_fut = csess.call("slow", b"wait".to_vec());
    assert!(
        tokio::time::timeout(Duration::from_millis(50), cancel_fut)
            .await
            .is_err()
    );
    let still_ok = csess.call("mcp", b"still-ok".to_vec()).await.unwrap_err();
    assert_eq!(still_ok.kind(), RpcCallErrorKind::Rejected);
    assert_eq!(still_ok.detail(), Some("boom"));

    // Uni & Datagram v1 roundtrip
    let mut urx = hsess.open_uni_receiver(UniBackpressure::drop_oldest(4));
    let mut drx = hsess.open_datagram_receiver(4, Some(vec!["d.x".into()]));
    csess.send_uni("u.x", b"uni-v1".to_vec()).await.unwrap();
    csess.send_datagram("d.x", b"dgram-v1").unwrap();
    let uf = urx.recv().await.unwrap();
    assert_eq!(uf.payload().as_slice(), b"uni-v1");
    let df = drx.recv().await.unwrap();
    assert_eq!(df.payload().as_slice(), b"dgram-v1");

    // Live-revoked ticket -> deterministic AuthRejected(RevokedOrReplayed), NOT OutcomeUnknown!
    host_rev.revoke(tid, t_now + 60, t_now).unwrap();
    let rev_err = csess.call("mcp", b"rev".to_vec()).await.unwrap_err();
    assert_eq!(rev_err.kind(), RpcCallErrorKind::AuthRejected);
    assert_eq!(
        rev_err.auth_category(),
        Some(AuthErrorKind::RevokedOrReplayed)
    );
    assert_eq!(csess.wait_closed().await, DisconnectReason::Revoked);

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
async fn expired_ticket_mid_session_returns_auth_rejected_expired() {
    let host_kp = NodeKeypair::generate().unwrap();
    let client_kp = NodeKeypair::generate().unwrap();
    let host_rev = Arc::new(RevocationSet::new());
    let host = Arc::new(
        NetNode::bind(
            &host_kp,
            Arc::clone(&host_rev),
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
    let t_now = now_s();
    let ticket = UnverifiedTicket::issue(
        &host_kp,
        client_kp.id(),
        random_ticket_id().unwrap(),
        t_now.saturating_sub(5),
        t_now + 30,
        0,
        vec!["mcp".into()],
    )
    .unwrap();
    let inv = Invite::new(host.peer_addr(), ticket);
    let (hsess, csess) = tokio::join!(host.accept_peer(), client.connect_invite(&inv));
    let hsess = hsess.unwrap();
    let csess = csess.unwrap();
    hsess.serve(|_p, _s, b| async move { Ok(b) });

    // Advance host high-water past ticket expiry -> deterministic AuthRejected(Expired) without sleep
    host_rev
        .revoke(TicketId::from_bytes([0xEEu8; 16]), t_now + 120, t_now + 60)
        .unwrap();
    let err = csess.call("mcp", b"late".to_vec()).await.unwrap_err();
    assert_eq!(err.kind(), RpcCallErrorKind::AuthRejected);
    assert_eq!(err.auth_category(), Some(AuthErrorKind::Expired));
    assert_eq!(csess.wait_closed().await, DisconnectReason::Expired);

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

#[test]
fn skinv2_ssrf_and_invalid_net_error_checks() {
    let kp = NodeKeypair::from_bytes(&[0x99u8; 32]);
    let bad = format!(
        "skaddr2_{}",
        BASE64URL_NOPAD.encode(
            format!(
                r#"{{"v":2,"node_id":"{}","relays":["https://127.0.0.1/"],"addrs":[]}}"#,
                kp.id().to_hex()
            )
            .as_bytes()
        )
    );
    assert_eq!(
        PeerAddr::decode(&bad).unwrap_err().kind(),
        NetErrorKind::InvalidRelayUrl
    );
}
