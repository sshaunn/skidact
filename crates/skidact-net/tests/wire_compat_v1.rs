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

    // (a) Valid ticket + unknown Optional TLV (0x0042) -> ACK [1, 0, 0]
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
    let mut ack = [0u8; 3];
    r0.read_exact(&mut ack).await.unwrap();
    assert_eq!(ack, [1, 0, 0]);
    conn_ok.close(0u32.into(), b"done");

    // (b) Valid ticket + unknown Critical TLV (0x8042) -> ACK [1, 4, 0]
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
    assert_eq!(ack, [1, 4, 0]);

    // (c) Duplicate TAG_TICKET -> ACK [1, 1, 0]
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
    assert_eq!(ack, [1, 1, 0]);

    // (d) Oversized optional TLV exceeding MAX_HANDSHAKE_BYTES -> ACK [1, 1, 0]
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
    assert_eq!(ack, [1, 1, 0]);

    // (e) Unsupported handshake version 2 -> ACK [1, 3, 0]
    let conn_ver = ep.connect(raw_addr, b"skidact/net/3").await.unwrap();
    let (mut s0, mut r0) = conn_ver.open_bi().await.unwrap();
    let payload_ver = encode_tlv_handshake(2, &[(0x8001, ticket.expose_bytes())]);
    s0.write_all(&payload_ver).await.unwrap();
    s0.finish().unwrap();
    r0.read_exact(&mut ack).await.unwrap();
    assert_eq!(ack, [1, 3, 0]);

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

#[tokio::test]
async fn host_ack_tlv_extensibility_and_nonzero_uni_dgram_flags() {
    let host_kp = NodeKeypair::generate().unwrap();
    let client_kp = NodeKeypair::generate().unwrap();
    let host_sk = SecretKey::from_bytes(host_kp.to_bytes().expose_bytes().try_into().unwrap());

    let raw_host = Endpoint::builder(presets::Minimal)
        .secret_key(host_sk)
        .alpns(vec![b"skidact/net/3".to_vec()])
        .bind()
        .await
        .unwrap();
    let raw_addr = raw_host.addr();
    let mut addrs: Vec<String> = raw_addr.ip_addrs().map(|a| a.to_string()).collect();
    if addrs.is_empty() {
        for sa in raw_host.bound_sockets() {
            let ip = if sa.ip().is_unspecified() {
                if sa.is_ipv6() {
                    std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
                } else {
                    std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
                }
            } else {
                sa.ip()
            };
            addrs.push(std::net::SocketAddr::new(ip, sa.port()).to_string());
        }
    }
    let addr_json = serde_json::json!({
        "v": 2,
        "node_id": host_kp.id().to_hex(),
        "relays": [],
        "addrs": addrs,
    });
    let skaddr = format!(
        "skaddr2_{}",
        BASE64URL_NOPAD.encode(addr_json.to_string().as_bytes())
    );
    let peer_addr = PeerAddr::decode(&skaddr).unwrap();
    let t_now = now_s();
    let ticket = UnverifiedTicket::issue(
        &host_kp,
        client_kp.id(),
        random_ticket_id().unwrap(),
        t_now.saturating_sub(5),
        t_now + 120,
        0,
        vec!["mcp".into(), "u.x".into(), "d.x".into()],
    )
    .unwrap();
    let inv = Invite::new(peer_addr, ticket);

    let server_task = tokio::spawn({
        let ep = raw_host.clone();
        async move {
            // 1) Host ACK with unknown Optional TLV (0x0042) -> client accepts & skips
            let conn1 = ep.accept().await.unwrap().await.unwrap();
            let (mut s0, mut r0) = conn1.accept_bi().await.unwrap();
            let mut buf = [0u8; 512];
            let _ = r0.read(&mut buf).await;
            let mut ack_opt = vec![1, 0, 1];
            ack_opt.extend_from_slice(&0x0042u16.to_le_bytes());
            ack_opt.extend_from_slice(&3u16.to_le_bytes());
            ack_opt.extend_from_slice(b"opt");
            s0.write_all(&ack_opt).await.unwrap();
            s0.finish().unwrap();
            let _ = s0.stopped().await;

            // 2) Host ACK with unknown Critical TLV (0x8042) -> client rejects with Protocol
            let conn2 = ep.accept().await.unwrap().await.unwrap();
            let (mut s0, mut r0) = conn2.accept_bi().await.unwrap();
            let _ = r0.read(&mut buf).await;
            let mut ack_crit = vec![1, 0, 1];
            ack_crit.extend_from_slice(&0x8042u16.to_le_bytes());
            ack_crit.extend_from_slice(&4u16.to_le_bytes());
            ack_crit.extend_from_slice(b"crit");
            s0.write_all(&ack_crit).await.unwrap();
            s0.finish().unwrap();
            let _ = s0.stopped().await;
        }
    });

    let client = Arc::new(
        NetNode::bind(
            &client_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_transport_mode(TransportMode::DirectAndRelay)
                .with_allow_peers(vec![host_kp.id()])
                .with_io_timeout(Duration::from_secs(5)),
        )
        .await
        .unwrap(),
    );

    let sess1 = tokio::time::timeout(Duration::from_secs(5), client.connect_invite(&inv))
        .await
        .expect("connect_invite 1 timeout")
        .unwrap();
    sess1.shutdown().await;
    drop(sess1);

    let err2 = tokio::time::timeout(Duration::from_secs(5), client.connect_invite(&inv))
        .await
        .expect("connect_invite 2 timeout")
        .unwrap_err();
    assert_eq!(err2.kind(), NetErrorKind::Protocol);

    tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .expect("server_task timeout")
        .unwrap();
    raw_host.close().await;
    if let Ok(c) = Arc::try_unwrap(client) {
        c.close().await;
    }

    // Now test non-zero Uni flags and non-zero Datagram flags rejected by host
    let host2 = Arc::new(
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
    let accept_task = tokio::spawn({
        let h = Arc::clone(&host2);
        async move { h.accept_peer().await.unwrap() }
    });
    let host2_addr = host2.peer_addr();
    let host2_pk = PublicKey::from_bytes(host_kp.id().as_bytes()).unwrap();
    let raw_addr2 = EndpointAddr::new(host2_pk)
        .with_addrs(host2_addr.direct_addrs().into_iter().map(TransportAddr::Ip));
    let client_seed: [u8; 32] = client_kp.to_bytes().expose_bytes().try_into().unwrap();
    let ep2 = Endpoint::builder(presets::Minimal)
        .secret_key(SecretKey::from_bytes(&client_seed))
        .bind()
        .await
        .unwrap();
    let conn = ep2.connect(raw_addr2, b"skidact/net/3").await.unwrap();
    let (mut s0, mut r0) = conn.open_bi().await.unwrap();
    let tk_bytes = inv.ticket();
    let hs = encode_tlv_handshake(1, &[(0x8001, tk_bytes)]);
    s0.write_all(&hs).await.unwrap();
    s0.finish().unwrap();
    let mut ack = [0u8; 3];
    r0.read_exact(&mut ack).await.unwrap();
    assert_eq!(ack, [1, 0, 0]);

    let hsess = accept_task.await.unwrap();
    let mut urx = hsess.open_uni_receiver(UniBackpressure::drop_oldest(4));
    let mut drx = hsess.open_datagram_receiver(4, None);

    // Send Uni frame with flags = 0x01 -> stopped with BAD_REQUEST (400)
    let mut uni_bad = vec![1, 1];
    uni_bad.extend_from_slice(&3u16.to_le_bytes());
    uni_bad.extend_from_slice(b"u.x");
    uni_bad.extend_from_slice(&1u64.to_le_bytes());
    uni_bad.extend_from_slice(&2u32.to_le_bytes());
    uni_bad.extend_from_slice(b"hi");
    let mut us = conn.open_uni().await.unwrap();
    us.write_all(&uni_bad).await.unwrap();
    let _ = us.finish();
    let stop_code = us.stopped().await.unwrap().unwrap();
    assert_eq!(u32::try_from(stop_code.into_inner()).unwrap(), 400);

    // Send Datagram frame with flags = 0x01 -> silently dropped
    let mut dg_bad = vec![1, 1];
    dg_bad.extend_from_slice(&3u16.to_le_bytes());
    dg_bad.extend_from_slice(b"d.x");
    dg_bad.extend_from_slice(b"hi");
    conn.send_datagram(dg_bad.into()).unwrap();

    // Send valid Uni & Datagram frames after the invalid ones; only the valid ones arrive.
    let mut uni_ok = vec![1, 0];
    uni_ok.extend_from_slice(&3u16.to_le_bytes());
    uni_ok.extend_from_slice(b"u.x");
    uni_ok.extend_from_slice(&2u64.to_le_bytes());
    uni_ok.extend_from_slice(&2u32.to_le_bytes());
    uni_ok.extend_from_slice(b"ok");
    let mut us_ok = conn.open_uni().await.unwrap();
    us_ok.write_all(&uni_ok).await.unwrap();
    us_ok.finish().unwrap();

    let mut dg_ok = vec![1, 0];
    dg_ok.extend_from_slice(&3u16.to_le_bytes());
    dg_ok.extend_from_slice(b"d.x");
    dg_ok.extend_from_slice(b"ok");
    conn.send_datagram(dg_ok.into()).unwrap();

    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), urx.recv())
            .await
            .expect("urx.recv timeout")
            .unwrap()
            .payload()
            .as_slice(),
        b"ok"
    );
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), drx.recv())
            .await
            .expect("drx.recv timeout")
            .unwrap()
            .payload()
            .as_slice(),
        b"ok"
    );

    conn.close(0u32.into(), b"done");
    hsess.shutdown().await;
    drop(hsess);
    ep2.close().await;
    if let Ok(h) = Arc::try_unwrap(host2) {
        h.close().await;
    }
}
