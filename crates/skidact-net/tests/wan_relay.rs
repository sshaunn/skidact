#![allow(clippy::expect_used, reason = "WAN relay E2E test")]

use std::io::Write as _;
use std::sync::Arc;
use std::time::{Duration, Instant};

use skidact_core::SecretString;
use skidact_core::auth::{NodeKeypair, RevocationSet};
use skidact_net::{Invite, NetConfig, NetNode, TransportMode, UniBackpressure};

#[tokio::test]
#[ignore = "requires live WAN relay via SKIDACT_RELAY_URL"]
async fn wan_relay_only_rpc_and_uni_e2e() {
    let Ok(relay_url) = std::env::var("SKIDACT_RELAY_URL") else {
        return;
    };
    let token = std::env::var("SKIDACT_RELAY_TOKEN").ok();

    let host_kp = NodeKeypair::generate().unwrap();
    let client_kp = NodeKeypair::generate().unwrap();

    let host = Arc::new(
        NetNode::bind(
            &host_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_relay_urls(vec![relay_url.clone()])
                .with_relay_auth_token(token.clone().map(SecretString::new))
                .with_transport_mode(TransportMode::RelayOnly)
                .with_allow_peers(vec![client_kp.id()])
                .with_ticket_issuer(host_kp.id())
                .with_max_uni_streams(8)
                .with_io_timeout(Duration::from_secs(15)),
        )
        .await
        .expect("host bind"),
    );

    let client = Arc::new(
        NetNode::bind(
            &client_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_relay_urls(vec![relay_url])
                .with_relay_auth_token(token.map(SecretString::new))
                .with_transport_mode(TransportMode::RelayOnly)
                .with_allow_peers(vec![host_kp.id()])
                .with_ticket_issuer(host_kp.id())
                .with_max_uni_streams(8)
                .with_io_timeout(Duration::from_secs(15)),
        )
        .await
        .expect("client bind"),
    );

    host.wait_online(Duration::from_secs(10))
        .await
        .expect("host wait_online");
    client
        .wait_online(Duration::from_secs(10))
        .await
        .expect("client wait_online");

    let inv_str = host
        .mint_invite(
            &host_kp,
            client_kp.id(),
            120,
            vec!["mcp".into(), "video.frame".into()],
        )
        .expect("mint_invite");
    let inv = Invite::decode(&inv_str).expect("Invite::decode");

    let host_c = Arc::clone(&host);
    let accept_task = tokio::spawn(async move { host_c.accept_peer().await });

    let t_connect = Instant::now();
    let csess = client
        .connect_invite(&inv)
        .await
        .expect("connect_invite over relay");
    let connect_ms = t_connect.elapsed().as_millis();

    let hsess = accept_task
        .await
        .expect("accept task join")
        .expect("accept_peer over relay");

    hsess.serve(|_peer, _svc, body| async move { Ok(body) });

    let t_rpc = Instant::now();
    let rpc_resp = csess
        .call("mcp", vec![0x42u8; 64])
        .await
        .expect("64B RPC over relay");
    let rpc_ms = t_rpc.elapsed().as_millis();
    assert_eq!(rpc_resp.len(), 64);

    let mut rx = hsess.open_uni_receiver(UniBackpressure::DropOldest { capacity: 8 });
    let payload = vec![0xA5u8; 64 * 1024];
    let t_uni = Instant::now();
    csess
        .send_uni("video.frame", payload.clone())
        .await
        .expect("64 KiB send_uni over relay");
    let frame = tokio::time::timeout(Duration::from_secs(10), rx.recv())
        .await
        .expect("64 KiB uni recv timeout")
        .expect("64 KiB uni frame");
    let uni_ms = t_uni.elapsed().as_millis();
    assert_eq!(frame.topic(), "video.frame");
    assert_eq!(frame.payload().len(), 64 * 1024);
    assert_eq!(frame.payload().as_slice(), payload.as_slice());

    let stats = hsess.transport_stats().expect("transport_stats");
    assert!(
        stats.is_relay(),
        "expected RelayOnly transport_stats().is_relay == true"
    );
    let rtt = hsess.path_rtt().expect("path_rtt");

    let summary = format!(
        "WAN_RELAY_OK connect_ms={connect_ms} rpc_64b_ms={rpc_ms} uni_64kib_ms={uni_ms} path_rtt_ms={:.2} is_relay={} sent_bytes={}\n",
        rtt.as_secs_f64() * 1000.0,
        stats.is_relay(),
        stats.sent_bytes()
    );
    let _ = std::io::stdout().write_all(summary.as_bytes());

    csess.shutdown().await;
    hsess.shutdown().await;
    if let Ok(c) = Arc::try_unwrap(client) {
        c.close().await;
    }
    if let Ok(h) = Arc::try_unwrap(host) {
        h.close().await;
    }
}
