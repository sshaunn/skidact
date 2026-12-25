use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use skidact_core::SharedBytes;
use skidact_core::auth::{NodeKeypair, RevocationSet, UnverifiedTicket, random_ticket_id};
use skidact_net::{NetConfig, NetNode, PeerLink, UniBackpressure};

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[tokio::test(flavor = "current_thread")]
async fn current_thread_full_lifecycle_rpc_uni_datagram_and_link() {
    let host_kp = NodeKeypair::generate().unwrap();
    let client_kp = NodeKeypair::generate().unwrap();
    let host_rev = Arc::new(RevocationSet::new());
    let client_rev = Arc::new(RevocationSet::new());

    let host_cfg = NetConfig::default()
        .with_allow_peers(vec![client_kp.id()])
        .with_ticket_issuer(host_kp.id())
        .with_max_uni_streams(8)
        .with_io_timeout(Duration::from_secs(5))
        .with_stream_timeout(Duration::from_secs(5));
    let client_cfg = NetConfig::default()
        .with_allow_peers(vec![host_kp.id()])
        .with_ticket_issuer(host_kp.id())
        .with_max_uni_streams(8)
        .with_io_timeout(Duration::from_secs(5))
        .with_stream_timeout(Duration::from_secs(5));

    let host = Arc::new(NetNode::bind(&host_kp, host_rev, host_cfg).await.unwrap());
    let client = Arc::new(
        NetNode::bind(&client_kp, client_rev, client_cfg)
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
        vec![
            "svc.echo".to_string(),
            "uni.ev".to_string(),
            "dgram.ev".to_string(),
        ],
    )
    .unwrap();

    let h_accept = tokio::spawn({
        let host = Arc::clone(&host);
        async move { host.accept_peer().await.unwrap() }
    });

    let invite = skidact_net::Invite::new(host.peer_addr(), ticket);
    let link = PeerLink::dial_invite(Arc::clone(&client), &invite)
        .await
        .unwrap();
    let hsess = h_accept.await.unwrap();

    hsess.serve(|_peer, svc, body| async move {
        if svc == "svc.echo" {
            Ok(body)
        } else {
            Err("unexpected service".into())
        }
    });

    let mut uni_rx = hsess.open_uni_receiver(UniBackpressure::DropOldest { capacity: 16 });
    let mut dgram_rx = hsess.open_datagram_receiver(16, None);

    let resp = link
        .call("svc.echo", SharedBytes::from_static(b"ping-ct"))
        .await
        .unwrap();
    assert_eq!(resp.as_slice(), b"ping-ct");

    link.send_uni("uni.ev", SharedBytes::from_static(b"u-ct"))
        .await
        .unwrap();
    let uframe = tokio::time::timeout(Duration::from_secs(3), uni_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(uframe.topic(), "uni.ev");
    assert_eq!(uframe.payload().as_slice(), b"u-ct");

    if link.max_datagram_payload_size("dgram.ev").is_some() {
        link.send_datagram("dgram.ev", b"dg-ct").unwrap();
        let dframe = tokio::time::timeout(Duration::from_secs(3), dgram_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(dframe.topic(), "dgram.ev");
        assert_eq!(dframe.payload().as_slice(), b"dg-ct");
    }

    link.shutdown().await;
    hsess.shutdown().await;
    client.close().await;
    host.close().await;
}
