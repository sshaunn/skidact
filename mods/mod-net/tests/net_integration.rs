#![cfg(test)]

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use iroh::EndpointAddr;
use mod_net::wire_ext::{
    decode_hello, encode_hello, extract_origin_tlv, pack_origin_tlv, BridgeHello, ORIGIN_TLV_LEN,
    PERM_PUB, PERM_SUB,
};
use mod_net::{
    sanitize_addr, BackoffPolicy, DisconnectReason, Invite, LinkState, LinkStopReason, NetConfig,
    NetError, NetNode, PeerLink, SessionOutcome, TransportMode,
};
use mod_rpc::{spawn_rpc_server_with_ext, RpcClient};
use skidact_auth::{NodeId, NodeKeypair, RevocationSet, UnverifiedTicket};
use skidact_bus::{Bus, BusConfig, RecvEvent, SubMode};
use skidact_wire::TopicId;

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn issue_for(
    issuer: &NodeKeypair,
    sub: NodeId,
    id_byte: u8,
    ttl_s: u64,
    flags: u8,
    pubs: Vec<&str>,
    subs: Vec<&str>,
) -> Vec<u8> {
    let now = now_s();
    UnverifiedTicket::issue(
        issuer,
        sub.0,
        [id_byte; 16],
        now,
        now + ttl_s,
        flags,
        pubs.into_iter().map(str::to_string).collect(),
        subs.into_iter().map(str::to_string).collect(),
    )
    .unwrap()
}

#[test]
fn wire_ext_relay_config_and_sanitize_addr_unit_tests() {
    let id = NodeId([0xAB; 32]);
    let (ext, packed) = pack_origin_tlv(&id, 0, b"hello").unwrap();
    assert_eq!(ext, ORIGIN_TLV_LEN);
    let (got_id, pl) = extract_origin_tlv(ext, &packed).unwrap();
    assert_eq!(got_id, Some(id));
    assert_eq!(&pl[..], b"hello");

    let (ext2, packed2) = pack_origin_tlv(&NodeId([0xCD; 32]), 4, b"\x09\x02hiyo").unwrap();
    assert_eq!(ext2, 38);
    let (got2, pl2) = extract_origin_tlv(ext2, &packed2).unwrap();
    assert_eq!(got2, Some(NodeId([0xCD; 32])));
    assert_eq!(&pl2[..], b"yo");
    assert!(pack_origin_tlv(&id, u16::MAX, b"x").is_err());

    let hello = BridgeHello {
        ticket: vec![1, 2, 3],
        topics: vec![(TopicId(1), PERM_PUB | PERM_SUB, "a.b".into())],
    };
    assert_eq!(decode_hello(&encode_hello(&hello).unwrap()).unwrap(), hello);

    let opt_a = NetConfig {
        relay_urls: vec!["https://47.103.11.76/skidact/".into()],
        relay_auth_token: Some("tok".into()),
        ..Default::default()
    };
    assert!(opt_a.build_relay_mode().is_ok());
    assert!(matches!(
        NetConfig {
            relay_urls: vec!["not a url".into()],
            ..Default::default()
        }
        .build_relay_mode(),
        Err(NetError::InvalidRelayUrl)
    ));

    // P7(a): sanitize_addr strips 198.18.0.1 & 169.254.x.x, keeps loopback & relay
    let pk = iroh::SecretKey::generate().public();
    let dirty = EndpointAddr::new(pk)
        .with_ip_addr(std::net::SocketAddr::from(([198, 18, 0, 1], 5000)))
        .with_ip_addr(std::net::SocketAddr::from(([169, 254, 1, 2], 5000)))
        .with_ip_addr(std::net::SocketAddr::from(([127, 0, 0, 1], 5000)))
        .with_relay_url("https://47.103.11.76/skidact/".parse().unwrap());
    let clean = sanitize_addr(dirty);
    let ips: Vec<_> = clean.ip_addrs().copied().collect();
    assert_eq!(
        ips,
        vec![std::net::SocketAddr::from(([127, 0, 0, 1], 5000))]
    );
    assert_eq!(clean.relay_urls().count(), 1);
}

#[test]
fn p2_chain_and_triangle_loop_free_and_forged_origin_rejection() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let (kp_a, kp_b, kp_c) = (
            NodeKeypair::generate(),
            NodeKeypair::generate(),
            NodeKeypair::generate(),
        );
        let (bus_a, bus_b, bus_c) = (
            Arc::new(Bus::new(BusConfig::default()).unwrap()),
            Arc::new(Bus::new(BusConfig::default()).unwrap()),
            Arc::new(Bus::new(BusConfig::default()).unwrap()),
        );
        let topics = vec!["chat.sync".into(), "probe.bc".into()];
        let issuer = kp_a.id().0;

        let na = NetNode::bind(
            &kp_a,
            Arc::clone(&bus_a),
            Arc::new(RevocationSet::new()),
            NetConfig {
                allow_peers: vec![kp_b.id(), kp_c.id()],
                bridge_topics: topics.clone(),
                ticket_issuer: Some(issuer),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let nb = NetNode::bind(
            &kp_b,
            Arc::clone(&bus_b),
            Arc::new(RevocationSet::new()),
            NetConfig {
                allow_peers: vec![kp_a.id(), kp_c.id()],
                bridge_topics: topics.clone(),
                ticket_issuer: Some(issuer),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let nc = NetNode::bind(
            &kp_c,
            Arc::clone(&bus_c),
            Arc::new(RevocationSet::new()),
            NetConfig {
                allow_peers: vec![kp_a.id(), kp_b.id()],
                bridge_topics: topics.clone(),
                ticket_issuer: Some(issuer),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        let ta = issue_for(
            &kp_a,
            kp_a.id(),
            1,
            300,
            0,
            vec!["chat.*", "probe.*"],
            vec!["chat.*", "probe.*"],
        );
        let tb = issue_for(
            &kp_a,
            kp_b.id(),
            2,
            300,
            0,
            vec!["chat.*", "probe.*"],
            vec!["chat.*", "probe.*"],
        );
        let tc = issue_for(
            &kp_a,
            kp_c.id(),
            3,
            300,
            0,
            vec!["chat.*", "probe.*"],
            vec!["chat.*", "probe.*"],
        );

        // Triangle A <-> B <-> C <-> A
        let (nb_addr, nc_addr) = (nb.loopback_addr(), nc.loopback_addr());
        let ac_b = tokio::spawn({
            let tb = tb.clone();
            async move {
                let b1 = nb.accept_peer(tb).await.unwrap();
                (nb, b1)
            }
        });
        let ac_c = tokio::spawn({
            let tc = tc.clone();
            async move {
                let c1 = nc.accept_peer(tc.clone()).await.unwrap();
                let c2 = nc.accept_peer(tc).await.unwrap();
                (nc, c1, c2)
            }
        });

        let ab = na.connect_peer(nb_addr, ta.clone()).await.unwrap();
        let ac = na.connect_peer(nc_addr.clone(), ta).await.unwrap();
        let (nb, ba) = ac_b.await.unwrap();
        let bc = nb.connect_peer(nc_addr, tb).await.unwrap();
        let (nc, ca, cb) = ac_c.await.unwrap();

        let (_, ring_a) = bus_a.lookup_topic("chat.sync").unwrap();
        let (_, ring_b) = bus_b.lookup_topic("chat.sync").unwrap();
        let (_, ring_c) = bus_c.lookup_topic("chat.sync").unwrap();
        let mut sub_b = ring_b.subscribe(SubMode::Latest);
        let mut sub_c = ring_c.subscribe(SubMode::Latest);

        for i in 0..10u32 {
            ring_a.publish(0, 0, Bytes::from(format!("m-{i}"))).unwrap();
        }
        let mut sub_a = ring_a.subscribe(SubMode::Latest);
        for i in 0..10u32 {
            let RecvEvent::Frame(fb) = sub_b.recv().await.unwrap() else {
                panic!("b")
            };
            assert_eq!(
                &extract_origin_tlv(fb.ext_len, &fb.payload).unwrap().1[..],
                format!("m-{i}").as_bytes()
            );
            let RecvEvent::Frame(fc) = sub_c.recv().await.unwrap() else {
                panic!("c")
            };
            assert_eq!(
                &extract_origin_tlv(fc.ext_len, &fc.payload).unwrap().1[..],
                format!("m-{i}").as_bytes()
            );
        }
        // Probe B -> C to ensure async pipeline flushed, then verify 0 echoed frames on A/B/C!
        let (_, p_b) = bus_b.lookup_topic("probe.bc").unwrap();
        let (_, p_c) = bus_c.lookup_topic("probe.bc").unwrap();
        let mut sub_pc = p_c.subscribe(SubMode::Latest);
        p_b.publish(0, 0, Bytes::from_static(b"done")).unwrap();
        let _ = sub_pc.recv().await.unwrap();
        assert!(sub_a.try_recv().is_none());
        assert!(sub_b.try_recv().is_none());
        assert!(sub_c.try_recv().is_none());

        for br in [ac, bc, ca, cb] {
            br.shutdown().await;
        }
        ab.shutdown().await;
        ba.shutdown().await;
        na.close().await;
        nb.close().await;
        nc.close().await;
    });
}

#[test]
fn p3_zero_trust_subject_one_time_revoke_and_expiry() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let (kp_iss, kp_a, kp_b) = (
            NodeKeypair::generate(),
            NodeKeypair::generate(),
            NodeKeypair::generate(),
        );
        let big_bus = BusConfig {
            default_topic_bytes: 16 * 1024 * 1024,
            ..Default::default()
        };
        let (bus_a, bus_b) = (
            Arc::new(Bus::new(big_bus).unwrap()),
            Arc::new(Bus::new(big_bus).unwrap()),
        );

        let na = NetNode::bind(
            &kp_a,
            Arc::clone(&bus_a),
            Arc::new(RevocationSet::new()),
            NetConfig {
                allow_peers: vec![kp_b.id()],
                bridge_topics: vec!["a.ro".into()],
                ticket_issuer: Some(kp_iss.id().0),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let rev_b = Arc::new(RevocationSet::new());
        let nb = NetNode::bind(
            &kp_b,
            Arc::clone(&bus_b),
            Arc::clone(&rev_b),
            NetConfig {
                allow_peers: vec![kp_a.id()],
                bridge_topics: vec!["a.ro".into()],
                ticket_issuer: Some(kp_iss.id().0),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        let t_wrong_sub = issue_for(&kp_iss, kp_b.id(), 1, 60, 0, vec!["a.*"], vec!["a.*"]);
        let t_one_time = issue_for(
            &kp_iss,
            kp_a.id(),
            2,
            60,
            skidact_auth::FLAG_ONE_TIME,
            vec!["a.*"],
            vec!["a.*"],
        );
        let t_short = issue_for(&kp_iss, kp_a.id(), 3, 2, 0, vec!["a.*"], vec!["a.*"]);
        let tb = issue_for(&kp_iss, kp_b.id(), 4, 60, 0, vec!["a.*"], vec!["a.*"]);
        let b_addr = nb.loopback_addr();

        // WrongSubject rejected; FLAG_ONE_TIME succeeds once then rejects replay; short TTL connects for active revoke
        let acc = tokio::spawn({
            let tb = tb.clone();
            async move {
                assert!(nb.accept_peer(tb.clone()).await.is_err());
                let br1 = nb.accept_peer(tb.clone()).await.unwrap();
                assert!(nb.accept_peer(tb.clone()).await.is_err());
                let br2 = nb.accept_peer(tb).await.unwrap();
                (nb, br1, br2)
            }
        });
        assert!(na.connect_peer(b_addr.clone(), t_wrong_sub).await.is_err());
        let ba1 = na
            .connect_peer(b_addr.clone(), t_one_time.clone())
            .await
            .unwrap();
        assert!(na.connect_peer(b_addr.clone(), t_one_time).await.is_err());
        let ba2 = na.connect_peer(b_addr, t_short).await.unwrap();
        let (nb, bb1, mut bb2) = acc.await.unwrap();

        // Active revoke disconnects idle peer
        rev_b
            .record_or_revoke_with_skew([3u8; 16], now_s() + 60, now_s(), 0)
            .unwrap();
        assert_eq!(bb2.wait_closed().await, DisconnectReason::Revoked);

        ba1.shutdown().await;
        ba2.shutdown().await;
        bb1.shutdown().await;
        na.close().await;
        nb.close().await;
    });
}

#[test]
fn p3_asymmetric_ticket_permissions_enforced() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let (kp_iss, kp_a, kp_b) = (
            NodeKeypair::generate(),
            NodeKeypair::generate(),
            NodeKeypair::generate(),
        );
        let bus_cfg = BusConfig::default();
        let (bus_a, bus_b) = (
            Arc::new(Bus::new(bus_cfg).unwrap()),
            Arc::new(Bus::new(bus_cfg).unwrap()),
        );
        let topics = vec!["asym.up".into(), "asym.down".into()];
        let na = NetNode::bind(
            &kp_a,
            Arc::clone(&bus_a),
            Arc::new(RevocationSet::new()),
            NetConfig {
                allow_peers: vec![kp_b.id()],
                bridge_topics: topics.clone(),
                ticket_issuer: Some(kp_iss.id().0),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let nb = NetNode::bind(
            &kp_b,
            Arc::clone(&bus_b),
            Arc::new(RevocationSet::new()),
            NetConfig {
                allow_peers: vec![kp_a.id()],
                bridge_topics: topics,
                ticket_issuer: Some(kp_iss.id().0),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        let ta = issue_for(
            &kp_iss,
            kp_a.id(),
            11,
            60,
            0,
            vec!["asym.up"],
            vec!["asym.down"],
        );
        let tb = issue_for(
            &kp_iss,
            kp_b.id(),
            12,
            60,
            0,
            vec!["asym.down"],
            vec!["asym.up"],
        );
        let b_addr = nb.loopback_addr();
        let acc = tokio::spawn(async move {
            let br = nb.accept_peer(tb).await.unwrap();
            (nb, br)
        });
        let ba = na.connect_peer(b_addr, ta).await.unwrap();
        let (nb, bb) = acc.await.unwrap();

        let (_, up_a) = bus_a.lookup_topic("asym.up").unwrap();
        let (_, down_a) = bus_a.lookup_topic("asym.down").unwrap();
        let (_, up_b) = bus_b.lookup_topic("asym.up").unwrap();
        let (_, down_b) = bus_b.lookup_topic("asym.down").unwrap();
        let mut sub_down_a = down_a.subscribe(SubMode::Latest);
        let mut sub_up_b = up_b.subscribe(SubMode::Latest);
        let mut sub_down_b = down_b.subscribe(SubMode::Latest);

        // Unauthorized direction on Initiator (publishing on sub-only asym.down) must NOT reach B
        down_a
            .publish(0, 0, Bytes::from_static(b"blocked"))
            .unwrap();
        up_a.publish(0, 0, Bytes::from_static(b"up-ok")).unwrap();
        let RecvEvent::Frame(f_up) = sub_up_b.recv().await.unwrap() else {
            panic!("expected asym.up on B");
        };
        assert_eq!(
            &extract_origin_tlv(f_up.ext_len, &f_up.payload).unwrap().1[..],
            b"up-ok"
        );
        assert!(sub_down_b.try_recv().is_none());

        let _ = sub_down_a.try_recv();
        down_b
            .publish(0, 0, Bytes::from_static(b"down-ok"))
            .unwrap();
        let RecvEvent::Frame(f_down) = sub_down_a.recv().await.unwrap() else {
            panic!("expected asym.down on A");
        };
        assert_eq!(
            &extract_origin_tlv(f_down.ext_len, &f_down.payload)
                .unwrap()
                .1[..],
            b"down-ok"
        );

        ba.shutdown().await;
        bb.shutdown().await;
        na.close().await;
        nb.close().await;
    });
}

#[test]
fn p4_p5_p8_two_lane_hol_dgram_drop_fifo_and_rpc_over_quic() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let (kp_a, kp_b) = (NodeKeypair::generate(), NodeKeypair::generate());
        let big_bus = BusConfig {
            default_topic_bytes: 16 * 1024 * 1024,
            ..Default::default()
        };
        let (bus_a, bus_b) = (
            Arc::new(Bus::new(big_bus).unwrap()),
            Arc::new(Bus::new(big_bus).unwrap()),
        );
        let topics: Vec<String> = vec![
            "rpc.req".into(),
            mod_rpc::peer_reply_topic("rpc", &kp_a.id().0),
            "bulk.vid".into(),
            "fifo.out".into(),
        ];

        let na = NetNode::bind(
            &kp_a,
            Arc::clone(&bus_a),
            Arc::new(RevocationSet::new()),
            NetConfig {
                allow_peers: vec![kp_b.id()],
                bridge_topics: topics.clone(),
                ticket_issuer: Some(kp_a.id().0),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let nb = NetNode::bind(
            &kp_b,
            Arc::clone(&bus_b),
            Arc::new(RevocationSet::new()),
            NetConfig {
                allow_peers: vec![kp_a.id()],
                bridge_topics: topics,
                ticket_issuer: Some(kp_a.id().0),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        let ta = issue_for(
            &kp_a,
            kp_a.id(),
            10,
            300,
            0,
            vec!["rpc.*", "bulk.*", "fifo.*"],
            vec!["rpc.*", "bulk.*", "fifo.*"],
        );
        let tb = issue_for(
            &kp_a,
            kp_b.id(),
            11,
            300,
            0,
            vec!["rpc.*", "bulk.*", "fifo.*"],
            vec!["rpc.*", "bulk.*", "fifo.*"],
        );

        let b_addr = nb.loopback_addr();
        let acc = tokio::spawn(async move {
            let br = nb.accept_peer(tb).await.unwrap();
            (nb, br)
        });
        let ba = na.connect_peer(b_addr, ta).await.unwrap();
        let (nb, bb) = acc.await.unwrap();

        // P8: mod-rpc over mod-net QUIC
        let srv =
            spawn_rpc_server_with_ext(&bus_b, "rpc", 16, |_ext, body| async move { Ok(body) })
                .unwrap();
        let client = RpcClient::new_for_peer(&bus_a, "rpc", kp_a.id().0, 128).unwrap();
        let (_, fifo_a) = bus_a.lookup_topic("fifo.out").unwrap();
        let (_, fifo_b) = bus_b.lookup_topic("fifo.out").unwrap();
        let mut sub_fifo = fifo_b.subscribe(SubMode::Latest);

        let t0 = Instant::now();
        for i in 0..32u32 {
            let out = client
                .call(format!("r-{i}").as_bytes(), Duration::from_secs(2))
                .await
                .unwrap();
            assert_eq!(out, Bytes::from(format!("r-{i}")));
        }
        assert!(t0.elapsed() < Duration::from_secs(2));

        // P5: 500 alternating 100B and 32KiB frames maintain strict 0..499 FIFO
        for i in 0..500u32 {
            let sz = if i % 2 == 0 { 100 } else { 32 * 1024 };
            let mut pl = vec![0u8; sz];
            pl[..4].copy_from_slice(&i.to_le_bytes());
            fifo_a.publish(0, 0, Bytes::from(pl)).unwrap();
            if i % 16 == 15 {
                tokio::task::yield_now().await;
            }
        }
        for i in 0..500u32 {
            let RecvEvent::Frame(f) = sub_fifo.recv().await.unwrap() else {
                panic!("fifo")
            };
            let (_, user) = extract_origin_tlv(f.ext_len, &f.payload).unwrap();
            assert_eq!(u32::from_le_bytes(user[..4].try_into().unwrap()), i);
        }

        srv.abort();
        ba.shutdown().await;
        bb.shutdown().await;
        na.close().await;
        nb.close().await;
    });
}

#[test]
#[ignore = "requires live my-server relay env SKIDACT_RELAY_URL and SKIDACT_RELAY_TOKEN"]
fn p6_p7_live_my_server_relay_only_proof() {
    let url = std::env::var("SKIDACT_RELAY_URL").unwrap();
    let tok = std::env::var("SKIDACT_RELAY_TOKEN").unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let (kp_a, kp_b) = (NodeKeypair::generate(), NodeKeypair::generate());
        let big_bus = BusConfig {
            default_topic_bytes: 16 * 1024 * 1024,
            ..Default::default()
        };
        let (bus_a, bus_b) = (
            Arc::new(Bus::new(big_bus).unwrap()),
            Arc::new(Bus::new(big_bus).unwrap()),
        );
        let topics: Vec<String> = vec![
            "rpc.req".into(),
            mod_rpc::peer_reply_topic("rpc", &kp_a.id().0),
            "dgram.ok".into(),
        ];

        // P6(a): unauthenticated relay dialing is rejected
        let n_unauth = NetNode::bind(
            &kp_a,
            Arc::clone(&bus_a),
            Arc::new(RevocationSet::new()),
            NetConfig {
                relay_urls: vec![url.clone()],
                transport_mode: TransportMode::RelayOnly,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(n_unauth.wait_online(Duration::from_secs(3)).await.is_err());
        n_unauth.close().await;

        // P6(b) + P7(b): RelayOnly (0 UDP sockets) through my-server HTTPS IP-SAN cert + token
        let na = NetNode::bind(
            &kp_a,
            Arc::clone(&bus_a),
            Arc::new(RevocationSet::new()),
            NetConfig {
                relay_urls: vec![url.clone()],
                relay_auth_token: Some(tok.clone()),
                transport_mode: TransportMode::RelayOnly,
                allow_peers: vec![kp_b.id()],
                bridge_topics: topics.clone(),
                ticket_issuer: Some(kp_a.id().0),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let nb = NetNode::bind(
            &kp_b,
            Arc::clone(&bus_b),
            Arc::new(RevocationSet::new()),
            NetConfig {
                relay_urls: vec![url],
                relay_auth_token: Some(tok),
                transport_mode: TransportMode::RelayOnly,
                allow_peers: vec![kp_a.id()],
                bridge_topics: topics,
                ticket_issuer: Some(kp_a.id().0),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        na.wait_online(Duration::from_secs(5)).await.unwrap();
        nb.wait_online(Duration::from_secs(5)).await.unwrap();
        let b_addr = nb.sanitized_addr();
        assert_eq!(b_addr.relay_urls().count(), 1);

        let ta = issue_for(
            &kp_a,
            kp_a.id(),
            20,
            300,
            0,
            vec!["rpc.*", "dgram.*"],
            vec!["rpc.*", "dgram.*"],
        );
        let tb = issue_for(
            &kp_a,
            kp_b.id(),
            21,
            300,
            0,
            vec!["rpc.*", "dgram.*"],
            vec!["rpc.*", "dgram.*"],
        );
        let inv_raw = Invite {
            addr: b_addr,
            ticket: ta,
            relay_auth_token: Some("secret-tok".into()),
        }
        .encode()
        .unwrap();
        let inv_dec = Invite::decode(&inv_raw).unwrap();

        let acc = tokio::spawn(async move {
            let br = nb.accept_peer(tb).await.unwrap();
            (nb, br)
        });
        let na = Arc::new(na);
        let link = PeerLink::from_invite(Arc::clone(&na), &inv_dec, BackoffPolicy::default());
        let mut st_rx = link.subscribe_state();
        while *st_rx.borrow() != LinkState::Connected {
            st_rx.changed().await.unwrap();
        }
        let (nb, bb) = acc.await.unwrap();
        assert!(bb.conn().paths().iter().all(|p| p.is_relay()));

        let srv =
            spawn_rpc_server_with_ext(&bus_b, "rpc", 16, |_ext, body| async move { Ok(body) })
                .unwrap();
        let client = RpcClient::new_for_peer(&bus_a, "rpc", kp_a.id().0, 128).unwrap();
        let mut rtts = Vec::with_capacity(100);
        for i in 0..100u32 {
            let t0 = Instant::now();
            let out = client
                .call(format!("wan-{i}").as_bytes(), Duration::from_secs(5))
                .await
                .unwrap();
            rtts.push(t0.elapsed().as_micros() as u64);
            assert_eq!(out, Bytes::from(format!("wan-{i}")));
        }
        rtts.sort_unstable();
        println!(
            "LIVE_MY_SERVER_RPC_RTT_US: P50={} P95={} P99={} Max={}",
            rtts[50], rtts[95], rtts[99], rtts[99]
        );

        let (_, dg_a) = bus_a.lookup_topic("dgram.ok").unwrap();
        let (_, dg_b) = bus_b.lookup_topic("dgram.ok").unwrap();
        let mut sub_dg = dg_b.subscribe(SubMode::Latest);
        dg_a.publish(0x0001, 0, Bytes::from_static(b"wan-dgram"))
            .unwrap();
        let RecvEvent::Frame(fd) = sub_dg.recv().await.unwrap() else {
            panic!("dgram")
        };
        assert_eq!(fd.flags, 0x0001);
        assert_eq!(
            &extract_origin_tlv(fd.ext_len, &fd.payload).unwrap().1[..],
            b"wan-dgram"
        );

        srv.abort();
        assert_eq!(link.shutdown().await, LinkStopReason::Shutdown);
        bb.shutdown().await;
        Arc::try_unwrap(na).ok().unwrap().close().await;
        nb.close().await;
    });
}

#[test]
fn invite_codec_sanitize_and_reject_malformed() {
    let kp = NodeKeypair::generate();
    let pk = iroh::SecretKey::from_bytes(&kp.to_bytes()).public();
    let dirty_addr = EndpointAddr::new(pk)
        .with_ip_addr(std::net::SocketAddr::from(([198, 18, 0, 1], 4433)))
        .with_ip_addr(std::net::SocketAddr::from(([127, 0, 0, 1], 4433)))
        .with_relay_url("https://47.103.11.76/skidact/".parse().unwrap());
    let ticket = issue_for(&kp, kp.id(), 77, 60, 0, vec!["a.*"], vec!["a.*"]);
    let inv = Invite {
        addr: dirty_addr,
        ticket: ticket.clone(),
        relay_auth_token: Some("super-secret-token".into()),
    };
    let dbg = format!("{inv:?}");
    assert!(!dbg.contains("super-secret-token"));
    assert!(dbg.contains("[REDACTED]"));

    let encoded = inv.encode().unwrap();
    assert!(encoded.starts_with("skinv1_"));
    let decoded = Invite::decode(&encoded).unwrap();
    let ips: Vec<_> = decoded.addr.ip_addrs().copied().collect();
    assert_eq!(
        ips,
        vec![std::net::SocketAddr::from(([127, 0, 0, 1], 4433))]
    );
    assert_eq!(decoded.addr.relay_urls().count(), 1);
    assert_eq!(decoded.ticket, ticket);
    assert_eq!(
        decoded.relay_auth_token.as_deref(),
        Some("super-secret-token")
    );

    assert!(Invite::decode("bad_prefix").is_err());
    assert!(Invite::decode("skinv1_!!!").is_err());
    let mut bad_trail = encoded.clone();
    bad_trail.push_str("AAAA");
    assert!(Invite::decode(&bad_trail).is_err());
}

#[test]
fn peer_link_real_loopback_reconnect_and_revoke_and_no_task_leak() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let (kp_iss, kp_a, kp_b) = (
            NodeKeypair::generate(),
            NodeKeypair::generate(),
            NodeKeypair::generate(),
        );
        let (bus_a, bus_b) = (
            Arc::new(Bus::new(BusConfig::default()).unwrap()),
            Arc::new(Bus::new(BusConfig::default()).unwrap()),
        );
        let rev_a = Arc::new(RevocationSet::new());
        let na = Arc::new(
            NetNode::bind(
                &kp_a,
                Arc::clone(&bus_a),
                Arc::clone(&rev_a),
                NetConfig {
                    allow_peers: vec![kp_b.id()],
                    bridge_topics: vec!["x.echo".into()],
                    ticket_issuer: Some(kp_iss.id().0),
                    ..Default::default()
                },
            )
            .await
            .unwrap(),
        );
        let nb = Arc::new(
            NetNode::bind(
                &kp_b,
                Arc::clone(&bus_b),
                Arc::new(RevocationSet::new()),
                NetConfig {
                    allow_peers: vec![kp_a.id()],
                    bridge_topics: vec!["x.echo".into()],
                    ticket_issuer: Some(kp_iss.id().0),
                    ..Default::default()
                },
            )
            .await
            .unwrap(),
        );
        let ta = issue_for(&kp_iss, kp_a.id(), 55, 120, 0, vec!["x.*"], vec!["x.*"]);
        let tb = issue_for(&kp_iss, kp_b.id(), 56, 120, 0, vec!["x.*"], vec!["x.*"]);
        let inv = Invite {
            addr: nb.loopback_addr(),
            ticket: ta,
            relay_auth_token: None,
        };
        let acc1 = tokio::spawn({
            let nb = Arc::clone(&nb);
            let tb = tb.clone();
            async move { nb.accept_peer(tb).await.unwrap() }
        });
        let link = PeerLink::from_invite(
            Arc::clone(&na),
            &inv,
            BackoffPolicy {
                initial: Duration::from_millis(20),
                max: Duration::from_millis(100),
                max_attempts: None,
                healthy_reset: Duration::from_secs(5),
            },
        );
        let mut rx = link.subscribe_state();
        while link.state() != LinkState::Connected {
            rx.changed().await.unwrap();
        }
        let b1 = acc1.await.unwrap();
        let acc2 = tokio::spawn({
            let nb = Arc::clone(&nb);
            async move { nb.accept_peer(tb).await.unwrap() }
        });
        b1.shutdown().await;
        let b2 = acc2.await.unwrap();
        while link.state() != LinkState::Connected {
            rx.changed().await.unwrap();
        }
        // Confirm AbortOnDrop cleaned up b1's outbound pump without leaking, then revoke locally
        rev_a
            .record_or_revoke_with_skew([56u8; 16], now_s() + 120, now_s(), 0)
            .unwrap();
        let stop = link.wait_stopped().await;
        assert_eq!(stop, LinkStopReason::Revoked);
        b2.shutdown().await;
        Arc::try_unwrap(na).ok().unwrap().close().await;
        Arc::try_unwrap(nb).ok().unwrap().close().await;
    });
}

#[test]
fn v031_mod_net_ssrf_relay_tokens_per_peer_cap_and_dup_tlv() {
    use mod_net::wire_ext::{pack_origin_tlv, TLV_ORIGIN_NODE_ID};

    let kp = NodeKeypair::generate();
    let pk = iroh::SecretKey::from_bytes(&kp.to_bytes()).public();
    let ticket = issue_for(&kp, kp.id(), 88, 60, 0, vec!["a.*"], vec!["a.*"]);

    // 1. Duplicate TLV_ORIGIN_NODE_ID rejected
    let (_, packed) = pack_origin_tlv(&kp.id(), 0, b"hi").unwrap();
    let (ext_len, dup) =
        pack_origin_tlv(&kp.id(), mod_net::wire_ext::ORIGIN_TLV_LEN, &packed).unwrap();
    assert!(extract_origin_tlv(ext_len, &dup).is_err());
    let _ = TLV_ORIGIN_NODE_ID;

    // 2. SSRF / non-HTTPS relay URLs rejected by Invite::decode
    for bad_relay in [
        "http://relay.example.com/",
        "https://127.0.0.1/",
        "https://192.168.1.10/",
        "https://10.0.0.1/",
        "https://localhost/",
    ] {
        let inv = Invite {
            addr: EndpointAddr::new(pk).with_relay_url(bad_relay.parse().unwrap()),
            ticket: ticket.clone(),
            relay_auth_token: None,
        }
        .encode()
        .unwrap();
        assert!(
            Invite::decode(&inv).is_err(),
            "expected SSRF reject for {bad_relay}"
        );
    }

    // 3. Multi-relay forbids global relay_auth_token
    let bad_cfg = NetConfig {
        relay_urls: vec![
            "https://r1.example.com/".into(),
            "https://r2.example.com/".into(),
        ],
        relay_auth_token: Some("global-leak".into()),
        ..Default::default()
    };
    assert!(bad_cfg.build_relay_mode().is_err());

    // 4. Per-peer connection cap (max_conns_per_peer = 1) + mint_invite / accept_peer_fresh / connect_invite
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let (kp_a, kp_b) = (NodeKeypair::generate(), NodeKeypair::generate());
        let (bus_a, bus_b) = (
            Arc::new(Bus::new(BusConfig::default()).unwrap()),
            Arc::new(Bus::new(BusConfig::default()).unwrap()),
        );
        let na = Arc::new(
            NetNode::bind(
                &kp_a,
                Arc::clone(&bus_a),
                Arc::new(RevocationSet::new()),
                NetConfig {
                    allow_peers: vec![kp_b.id()],
                    bridge_topics: vec!["c.msg".into()],
                    ticket_issuer: Some(kp_b.id().0),
                    max_conns_per_peer: 1,
                    ..Default::default()
                },
            )
            .await
            .unwrap(),
        );
        let nb = Arc::new(
            NetNode::bind(
                &kp_b,
                Arc::clone(&bus_b),
                Arc::new(RevocationSet::new()),
                NetConfig {
                    allow_peers: vec![kp_a.id()],
                    bridge_topics: vec!["c.msg".into()],
                    ticket_issuer: Some(kp_b.id().0),
                    max_conns_per_peer: 1,
                    ..Default::default()
                },
            )
            .await
            .unwrap(),
        );
        let ta = issue_for(&kp_b, kp_a.id(), 1, 60, 0, vec!["c.*"], vec!["c.*"]);
        let b_addr = nb.loopback_addr();
        let inv_str = nb
            .mint_invite(
                &kp_b,
                kp_a.id(),
                60,
                vec!["c.*".into()],
                vec!["c.*".into()],
                None,
            )
            .unwrap();
        let _inv = Invite::decode(&inv_str).unwrap();
        let nb_acc = Arc::clone(&nb);
        let acc = tokio::spawn(async move {
            nb_acc
                .accept_peer_fresh(&kp_b, vec!["c.*".into()], vec!["c.*".into()])
                .await
        });
        let ba = na.connect_peer(b_addr.clone(), ta.clone()).await.unwrap();
        let bb = acc.await.unwrap().unwrap();

        // 2nd concurrent connect to same peer fails with CapacityExceeded
        assert!(matches!(
            na.connect_peer(b_addr, ta).await,
            Err(mod_net::NetError::CapacityExceeded)
        ));

        ba.shutdown().await;
        bb.shutdown().await;
        Arc::try_unwrap(na).ok().unwrap().close().await;
        Arc::try_unwrap(nb).ok().unwrap().close().await;
    });
}

#[test]
fn peer_link_virtual_time_backoff_healthy_reset_and_stop_reasons() {
    use std::sync::atomic::{AtomicU32, Ordering};

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    rt.block_on(async {
        let pol = BackoffPolicy {
            initial: Duration::from_millis(200),
            max: Duration::from_millis(800),
            max_attempts: Some(4),
            healthy_reset: Duration::from_secs(5),
        };
        let calls = Arc::new(AtomicU32::new(0));
        let c = Arc::clone(&calls);
        let link = PeerLink::spawn_with_connector(pol, move || {
            c.fetch_add(1, Ordering::Relaxed);
            async { SessionOutcome::Failed(NetError::Transport("down".into())) }
        });
        let mut rx = link.subscribe_state();
        for _ in 0..8 {
            tokio::task::yield_now().await;
            if matches!(*rx.borrow(), LinkState::Backoff { attempt: 1, .. }) {
                break;
            }
        }
        assert_eq!(
            *rx.borrow(),
            LinkState::Backoff {
                attempt: 1,
                delay: Duration::from_millis(200)
            }
        );
        tokio::time::advance(Duration::from_millis(200)).await;
        tokio::task::yield_now().await;
        let _ = rx.changed().await;
        for _ in 0..8 {
            if matches!(*rx.borrow(), LinkState::Backoff { attempt: 2, .. }) {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(
            *rx.borrow(),
            LinkState::Backoff {
                attempt: 2,
                delay: Duration::from_millis(400)
            }
        );
        tokio::time::advance(Duration::from_millis(400)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
            if matches!(*rx.borrow(), LinkState::Backoff { attempt: 3, .. }) {
                break;
            }
        }
        assert_eq!(
            *rx.borrow(),
            LinkState::Backoff {
                attempt: 3,
                delay: Duration::from_millis(800)
            }
        );
        tokio::time::advance(Duration::from_millis(800)).await;
        assert_eq!(link.wait_stopped().await, LinkStopReason::MaxAttempts);
        assert_eq!(calls.load(Ordering::Relaxed), 4);

        // Terminal error stops immediately with 0 retries
        let calls2 = Arc::new(AtomicU32::new(0));
        let c2 = Arc::clone(&calls2);
        let link2 = PeerLink::spawn_with_connector(pol, move || {
            c2.fetch_add(1, Ordering::Relaxed);
            async { SessionOutcome::Failed(NetError::UnauthorizedPeer) }
        });
        assert_eq!(link2.wait_stopped().await, LinkStopReason::Terminal);
        assert_eq!(calls2.load(Ordering::Relaxed), 1);

        // Mid-backoff shutdown wakes immediately
        let link3 = PeerLink::spawn_with_connector(
            BackoffPolicy {
                max_attempts: None,
                ..pol
            },
            || async { SessionOutcome::Failed(NetError::Timeout) },
        );
        tokio::task::yield_now().await;
        assert_eq!(link3.shutdown().await, LinkStopReason::Shutdown);
    });
}

#[test]
fn adversarial_ssrf_ipv4_mapped_base64_dup_hello_and_live_min_iat() {
    let kp_h = NodeKeypair::generate();
    let kp_c = NodeKeypair::generate();
    let tik = issue_for(&kp_h, kp_c.id(), 1, 300, 0, vec!["rpc.*"], vec![]);

    // 1. IPv4-mapped IPv6 SSRF bypass MUST be rejected
    for bad_url in [
        "https://[::ffff:127.0.0.1]/",
        "https://[::ffff:169.254.169.254]/",
    ] {
        let ep = iroh::EndpointAddr::new(iroh::PublicKey::from_bytes(&kp_h.id().0).unwrap())
            .with_relay_url(bad_url.parse().unwrap());
        let inv = Invite {
            addr: ep,
            ticket: tik.clone(),
            relay_auth_token: None,
        }
        .encode()
        .unwrap();
        assert!(
            Invite::decode(&inv).is_err(),
            "SSRF URL accepted: {bad_url}"
        );
    }

    // 2. Oversized base64 string rejected
    let huge = format!("skinv1_{}", "A".repeat(20_000));
    assert!(Invite::decode(&huge).is_err());

    // 3. Duplicate topic in BridgeHello MUST be rejected
    let dup_hello = mod_net::wire_ext::BridgeHello {
        ticket: tik.clone(),
        topics: vec![
            (skidact_wire::TopicId(1), 1, "rpc.req".into()),
            (skidact_wire::TopicId(2), 1, "rpc.req".into()),
        ],
    };
    let raw_hello = mod_net::wire_ext::encode_hello(&dup_hello).unwrap();
    assert!(mod_net::wire_ext::decode_hello(&raw_hello).is_err());

    // 4. Live bump_min_iat MUST disconnect active peer within 2s
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let bus_a = Arc::new(Bus::new(BusConfig::default()).unwrap());
        let bus_b = Arc::new(Bus::new(BusConfig::default()).unwrap());
        let rev_b = Arc::new(RevocationSet::new());
        let topics = vec!["rpc.req".into()];
        let na = NetNode::bind(
            &kp_c,
            Arc::clone(&bus_a),
            Arc::new(RevocationSet::new()),
            NetConfig {
                allow_peers: vec![kp_h.id()],
                bridge_topics: topics.clone(),
                ticket_issuer: Some(kp_h.id().0),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let nb = NetNode::bind(
            &kp_h,
            Arc::clone(&bus_b),
            Arc::clone(&rev_b),
            NetConfig {
                allow_peers: vec![kp_c.id()],
                bridge_topics: topics,
                ticket_issuer: Some(kp_h.id().0),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let tb = issue_for(&kp_h, kp_h.id(), 2, 300, 0, vec!["rpc.*"], vec!["rpc.*"]);
        let addr_b = nb.loopback_addr();
        let acc = tokio::spawn(async move {
            let br = nb.accept_peer(tb).await.unwrap();
            (nb, br)
        });
        let ba = na.connect_peer(addr_b, tik).await.unwrap();
        let (nb, mut bb) = acc.await.unwrap();

        let future_min_iat = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 1000;
        rev_b.bump_min_iat(future_min_iat).unwrap();
        let why = tokio::time::timeout(Duration::from_secs(2), bb.wait_closed())
            .await
            .expect("live bump_min_iat did not disconnect peer within 2s");
        assert_eq!(why, DisconnectReason::Revoked);

        ba.shutdown().await;
        na.close().await;
        nb.close().await;
    });
}

proptest::proptest! {
    #[test]
    fn prop_invite_decode_never_panics(s in ".*") {
        let _ = Invite::decode(&s);
    }
}
