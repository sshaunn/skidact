#![cfg(test)]

use std::sync::Arc;

use bytes::Bytes;
use mod_net::wire_ext::{
    decode_datagram_frame, decode_topic_map, encode_datagram_frame, encode_topic_map,
    extract_origin_tlv, pack_origin_tlv, ORIGIN_TLV_LEN,
};
use mod_net::{NetConfig, NetError, NetNode};
use skidact_auth::{NodeId, NodeKeypair};
use skidact_bus::{Bus, BusConfig, RecvEvent, SubMode};
use skidact_wire::{FrameHeader, FrameKind, TopicId, FLAG_UNRELIABLE_OK};

#[test]
fn wire_ext_and_relay_config_unit_tests() {
    let id = NodeId([0xAB; 32]);
    let packed = pack_origin_tlv(&id, b"hello");
    assert_eq!(packed.len(), ORIGIN_TLV_LEN as usize + 5);
    let (got_id, pl) = extract_origin_tlv(ORIGIN_TLV_LEN, &packed).unwrap();
    assert_eq!(got_id, Some(id));
    assert_eq!(&pl[..], b"hello");
    assert!(extract_origin_tlv(999, &packed).is_err());
    assert!(extract_origin_tlv(2, &Bytes::from_static(&[1, 32])).is_err());

    let map = vec![(TopicId(1), "a.b".into()), (TopicId(9), "c.d".into())];
    let enc = encode_topic_map(&map).unwrap();
    assert_eq!(decode_topic_map(&enc).unwrap(), map);
    assert!(encode_topic_map(&[(TopicId(1), "bad*topic".into())]).is_err());
    assert!(decode_topic_map(&[0]).is_err());

    let hdr = FrameHeader {
        kind: FrameKind::Data,
        flags: FLAG_UNRELIABLE_OK,
        ext_len: 0,
        topic_id: TopicId(3),
        payload_len: 3,
        seq: 7,
    };
    let dg = encode_datagram_frame(&hdr, b"xyz").unwrap();
    let (dh, dp) = decode_datagram_frame(dg).unwrap();
    assert_eq!(dh, hdr);
    assert_eq!(&dp[..], b"xyz");

    let custom = NetConfig {
        relay_urls: vec!["https://relay.my-server.example".into()],
        ..Default::default()
    };
    assert!(custom.build_relay_mode().is_ok());
    let bad = NetConfig {
        relay_urls: vec!["not a url".into()],
        ..Default::default()
    };
    assert!(matches!(
        bad.build_relay_mode(),
        Err(NetError::InvalidRelayUrl)
    ));
}

#[test]
fn p2p_quic_auth_topic_remap_loop_free_and_datagram_e2e() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let kp_a = NodeKeypair::generate();
        let kp_b = NodeKeypair::generate();
        let kp_c = NodeKeypair::generate();

        let bus_a = Arc::new(Bus::new(BusConfig::default()).unwrap());
        let bus_b = Arc::new(Bus::new(BusConfig::default()).unwrap());
        let bus_c = Arc::new(Bus::new(BusConfig::default()).unwrap());

        // Deliberately register topics in DIFFERENT order on A vs B to prove TopicId remapping!
        let (_, ring_a_alpha) = bus_a.get_or_create_topic("t.alpha").unwrap();
        let (tid_a_beta, ring_a_beta) = bus_a.get_or_create_topic("t.beta").unwrap();
        let (tid_b_beta, ring_b_beta) = bus_b.get_or_create_topic("t.beta").unwrap();
        let (_, ring_b_alpha) = bus_b.get_or_create_topic("t.alpha").unwrap();
        assert_ne!(tid_a_beta, tid_b_beta);

        let node_a = NetNode::bind(
            &kp_a,
            Arc::clone(&bus_a),
            NetConfig {
                allow_peers: vec![kp_b.id()],
                bridge_topics: vec!["t.alpha".into(), "t.beta".into()],
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let node_b = NetNode::bind(
            &kp_b,
            Arc::clone(&bus_b),
            NetConfig {
                allow_peers: vec![kp_a.id()],
                bridge_topics: vec!["t.beta".into(), "t.alpha".into()],
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let node_c = NetNode::bind(
            &kp_c,
            bus_c,
            NetConfig {
                allow_peers: vec![kp_b.id()],
                bridge_topics: vec!["t.beta".into()],
                ..Default::default()
            },
        )
        .await
        .unwrap();

        // 1. Unauthorized peer C is rejected by B
        let b_addr = node_b.loopback_addr();
        let accept_task = tokio::spawn(async move {
            let err = node_b.accept_peer().await;
            assert!(matches!(err, Err(NetError::UnauthorizedPeer)));
            let bridge = node_b.accept_peer().await.unwrap();
            (node_b, bridge)
        });
        let _ = node_c.connect_peer(b_addr.clone()).await;
        let bridge_a = node_a.connect_peer(b_addr).await.unwrap();
        let (node_b, bridge_b) = accept_task.await.unwrap();

        let mut sub_b_beta = ring_b_beta.subscribe(SubMode::Latest);
        let mut sub_a_alpha = ring_a_alpha.subscribe(SubMode::Latest);

        // 2. TopicId remapping + reliable stream + loop prevention
        ring_a_beta
            .publish(0, 0, Bytes::from_static(b"from-a-beta"))
            .unwrap();
        let RecvEvent::Frame(fb) = sub_b_beta.recv().await.unwrap() else {
            panic!("expected frame")
        };
        let (orig, pl) = extract_origin_tlv(fb.ext_len, &fb.payload).unwrap();
        assert_eq!(orig, Some(kp_a.id()));
        assert_eq!(&pl[..], b"from-a-beta");

        // Probe from B -> A on t.alpha, then verify B did NOT loop "from-a-beta" back to A
        let mut sub_a_beta = ring_a_beta.subscribe(SubMode::Latest);
        ring_b_alpha
            .publish(0, 0, Bytes::from_static(b"pong-alpha"))
            .unwrap();
        let RecvEvent::Frame(fa) = sub_a_alpha.recv().await.unwrap() else {
            panic!("expected frame")
        };
        assert_eq!(
            &extract_origin_tlv(fa.ext_len, &fa.payload).unwrap().1[..],
            b"pong-alpha"
        );
        assert!(sub_a_beta.try_recv().is_none());

        // 3. Unreliable QUIC Datagram path (FLAG_UNRELIABLE_OK)
        ring_a_beta
            .publish(FLAG_UNRELIABLE_OK, 0, Bytes::from_static(b"fast-dgram"))
            .unwrap();
        let RecvEvent::Frame(fd) = sub_b_beta.recv().await.unwrap() else {
            panic!("expected dgram")
        };
        assert_eq!(fd.flags, FLAG_UNRELIABLE_OK);
        assert_eq!(
            &extract_origin_tlv(fd.ext_len, &fd.payload).unwrap().1[..],
            b"fast-dgram"
        );

        bridge_a.shutdown().await;
        bridge_b.shutdown().await;
        node_a.close().await;
        node_b.close().await;
        node_c.close().await;
    });
}
