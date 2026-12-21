#![cfg(test)]

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use mod_rpc::{spawn_rpc_server, RpcClient, RpcError};
use skidact_bus::{Bus, BusConfig};
use tokio::sync::Notify;

#[test]
fn p8_rpc_concurrent_cancel_and_overload_shedding() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let bus = Arc::new(Bus::new(BusConfig::default()).unwrap());
        let gate = Arc::new(Notify::new());
        let gate_srv = Arc::clone(&gate);

        let srv = spawn_rpc_server(&bus, "echo", 128, move |body| {
            let g = Arc::clone(&gate_srv);
            async move {
                if body.as_ref() == b"hold" {
                    g.notified().await;
                }
                Ok(body)
            }
        })
        .unwrap();

        let client = Arc::new(RpcClient::new(&bus, "echo", 256).unwrap());
        tokio::task::yield_now().await;

        // 1. 100 concurrent calls
        let mut futs = Vec::new();
        for i in 0..100u32 {
            let c = Arc::clone(&client);
            futs.push(tokio::spawn(async move {
                let pl = format!("m-{i}");
                let out = c.call(pl.as_bytes(), Duration::from_secs(2)).await.unwrap();
                assert_eq!(out, Bytes::from(pl));
            }));
        }
        for f in futs {
            f.await.unwrap();
        }
        assert_eq!(client.inflight_len(), 0);

        // 2. Timeout / cancel cleans up inflight map (0 leak)
        let h1 = tokio::spawn({
            let c = Arc::clone(&client);
            async move { c.call(b"hold", Duration::from_millis(20)).await }
        });
        assert!(matches!(h1.await.unwrap(), Err(RpcError::Timeout)));
        assert_eq!(client.inflight_len(), 0);

        // 3. Saturate Semaphore(2) -> 3rd call gets immediate Err(Remote("overloaded"))
        let gate2 = Arc::new(Notify::new());
        let gate2_srv = Arc::clone(&gate2);
        let srv2 = spawn_rpc_server(&bus, "echo2", 2, move |body| {
            let g = Arc::clone(&gate2_srv);
            async move {
                if body.as_ref() == b"hold" {
                    g.notified().await;
                }
                Ok(body)
            }
        })
        .unwrap();
        let client2 = Arc::new(RpcClient::new(&bus, "echo2", 256).unwrap());
        tokio::task::yield_now().await;
        let c1 = tokio::spawn({
            let c = Arc::clone(&client2);
            async move { c.call(b"hold", Duration::from_secs(2)).await }
        });
        let c2 = tokio::spawn({
            let c = Arc::clone(&client2);
            async move { c.call(b"hold", Duration::from_secs(2)).await }
        });
        tokio::task::yield_now().await;
        let overloaded = client2.call(b"fast", Duration::from_secs(2)).await;
        assert!(matches!(overloaded, Err(RpcError::Remote(ref m)) if m == "overloaded"));

        gate2.notify_waiters();
        assert!(c1.await.unwrap().is_ok());
        assert!(c2.await.unwrap().is_ok());
        assert_eq!(client2.inflight_len(), 0);
        srv2.abort();
        srv.abort();
    });
}

#[test]
fn rpc_server_with_ext_forwards_leading_tlv() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let bus = Arc::new(Bus::new(BusConfig::default()).unwrap());
        let srv = mod_rpc::spawn_rpc_server_with_ext(&bus, "extsvc", 4, |ext, body| async move {
            let mut out = ext.to_vec();
            out.extend_from_slice(b":");
            out.extend_from_slice(&body);
            Ok(Bytes::from(out))
        })
        .unwrap();
        let (_, req_ring) = bus.lookup_topic("extsvc.req").unwrap();
        let (_, res_ring) = bus.lookup_topic("extsvc.res").unwrap();
        let mut sub_res = res_ring.subscribe(skidact_bus::SubMode::Latest);
        let mut frame = vec![0x02u8, 0x02, b'O', b'K'];
        frame.extend_from_slice(&[0x11u8; 16]);
        frame.push(0); // STATUS_REQ
        frame.extend_from_slice(b"ping");
        req_ring.publish(0, 4, Bytes::from(frame)).unwrap();
        let skidact_bus::RecvEvent::Frame(rf) = sub_res.recv().await.unwrap() else {
            panic!("expected reply");
        };
        assert_eq!(&rf.payload[..16], &[0x11u8; 16]);
        assert_eq!(rf.payload[16], 1);
        assert_eq!(
            &rf.payload[17..],
            &[0x02, 0x02, b'O', b'K', b':', b'p', b'i', b'n', b'g']
        );
        srv.abort();
    });
}

#[test]
fn v031_rpc_peer_scoped_reply_isolation_and_lagged_error() {
    use mod_rpc::peer_reply_topic;
    use skidact_wire::{encode_origin_tlv, ORIGIN_TLV_LEN};

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let bus = Arc::new(Bus::new(BusConfig::default()).unwrap());
        let srv =
            mod_rpc::spawn_rpc_server_with_ext(
                &bus,
                "iso",
                4,
                |_ext, body| async move { Ok(body) },
            )
            .unwrap();

        let peer_a = [0xAAu8; 32];
        let peer_b = [0xBBu8; 32];
        let (_, req_ring) = bus.lookup_topic("iso.req").unwrap();
        let (_, res_a_ring) = bus
            .get_or_create_topic(&peer_reply_topic("iso", &peer_a))
            .unwrap();
        let (_, res_b_ring) = bus
            .get_or_create_topic(&peer_reply_topic("iso", &peer_b))
            .unwrap();
        let mut sub_a = res_a_ring.subscribe(skidact_bus::SubMode::Latest);
        let mut sub_b = res_b_ring.subscribe(skidact_bus::SubMode::Latest);

        let mut tlv_a = [0u8; 34];
        encode_origin_tlv(&peer_a, &mut tlv_a);
        let mut frame_a = tlv_a.to_vec();
        frame_a.extend_from_slice(&[0x11u8; 16]);
        frame_a.push(0);
        frame_a.extend_from_slice(b"secret-for-a");
        req_ring
            .publish(0, ORIGIN_TLV_LEN, Bytes::from(frame_a))
            .unwrap();

        let skidact_bus::RecvEvent::Frame(rf) = sub_a.recv().await.unwrap() else {
            panic!("expected reply on peer_a topic");
        };
        assert_eq!(&rf.payload[17..], b"secret-for-a");
        assert!(
            sub_b.try_recv().is_none(),
            "peer_b must NOT receive peer_a reply"
        );

        // Lagged propagation on RpcClient::new_for_peer
        let client_b = Arc::new(RpcClient::new_for_peer(&bus, "iso", peer_b, 8).unwrap());
        let lag_task = tokio::spawn({
            let c = Arc::clone(&client_b);
            let res_b = Arc::clone(&res_b_ring);
            async move {
                let fut = c.call(b"ping", Duration::from_secs(5));
                tokio::pin!(fut);
                tokio::select! {
                    r = &mut fut => r,
                    _ = async {
                        tokio::task::yield_now().await;
                        for _ in 0..2048 {
                            let _ = res_b.publish(0, 0, Bytes::from_static(&[0u8; 20]));
                        }
                        std::future::pending::<()>().await
                    } => unreachable!(),
                }
            }
        });
        let err = lag_task.await.unwrap().unwrap_err();
        assert!(
            matches!(err, RpcError::Lagged(_)),
            "expected Lagged, got {err:?}"
        );

        srv.abort();
    });
}
