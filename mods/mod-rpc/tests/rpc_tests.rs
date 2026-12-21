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
        let mut frame = Vec::from(&b"ORIG"[..]);
        frame.extend_from_slice(&[0x11u8; 16]);
        frame.push(0); // STATUS_REQ
        frame.extend_from_slice(b"ping");
        req_ring.publish(0, 4, Bytes::from(frame)).unwrap();
        let skidact_bus::RecvEvent::Frame(rf) = sub_res.recv().await.unwrap() else {
            panic!("expected reply");
        };
        assert_eq!(&rf.payload[..16], &[0x11u8; 16]);
        assert_eq!(rf.payload[16], 1);
        assert_eq!(&rf.payload[17..], b"ORIG:ping");
        srv.abort();
    });
}
