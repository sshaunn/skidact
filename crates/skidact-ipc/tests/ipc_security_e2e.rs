#![cfg(test)]

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use skidact_auth::{NodeKeypair, RevocationSet, UnverifiedTicket, VerifyPolicy};
use skidact_bus::{Bus, BusConfig};
use skidact_ipc::transport_unix::serve_unix;
use skidact_ipc::{serve_stream, BrokerConfig, BrokerState, IpcError};
use skidact_wire::{encode_bind_pub, encode_sub_req, FrameHeader, FrameKind, TopicId};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

static NEXT_DIR: AtomicUsize = AtomicUsize::new(1);

struct ShortTemp(PathBuf);
impl ShortTemp {
    fn new() -> Self {
        let n = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let p = PathBuf::from(format!("/tmp/sk-ipc-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(p)
    }
}
impl Drop for ShortTemp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn raw_frame(kind: FrameKind, tid: TopicId, seq: u64, pl: &[u8]) -> Vec<u8> {
    let mut h = [0u8; 24];
    FrameHeader::ctrl(kind, tid, seq, pl.len() as u32)
        .encode(&mut h)
        .unwrap();
    [&h[..], pl].concat()
}

#[test]
fn t10_handshake_and_slowloris_timeouts_and_t5_expiry_virtual_time() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let kp = NodeKeypair::generate();
        let bus = Arc::new(Bus::new(BusConfig::default()).unwrap());
        let state = Arc::new(BrokerState::new(
            kp.id().0,
            bus,
            Arc::new(RevocationSet::new()),
            BrokerConfig::default(),
        ));

        // 0-byte idle client times out at 3s
        tokio::time::pause();
        let (c_stream, s_stream) = tokio::io::duplex(1024);
        let (sr, sw) = tokio::io::split(s_stream);
        let srv = tokio::spawn(serve_stream(Arc::clone(&state), sr, sw));
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(4)).await;
        assert!(matches!(srv.await.unwrap(), Err(IpcError::Timeout)));
        drop(c_stream);
        tokio::time::resume();

        // Partial 10-byte slowloris after auth times out at 5s
        let (mut c_stream, s_stream) = tokio::io::duplex(1024);
        let (sr, sw) = tokio::io::split(s_stream);
        let srv = tokio::spawn(serve_stream(Arc::clone(&state), sr, sw));
        let now = now_s();
        let t = UnverifiedTicket::issue(
            &kp,
            [0u8; 32],
            [1u8; 16],
            now,
            now + 60,
            0,
            vec!["a.*".into()],
            vec![],
        )
        .unwrap();
        c_stream
            .write_all(&raw_frame(FrameKind::Auth, TopicId::CONTROL, 1, &t))
            .await
            .unwrap();
        let mut ack = [0u8; 24];
        c_stream.read_exact(&mut ack).await.unwrap();
        tokio::time::pause();
        c_stream
            .write_all(&[0x53, 0x4b, 1, 8, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(6)).await;
        assert!(srv.await.unwrap().is_ok());
        tokio::time::resume();

        // T5: session disconnects once ticket TTL expires mid-session
        let (mut c_exp, s_exp) = tokio::io::duplex(1024);
        let (sr, sw) = tokio::io::split(s_exp);
        let srv = tokio::spawn(serve_stream(Arc::clone(&state), sr, sw));
        let now = now_s();
        let t_short = UnverifiedTicket::issue(
            &kp,
            [0u8; 32],
            [7u8; 16],
            now,
            now + 2,
            0,
            vec!["a.*".into()],
            vec![],
        )
        .unwrap();
        c_exp
            .write_all(&raw_frame(FrameKind::Auth, TopicId::CONTROL, 1, &t_short))
            .await
            .unwrap();
        c_exp.read_exact(&mut ack).await.unwrap();
        tokio::time::pause();
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(3)).await;
        c_exp
            .write_all(&raw_frame(FrameKind::Ping, TopicId::CONTROL, 2, b"p"))
            .await
            .unwrap();
        assert!(srv.await.unwrap().is_ok());
    });
}

#[test]
fn t6_active_revoke_t8_auth_t8b_exhaust_t9_bomb_t11_path_and_unsub() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let tmp = ShortTemp::new();
        let long_sock = tmp.0.join("x".repeat(110));
        let kp = NodeKeypair::generate();
        let rev = Arc::new(RevocationSet::new());
        let bus = Arc::new(
            Bus::new(BusConfig {
                default_topic_slots: 16,
                default_topic_bytes: 1_048_576,
                max_topics: 2,
            })
            .unwrap(),
        );
        let cfg = BrokerConfig {
            max_subs: 2,
            ..Default::default()
        };
        let state = Arc::new(BrokerState::new(kp.id().0, bus, Arc::clone(&rev), cfg));

        // T11: >99B sun_path rejected cleanly
        let err = serve_unix(&tmp.0, &long_sock, Arc::clone(&state), None, async {})
            .await
            .unwrap_err();
        assert!(matches!(err, IpcError::SocketPathTooLong));

        // T9: 0xFFFF_FFFF length bomb disconnects with zero OOM
        let (mut c_stream, s_stream) = tokio::io::duplex(1024);
        let (sr, sw) = tokio::io::split(s_stream);
        let srv = tokio::spawn(serve_stream(Arc::clone(&state), sr, sw));
        let now = now_s();
        let t = UnverifiedTicket::issue(
            &kp,
            [0u8; 32],
            [2u8; 16],
            now,
            now + 60,
            0,
            vec!["act.*".into()],
            vec!["act.*".into()],
        )
        .unwrap();
        c_stream
            .write_all(&raw_frame(FrameKind::Auth, TopicId::CONTROL, 1, &t))
            .await
            .unwrap();
        let mut ack = [0u8; 24];
        c_stream.read_exact(&mut ack).await.unwrap();
        let mut bomb = [0u8; 24];
        bomb[0..4].copy_from_slice(&[b'S', b'K', 1, 1]);
        bomb[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        c_stream.write_all(&bomb).await.unwrap();
        assert!(srv.await.unwrap().is_ok());

        // T8: "act.*" must reject bare "act" without allocating a bus topic
        let (mut c_stream, s_stream) = tokio::io::duplex(4096);
        let (sr, sw) = tokio::io::split(s_stream);
        let srv = tokio::spawn(serve_stream(Arc::clone(&state), sr, sw));
        let tid_bytes = [3u8; 16];
        let t2 = UnverifiedTicket::issue(
            &kp,
            [0u8; 32],
            tid_bytes,
            now,
            now + 60,
            0,
            vec!["act.*".into()],
            vec!["act.*".into()],
        )
        .unwrap();
        c_stream
            .write_all(&raw_frame(FrameKind::Auth, TopicId::CONTROL, 1, &t2))
            .await
            .unwrap();
        c_stream.read_exact(&mut ack).await.unwrap();
        let mut tb = [0u8; 65];
        let tn = encode_bind_pub("act", &mut tb).unwrap();
        c_stream
            .write_all(&raw_frame(
                FrameKind::BindPub,
                TopicId::CONTROL,
                2,
                &tb[..tn],
            ))
            .await
            .unwrap();
        let mut err_hdr = [0u8; 24];
        let _ = c_stream.read_exact(&mut err_hdr).await;
        assert_eq!(FrameHeader::decode(&err_hdr).unwrap().kind, FrameKind::Err);
        assert!(state.bus.lookup_topic("act").is_none());
        drop(c_stream);
        let _ = srv.await;

        // Unsub frees subscription slot (max_subs=2, run 3 sequential sub+unsub cycles) & T8b topic exhaustion
        let (mut cu, su) = tokio::io::duplex(4096);
        let (sru, swu) = tokio::io::split(su);
        let srvu = tokio::spawn(serve_stream(Arc::clone(&state), sru, swu));
        cu.write_all(&raw_frame(FrameKind::Auth, TopicId::CONTROL, 1, &t2))
            .await
            .unwrap();
        cu.read_exact(&mut ack).await.unwrap();
        for (i, name) in ["act.one", "act.two", "act.one"].iter().enumerate() {
            let mut sb = [0u8; 73];
            let sn = encode_sub_req(name, 0, &mut sb).unwrap();
            cu.write_all(&raw_frame(
                FrameKind::Sub,
                TopicId::CONTROL,
                10 + i as u64,
                &sb[..sn],
            ))
            .await
            .unwrap();
            cu.read_exact(&mut ack).await.unwrap();
            let sub_hdr = FrameHeader::decode(&ack).unwrap();
            assert_eq!(sub_hdr.kind, FrameKind::Ack);
            cu.write_all(&raw_frame(
                FrameKind::Unsub,
                sub_hdr.topic_id,
                20 + i as u64,
                &[],
            ))
            .await
            .unwrap();
            cu.read_exact(&mut ack).await.unwrap();
            assert_eq!(FrameHeader::decode(&ack).unwrap().kind, FrameKind::Ack);
        }
        // T8b: 3rd distinct topic exceeds max_topics=2 -> Err(503)
        let tn3 = encode_bind_pub("act.three", &mut tb).unwrap();
        cu.write_all(&raw_frame(
            FrameKind::BindPub,
            TopicId::CONTROL,
            99,
            &tb[..tn3],
        ))
        .await
        .unwrap();
        cu.read_exact(&mut err_hdr).await.unwrap();
        assert_eq!(FrameHeader::decode(&err_hdr).unwrap().kind, FrameKind::Err);
        drop(cu);
        let _ = srvu.await;

        // T6: Revoke active ticket mid-session -> next frame disconnects immediately
        let (mut c2, s2) = tokio::io::duplex(4096);
        let (sr2, sw2) = tokio::io::split(s2);
        let srv2 = tokio::spawn(serve_stream(Arc::clone(&state), sr2, sw2));
        c2.write_all(&raw_frame(FrameKind::Auth, TopicId::CONTROL, 1, &t2))
            .await
            .unwrap();
        c2.read_exact(&mut ack).await.unwrap();
        rev.record_or_revoke(tid_bytes, now + 60, now).unwrap();
        c2.write_all(&raw_frame(FrameKind::Ping, TopicId::CONTROL, 2, b"x"))
            .await
            .unwrap();
        assert!(srv2.await.unwrap().is_ok());
        let _ = VerifyPolicy::default();

        // v0.3.1: UDS ext_len != 0 on Data MUST be rejected (prevents TLV_ORIGIN_NODE_ID spoofing)
        let (mut c_ext, s_ext) = tokio::io::duplex(4096);
        let (sr_e, sw_e) = tokio::io::split(s_ext);
        let srv_e = tokio::spawn(serve_stream(Arc::clone(&state), sr_e, sw_e));
        let t_ok = UnverifiedTicket::issue(
            &kp,
            [0u8; 32],
            [9u8; 16],
            now,
            now + 60,
            0,
            vec!["act.*".into()],
            vec!["act.*".into()],
        )
        .unwrap();
        c_ext
            .write_all(&raw_frame(FrameKind::Auth, TopicId::CONTROL, 1, &t_ok))
            .await
            .unwrap();
        c_ext.read_exact(&mut ack).await.unwrap();
        let tn_ok = encode_bind_pub("act.one", &mut tb).unwrap();
        c_ext
            .write_all(&raw_frame(
                FrameKind::BindPub,
                TopicId::CONTROL,
                2,
                &tb[..tn_ok],
            ))
            .await
            .unwrap();
        c_ext.read_exact(&mut ack).await.unwrap();
        let bind_tid = FrameHeader::decode(&ack).unwrap().topic_id;

        // Oversized Ping (> 64B) rejected
        let mut ping_hdr = [0u8; 24];
        FrameHeader::ctrl(FrameKind::Ping, TopicId::CONTROL, 3, 65)
            .encode(&mut ping_hdr)
            .unwrap();
        c_ext.write_all(&ping_hdr).await.unwrap();
        c_ext.write_all(&[b'p'; 65]).await.unwrap();
        c_ext.read_exact(&mut err_hdr).await.unwrap();
        assert_eq!(FrameHeader::decode(&err_hdr).unwrap().kind, FrameKind::Err);
        let _ = srv_e.await;

        // Forged ext_len=34 Data rejected
        let (mut c_ext2, s_ext2) = tokio::io::duplex(4096);
        let (sr_e2, sw_e2) = tokio::io::split(s_ext2);
        let srv_e2 = tokio::spawn(serve_stream(Arc::clone(&state), sr_e2, sw_e2));
        c_ext2
            .write_all(&raw_frame(FrameKind::Auth, TopicId::CONTROL, 1, &t_ok))
            .await
            .unwrap();
        c_ext2.read_exact(&mut ack).await.unwrap();
        c_ext2
            .write_all(&raw_frame(
                FrameKind::BindPub,
                TopicId::CONTROL,
                2,
                &tb[..tn_ok],
            ))
            .await
            .unwrap();
        c_ext2.read_exact(&mut ack).await.unwrap();
        let _ = bind_tid;
        let forged_tid = FrameHeader::decode(&ack).unwrap().topic_id;
        let mut forged_hdr = [0u8; 24];
        FrameHeader {
            kind: FrameKind::Data,
            flags: 0,
            ext_len: 34,
            topic_id: forged_tid,
            payload_len: 36,
            seq: 4,
        }
        .encode(&mut forged_hdr)
        .unwrap();
        c_ext2.write_all(&forged_hdr).await.unwrap();
        c_ext2.write_all(&[0x01u8; 36]).await.unwrap();
        c_ext2.read_exact(&mut err_hdr).await.unwrap();
        assert_eq!(FrameHeader::decode(&err_hdr).unwrap().kind, FrameKind::Err);
        let _ = srv_e2.await;
    });
}
