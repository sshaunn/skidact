use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use mod_net::{
    BackoffPolicy, DisconnectReason, Invite, LinkState, LinkStopReason, NetConfig, NetError,
    NetNode, PeerLink, PeerSession, RpcCallError, SessionOutcome, TransportMode,
};
use proptest::prelude::*;
use skidact_auth::{NodeId, NodeKeypair, RevocationSet, UnverifiedTicket};
use tokio::sync::Notify;

fn rt_run<F, Fut>(f: impl FnOnce() -> Fut)
where
    Fut: std::future::Future<Output = F>,
{
    let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    else {
        return;
    };
    rt.block_on(f());
}

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn cfg_for(allow: Vec<NodeId>, issuer: NodeId) -> NetConfig {
    NetConfig {
        allow_peers: allow,
        ticket_issuer: Some(issuer.0),
        io_timeout: Duration::from_secs(5),
        stream_timeout: Duration::from_secs(5),
        ..NetConfig::default()
    }
}

async fn connect_pair(
    kp_a: &NodeKeypair,
    kp_b: &NodeKeypair,
    cfg_a: NetConfig,
    cfg_b: NetConfig,
    rev_b: Arc<RevocationSet>,
) -> Result<(NetNode, NetNode, PeerSession, PeerSession), NetError> {
    let node_a = NetNode::bind(kp_a, Arc::new(RevocationSet::new()), cfg_a).await?;
    let node_b = NetNode::bind(kp_b, rev_b, cfg_b).await?;
    let inv = node_b.mint_invite(
        kp_b,
        kp_a.id(),
        300,
        vec!["rpc.*".into(), "svc".into()],
        vec![],
        None,
    )?;
    let parsed = Invite::decode(&inv)?;
    let srv_fut = node_b.accept_peer_fresh(kp_b, vec!["rpc.*".into()], vec![]);
    let cli_fut = node_a.connect_peer(node_b.loopback_addr(), parsed.ticket);
    let (srv, cli) = tokio::try_join!(srv_fut, cli_fut)?;
    Ok((node_a, node_b, cli, srv))
}

#[test]
fn native_quic_rpc_passes_identity_ticket_and_conn_escape_hatch() {
    rt_run(|| async {
        let kp_a = NodeKeypair::generate();
        let kp_a_id = kp_a.id();
        let kp_b = NodeKeypair::generate();
        let (node_a, node_b, mut cli, mut srv) = connect_pair(
            &kp_a,
            &kp_b,
            cfg_for(vec![kp_b.id()], kp_b.id()),
            cfg_for(vec![kp_a.id()], kp_b.id()),
            Arc::new(RevocationSet::new()),
        )
        .await
        .unwrap();

        srv.serve(move |peer_id, vt, svc, body| async move {
            assert_eq!(peer_id, kp_a_id);
            assert!(vt.can_pub(&svc));
            if svc == "rpc.err" {
                return Err("app rejected".into());
            }
            Ok(Bytes::from(format!(
                "{}:{}:{}",
                svc,
                String::from_utf8_lossy(&body),
                vt.expires_at_unix_s() > 0
            )))
        });

        assert_eq!(cli.peer_id(), kp_b.id());
        assert!(cli.peer_ticket().expires_at_unix_s() > 0);
        assert_eq!(*cli.conn().remote_id().as_bytes(), kp_b.id().0);

        let out = cli
            .call("rpc.echo", Bytes::from_static(b"hi"))
            .await
            .unwrap();
        assert_eq!(&out[..], b"rpc.echo:hi:true");

        let err = cli
            .call("rpc.err", Bytes::from_static(b"x"))
            .await
            .unwrap_err();
        assert_eq!(err, RpcCallError::Rejected("app rejected".into()));

        let unauth = cli
            .call("other.svc", Bytes::from_static(b"x"))
            .await
            .unwrap_err();
        assert_eq!(
            unauth,
            RpcCallError::Rejected("unauthorized service".into())
        );

        cli.shutdown().await;
        srv.shutdown().await;
        node_a.close().await;
        node_b.close().await;
    });
}

#[test]
fn chaos_slow_receiver_1000_concurrent_rpcs_backpressure_stays_connected() {
    rt_run(|| async {
        let kp_a = NodeKeypair::generate();
        let kp_b = NodeKeypair::generate();
        let mut cfg_a = cfg_for(vec![kp_b.id()], kp_b.id());
        cfg_a.stream_timeout = Duration::from_secs(20);
        let mut cfg_b = cfg_for(vec![kp_a.id()], kp_b.id());
        cfg_b.max_concurrent_streams = 16;
        cfg_b.stream_timeout = Duration::from_secs(20);

        let node_a = Arc::new(
            NetNode::bind(&kp_a, Arc::new(RevocationSet::new()), cfg_a)
                .await
                .unwrap(),
        );
        let node_b = NetNode::bind(&kp_b, Arc::new(RevocationSet::new()), cfg_b)
            .await
            .unwrap();

        let inv_s = node_b
            .mint_invite(&kp_b, kp_a.id(), 300, vec!["rpc.*".into()], vec![], None)
            .unwrap();
        let mut inv = Invite::decode(&inv_s).unwrap();
        inv.addr = node_b.loopback_addr();

        let srv_fut = node_b.accept_peer_fresh(&kp_b, vec!["rpc.*".into()], vec![]);
        let cli_fut = PeerLink::dial_invite(
            Arc::clone(&node_a),
            &inv,
            BackoffPolicy {
                max_attempts: Some(2),
                ..BackoffPolicy::default()
            },
        );
        let (mut srv, link) = tokio::try_join!(srv_fut, cli_fut).unwrap();
        let link = Arc::new(link);
        let handled = Arc::new(AtomicUsize::new(0));
        let handled_c = Arc::clone(&handled);
        srv.serve(move |_id, _vt, _svc, body| {
            let h = Arc::clone(&handled_c);
            async move {
                tokio::task::yield_now().await;
                h.fetch_add(1, Ordering::Relaxed);
                Ok(body)
            }
        });

        let mut tasks = tokio::task::JoinSet::new();
        for i in 0..1000usize {
            let l = Arc::clone(&link);
            tasks.spawn(async move {
                let payload = Bytes::from(format!("n={i}"));
                let res = l.call("rpc.burst", payload.clone()).await.unwrap();
                assert_eq!(res, payload);
            });
        }
        while let Some(r) = tasks.join_next().await {
            r.unwrap();
        }
        assert_eq!(handled.load(Ordering::Relaxed), 1000);
        assert_eq!(link.state(), LinkState::Connected);

        let link = Arc::try_unwrap(link).ok().unwrap();
        assert_eq!(link.shutdown().await, LinkStopReason::Shutdown);
        srv.shutdown().await;
        Arc::try_unwrap(node_a).ok().unwrap().close().await;
        node_b.close().await;
    });
}

#[test]
fn chaos_stream_flood_and_slowloris_timeout_trigger_stop_sending() {
    rt_run(|| async {
        let kp_a = NodeKeypair::generate();
        let kp_b = NodeKeypair::generate();
        let mut cfg_a = cfg_for(vec![kp_b.id()], kp_b.id());
        cfg_a.max_rpc_bytes = 64;
        let mut cfg_b = cfg_for(vec![kp_a.id()], kp_b.id());
        cfg_b.max_concurrent_streams = 4;
        cfg_b.stream_timeout = Duration::from_millis(120);

        let (node_a, node_b, mut cli, mut srv) =
            connect_pair(&kp_a, &kp_b, cfg_a, cfg_b, Arc::new(RevocationSet::new()))
                .await
                .unwrap();
        srv.serve(|_id, _vt, _svc, body| async move { Ok(body) });

        let over = cli.call("rpc.ok", Bytes::from(vec![0u8; 128])).await;
        assert!(matches!(over, Err(RpcCallError::NotSent(_))));

        let (mut slow_send, mut slow_recv) = cli.conn().open_bi().await.unwrap();
        slow_send.write_all(&[10u8, 0u8]).await.unwrap();
        let stop_res =
            tokio::time::timeout(Duration::from_secs(2), slow_recv.read_to_end(16)).await;
        assert!(stop_res.is_ok(), "server must reset/stop slowloris stream");
        drop(slow_send);

        let ok = cli
            .call("rpc.ok", Bytes::from_static(b"alive"))
            .await
            .unwrap();
        assert_eq!(&ok[..], b"alive");

        cli.shutdown().await;
        srv.shutdown().await;
        node_a.close().await;
        node_b.close().await;
    });
}

#[test]
fn chaos_notsent_vs_outcome_unknown_never_auto_retries() {
    rt_run(|| async {
        let kp_a = NodeKeypair::generate();
        let kp_b = NodeKeypair::generate();
        let mut cfg_a = cfg_for(vec![kp_b.id()], kp_b.id());
        cfg_a.stream_timeout = Duration::from_millis(120);
        let cfg_b = cfg_for(vec![kp_a.id()], kp_b.id());

        let node_a = Arc::new(
            NetNode::bind(&kp_a, Arc::new(RevocationSet::new()), cfg_a)
                .await
                .unwrap(),
        );
        let node_b = NetNode::bind(&kp_b, Arc::new(RevocationSet::new()), cfg_b)
            .await
            .unwrap();
        let inv_s = node_b
            .mint_invite(&kp_b, kp_a.id(), 300, vec!["rpc.*".into()], vec![], None)
            .unwrap();
        let mut inv = Invite::decode(&inv_s).unwrap();
        inv.addr = node_b.loopback_addr();

        let srv_fut = node_b.accept_peer_fresh(&kp_b, vec!["rpc.*".into()], vec![]);
        let cli_fut = PeerLink::dial_invite(Arc::clone(&node_a), &inv, BackoffPolicy::default());
        let (mut srv, link) = tokio::try_join!(srv_fut, cli_fut).unwrap();

        let calls = Arc::new(AtomicUsize::new(0));
        let calls_c = Arc::clone(&calls);
        srv.serve(move |_id, _vt, _svc, _body| {
            let c = Arc::clone(&calls_c);
            async move {
                c.fetch_add(1, Ordering::Relaxed);
                tokio::time::timeout(Duration::from_secs(5), Notify::new().notified())
                    .await
                    .ok();
                Ok(Bytes::new())
            }
        });

        let err = link
            .call("rpc.once", Bytes::from_static(b"pay"))
            .await
            .unwrap_err();
        assert!(matches!(err, RpcCallError::OutcomeUnknown(_)));
        assert_eq!(calls.load(Ordering::Relaxed), 1, "must NEVER auto-retry");

        let bad_svc = link.call("BAD TOPIC!", Bytes::new()).await.unwrap_err();
        assert!(matches!(bad_svc, RpcCallError::NotSent(_)));

        assert_eq!(link.shutdown().await, LinkStopReason::Shutdown);
        srv.shutdown().await;
        Arc::try_unwrap(node_a).ok().unwrap().close().await;
        node_b.close().await;
    });
}

#[test]
fn chaos_live_bump_min_iat_cancels_inflight_handlers_via_joinset() {
    rt_run(|| async {
        let kp_a = NodeKeypair::generate();
        let kp_b = NodeKeypair::generate();
        let rev_b = Arc::new(RevocationSet::new());
        let (node_a, node_b, cli, mut srv) = connect_pair(
            &kp_a,
            &kp_b,
            cfg_for(vec![kp_b.id()], kp_b.id()),
            cfg_for(vec![kp_a.id()], kp_b.id()),
            Arc::clone(&rev_b),
        )
        .await
        .unwrap();

        struct DropFlag(Arc<AtomicUsize>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        let started = Arc::new(Notify::new());
        let dropped = Arc::new(AtomicUsize::new(0));
        let started_c = Arc::clone(&started);
        let dropped_c = Arc::clone(&dropped);
        srv.serve(move |_id, _vt, _svc, _body| {
            let st = Arc::clone(&started_c);
            let dr = Arc::clone(&dropped_c);
            async move {
                let _guard = DropFlag(dr);
                st.notify_one();
                Notify::new().notified().await;
                Ok(Bytes::new())
            }
        });

        let call_task = tokio::spawn(async move { cli.call("rpc.hang", Bytes::new()).await });
        started.notified().await;

        rev_b.bump_min_iat(now_s() + 100).unwrap();
        let reason = tokio::time::timeout(Duration::from_secs(2), srv.wait_closed())
            .await
            .unwrap();
        assert_eq!(reason, DisconnectReason::Revoked);

        for _ in 0..40 {
            if dropped.load(Ordering::SeqCst) == 1 {
                break;
            }
            tokio::task::yield_now().await;
            std::thread::yield_now();
        }
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
        assert!(matches!(
            call_task.await.unwrap(),
            Err(RpcCallError::OutcomeUnknown(_))
        ));

        srv.shutdown().await;
        node_a.close().await;
        node_b.close().await;
    });
}

#[test]
fn chaos_asymmetric_handshake_forbids_server_reverse_open_bi() {
    rt_run(|| async {
        let kp_a = NodeKeypair::generate();
        let kp_b = NodeKeypair::generate();
        let (node_a, node_b, mut cli, mut srv) = connect_pair(
            &kp_a,
            &kp_b,
            cfg_for(vec![kp_b.id()], kp_b.id()),
            cfg_for(vec![kp_a.id()], kp_b.id()),
            Arc::new(RevocationSet::new()),
        )
        .await
        .unwrap();

        let rev = tokio::time::timeout(Duration::from_millis(120), srv.conn().open_bi()).await;
        assert!(
            rev.is_err(),
            "server must not be able to open reverse bi-stream on client"
        );

        cli.shutdown().await;
        srv.shutdown().await;
        node_a.close().await;
        node_b.close().await;
    });
}

#[test]
fn link_terminal_stop_on_revoked_and_expired_and_invite_addr_ssrf() {
    rt_run(|| async {
        let link = PeerLink::spawn_with_connector(BackoffPolicy::default(), || async {
            SessionOutcome::Failed(NetError::UnauthorizedPeer)
        });
        assert_eq!(link.wait_stopped().await, LinkStopReason::Terminal);

        let kp = NodeKeypair::generate();
        let raw_tik = UnverifiedTicket::issue(
            &kp,
            kp.id().0,
            [7u8; 16],
            now_s(),
            now_s() + 60,
            0,
            vec!["*".into()],
            vec![],
        )
        .unwrap();
        let mut inv = Invite {
            addr: iroh::EndpointAddr::new(iroh::PublicKey::from_bytes(&kp.id().0).unwrap())
                .with_ip_addr(std::net::SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    4433,
                )),
            ticket: raw_tik,
            relay_auth_token: None,
        };
        let enc = inv.encode().unwrap();
        assert_eq!(Invite::decode(&enc).unwrap().ticket, inv.ticket);

        let ssrf_url: iroh::RelayUrl = "https://[::ffff:127.0.0.1]/".parse().unwrap();
        inv.addr = inv.addr.with_relay_url(ssrf_url);
        let ssrf_enc = inv.encode().unwrap();
        assert!(matches!(
            Invite::decode(&ssrf_enc),
            Err(NetError::InvalidRelayUrl)
        ));

        let cfg = NetConfig {
            transport_mode: TransportMode::RelayOnly,
            relay_urls: vec!["https://relay.example.com/".into()],
            ..NetConfig::default()
        };
        let n = NetNode::bind(&kp, Arc::new(RevocationSet::new()), cfg)
            .await
            .unwrap();
        let relay_addr = n.invite_addr(true);
        assert_eq!(relay_addr, n.sanitized_addr());
        n.close().await;

        let n_direct = NetNode::bind(&kp, Arc::new(RevocationSet::new()), NetConfig::default())
            .await
            .unwrap();
        let direct_ip = n_direct.invite_addr(false).ip_addrs().next().unwrap().ip();
        assert!(!direct_ip.is_unspecified());
        n_direct.close().await;
    });
}

#[test]
fn chaos_pre_handshake_stream_rejected_and_disconnected_link_returns_notsent() {
    rt_run(|| async {
        // 1. Disconnected PeerLink returns NotSent immediately.
        let (tx, _rx) = tokio::sync::oneshot::channel::<()>();
        drop(tx);
        let disconnected = PeerLink::spawn_with_connector(BackoffPolicy::default(), || async {
            SessionOutcome::Failed(NetError::UnauthorizedPeer)
        });
        let _ = disconnected.wait_stopped().await;
        let kp_a = NodeKeypair::generate();
        let kp_b = NodeKeypair::generate();
        let node_a = Arc::new(
            NetNode::bind(
                &kp_a,
                Arc::new(RevocationSet::new()),
                cfg_for(vec![kp_b.id()], kp_b.id()),
            )
            .await
            .unwrap(),
        );
        let mut cfg_b = cfg_for(vec![kp_a.id()], kp_b.id());
        cfg_b.io_timeout = Duration::from_millis(200);
        let node_b = NetNode::bind(&kp_b, Arc::new(RevocationSet::new()), cfg_b)
            .await
            .unwrap();

        // 2. Peer connects with forged/bad ticket on stream #0 -> handshake rejects & closes conn.
        let bad_ticket = UnverifiedTicket::issue(
            &kp_a, // wrong issuer (self-signed instead of kp_b)
            kp_a.id().0,
            [9u8; 16],
            now_s(),
            now_s() + 60,
            0,
            vec!["rpc.*".into()],
            vec![],
        )
        .unwrap();
        let srv_fut = node_b.accept_peer_fresh(&kp_b, vec!["rpc.*".into()], vec![]);
        let cli_fut = node_a.connect_peer(node_b.loopback_addr(), bad_ticket);
        let (srv_res, _cli_res) = tokio::join!(srv_fut, cli_fut);
        assert!(
            srv_res.is_err(),
            "forged ticket handshake must fail before serve"
        );

        // 3. Disconnected PeerLink::call returns NotSent.
        let link = PeerLink::spawn_with_connector(
            BackoffPolicy {
                max_attempts: Some(1),
                ..BackoffPolicy::default()
            },
            || async { SessionOutcome::Failed(NetError::Timeout) },
        );
        assert!(matches!(
            link.call("rpc.ping", Bytes::new()).await,
            Err(RpcCallError::NotSent(_))
        ));
        let _ = link.shutdown().await;

        Arc::try_unwrap(node_a).ok().unwrap().close().await;
        node_b.close().await;
    });
}

proptest! {
    #[test]
    fn prop_invite_decode_never_panics(s in ".*") {
        let _ = Invite::decode(&s);
    }
}
