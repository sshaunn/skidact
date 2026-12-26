use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use skidact_core::SharedBytes;
use skidact_core::auth::{NodeKeypair, RevocationSet, UnverifiedTicket, random_ticket_id};
use skidact_net::{
    DisconnectReason, Invite, NetConfig, NetError, NetNode, PeerAddr, PeerLink, PeerSession,
};
use tokio::task::JoinSet;

fn chaos_seed() -> u64 {
    std::env::var("SKIDACT_CHAOS_SEED")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(20_261_226)
}

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

struct XorShift64(u64);

impl XorShift64 {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
}

struct ChaosProxy {
    proxy_addr: SocketAddr,
    loss_pct: Arc<AtomicU8>,
    reorder_pct: Arc<AtomicU8>,
    blackhole: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl ChaosProxy {
    fn start(host_addr: SocketAddr, seed: u64) -> Result<Self, std::io::Error> {
        let sock = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
        sock.set_read_timeout(Some(Duration::from_millis(5)))?;
        let proxy_addr = sock.local_addr()?;

        let loss_pct = Arc::new(AtomicU8::new(0));
        let reorder_pct = Arc::new(AtomicU8::new(0));
        let blackhole = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));

        let loss_c = Arc::clone(&loss_pct);
        let reorder_c = Arc::clone(&reorder_pct);
        let bh_c = Arc::clone(&blackhole);
        let stop_c = Arc::clone(&stop);

        let thread = std::thread::spawn(move || {
            let mut rng = XorShift64::new(seed);
            let mut buf = [0u8; 65_536];
            let mut client_addr: Option<SocketAddr> = None;
            let mut delayed: Vec<(Instant, SocketAddr, Vec<u8>)> = Vec::new();

            while !stop_c.load(Ordering::Relaxed) {
                let now = Instant::now();
                if bh_c.load(Ordering::Relaxed) {
                    delayed.clear();
                } else {
                    let mut i = 0;
                    while i < delayed.len() {
                        if delayed.get(i).is_some_and(|(at, _, _)| *at <= now) {
                            let (_, dst, pkt) = delayed.swap_remove(i);
                            let _ = sock.send_to(&pkt, dst);
                        } else {
                            i += 1;
                        }
                    }
                }

                let Ok((n, src)) = sock.recv_from(&mut buf) else {
                    continue;
                };
                if bh_c.load(Ordering::Relaxed) {
                    continue;
                }

                let dst = if src == host_addr {
                    match client_addr {
                        Some(c) => c,
                        None => continue,
                    }
                } else {
                    client_addr = Some(src);
                    host_addr
                };

                let loss = loss_c.load(Ordering::Relaxed) as u64;
                if loss > 0 && (rng.next_u64() % 100) < loss {
                    continue;
                }

                let Some(pkt) = buf.get(..n) else {
                    continue;
                };
                let reorder = reorder_c.load(Ordering::Relaxed) as u64;
                if reorder > 0 && delayed.len() < 16 && (rng.next_u64() % 100) < reorder {
                    let delay_ms = 5 + (rng.next_u64() % 20);
                    delayed.push((
                        Instant::now() + Duration::from_millis(delay_ms),
                        dst,
                        pkt.to_vec(),
                    ));
                } else {
                    let _ = sock.send_to(pkt, dst);
                }
            }
        });

        Ok(Self {
            proxy_addr,
            loss_pct,
            reorder_pct,
            blackhole,
            stop,
            thread: Some(thread),
        })
    }

    fn set_chaos(&self, loss_pct: u8, reorder_pct: u8) {
        self.loss_pct.store(loss_pct, Ordering::Relaxed);
        self.reorder_pct.store(reorder_pct, Ordering::Relaxed);
    }

    fn set_blackhole(&self, enabled: bool) {
        self.blackhole.store(enabled, Ordering::Relaxed);
    }
}

impl Drop for ChaosProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

#[tokio::test]
async fn chaos_udp_loss_reorder_blackhole_and_bounded_recovery() {
    let seed = chaos_seed();
    let host_kp = NodeKeypair::generate().unwrap();
    let client_kp = NodeKeypair::generate().unwrap();

    let host = Arc::new(
        NetNode::bind(
            &host_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_allow_peers(vec![client_kp.id()])
                .with_ticket_issuer(host_kp.id())
                .with_max_per_peer(4)
                .with_replace_oldest_on_peer_limit(true)
                .with_io_timeout(Duration::from_secs(10))
                .with_stream_timeout(Duration::from_secs(10)),
        )
        .await
        .unwrap(),
    );
    let client = Arc::new(
        NetNode::bind(
            &client_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_allow_peers(vec![host_kp.id()])
                .with_ticket_issuer(host_kp.id())
                .with_io_timeout(Duration::from_secs(10))
                .with_stream_timeout(Duration::from_secs(10)),
        )
        .await
        .unwrap(),
    );

    let host_real_addr = host
        .peer_addr()
        .direct_addrs()
        .into_iter()
        .find(|a| a.is_ipv4())
        .map(|a| SocketAddr::from((Ipv4Addr::LOCALHOST, a.port())))
        .unwrap();
    let proxy = ChaosProxy::start(host_real_addr, seed).unwrap();
    proxy.set_chaos(10, 20);

    let proxy_peer_addr =
        PeerAddr::from_parts(host.node_id(), vec![], vec![proxy.proxy_addr], false).unwrap();

    let accept_task = tokio::spawn({
        let host = Arc::clone(&host);
        let sessions = Arc::new(tokio::sync::Mutex::new(Vec::<Arc<PeerSession>>::new()));
        let sessions_c = Arc::clone(&sessions);
        async move {
            while let Ok(sess) = host.accept_peer().await {
                let s = Arc::new(sess);
                s.serve(|_peer, _svc, body| async move { Ok(body) });
                sessions_c.lock().await.push(s);
            }
        }
    });

    let host_kp_arc = Arc::new(host_kp);
    let link = Arc::new(
        PeerLink::dial_with_refresh(Arc::clone(&client), proxy_peer_addr, {
            let host_kp = Arc::clone(&host_kp_arc);
            let client_id = client_kp.id();
            move || {
                let kp = Arc::clone(&host_kp);
                async move {
                    let now = now_s();
                    let tk = UnverifiedTicket::issue(
                        &kp,
                        client_id,
                        random_ticket_id().map_err(NetError::from)?,
                        now.saturating_sub(5),
                        now + 120,
                        0,
                        vec!["svc.echo".into()],
                    )?;
                    Ok(tk)
                }
            }
        })
        .await
        .unwrap(),
    );

    // Phase 1: 15% packet loss + 20% packet reordering.
    proxy.set_chaos(15, 20);
    for i in 0..16usize {
        let msg = format!("loss15-{i}");
        let res = link
            .call("svc.echo", SharedBytes::from(msg.as_bytes().to_vec()))
            .await;
        assert_eq!(res.unwrap().as_slice(), msg.as_bytes());
    }

    // Phase 2: 25% packet loss + 25% reordering.
    proxy.set_chaos(25, 25);
    for i in 0..8usize {
        let msg = format!("loss25-{i}");
        let _ = link
            .call("svc.echo", SharedBytes::from(msg.as_bytes().to_vec()))
            .await;
    }

    // Phase 3: 2s blackhole + bounded recovery.
    proxy.set_blackhole(true);
    let _ = tokio::time::timeout(
        Duration::from_millis(300),
        link.call("svc.echo", SharedBytes::from_static(b"during-blackhole")),
    )
    .await;
    let _ = tokio::time::timeout(Duration::from_secs(2), std::future::pending::<()>()).await;
    proxy.set_blackhole(false);
    proxy.set_chaos(5, 10);

    let recover_deadline = Instant::now() + Duration::from_secs(12);
    let mut recovered = false;
    while Instant::now() < recover_deadline {
        if let Ok(Ok(resp)) = tokio::time::timeout(
            Duration::from_secs(2),
            link.call("svc.echo", SharedBytes::from_static(b"after-blackhole")),
        )
        .await
            && resp.as_slice() == b"after-blackhole"
        {
            recovered = true;
            break;
        }
        let _ =
            tokio::time::timeout(Duration::from_millis(150), std::future::pending::<()>()).await;
    }
    assert!(
        recovered,
        "PeerLink failed to recover within 12s after 2s blackhole"
    );

    link.shutdown().await;
    accept_task.abort();
    client.close().await;
    host.close().await;
}

#[tokio::test]
async fn chaos_409_replaced_storms_and_concurrent_revoke_peer_fail_closed() {
    let seed = chaos_seed().wrapping_add(1);
    let host_kp = NodeKeypair::generate().unwrap();
    let client_kp = NodeKeypair::generate().unwrap();

    let host = Arc::new(
        NetNode::bind(
            &host_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_allow_peers(vec![client_kp.id()])
                .with_ticket_issuer(host_kp.id())
                .with_max_per_peer(1)
                .with_replace_oldest_on_peer_limit(true)
                .with_io_timeout(Duration::from_secs(10))
                .with_stream_timeout(Duration::from_secs(10)),
        )
        .await
        .unwrap(),
    );
    let client = Arc::new(
        NetNode::bind(
            &client_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_allow_peers(vec![host_kp.id()])
                .with_ticket_issuer(host_kp.id())
                .with_max_per_peer(16)
                .with_io_timeout(Duration::from_secs(10))
                .with_stream_timeout(Duration::from_secs(10)),
        )
        .await
        .unwrap(),
    );

    let host_real_addr = host
        .peer_addr()
        .direct_addrs()
        .into_iter()
        .find(|a| a.is_ipv4())
        .map(|a| SocketAddr::from((Ipv4Addr::LOCALHOST, a.port())))
        .unwrap();
    let proxy = ChaosProxy::start(host_real_addr, seed).unwrap();
    proxy.set_chaos(10, 15);
    let proxy_peer_addr =
        PeerAddr::from_parts(host.node_id(), vec![], vec![proxy.proxy_addr], false).unwrap();

    let accept_task = tokio::spawn({
        let host = Arc::clone(&host);
        async move {
            let mut active = Vec::new();
            while let Ok(sess) = host.accept_peer().await {
                let s = Arc::new(sess);
                s.serve(|_peer, _svc, body| async move {
                    let _ = tokio::time::timeout(
                        Duration::from_millis(10),
                        std::future::pending::<()>(),
                    )
                    .await;
                    Ok(body)
                });
                active.push(s);
            }
        }
    });

    let mk_invite = || {
        let now = now_s();
        let tk = UnverifiedTicket::issue(
            &host_kp,
            client_kp.id(),
            random_ticket_id().unwrap(),
            now.saturating_sub(5),
            now + 120,
            0,
            vec!["svc.echo".into()],
        )
        .unwrap();
        Invite::new(proxy_peer_addr.clone(), tk)
    };

    // 409 Replaced storm: repeatedly connect new sessions while max_per_peer == 1.
    let mut storm_sessions: Vec<Arc<PeerSession>> = Vec::new();
    for _ in 0..8usize {
        if let Ok(sess) = client.connect_invite(&mk_invite()).await {
            storm_sessions.push(Arc::new(sess));
        }
    }
    assert!(
        storm_sessions.len() >= 2,
        "expected >= 2 sessions to trigger 409 Replaced, got {}",
        storm_sessions.len()
    );
    let active_sess = storm_sessions.pop().unwrap();
    let mut saw_replaced = false;
    for evicted in &storm_sessions {
        let reason = match tokio::time::timeout(Duration::from_secs(5), evicted.wait_closed()).await
        {
            Ok(r) => r,
            Err(_) => {
                // If the single CONNECTION_CLOSE packet was dropped by the chaos proxy,
                // probing triggers draining-state CONNECTION_CLOSE retransmission / reset.
                let _ = tokio::time::timeout(
                    Duration::from_secs(3),
                    evicted.call("svc.echo", SharedBytes::from_static(b"probe")),
                )
                .await;
                tokio::time::timeout(Duration::from_secs(5), evicted.wait_closed())
                    .await
                    .unwrap()
            }
        };
        if reason == DisconnectReason::Replaced {
            saw_replaced = true;
        }
        assert!(
            matches!(
                reason,
                DisconnectReason::Replaced | DisconnectReason::Closed
            ),
            "unexpected evicted close reason: {reason:?}"
        );
    }
    assert!(
        saw_replaced,
        "expected at least one DisconnectReason::Replaced"
    );
    let ok = active_sess
        .call("svc.echo", SharedBytes::from_static(b"storm-ok"))
        .await
        .unwrap();
    assert_eq!(ok.as_slice(), b"storm-ok");

    // Concurrent mid-RPC revoke_peer race: launch RPCs concurrently with revoke_peer.
    let mut rpc_set: JoinSet<()> = JoinSet::new();
    for i in 0..8usize {
        let s = Arc::clone(&active_sess);
        rpc_set.spawn(async move {
            let _ = tokio::time::timeout(
                Duration::from_secs(3),
                s.call("svc.echo", SharedBytes::from(vec![i as u8; 16])),
            )
            .await;
        });
    }
    let _ = tokio::time::timeout(Duration::from_millis(5), std::future::pending::<()>()).await;
    host.revoke_peer(&client_kp.id());

    let drain_res = tokio::time::timeout(Duration::from_secs(5), async {
        while rpc_set.join_next().await.is_some() {}
    })
    .await;
    assert!(drain_res.is_ok(), "mid-RPC revoke_peer deadlocked");

    // Fail-Closed revocation: new connection attempts must be rejected.
    let post_revoke =
        tokio::time::timeout(Duration::from_secs(3), client.connect_invite(&mk_invite())).await;
    if let Ok(Ok(sess)) = post_revoke {
        // Even if handshake raced, any RPC must fail closed.
        let rpc = tokio::time::timeout(
            Duration::from_secs(2),
            sess.call("svc.echo", SharedBytes::from_static(b"must-fail")),
        )
        .await;
        assert!(!matches!(rpc, Ok(Ok(_))), "revoked peer must fail closed");
        sess.shutdown().await;
    }

    active_sess.shutdown().await;
    accept_task.abort();
    client.close().await;
    host.close().await;
}
