use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use skidact_core::SharedBytes;
use skidact_core::auth::{NodeKeypair, RevocationSet, UnverifiedTicket, random_ticket_id};
use skidact_net::{Invite, NetConfig, NetNode, PeerSession, UniBackpressure};

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn count_open_fds() -> Option<usize> {
    #[cfg(target_os = "macos")]
    {
        std::fs::read_dir("/dev/fd").ok().map(|rd| rd.count())
    }
    #[cfg(target_os = "linux")]
    {
        std::fs::read_dir("/proc/self/fd").ok().map(|rd| rd.count())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        None
    }
}

fn current_rss_kib() -> Option<u64> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        let pid = std::process::id().to_string();
        let out = std::process::Command::new("ps")
            .args(["-o", "rss=", "-p", &pid])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        String::from_utf8_lossy(&out.stdout)
            .trim()
            .parse::<u64>()
            .ok()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        None
    }
}

async fn run_one_cycle(client: &NetNode, invite: &Invite, i: usize) {
    let Ok(sess) = client.connect_invite(invite).await else {
        return;
    };
    match i % 4 {
        0 => {
            let _ = sess
                .call("svc.echo", SharedBytes::from_static(b"soak"))
                .await;
        }
        1 => {
            let _ = sess.try_send_uni("uni.soak", SharedBytes::from_static(b"u"));
        }
        2 => {
            // Mid-flight cancellation via short timeout.
            let _ = tokio::time::timeout(
                Duration::from_millis(1),
                sess.call("svc.slow", SharedBytes::from_static(b"slow")),
            )
            .await;
        }
        _ => {
            // Trigger 409 Replaced on host (max_per_peer == 1, replace_oldest == true).
            if let Ok(repl) = client.connect_invite(invite).await {
                let _ = repl
                    .call("svc.echo", SharedBytes::from_static(b"repl"))
                    .await;
                repl.shutdown().await;
            }
        }
    }
    sess.shutdown().await;
}

#[tokio::test]
async fn soak_2000_cycles_bounded_fds_and_rss_plateau() {
    let t0 = Instant::now();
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
                .with_max_uni_streams(8)
                .with_io_timeout(Duration::from_secs(3))
                .with_stream_timeout(Duration::from_secs(3)),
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
                .with_max_per_peer(4)
                .with_max_uni_streams(8)
                .with_io_timeout(Duration::from_secs(3))
                .with_stream_timeout(Duration::from_secs(3)),
        )
        .await
        .unwrap(),
    );

    let now = now_s();
    let ticket = UnverifiedTicket::issue(
        &host_kp,
        client_kp.id(),
        random_ticket_id().unwrap(),
        now.saturating_sub(5),
        now + 300,
        0,
        vec!["svc.echo".into(), "svc.slow".into(), "uni.soak".into()],
    )
    .unwrap();
    let invite = Invite::new(host.peer_addr(), ticket);

    let accept_task = tokio::spawn({
        let host = Arc::clone(&host);
        async move {
            let mut prev: Option<Arc<PeerSession>> = None;
            while let Ok(sess) = host.accept_peer().await {
                let s = Arc::new(sess);
                s.serve(|_peer, svc, body| async move {
                    if svc == "svc.slow" {
                        std::future::pending::<()>().await;
                    }
                    Ok(body)
                });
                let mut rx = s.open_uni_receiver(UniBackpressure::drop_oldest(4));
                tokio::spawn(async move { while rx.recv().await.is_some() {} });
                if let Some(old) = prev.replace(s) {
                    old.shutdown().await;
                }
            }
            if let Some(last) = prev {
                last.shutdown().await;
            }
        }
    });

    // Warmup 64 cycles so one-time runtime/QUIC pool allocations settle.
    for i in 0..64usize {
        run_one_cycle(&client, &invite, i).await;
    }
    let _ = tokio::time::timeout(Duration::from_millis(20), std::future::pending::<()>()).await;

    let fds_warmup = count_open_fds();
    let rss_warmup = current_rss_kib();

    let mut rss_mid = None;
    let total_cycles = 2_000usize;
    for i in 0..total_cycles {
        run_one_cycle(&client, &invite, i).await;
        if i == total_cycles / 2 {
            rss_mid = current_rss_kib();
        }
    }
    let _ = tokio::time::timeout(Duration::from_millis(50), std::future::pending::<()>()).await;

    let fds_end = count_open_fds();
    let rss_end = current_rss_kib();

    let budget_secs = if cfg!(debug_assertions) { 180 } else { 60 };
    assert!(
        t0.elapsed() <= Duration::from_secs(budget_secs),
        "soak exceeded {budget_secs}s budget: {:?}",
        t0.elapsed()
    );

    if let (Some(fd0), Some(fd1)) = (fds_warmup, fds_end) {
        let delta_fds = fd1.saturating_sub(fd0);
        assert!(
            delta_fds <= 2,
            "FD leak detected: warmup={fd0}, end={fd1}, delta={delta_fds}"
        );
    }

    if let (Some(r0), Some(r1)) = (rss_warmup, rss_end) {
        assert!(
            r1 <= r0 + 32 * 1024,
            "RSS grew excessively from warmup: warmup={r0} KiB, end={r1} KiB"
        );
        if let Some(rm) = rss_mid {
            assert!(
                r1 <= rm + 16 * 1024,
                "RSS failed to plateau between mid and end: mid={rm} KiB, end={r1} KiB"
            );
        }
    }

    accept_task.abort();
    client.close().await;
    host.close().await;
}
