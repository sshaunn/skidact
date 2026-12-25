use std::hint::black_box;
use std::io::Write;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use skidact_core::auth::{NodeId, NodeKeypair, RevocationSet};
use skidact_net::{Invite, NetConfig, NetNode, PeerSession, UniBackpressure};

fn percentile_ns(sorted: &[u64], pct: f64) -> u64 {
    let n = sorted.len();
    if n == 0 {
        return 0;
    }
    let rank = ((pct / 100.0) * (n as f64)).ceil() as usize;
    let idx = rank.saturating_sub(1).min(n.saturating_sub(1));
    sorted.get(idx).copied().unwrap_or(0)
}

fn fmt_ns(ns: u64) -> String {
    if ns >= 1_000_000 {
        format!("{:.2}ms", (ns as f64) / 1_000_000.0)
    } else if ns >= 1_000 {
        format!("{:.2}us", (ns as f64) / 1_000.0)
    } else {
        format!("{ns}ns")
    }
}

fn report_row(
    out: &mut impl Write,
    name: &str,
    mut samples: Vec<u64>,
    total_ns: u64,
) -> Result<(), String> {
    let n = samples.len();
    samples.sort_unstable();
    let p50 = percentile_ns(&samples, 50.0);
    let p95 = percentile_ns(&samples, 95.0);
    let p99 = percentile_ns(&samples, 99.0);
    let p9995 = percentile_ns(&samples, 99.95);
    let max = samples.last().copied().unwrap_or(0);
    let ops = if total_ns > 0 {
        (n as f64) / ((total_ns as f64) / 1_000_000_000.0)
    } else {
        0.0
    };
    writeln!(
        out,
        "{name:<28} | {n:>6} | {:>9} | {:>9} | {:>9} | {:>9} | {:>9} | {:>10.0}/s",
        fmt_ns(p50),
        fmt_ns(p95),
        fmt_ns(p99),
        fmt_ns(p9995),
        fmt_ns(max),
        ops,
    )
    .map_err(|e| format!("stdout write failed: {e}"))
}

fn local_cfg(issuer_pk: [u8; 32], allowed_peer: NodeId) -> NetConfig {
    NetConfig::default()
        .with_allow_peers(vec![allowed_peer])
        .with_ticket_issuer(issuer_pk)
        .with_io_timeout(Duration::from_secs(5))
        .with_stream_timeout(Duration::from_secs(5))
        .with_max_uni_streams(16)
}

async fn run_async() -> Result<(), String> {
    let mut out = std::io::stdout().lock();
    writeln!(
        out,
        "=== skidact-net performance (release, loopback QUIC) ===\n{:<28} | {:>6} | {:>9} | {:>9} | {:>9} | {:>9} | {:>9} | {:>11}",
        "benchmark", "N", "p50", "p95", "p99", "p99.95", "max", "throughput"
    )
    .map_err(|e| format!("stdout write failed: {e}"))?;

    let host_kp = NodeKeypair::generate().map_err(|e| format!("keygen: {e}"))?;
    let client_kp = NodeKeypair::generate().map_err(|e| format!("keygen: {e}"))?;
    let host_rev = Arc::new(RevocationSet::new());
    let client_rev = Arc::new(RevocationSet::new());

    let host = Arc::new(
        NetNode::bind(
            &host_kp,
            host_rev,
            local_cfg(host_kp.id().0, client_kp.id()),
        )
        .await
        .map_err(|e| format!("host bind: {e}"))?,
    );
    let client = Arc::new(
        NetNode::bind(
            &client_kp,
            client_rev,
            local_cfg(host_kp.id().0, host_kp.id()),
        )
        .await
        .map_err(|e| format!("client bind: {e}"))?,
    );

    let host_accept = Arc::clone(&host);
    let accept_task = tokio::spawn(async move {
        let mut sessions: Vec<PeerSession> = Vec::new();
        let mut drainers = Vec::new();
        while let Ok(sess) = host_accept.accept_peer().await {
            sess.serve(|_peer, _svc, body| async move { Ok(body) });
            let mut rx = sess.open_uni_receiver(UniBackpressure::DropOldest { capacity: 16 });
            drainers.push(tokio::spawn(
                async move { while rx.recv().await.is_some() {} },
            ));
            sessions.push(sess);
        }
        for d in drainers {
            d.abort();
        }
    });

    let inv_str = host
        .mint_invite(
            &host_kp,
            client_kp.id(),
            300,
            vec!["bench.echo".to_string()],
        )
        .map_err(|e| format!("mint_invite: {e}"))?;
    let inv = Invite::decode(&inv_str).map_err(|e| format!("decode invite: {e}"))?;

    // 1. quic_handshake_with_ack
    for _ in 0..10 {
        let mut sess = client
            .connect_invite(&inv)
            .await
            .map_err(|e| format!("warmup connect_invite: {e}"))?;
        sess.shutdown().await;
    }
    let mut hs_samples = Vec::with_capacity(100);
    let hs_start = Instant::now();
    for _ in 0..100 {
        let t0 = Instant::now();
        let mut sess = client
            .connect_invite(&inv)
            .await
            .map_err(|e| format!("connect_invite: {e}"))?;
        hs_samples.push(t0.elapsed().as_nanos().min(u64::MAX as u128) as u64);
        sess.shutdown().await;
    }
    let hs_total = hs_start.elapsed().as_nanos().min(u64::MAX as u128) as u64;
    report_row(&mut out, "quic_handshake_with_ack", hs_samples, hs_total)?;

    let session = client
        .connect_invite(&inv)
        .await
        .map_err(|e| format!("rpc connect: {e}"))?;

    // 2. rpc_roundtrip_64b
    let payload_64 = vec![0x5Au8; 64];
    for _ in 0..100 {
        let resp = session
            .call("bench.echo", payload_64.clone())
            .await
            .map_err(|e| format!("warmup 64b: {e}"))?;
        black_box(resp);
    }
    let mut r64_samples = Vec::with_capacity(2_000);
    let r64_start = Instant::now();
    for _ in 0..2_000 {
        let t0 = Instant::now();
        let resp = session
            .call("bench.echo", payload_64.clone())
            .await
            .map_err(|e| format!("call 64b: {e}"))?;
        r64_samples.push(t0.elapsed().as_nanos().min(u64::MAX as u128) as u64);
        if resp.len() != 64 {
            return Err("unexpected 64b response len".into());
        }
    }
    let r64_total = r64_start.elapsed().as_nanos().min(u64::MAX as u128) as u64;
    report_row(&mut out, "rpc_roundtrip_64b", r64_samples, r64_total)?;

    // 3. rpc_roundtrip_64kb
    let payload_64k = vec![0x5Au8; 65_536];
    for _ in 0..50 {
        let resp = session
            .call("bench.echo", payload_64k.clone())
            .await
            .map_err(|e| format!("warmup 64kb: {e}"))?;
        black_box(resp);
    }
    let mut r64k_samples = Vec::with_capacity(2_000);
    let r64k_start = Instant::now();
    for _ in 0..2_000 {
        let t0 = Instant::now();
        let resp = session
            .call("bench.echo", payload_64k.clone())
            .await
            .map_err(|e| format!("call 64kb: {e}"))?;
        r64k_samples.push(t0.elapsed().as_nanos().min(u64::MAX as u128) as u64);
        if resp.len() != 65_536 {
            return Err("unexpected 64kb response len".into());
        }
    }
    let r64k_total = r64k_start.elapsed().as_nanos().min(u64::MAX as u128) as u64;
    report_row(&mut out, "rpc_roundtrip_64kb", r64k_samples, r64k_total)?;

    // 4. rpc_concurrent_16x125
    let shared_sess = Arc::new(session);
    let mut tasks = Vec::with_capacity(16);
    let conc_start = Instant::now();
    for _ in 0..16 {
        let s = Arc::clone(&shared_sess);
        tasks.push(tokio::spawn(async move {
            let mut local = Vec::with_capacity(125);
            let p = vec![0x3Cu8; 256];
            for _ in 0..125 {
                let t0 = Instant::now();
                let resp = s
                    .call("bench.echo", p.clone())
                    .await
                    .map_err(|e| format!("concurrent call: {e}"))?;
                local.push(t0.elapsed().as_nanos().min(u64::MAX as u128) as u64);
                if resp.len() != 256 {
                    return Err("unexpected 256b response len".to_string());
                }
            }
            Ok(local)
        }));
    }
    let mut conc_samples = Vec::with_capacity(2_000);
    for t in tasks {
        let sub = t.await.map_err(|e| format!("join error: {e}"))??;
        conc_samples.extend(sub);
    }
    let conc_total = conc_start.elapsed().as_nanos().min(u64::MAX as u128) as u64;
    report_row(&mut out, "rpc_concurrent_16x125", conc_samples, conc_total)?;

    // 5. uni_stream_64kb
    let uni_64k = vec![0x61u8; 65_536];
    for _ in 0..20 {
        shared_sess
            .send_uni("bench.echo", uni_64k.clone())
            .await
            .map_err(|e| format!("warmup uni 64kb: {e}"))?;
    }
    let mut u64k_samples = Vec::with_capacity(500);
    let u64k_start = Instant::now();
    for _ in 0..500 {
        let t0 = Instant::now();
        shared_sess
            .send_uni("bench.echo", uni_64k.clone())
            .await
            .map_err(|e| format!("uni 64kb: {e}"))?;
        u64k_samples.push(t0.elapsed().as_nanos().min(u64::MAX as u128) as u64);
    }
    let u64k_total = u64k_start.elapsed().as_nanos().min(u64::MAX as u128) as u64;
    report_row(&mut out, "uni_stream_64kb", u64k_samples, u64k_total)?;

    // 6. uni_stream_1mb
    let uni_1m = vec![0x62u8; 1024 * 1024];
    for _ in 0..5 {
        shared_sess
            .send_uni("bench.echo", uni_1m.clone())
            .await
            .map_err(|e| format!("warmup uni 1mb: {e}"))?;
    }
    let mut u1m_samples = Vec::with_capacity(100);
    let u1m_start = Instant::now();
    for _ in 0..100 {
        let t0 = Instant::now();
        shared_sess
            .send_uni("bench.echo", uni_1m.clone())
            .await
            .map_err(|e| format!("uni 1mb: {e}"))?;
        u1m_samples.push(t0.elapsed().as_nanos().min(u64::MAX as u128) as u64);
    }
    let u1m_total = u1m_start.elapsed().as_nanos().min(u64::MAX as u128) as u64;
    report_row(&mut out, "uni_stream_1mb", u1m_samples, u1m_total)?;

    // 7. uni_drop_oldest_backpressure
    let mut bp_samples = Vec::with_capacity(200);
    let bp_start = Instant::now();
    for _ in 0..200 {
        let t0 = Instant::now();
        let _ = shared_sess.try_send_uni("bench.echo", uni_64k.clone());
        bp_samples.push(t0.elapsed().as_nanos().min(u64::MAX as u128) as u64);
    }
    let bp_total = bp_start.elapsed().as_nanos().min(u64::MAX as u128) as u64;
    report_row(
        &mut out,
        "uni_drop_oldest_backpressure",
        bp_samples,
        bp_total,
    )?;

    // 8. rpc_64b_under_uni_saturation
    let sat_sess = Arc::clone(&shared_sess);
    let sat_task = tokio::spawn(async move {
        let chunk = vec![0x77u8; 256 * 1024];
        for _ in 0..40 {
            if sat_sess
                .send_uni("bench.echo", chunk.clone())
                .await
                .is_err()
            {
                break;
            }
        }
    });
    let mut sat_rpc_samples = Vec::with_capacity(200);
    let sat_rpc_start = Instant::now();
    for _ in 0..200 {
        let t0 = Instant::now();
        let resp = shared_sess
            .call("bench.echo", payload_64.clone())
            .await
            .map_err(|e| format!("rpc under sat: {e}"))?;
        sat_rpc_samples.push(t0.elapsed().as_nanos().min(u64::MAX as u128) as u64);
        if resp.len() != 64 {
            return Err("unexpected 64b response under sat".into());
        }
    }
    let sat_rpc_total = sat_rpc_start.elapsed().as_nanos().min(u64::MAX as u128) as u64;
    sat_task.abort();
    let _ = sat_task.await;
    report_row(
        &mut out,
        "rpc_64b_under_uni_saturation",
        sat_rpc_samples,
        sat_rpc_total,
    )?;

    if let Ok(mut s) = Arc::try_unwrap(shared_sess) {
        s.shutdown().await;
    }
    accept_task.abort();
    let _ = accept_task.await;
    if let Ok(c) = Arc::try_unwrap(client) {
        c.close().await;
    }
    if let Ok(h) = Arc::try_unwrap(host) {
        h.close().await;
    }
    Ok(())
}

fn main() -> ExitCode {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            let mut err = std::io::stderr().lock();
            let _ = writeln!(err, "tokio runtime failed: {e}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(e) = rt.block_on(run_async()) {
        let mut err = std::io::stderr().lock();
        let _ = writeln!(err, "net_perf failed: {e}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
