use std::hint::black_box;
use std::io::Write;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use skidact_core::auth::{NodeId, NodeKeypair, RevocationSet};
use skidact_net::{Invite, NetConfig, NetNode, PeerSession};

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
    NetConfig {
        allow_peers: vec![allowed_peer],
        ticket_issuer: issuer_pk,
        io_timeout: Duration::from_secs(5),
        stream_timeout: Duration::from_secs(5),
        ..Default::default()
    }
}

async fn run_async() -> Result<(), String> {
    let mut out = std::io::stdout().lock();
    writeln!(
        out,
        "=== skidact-net performance (release, loopback QUIC) ===\n{:<28} | {:>6} | {:>9} | {:>9} | {:>9} | {:>9} | {:>9} | {:>11}",
        "benchmark", "N", "p50", "p95", "p99", "p99.95", "max", "throughput"
    )
    .map_err(|e| format!("stdout write failed: {e}"))?;

    let host_kp = NodeKeypair::generate();
    let client_kp = NodeKeypair::generate();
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
        while let Ok(sess) = host_accept.accept_peer().await {
            sess.serve(|_peer, _svc, body| async move { Ok(body) });
            sessions.push(sess);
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
            .connect_peer(inv.addr.clone(), inv.ticket.clone())
            .await
            .map_err(|e| format!("warmup connect_peer: {e}"))?;
        sess.shutdown().await;
    }
    let mut hs_samples = Vec::with_capacity(100);
    let hs_start = Instant::now();
    for _ in 0..100 {
        let t0 = Instant::now();
        let mut sess = client
            .connect_peer(inv.addr.clone(), inv.ticket.clone())
            .await
            .map_err(|e| format!("connect_peer: {e}"))?;
        hs_samples.push(t0.elapsed().as_nanos().min(u64::MAX as u128) as u64);
        sess.shutdown().await;
    }
    let hs_total = hs_start.elapsed().as_nanos().min(u64::MAX as u128) as u64;
    report_row(&mut out, "quic_handshake_with_ack", hs_samples, hs_total)?;

    let session = client
        .connect_peer(inv.addr.clone(), inv.ticket.clone())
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
