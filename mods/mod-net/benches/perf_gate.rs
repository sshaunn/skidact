use std::io::Write;
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use mod_net::{NetConfig, NetNode};
use skidact_auth::{NodeKeypair, RevocationSet};

type BenchRes<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn quantile(sorted: &[u64], q: f64) -> u64 {
    let idx = ((q * sorted.len() as f64).ceil() as usize)
        .saturating_sub(1)
        .min(sorted.len().saturating_sub(1));
    sorted.get(idx).copied().unwrap_or(0)
}

fn summarize(label: &str, samples: &mut [u64]) -> BenchRes<[u64; 5]> {
    samples.sort_unstable();
    let out = [
        quantile(samples, 0.50),
        quantile(samples, 0.95),
        quantile(samples, 0.99),
        quantile(samples, 0.9995),
        samples.last().copied().unwrap_or(0),
    ];
    writeln!(
        std::io::stdout().lock(),
        "{label}: P50={}ns P95={}ns P99={}ns P99.95={}ns Max={}ns (N={})",
        out[0],
        out[1],
        out[2],
        out[3],
        out[4],
        samples.len()
    )?;
    Ok(out)
}

async fn bench_quic_rpc(n: usize) -> BenchRes<[u64; 5]> {
    let kp_a = NodeKeypair::generate();
    let kp_b = NodeKeypair::generate();
    let cfg_a = NetConfig {
        allow_peers: vec![kp_b.id()],
        ticket_issuer: Some(kp_b.id().0),
        ..NetConfig::default()
    };
    let cfg_b = NetConfig {
        allow_peers: vec![kp_a.id()],
        ticket_issuer: Some(kp_b.id().0),
        ..NetConfig::default()
    };

    let node_a = NetNode::bind(&kp_a, Arc::new(RevocationSet::new()), cfg_a).await?;
    let node_b = NetNode::bind(&kp_b, Arc::new(RevocationSet::new()), cfg_b).await?;
    let inv = node_b.mint_invite(&kp_b, kp_a.id(), 300, vec!["rpc.*".into()], vec![], None)?;
    let parsed = mod_net::Invite::decode(&inv)?;

    let srv_fut = node_b.accept_peer_fresh(&kp_b, vec!["rpc.*".into()], vec![]);
    let cli_fut = node_a.connect_peer(node_b.loopback_addr(), parsed.ticket);
    let (srv, cli) = tokio::try_join!(srv_fut, cli_fut)?;
    srv.serve(|_id, _vt, _svc, body| async move { Ok(body) });

    let payload = Bytes::from_static(&[0x55u8; 64]);
    for _ in 0..50 {
        let _ = cli.call("rpc.ping", payload.clone()).await?;
    }
    let mut samples = Vec::with_capacity(n);
    for _ in 0..n {
        let t0 = Instant::now();
        let res = cli.call("rpc.ping", payload.clone()).await?;
        std::hint::black_box(res);
        samples.push(t0.elapsed().as_nanos() as u64);
    }
    drop(cli);
    drop(srv);
    node_a.close().await;
    node_b.close().await;
    summarize("quic_rpc_loopback(64B)", &mut samples)
}

fn main() -> BenchRes {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let stats = rt.block_on(bench_quic_rpc(500))?;
    assert!(
        stats[0] < 5_000_000 && stats[2] < 25_000_000,
        "QUIC RPC loopback regression: P50={}ns P99={}ns",
        stats[0],
        stats[2]
    );
    writeln!(std::io::stdout().lock(), "PERF_GATE_ALL_PASS")?;
    Ok(())
}
