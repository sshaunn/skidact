use std::io::Write;
use std::time::Instant;

use bytes::Bytes;
use skidact_bus::{Bus, BusConfig, RecvEvent, SubMode};
use skidact_wire::{FrameHeader, FrameKind, TopicId, HEADER_LEN};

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

fn median_of_3(mut f: impl FnMut() -> BenchRes<[u64; 5]>) -> BenchRes<[u64; 5]> {
    let t = [f()?, f()?, f()?];
    let mut res = [0u64; 5];
    for (i, slot) in res.iter_mut().enumerate() {
        let mut col = [
            t[0].get(i).copied().unwrap_or(0),
            t[1].get(i).copied().unwrap_or(0),
            t[2].get(i).copied().unwrap_or(0),
        ];
        col.sort_unstable();
        *slot = col[1];
    }
    Ok(res)
}

fn bench_wire() -> BenchRes<[u64; 5]> {
    let mut samples = Vec::with_capacity(100_000);
    let mut buf = [0u8; HEADER_LEN];
    let hdr = FrameHeader {
        kind: FrameKind::Data,
        flags: 1,
        ext_len: 0,
        topic_id: TopicId(7),
        payload_len: 256,
        seq: 1,
    };
    for _ in 0..10_000 {
        hdr.encode(&mut buf).map_err(|e| format!("{e:?}"))?;
        let _ = std::hint::black_box(FrameHeader::decode(&buf).map_err(|e| format!("{e:?}"))?);
    }
    for _ in 0..100_000 {
        let t0 = Instant::now();
        for _ in 0..64 {
            hdr.encode(&mut buf).map_err(|e| format!("{e:?}"))?;
            let _ = std::hint::black_box(FrameHeader::decode(&buf).map_err(|e| format!("{e:?}"))?);
        }
        samples.push((t0.elapsed().as_nanos() as u64) / 64);
    }
    summarize("wire(encode+decode)", &mut samples)
}

fn bench_bus(subs_n: usize, n: usize) -> BenchRes<[u64; 5]> {
    let bus = Bus::new(BusConfig::default())?;
    let (_, ring) = bus.get_or_create_topic("bus.perf")?;
    let mut subs: Vec<_> = (0..subs_n)
        .map(|_| ring.subscribe(SubMode::Latest))
        .collect();
    let payload = Bytes::from_static(&[0x55u8; 64]);
    for _ in 0..10_000 {
        ring.publish(0, 0, payload.clone())?;
        for s in &mut subs {
            let _ = std::hint::black_box(s.try_recv());
        }
    }
    let mut samples = Vec::with_capacity(n);
    for _ in 0..n {
        let t0 = Instant::now();
        ring.publish(0, 0, payload.clone())?;
        for s in &mut subs {
            if let Some(RecvEvent::Frame(f)) = s.try_recv() {
                std::hint::black_box(f.seq);
            }
        }
        samples.push(t0.elapsed().as_nanos() as u64);
    }
    summarize(&format!("bus(1->{subs_n})"), &mut samples)
}

fn check_gate(ok: bool, name: &str, v: &[u64; 5]) -> BenchRes {
    if ok {
        Ok(())
    } else {
        Err(format!("{name} failed: {v:?}").into())
    }
}

fn main() -> BenchRes {
    let w = median_of_3(bench_wire)?;
    let b1 = median_of_3(|| bench_bus(1, 200_000))?;
    let b8 = median_of_3(|| bench_bus(8, 100_000))?;

    check_gate(
        w[0] <= 20 && w[1] <= 35 && w[2] <= 60 && w[3] <= 250,
        "wire",
        &w,
    )?;
    check_gate(
        b1[0] <= 500 && b1[1] <= 1_500 && b1[2] <= 4_000 && b1[3] <= 25_000,
        "bus 1->1",
        &b1,
    )?;
    check_gate(
        b8[0] <= 2_000 && b8[1] <= 6_000 && b8[2] <= 15_000 && b8[3] <= 60_000,
        "bus 1->8",
        &b8,
    )?;
    writeln!(std::io::stdout().lock(), "PERF_GATE_ALL_PASS")?;
    Ok(())
}
