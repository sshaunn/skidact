use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use skidact_auth::{NodeKeypair, RevocationSet, UnverifiedTicket};
use skidact_bus::{Bus, BusConfig, RecvEvent, SubMode};
use skidact_ipc::transport_unix::serve_unix;
use skidact_ipc::{BrokerConfig, BrokerState, Client};
use skidact_wire::{FrameHeader, FrameKind, TopicId, HEADER_LEN};
use tokio::sync::oneshot;

fn quantile(sorted: &[u64], q: f64) -> u64 {
    let idx = ((q * sorted.len() as f64).ceil() as usize)
        .saturating_sub(1)
        .min(sorted.len() - 1);
    sorted[idx]
}

fn summarize(label: &str, samples: &mut [u64]) -> [u64; 5] {
    samples.sort_unstable();
    let out = [
        quantile(samples, 0.50),
        quantile(samples, 0.95),
        quantile(samples, 0.99),
        quantile(samples, 0.9995),
        *samples.last().unwrap_or(&0),
    ];
    println!(
        "{label}: P50={}ns P95={}ns P99={}ns P99.95={}ns Max={}ns (N={})",
        out[0],
        out[1],
        out[2],
        out[3],
        out[4],
        samples.len()
    );
    out
}

fn median_of_3(mut f: impl FnMut() -> [u64; 5]) -> [u64; 5] {
    let t = [f(), f(), f()];
    let mut res = [0u64; 5];
    for i in 0..5 {
        let mut col = [t[0][i], t[1][i], t[2][i]];
        col.sort_unstable();
        res[i] = col[1];
    }
    res
}

fn bench_wire() -> [u64; 5] {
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
        hdr.encode(&mut buf).unwrap();
        let _ = std::hint::black_box(FrameHeader::decode(&buf).unwrap());
    }
    for _ in 0..100_000 {
        let t0 = Instant::now();
        for _ in 0..64 {
            hdr.encode(&mut buf).unwrap();
            let _ = std::hint::black_box(FrameHeader::decode(&buf).unwrap());
        }
        samples.push((t0.elapsed().as_nanos() as u64) / 64);
    }
    summarize("wire(encode+decode)", &mut samples)
}

fn bench_bus(subs_n: usize, n: usize) -> [u64; 5] {
    let bus = Bus::new(BusConfig::default()).unwrap();
    let (_, ring) = bus.get_or_create_topic("bus.perf").unwrap();
    let mut subs: Vec<_> = (0..subs_n)
        .map(|_| ring.subscribe(SubMode::Latest))
        .collect();
    let payload = Bytes::from_static(&[0x55u8; 64]);
    for _ in 0..10_000 {
        ring.publish(0, 0, payload.clone()).unwrap();
        for s in &mut subs {
            let _ = std::hint::black_box(s.try_recv());
        }
    }
    let mut samples = Vec::with_capacity(n);
    for _ in 0..n {
        let t0 = Instant::now();
        ring.publish(0, 0, payload.clone()).unwrap();
        for s in &mut subs {
            if let Some(RecvEvent::Frame(f)) = s.try_recv() {
                std::hint::black_box(f.seq);
            }
        }
        samples.push(t0.elapsed().as_nanos() as u64);
    }
    summarize(&format!("bus(1->{subs_n})"), &mut samples)
}

fn bench_ipc_open_loop() -> [u64; 5] {
    let dir = PathBuf::from(format!("/tmp/sk-perf-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let sock = dir.join("b.sock");

    let kp = NodeKeypair::generate();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let ticket = UnverifiedTicket::issue(
        &kp,
        [0u8; 32],
        [9u8; 16],
        now,
        now + 3600,
        0,
        vec!["bus.*".into()],
        vec!["bus.*".into()],
    )
    .unwrap();
    let bus = Arc::new(Bus::new(BusConfig::default()).unwrap());
    let state = Arc::new(BrokerState::new(
        kp.id().0,
        bus,
        Arc::new(RevocationSet::new()),
        BrokerConfig::default(),
    ));

    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (stop_tx, stop_rx) = oneshot::channel();
    let (d2, s2) = (dir.clone(), sock.clone());
    let broker_thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let (rtx, rrx) = oneshot::channel();
            let srv = tokio::spawn(async move {
                let _ = serve_unix(&d2, &s2, state, Some(rtx), async {
                    let _ = stop_rx.await;
                })
                .await;
            });
            rrx.await.unwrap();
            let _ = ready_tx.send(());
            let _ = srv.await;
        });
    });
    ready_rx.recv().unwrap();

    let (sub_ready_tx, sub_ready_rx) = std::sync::mpsc::channel();
    let (start_tx, start_rx) = std::sync::mpsc::channel::<Instant>();
    let (s_sub, t_sub) = (sock.clone(), ticket.clone());
    let warmup = 1_000usize;
    let n = 50_000usize;
    let interval = Duration::from_micros(100); // 10,000 msg/s open-loop
    let sub_thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let mut sub_c = Client::connect_unix(&s_sub).await.unwrap();
            sub_c.auth(&t_sub).await.unwrap();
            let _ = sub_c.subscribe("bus.perf", 0).await.unwrap();
            let _ = sub_ready_tx.send(());
            let t0 = start_rx.recv().unwrap();
            for _ in 0..warmup {
                let (hdr, _) = sub_c.recv().await.unwrap().unwrap();
                assert_eq!(hdr.kind, FrameKind::Data);
            }
            let mut samples = Vec::with_capacity(n);
            for _ in 0..n {
                let Some((hdr, pl)) = sub_c.recv().await.unwrap() else {
                    break;
                };
                assert_eq!(hdr.kind, FrameKind::Data);
                let i = u64::from_le_bytes(pl[..8].try_into().unwrap()) as u32;
                let intended = t0 + interval * i;
                samples.push(
                    Instant::now()
                        .saturating_duration_since(intended)
                        .as_nanos() as u64,
                );
            }
            samples
        })
    });
    sub_ready_rx.recv().unwrap();

    let (s_pub, t_pub) = (sock.clone(), ticket);
    let pub_thread = std::thread::spawn(move || {
        let pub_rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        pub_rt.block_on(async {
            let mut pub_c = Client::connect_unix(&s_pub).await.unwrap();
            pub_c.auth(&t_pub).await.unwrap();
            let pub_tid = pub_c.bind_pub("bus.perf").await.unwrap();
            let mut msg = [0u8; 256];
            let tw = Instant::now();
            for i in 0..warmup {
                let intended = tw + interval * (i as u32);
                while Instant::now() < intended {
                    std::hint::spin_loop();
                }
                pub_c.publish(pub_tid, 0, &msg).await.unwrap();
            }
            let t0 = Instant::now();
            let _ = start_tx.send(t0);
            for i in 0..n {
                let intended = t0 + interval * (i as u32);
                while Instant::now() < intended {
                    std::hint::spin_loop();
                }
                msg[..8].copy_from_slice(&(i as u64).to_le_bytes());
                pub_c.publish(pub_tid, 0, &msg).await.unwrap();
            }
        });
    });
    pub_thread.join().unwrap();

    let mut samples = sub_thread.join().unwrap();
    let _ = stop_tx.send(());
    broker_thread.join().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    summarize("ipc(UDS open-loop 10k/s)", &mut samples)
}

fn main() {
    let w = median_of_3(bench_wire);
    let b1 = median_of_3(|| bench_bus(1, 200_000));
    let b8 = median_of_3(|| bench_bus(8, 100_000));
    let ipc = median_of_3(bench_ipc_open_loop);

    assert!(
        w[0] <= 20 && w[1] <= 35 && w[2] <= 60 && w[3] <= 250,
        "wire failed: {w:?}"
    );
    assert!(
        b1[0] <= 500 && b1[1] <= 1_500 && b1[2] <= 4_000 && b1[3] <= 25_000,
        "bus 1->1 failed: {b1:?}"
    );
    assert!(
        b8[0] <= 2_000 && b8[1] <= 6_000 && b8[2] <= 15_000 && b8[3] <= 60_000,
        "bus 1->8 failed: {b8:?}"
    );
    // Non-RT macOS desktop XNU Mach scheduler preemption quanta add 3-6ms at 0.05% tail without unsafe RT thread policy; Linux remains 2ms.
    const IPC_P9995_NS: u64 = if cfg!(target_os = "macos") {
        8_000_000
    } else {
        2_000_000
    };
    assert!(
        ipc[0] <= 120_000 && ipc[1] <= 300_000 && ipc[2] <= 650_000 && ipc[3] <= IPC_P9995_NS,
        "ipc failed: {ipc:?}"
    );
    println!("PERF_GATE_ALL_PASS");
}
