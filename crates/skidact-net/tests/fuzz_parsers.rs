use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use data_encoding::BASE64URL_NOPAD;
use skidact_core::auth::{NodeKeypair, RevocationSet, UnverifiedTicket, random_ticket_id};
use skidact_net::{Invite, NetConfig, NetErrorKind, NetNode};

struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        (self.next_u64() as usize) % bound
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            *b = (self.next_u64() >> 56) as u8;
        }
    }
}

#[test]
fn fuzz_invite_decode_never_panics_and_guards_ssrf() {
    let t0 = Instant::now();
    let mut rng = XorShift64(0x5EED_CAFE_0001_0001);
    let kp = NodeKeypair::generate().unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let ticket = UnverifiedTicket::issue(
        &kp,
        kp.id(),
        random_ticket_id().unwrap(),
        now,
        now + 60,
        0,
        vec!["mcp".into()],
    )
    .unwrap();
    let ticket_b64 = BASE64URL_NOPAD.encode(ticket.expose_bytes());

    let ssrf_hosts = [
        "http://relay.example.com/",
        "https://127.0.0.1/",
        "https://127.0.0.1./",
        "https://0.0.0.0/",
        "https://10.0.0.1/",
        "https://100.64.0.1/",
        "https://169.254.169.254/",
        "https://172.16.0.1/",
        "https://192.168.1.1/",
        "https://224.0.0.1/",
        "https://[::1]/",
        "https://[::ffff:127.0.0.1]/",
        "https://[64:ff9b::10.0.0.1]/",
        "https://[64:ff9b:1::127.0.0.1]/",
        "https://[fe80::1]/",
        "https://[fc00::1]/",
        "https://[ff02::1]/",
        "https://localhost./",
        "https://foo.local./",
    ];

    let mut raw_buf = Vec::with_capacity(256);
    for i in 0..12_000usize {
        let candidate = if i % 5 == 0 {
            let host = ssrf_hosts.get(i % ssrf_hosts.len()).copied().unwrap_or("");
            let json = format!(
                r#"{{"v":2,"node_id":"{}","relays":["{host}"],"addrs":[],"ticket":"{ticket_b64}"}}"#,
                kp.id().to_hex()
            );
            format!("skinv2_{}", BASE64URL_NOPAD.encode(json.as_bytes()))
        } else if i % 5 == 1 {
            let len = rng.next_usize(180);
            raw_buf.resize(len, 0);
            rng.fill_bytes(&mut raw_buf);
            format!("skinv2_{}", BASE64URL_NOPAD.encode(&raw_buf))
        } else {
            let len = rng.next_usize(180);
            raw_buf.resize(len, 0);
            rng.fill_bytes(&mut raw_buf);
            String::from_utf8_lossy(&raw_buf).into_owned()
        };

        let res = Invite::decode(&candidate);
        if i % 5 == 0 {
            let host = ssrf_hosts.get(i % ssrf_hosts.len()).copied().unwrap_or("");
            assert_eq!(
                res.unwrap_err().kind(),
                NetErrorKind::InvalidRelayUrl,
                "SSRF host {host} must be rejected"
            );
        } else {
            let _ = res;
        }
    }

    assert!(t0.elapsed().as_secs() < 5, "invite fuzz exceeded budget");
}

#[tokio::test]
async fn fuzz_net_config_with_relay_urls_rejects_ssrf() {
    let t0 = Instant::now();
    let mut rng = XorShift64(0x5EED_CAFE_0002_0002);
    let kp = NodeKeypair::generate().unwrap();
    let rev = Arc::new(RevocationSet::new());

    let bad_templates = [
        "http://relay.example.com/",
        "https://127.0.0.1/",
        "https://10.0.0.1/",
        "https://169.254.169.254/",
        "https://192.168.0.1/",
        "https://[::1]/",
        "https://[::ffff:127.0.0.1]/",
        "https://[64:ff9b::1.2.3.4]/",
        "https://[ff02::1]/",
        "https://localhost./",
        "https://box.local./",
        "ftp://example.com/",
        "not-a-url",
        "",
    ];

    for i in 0..1_000usize {
        let url = if i < bad_templates.len() {
            bad_templates.get(i).copied().unwrap_or("").to_string()
        } else if i % 2 == 0 {
            let o1 = (rng.next_u64() % 256) as u8;
            let o2 = (rng.next_u64() % 256) as u8;
            match i % 4 {
                0 => format!("https://127.0.{o1}.{o2}/"),
                1 => format!("https://10.{o1}.{o2}.1/"),
                2 => format!("https://[::ffff:10.{o1}.{o2}.1]/"),
                _ => format!("https://[64:ff9b::{o1:x}:{o2:x}]/"),
            }
        } else {
            let oct = (rng.next_u64() % 255) + 1;
            format!("https://host{oct}.local./")
        };

        let cfg = NetConfig::default().with_relay_urls(vec![url]);
        let res = NetNode::bind(&kp, Arc::clone(&rev), cfg).await;
        assert_eq!(res.unwrap_err().kind(), NetErrorKind::InvalidRelayUrl);
    }

    assert!(t0.elapsed().as_secs() < 5, "relay url fuzz exceeded budget");
}

#[test]
fn fuzz_skaddr2_and_skinv2_unknown_fields_and_edge_cases() {
    use skidact_net::PeerAddr;

    let t0 = Instant::now();
    let mut rng = XorShift64(0x5EED_CAFE_0003_0003);
    let kp = NodeKeypair::generate().unwrap();
    let nid = kp.id().to_hex();
    let mut buf = Vec::with_capacity(128);

    for i in 0..12_000usize {
        if i % 3 == 0 {
            let extra_num = rng.next_u64();
            let json = format!(
                r#"{{"v":2,"node_id":"{nid}","relays":[],"addrs":["8.8.8.8:4433"],"opt_{i}":{extra_num}}}"#
            );
            let candidate = format!("skaddr2_{}", BASE64URL_NOPAD.encode(json.as_bytes()));
            assert!(PeerAddr::decode(&candidate).is_ok());
        } else {
            let len = rng.next_usize(120);
            buf.resize(len, 0);
            rng.fill_bytes(&mut buf);
            let candidate = format!("skaddr2_{}", BASE64URL_NOPAD.encode(&buf));
            let _ = PeerAddr::decode(&candidate);
        }
    }

    assert!(t0.elapsed().as_secs() < 5, "skaddr2 fuzz exceeded budget");
}

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn gen_handshake_payload(rng: &mut XorShift64, i: usize, valid_ticket: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    match i % 8 {
        0 => {
            // Bad version
            out.push((rng.next_u64() as u8).wrapping_add(2));
            out.push(1);
            out.extend_from_slice(&0x8001u16.to_le_bytes());
            out.extend_from_slice(&4u16.to_le_bytes());
            out.extend_from_slice(b"SKTK");
        }
        1 => {
            // Invalid TLV count (0 or > 16)
            out.push(1);
            out.push(if i % 16 == 1 {
                0
            } else {
                17 + (rng.next_usize(200) as u8)
            });
        }
        2 => {
            // Unknown critical TLV
            out.push(1);
            out.push(1);
            let tag = 0x8002u16 + (rng.next_usize(100) as u16);
            out.extend_from_slice(&tag.to_le_bytes());
            out.extend_from_slice(&4u16.to_le_bytes());
            out.extend_from_slice(b"crit");
        }
        3 => {
            // Duplicate TLV tags
            out.push(1);
            out.push(2);
            let tag = 0x0042u16;
            for _ in 0..2 {
                out.extend_from_slice(&tag.to_le_bytes());
                out.extend_from_slice(&2u16.to_le_bytes());
                out.extend_from_slice(b"hi");
            }
        }
        4 => {
            // Declared oversized TLV length (must not allocate unboundedly)
            out.push(1);
            out.push(1);
            out.extend_from_slice(&0x8001u16.to_le_bytes());
            out.extend_from_slice(&u16::MAX.to_le_bytes());
            out.extend_from_slice(b"short");
        }
        5 => {
            // Valid ticket tag with mutated ticket bytes
            let mut tk = valid_ticket.to_vec();
            if !tk.is_empty() {
                let idx = rng.next_usize(tk.len());
                if let Some(b) = tk.get_mut(idx) {
                    *b ^= 0x5A;
                }
            }
            out.push(1);
            out.push(1);
            out.extend_from_slice(&0x8001u16.to_le_bytes());
            out.extend_from_slice(&(tk.len() as u16).to_le_bytes());
            out.extend_from_slice(&tk);
        }
        6 => {
            // Truncated header
            let len = rng.next_usize(6);
            out.resize(len, 0);
            rng.fill_bytes(&mut out);
        }
        _ => {
            // Arbitrary bytes
            let len = rng.next_usize(192);
            out.resize(len, 0);
            rng.fill_bytes(&mut out);
        }
    }
    out
}

#[tokio::test]
async fn fuzz_handshake_wire_decoder_10k_iterations() {
    use iroh::endpoint::presets;
    use iroh::{Endpoint, EndpointAddr, PublicKey, SecretKey, TransportAddr};
    use tokio::task::JoinSet;

    let host_kp = NodeKeypair::generate().unwrap();
    let client_kp = NodeKeypair::generate().unwrap();
    let host = Arc::new(
        NetNode::bind(
            &host_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_allow_peers(vec![client_kp.id()])
                .with_ticket_issuer(host_kp.id())
                .with_max_peers(64)
                .with_max_per_peer(64)
                .with_io_timeout(std::time::Duration::from_secs(2)),
        )
        .await
        .unwrap(),
    );
    let accept_drain = tokio::spawn({
        let host = Arc::clone(&host);
        async move {
            loop {
                match host.accept_peer().await {
                    Ok(sess) => {
                        let _ = sess;
                    }
                    Err(_) => {
                        tokio::task::yield_now().await;
                    }
                }
            }
        }
    });

    let host_addr = host.peer_addr();
    let host_pk = PublicKey::from_bytes(host_kp.id().as_bytes()).unwrap();
    let raw_addr = EndpointAddr::new(host_pk)
        .with_addrs(host_addr.direct_addrs().into_iter().map(TransportAddr::Ip));

    let client_seed: [u8; 32] = client_kp.to_bytes().expose_bytes().try_into().unwrap();
    let ep = Endpoint::builder(presets::Minimal)
        .secret_key(SecretKey::from_bytes(&client_seed))
        .bind()
        .await
        .unwrap();

    let now = now_s();
    let valid_ticket = UnverifiedTicket::issue(
        &host_kp,
        client_kp.id(),
        random_ticket_id().unwrap(),
        now.saturating_sub(5),
        now + 120,
        0,
        vec!["mcp".into()],
    )
    .unwrap();
    let valid_bytes = valid_ticket.expose_bytes().to_vec();

    let mut rng = XorShift64(0x5EED_CAFE_0004_0004);
    let mut in_flight: JoinSet<()> = JoinSet::new();
    let total = 10_000usize;

    for i in 0..total {
        while in_flight.len() >= 16 {
            let _ = in_flight.join_next().await;
        }
        let payload = gen_handshake_payload(&mut rng, i, &valid_bytes);
        let ep_c = ep.clone();
        let addr_c = raw_addr.clone();
        in_flight.spawn(async move {
            if let Ok(conn) = ep_c.connect(addr_c, b"skidact/net/3").await
                && let Ok((mut s0, mut r0)) = conn.open_bi().await
            {
                let _ = s0.write_all(&payload).await;
                let _ = s0.finish();
                let mut ack = [0u8; 3];
                let _ = tokio::time::timeout(
                    std::time::Duration::from_millis(250),
                    r0.read_exact(&mut ack),
                )
                .await;
                conn.close(0u32.into(), b"fuzz");
            }
        });
    }
    while in_flight.join_next().await.is_some() {}

    accept_drain.abort();
    ep.close().await;
    host.close().await;
}

fn gen_rpc_payload(rng: &mut XorShift64, i: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    match i % 6 {
        0 => {
            // Bad RPC version or flags
            out.push(if i.is_multiple_of(12) { 0 } else { 2 });
            out.push((rng.next_u64() as u8) | 1);
            out.extend_from_slice(&3u16.to_le_bytes());
            out.extend_from_slice(b"mcp");
            out.extend_from_slice(&0u32.to_le_bytes());
        }
        1 => {
            // Invalid service length (0 or > MAX_TOPIC_LEN)
            out.push(1);
            out.push(0);
            let slen = if i.is_multiple_of(2) { 0u16 } else { 300u16 };
            out.extend_from_slice(&slen.to_le_bytes());
        }
        2 => {
            // Invalid service characters / non-UTF8
            out.push(1);
            out.push(0);
            out.extend_from_slice(&4u16.to_le_bytes());
            out.extend_from_slice(&[0xFF, 0xFE, b' ', b'/']);
        }
        3 => {
            // Oversized payload_len (> MAX_RPC_BYTES = 1 MiB) with no body -> must reject before alloc
            out.push(1);
            out.push(0);
            out.extend_from_slice(&3u16.to_le_bytes());
            out.extend_from_slice(b"mcp");
            out.extend_from_slice(&(u32::MAX - (i as u32 % 1024)).to_le_bytes());
        }
        4 => {
            // Truncated header
            let len = rng.next_usize(12);
            out.resize(len, 0);
            rng.fill_bytes(&mut out);
        }
        _ => {
            let len = rng.next_usize(96);
            out.resize(len, 0);
            rng.fill_bytes(&mut out);
        }
    }
    out
}

fn gen_uni_payload(rng: &mut XorShift64, i: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    match i % 5 {
        0 => {
            // Bad uni wire version or non-zero flags
            out.push((rng.next_u64() as u8).wrapping_add(2));
            out.push((rng.next_u64() as u8) | 1);
            out.extend_from_slice(&4u16.to_le_bytes());
            out.extend_from_slice(b"uni0");
        }
        1 => {
            // Oversized topic_len or 0
            out.push(1);
            out.push(0);
            let tlen = if i.is_multiple_of(2) { 0u16 } else { 512u16 };
            out.extend_from_slice(&tlen.to_le_bytes());
        }
        2 => {
            // Oversized payload_len (> max_uni_bytes) -> must reject before alloc
            out.push(1);
            out.push(0);
            out.extend_from_slice(&4u16.to_le_bytes());
            out.extend_from_slice(b"uni0");
            out.extend_from_slice(&(i as u64).to_le_bytes());
            out.extend_from_slice(&u32::MAX.to_le_bytes());
        }
        3 => {
            // Invalid topic name
            out.push(1);
            out.push(0);
            out.extend_from_slice(&3u16.to_le_bytes());
            out.extend_from_slice(b"a b");
            out.extend_from_slice(&(i as u64).to_le_bytes());
            out.extend_from_slice(&2u32.to_le_bytes());
            out.extend_from_slice(b"ok");
        }
        _ => {
            let len = rng.next_usize(96);
            out.resize(len, 0);
            rng.fill_bytes(&mut out);
        }
    }
    out
}

fn gen_dgram_payload(rng: &mut XorShift64, i: usize, max_wire: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    match i % 5 {
        0 => {
            // Bad version or non-zero flags
            out.push((rng.next_u64() as u8).wrapping_add(2));
            out.push((rng.next_u64() as u8) | 1);
            out.extend_from_slice(&3u16.to_le_bytes());
            out.extend_from_slice(b"dg0");
        }
        1 => {
            // Topic length exceeding packet length or 0
            out.push(1);
            out.push(0);
            let tlen = if i.is_multiple_of(2) { 0u16 } else { 1000u16 };
            out.extend_from_slice(&tlen.to_le_bytes());
            out.extend_from_slice(b"short");
        }
        2 => {
            // Invalid topic UTF-8 / chars
            out.push(1);
            out.push(0);
            out.extend_from_slice(&4u16.to_le_bytes());
            out.extend_from_slice(&[0xFF, 0x00, b' ', b'!']);
            out.extend_from_slice(b"body");
        }
        3 => {
            // Valid framing with random payload
            out.push(1);
            out.push(0);
            out.extend_from_slice(&3u16.to_le_bytes());
            out.extend_from_slice(b"dg0");
            let plen = rng.next_usize(max_wire.saturating_sub(7).min(128));
            let base = out.len();
            out.resize(base + plen, 0);
            if let Some(tail) = out.get_mut(base..) {
                rng.fill_bytes(tail);
            }
        }
        _ => {
            let len = rng.next_usize(max_wire.min(128));
            out.resize(len, 0);
            rng.fill_bytes(&mut out);
        }
    }
    out
}

#[tokio::test]
async fn fuzz_rpc_uni_and_datagram_wire_decoders_10k_each() {
    use iroh::endpoint::presets;
    use iroh::{Endpoint, EndpointAddr, PublicKey, SecretKey, TransportAddr};
    use skidact_net::UniBackpressure;
    use tokio::task::JoinSet;

    let host_kp = NodeKeypair::generate().unwrap();
    let client_kp = NodeKeypair::generate().unwrap();
    let host = Arc::new(
        NetNode::bind(
            &host_kp,
            Arc::new(RevocationSet::new()),
            NetConfig::default()
                .with_allow_peers(vec![client_kp.id()])
                .with_ticket_issuer(host_kp.id())
                .with_max_uni_streams(64)
                .with_io_timeout(std::time::Duration::from_secs(5)),
        )
        .await
        .unwrap(),
    );
    let accept_task = tokio::spawn({
        let host = Arc::clone(&host);
        async move { host.accept_peer().await.unwrap() }
    });

    let host_addr = host.peer_addr();
    let host_pk = PublicKey::from_bytes(host_kp.id().as_bytes()).unwrap();
    let raw_addr = EndpointAddr::new(host_pk)
        .with_addrs(host_addr.direct_addrs().into_iter().map(TransportAddr::Ip));

    let client_seed: [u8; 32] = client_kp.to_bytes().expose_bytes().try_into().unwrap();
    let ep = Endpoint::builder(presets::Minimal)
        .secret_key(SecretKey::from_bytes(&client_seed))
        .bind()
        .await
        .unwrap();

    let now = now_s();
    let ticket = UnverifiedTicket::issue(
        &host_kp,
        client_kp.id(),
        random_ticket_id().unwrap(),
        now.saturating_sub(5),
        now + 120,
        0,
        vec!["mcp".into(), "uni0".into(), "dg0".into()],
    )
    .unwrap();

    let conn = ep.connect(raw_addr, b"skidact/net/3").await.unwrap();
    // Perform valid v1 TLV handshake on stream 0.
    {
        let tk = ticket.expose_bytes();
        let mut frame = Vec::with_capacity(6 + tk.len());
        frame.push(1);
        frame.push(1);
        frame.extend_from_slice(&0x8001u16.to_le_bytes());
        frame.extend_from_slice(&(tk.len() as u16).to_le_bytes());
        frame.extend_from_slice(tk);
        let (mut s0, mut r0) = conn.open_bi().await.unwrap();
        s0.write_all(&frame).await.unwrap();
        s0.finish().unwrap();
        let mut ack = [0u8; 3];
        r0.read_exact(&mut ack).await.unwrap();
        assert_eq!(ack, [1, 0, 0]);
    }

    let hsess = Arc::new(accept_task.await.unwrap());
    hsess.serve(|_peer, _svc, body| async move { Ok(body) });
    let mut uni_rx = hsess.open_uni_receiver(UniBackpressure::drop_oldest(16));
    let mut dgram_rx = hsess.open_datagram_receiver(16, None);

    // 1) Fuzz RPC codec decoder >= 10,000 iterations.
    let mut rng_rpc = XorShift64(0x5EED_CAFE_0005_0005);
    let mut rpc_tasks: JoinSet<()> = JoinSet::new();
    for i in 0..10_000usize {
        while rpc_tasks.len() >= 32 {
            let _ = rpc_tasks.join_next().await;
        }
        let payload = gen_rpc_payload(&mut rng_rpc, i);
        let c = conn.clone();
        rpc_tasks.spawn(async move {
            if let Ok((mut s, mut r)) = c.open_bi().await {
                let _ = s.write_all(&payload).await;
                let _ = s.finish();
                let mut resp = [0u8; 7];
                let _ = tokio::time::timeout(
                    std::time::Duration::from_millis(100),
                    r.read_exact(&mut resp),
                )
                .await;
            }
        });
    }
    while rpc_tasks.join_next().await.is_some() {}

    // 2) Fuzz Uni codec decoder >= 10,000 iterations.
    let mut rng_uni = XorShift64(0x5EED_CAFE_0006_0006);
    let mut uni_tasks: JoinSet<()> = JoinSet::new();
    for i in 0..10_000usize {
        while uni_tasks.len() >= 32 {
            let _ = uni_tasks.join_next().await;
        }
        let payload = gen_uni_payload(&mut rng_uni, i);
        let c = conn.clone();
        uni_tasks.spawn(async move {
            if let Ok(mut s) = c.open_uni().await {
                let _ = s.write_all(&payload).await;
                let _ = s.finish();
            }
        });
    }
    while uni_tasks.join_next().await.is_some() {}
    while uni_rx.try_recv().is_some() {}

    // 3) Fuzz Datagram decoder >= 10,000 iterations.
    let max_wire = conn.max_datagram_size().unwrap_or(1200);
    let mut rng_dg = XorShift64(0x5EED_CAFE_0007_0007);
    for i in 0..10_000usize {
        let payload = gen_dgram_payload(&mut rng_dg, i, max_wire);
        let _ = conn.send_datagram(payload.into());
        if i % 256 == 0 {
            tokio::task::yield_now().await;
            while dgram_rx.try_recv().is_some() {}
        }
    }
    while dgram_rx.try_recv().is_some() {}

    // Verify session is still alive and healthy after 30,000 malformed wire frames!
    let (mut s, mut r) = conn.open_bi().await.unwrap();
    let mut req = vec![1, 0];
    req.extend_from_slice(&3u16.to_le_bytes());
    req.extend_from_slice(b"mcp");
    req.extend_from_slice(&4u32.to_le_bytes());
    req.extend_from_slice(b"ping");
    s.write_all(&req).await.unwrap();
    s.finish().unwrap();
    let mut hdr = [0u8; 7];
    r.read_exact(&mut hdr).await.unwrap();
    assert_eq!(hdr[0], 1);
    assert_eq!(hdr[1], 0);
    let mut body = [0u8; 4];
    r.read_exact(&mut body).await.unwrap();
    assert_eq!(&body, b"ping");

    conn.close(0u32.into(), b"done");
    hsess.shutdown().await;
    ep.close().await;
    host.close().await;
}
