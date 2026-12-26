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
