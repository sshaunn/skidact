use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{SystemTime, UNIX_EPOCH};

use skidact_core::auth::{NodeKeypair, UnverifiedTicket, random_ticket_id};
use skidact_net::{Invite, NetErrorKind, PeerAddr};

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[test]
fn invite_encode_ssrf_and_bounds_guards() {
    let kp = NodeKeypair::generate().expect("keypair");
    let ticket = UnverifiedTicket::issue(
        &kp,
        kp.id(),
        random_ticket_id().expect("ticket id"),
        now_s(),
        now_s() + 60,
        0,
        vec!["mcp".into()],
    )
    .expect("issue ticket");

    let addr = PeerAddr::from_parts(
        kp.id(),
        vec![],
        vec![
            "198.18.0.15:4000".parse().expect("ip1"),
            "169.254.1.1:4001".parse().expect("ip2"),
            "[fe80::1]:4003".parse().expect("ip3"),
            "[::ffff:198.18.0.1]:4004".parse().expect("ip4"),
            "127.0.0.1:4002".parse().expect("ip5"),
        ],
        false,
    )
    .expect("peer addr");

    let inv = Invite::new(addr, ticket.clone());
    let encoded = inv.encode().expect("encode");
    let decoded = Invite::decode(encoded.expose_str()).expect("decode");
    assert_eq!(decoded.direct_addrs().len(), 1);
    assert_eq!(decoded.node_id(), kp.id());
    assert_eq!(decoded.ticket(), ticket.expose_bytes());

    for bad_relay in [
        "http://relay.example.com/",
        "https://127.0.0.1/",
        "https://0.0.0.0/",
        "https://0.1.2.3/",
        "https://224.0.0.1/",
        "https://240.0.0.1/",
        "https://10.0.0.1/",
        "https://100.64.0.1/",
        "https://[::ffff:127.0.0.1]/",
        "https://[ff02::1]/",
        "https://[fec0::1]/",
        "https://[64:ff9b::1.2.3.4]/",
        "https://localhost./",
        "https://mybox.local./",
        "https://sub.localhost./",
    ] {
        let err = PeerAddr::from_parts(kp.id(), vec![bad_relay.into()], vec![], false)
            .expect_err("must reject bad relay");
        assert_eq!(
            err.kind(),
            NetErrorKind::InvalidRelayUrl,
            "from_parts must reject {bad_relay}"
        );
    }

    // Encode rejects malformed ticket and >16 IPs
    let empty_addr = PeerAddr::from_parts(kp.id(), vec![], vec![], false).expect("empty addr");
    let bad_ticket_inv = Invite::new(empty_addr, vec![0u8; 32]);
    assert_eq!(
        bad_ticket_inv.encode().expect_err("bad ticket").kind(),
        NetErrorKind::Auth
    );

    let many_addrs: Vec<SocketAddr> = (1..=17u8)
        .map(|i| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, i)), 4000))
        .collect();
    let too_many_ips =
        PeerAddr::from_parts(kp.id(), vec![], many_addrs, false).expect_err("must reject >16 IPs");
    assert_eq!(too_many_ips.kind(), NetErrorKind::Protocol);
}
