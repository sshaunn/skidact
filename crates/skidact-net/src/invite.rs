use core::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use data_encoding::BASE64URL_NOPAD;
use iroh::{EndpointAddr, PublicKey, RelayUrl, TransportAddr};
use serde::{Deserialize, Serialize};

use crate::node::sanitize_addr;
use crate::NetError;
use skidact_core::auth::{NodeId, UnverifiedTicket, MAX_TICKET_BYTES};

const INVITE_PREFIX: &str = "skinv2_";
const INVITE_VER: u8 = 2;
const MAX_INVITE_BYTES: usize = 8192;
const MAX_RELAYS: usize = 4;
const MAX_IPS: usize = 16;
const MAX_RELAY_URL_LEN: usize = 256;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InviteWire {
    v: u8,
    node_id: String,
    relays: Vec<String>,
    addrs: Vec<String>,
    ticket: String,
}

/// Opaque peer endpoint addressing handle (hides `iroh::EndpointAddr` from public API).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerAddr(pub(crate) EndpointAddr);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerAddrWire {
    v: u8,
    node_id: String,
    relays: Vec<String>,
    addrs: Vec<String>,
}

const ADDR_PREFIX: &str = "skaddr2_";

fn encode_addr_parts(
    addr: &EndpointAddr,
    allow_private_relays: bool,
) -> Result<(String, Vec<String>, Vec<String>), NetError> {
    let clean = sanitize_addr(addr.clone());
    if !allow_private_relays {
        for url in clean.relay_urls() {
            validate_relay_url_safe(url)?;
        }
    }
    let relays: Vec<String> = clean.relay_urls().map(ToString::to_string).collect();
    let addrs: Vec<String> = clean.ip_addrs().map(ToString::to_string).collect();
    if relays.len() > MAX_RELAYS || addrs.len() > MAX_IPS {
        return Err(NetError::Protocol("too many addrs".into()));
    }
    if relays.iter().any(|r| r.len() > MAX_RELAY_URL_LEN) {
        return Err(NetError::Protocol("relay url too long".into()));
    }
    Ok((NodeId(*clean.id.as_bytes()).to_hex(), relays, addrs))
}

fn decode_b64_json<T: for<'de> Deserialize<'de>>(raw: &str, prefix: &str) -> Result<T, NetError> {
    let b64 = raw
        .trim()
        .strip_prefix(prefix)
        .ok_or_else(|| NetError::Protocol("bad prefix".into()))?;
    if b64.len() > MAX_INVITE_BYTES * 4 / 3 + 4 {
        return Err(NetError::Protocol("payload too large".into()));
    }
    let bytes = BASE64URL_NOPAD
        .decode(b64.as_bytes())
        .map_err(|_| NetError::Protocol("bad base64".into()))?;
    if bytes.len() > MAX_INVITE_BYTES {
        return Err(NetError::Protocol("payload too large".into()));
    }
    serde_json::from_slice(&bytes).map_err(|_| NetError::Protocol("bad json".into()))
}

fn parse_endpoint_addr(
    node_id_hex: &str,
    relays: Vec<String>,
    raw_addrs: Vec<String>,
    allow_private_relays: bool,
) -> Result<PeerAddr, NetError> {
    if relays.len() > MAX_RELAYS || raw_addrs.len() > MAX_IPS {
        return Err(NetError::Protocol("bad header".into()));
    }
    let node_id = NodeId::from_hex(node_id_hex)?;
    let pk = PublicKey::from_bytes(&node_id.0)
        .map_err(|_| NetError::Protocol("invalid pubkey".into()))?;
    let mut addrs = Vec::with_capacity(relays.len() + raw_addrs.len());
    for raw_url in relays {
        if raw_url.len() > MAX_RELAY_URL_LEN {
            return Err(NetError::InvalidRelayUrl);
        }
        let url: RelayUrl = raw_url.parse().map_err(|_| NetError::InvalidRelayUrl)?;
        if !allow_private_relays {
            validate_relay_url_safe(&url)?;
        }
        addrs.push(TransportAddr::Relay(url));
    }
    for raw_sa in raw_addrs {
        let sa: SocketAddr = raw_sa
            .parse()
            .map_err(|_| NetError::Protocol("bad socket addr".into()))?;
        addrs.push(TransportAddr::Ip(sa));
    }
    Ok(PeerAddr(sanitize_addr(
        EndpointAddr::new(pk).with_addrs(addrs),
    )))
}

impl PeerAddr {
    pub fn node_id(&self) -> NodeId {
        NodeId(*self.0.id.as_bytes())
    }

    pub fn relay_urls(&self) -> Vec<String> {
        self.0.relay_urls().map(ToString::to_string).collect()
    }

    pub fn direct_addrs(&self) -> Vec<SocketAddr> {
        self.0.ip_addrs().copied().collect()
    }

    /// Encodes a sanitized `skaddr2_<base64url>` peer address string.
    pub fn encode(&self) -> Result<String, NetError> {
        self.encode_with_options(false)
    }

    pub fn encode_with_options(&self, allow_private_relays: bool) -> Result<String, NetError> {
        let (node_id, relays, addrs) = encode_addr_parts(&self.0, allow_private_relays)?;
        let wire = PeerAddrWire {
            v: INVITE_VER,
            node_id,
            relays,
            addrs,
        };
        let json = serde_json::to_vec(&wire).map_err(|e| NetError::Protocol(e.to_string()))?;
        if json.len() > MAX_INVITE_BYTES {
            return Err(NetError::Protocol("peer addr exceeds max bytes".into()));
        }
        Ok(format!("{ADDR_PREFIX}{}", BASE64URL_NOPAD.encode(&json)))
    }

    /// Decodes, structurally validates, and sanitizes a `skaddr2_...` peer address string.
    pub fn decode(raw: &str) -> Result<Self, NetError> {
        Self::decode_with_options(raw, false)
    }

    pub fn decode_with_options(raw: &str, allow_private_relays: bool) -> Result<Self, NetError> {
        let wire: PeerAddrWire = decode_b64_json(raw, ADDR_PREFIX)?;
        if wire.v != INVITE_VER {
            return Err(NetError::Protocol("bad peer addr header".into()));
        }
        parse_endpoint_addr(&wire.node_id, wire.relays, wire.addrs, allow_private_relays)
    }
}

/// Single-string pairing bundle (`PeerAddr` + `SKTK` capability ticket).
#[derive(Clone, PartialEq, Eq)]
pub struct Invite {
    addr: PeerAddr,
    ticket: Vec<u8>,
}

impl fmt::Debug for Invite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Invite")
            .field("node_id", &self.addr.node_id())
            .field("addrs", &self.addr.0.addrs.len())
            .field("ticket_len", &self.ticket.len())
            .finish()
    }
}

impl Invite {
    pub fn new(addr: PeerAddr, ticket: Vec<u8>) -> Self {
        Self { addr, ticket }
    }

    pub fn peer_addr(&self) -> &PeerAddr {
        &self.addr
    }

    pub fn node_id(&self) -> NodeId {
        self.addr.node_id()
    }

    pub fn relay_urls(&self) -> Vec<String> {
        self.addr.relay_urls()
    }

    pub fn direct_addrs(&self) -> Vec<SocketAddr> {
        self.addr.direct_addrs()
    }

    pub fn ticket(&self) -> &[u8] {
        &self.ticket
    }

    /// Encodes a sanitized `skinv2_<base64url>` pairing string.
    pub fn encode(&self) -> Result<String, NetError> {
        self.encode_with_options(false)
    }

    /// Encodes a sanitized `skinv2_<base64url>` pairing string, optionally permitting private
    /// relay URLs.
    pub fn encode_with_options(&self, allow_private_relays: bool) -> Result<String, NetError> {
        let (node_id, relays, addrs) = encode_addr_parts(&self.addr.0, allow_private_relays)?;
        if self.ticket.len() > MAX_TICKET_BYTES {
            return Err(NetError::Protocol("invite field too large".into()));
        }
        let _ = UnverifiedTicket::decode(&self.ticket)?;
        let wire = InviteWire {
            v: INVITE_VER,
            node_id,
            relays,
            addrs,
            ticket: BASE64URL_NOPAD.encode(&self.ticket),
        };
        let json = serde_json::to_vec(&wire).map_err(|e| NetError::Protocol(e.to_string()))?;
        if json.len() > MAX_INVITE_BYTES {
            return Err(NetError::Protocol("invite exceeds max bytes".into()));
        }
        Ok(format!("{INVITE_PREFIX}{}", BASE64URL_NOPAD.encode(&json)))
    }

    /// Decodes, structurally validates, and sanitizes a `skinv2_...` pairing string.
    pub fn decode(raw: &str) -> Result<Self, NetError> {
        Self::decode_with_options(raw, false)
    }

    /// Decodes, structurally validates, and sanitizes a `skinv2_...` pairing string, optionally
    /// permitting private relay URLs.
    pub fn decode_with_options(raw: &str, allow_private_relays: bool) -> Result<Self, NetError> {
        let wire: InviteWire = decode_b64_json(raw, INVITE_PREFIX)?;
        if wire.v != INVITE_VER {
            return Err(NetError::Protocol("bad invite header".into()));
        }
        let addr =
            parse_endpoint_addr(&wire.node_id, wire.relays, wire.addrs, allow_private_relays)?;
        let ticket = BASE64URL_NOPAD
            .decode(wire.ticket.as_bytes())
            .map_err(|_| NetError::Protocol("bad invite ticket base64".into()))?;
        if ticket.len() > MAX_TICKET_BYTES {
            return Err(NetError::Protocol("ticket too large".into()));
        }
        let _ = UnverifiedTicket::decode(&ticket)?;
        Ok(Self { addr, ticket })
    }
}

pub(crate) fn validate_relay_url_safe(url: &RelayUrl) -> Result<(), NetError> {
    if url.scheme() != "https" {
        return Err(NetError::InvalidRelayUrl);
    }
    let host = url.host_str().ok_or(NetError::InvalidRelayUrl)?;
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        let forbidden = match ip {
            IpAddr::V4(v4) => is_forbidden_v4(v4),
            IpAddr::V6(v6) => is_forbidden_v6(v6),
        };
        if forbidden {
            return Err(NetError::InvalidRelayUrl);
        }
        return Ok(());
    }
    let lower = unbracketed.trim_end_matches('.').to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".local") || lower.ends_with(".localhost") {
        return Err(NetError::InvalidRelayUrl);
    }
    Ok(())
}

fn is_forbidden_v4(v4: Ipv4Addr) -> bool {
    let [a, b, ..] = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_multicast()
        || a == 0
        || a >= 240
        || (a == 198 && (b == 18 || b == 19))
        || (a == 100 && (64..=127).contains(&b))
}

fn is_forbidden_v6(v6: Ipv6Addr) -> bool {
    let [s0, s1, s2, s3, s4, s5, ..] = v6.segments();
    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_unique_local()
        || v6.is_unicast_link_local()
        || v6.is_multicast()
        || (s0 & 0xffc0) == 0xfec0
        || s0 == 0x2002
        || (s0 == 0x0100 && s1 == 0 && s2 == 0 && s3 == 0)
        || (s0 == 0x2001 && s1 == 0x0db8)
        || (s0 == 0x0064 && s1 == 0xff9b && ((s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0) || s2 == 1))
        || v6.to_ipv4().is_some_and(is_forbidden_v4)
        || v6.to_ipv4_mapped().is_some_and(is_forbidden_v4)
}

#[cfg(test)]
mod tests {
    use super::*;
    use skidact_core::auth::{random_ticket_id, NodeKeypair};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn now_s() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }

    #[test]
    fn sanitize_and_encode_ssrf_guards() {
        let kp = NodeKeypair::generate();
        let pk = PublicKey::from_bytes(&kp.id().0).unwrap();
        let ticket = UnverifiedTicket::issue(
            &kp,
            kp.id().0,
            random_ticket_id(),
            now_s(),
            now_s() + 60,
            0,
            vec!["mcp".into()],
        )
        .unwrap();

        let addr = EndpointAddr::new(pk).with_addrs([
            TransportAddr::Ip("198.18.0.15:4000".parse().unwrap()),
            TransportAddr::Ip("169.254.1.1:4001".parse().unwrap()),
            TransportAddr::Ip("[fe80::1]:4003".parse().unwrap()),
            TransportAddr::Ip("[::ffff:198.18.0.1]:4004".parse().unwrap()),
            TransportAddr::Ip("127.0.0.1:4002".parse().unwrap()),
        ]);
        let clean = sanitize_addr(addr.clone());
        assert_eq!(clean.ip_addrs().count(), 1);

        let inv = Invite::new(PeerAddr(addr), ticket.clone());
        let encoded = inv.encode().unwrap();
        let decoded = Invite::decode(&encoded).unwrap();
        assert_eq!(decoded.direct_addrs().len(), 1);
        assert_eq!(decoded.node_id(), kp.id());
        assert_eq!(decoded.ticket(), ticket.as_slice());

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
            let bad_addr = EndpointAddr::new(pk).with_relay_url(bad_relay.parse().unwrap());
            let bad_inv = Invite::new(PeerAddr(bad_addr), ticket.clone());
            assert!(
                matches!(bad_inv.encode(), Err(NetError::InvalidRelayUrl)),
                "encode must reject {bad_relay}"
            );
        }

        // Encode rejects malformed ticket and >16 IPs
        let bad_ticket_inv = Invite::new(PeerAddr(EndpointAddr::new(pk)), vec![0u8; 32]);
        assert!(matches!(bad_ticket_inv.encode(), Err(NetError::Auth(_))));

        let mut many_addrs = Vec::new();
        for i in 1..=17u8 {
            many_addrs.push(TransportAddr::Ip(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(8, 8, 8, i)),
                4000,
            )));
        }
        let too_many_ips = Invite::new(
            PeerAddr(EndpointAddr::new(pk).with_addrs(many_addrs)),
            ticket,
        );
        assert!(matches!(too_many_ips.encode(), Err(NetError::Protocol(_))));
    }
}
