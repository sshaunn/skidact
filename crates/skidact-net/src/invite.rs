use core::fmt;
use std::net::SocketAddr;

use data_encoding::BASE64URL_NOPAD;
use serde::{Deserialize, Serialize};

use crate::NetError;
pub use crate::peer_addr::PeerAddr;
use crate::peer_addr::{
    PeerAddrWire, WIRE_VER, decode_b64_json, encode_addr_parts, encode_b64_json,
    parse_endpoint_addr, proto_err,
};
use skidact_core::auth::{MAX_TICKET_BYTES, NodeId, UnverifiedTicket};
use skidact_core::{SecretBytes, SecretString};

const INVITE_PREFIX: &str = "skinv2_";

#[derive(Serialize, Deserialize)]
struct InviteWire {
    #[serde(flatten)]
    addr: PeerAddrWire,
    ticket: String,
}

/// Single-string pairing bundle (`PeerAddr` + `SKTK` capability ticket).
#[derive(Clone, PartialEq, Eq)]
pub struct Invite {
    addr: PeerAddr,
    ticket: SecretBytes,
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
    #[must_use]
    pub fn new(addr: PeerAddr, ticket: impl Into<SecretBytes>) -> Self {
        Self {
            addr,
            ticket: ticket.into(),
        }
    }

    #[must_use]
    pub fn peer_addr(&self) -> &PeerAddr {
        &self.addr
    }

    #[must_use]
    pub fn node_id(&self) -> NodeId {
        self.addr.node_id()
    }

    #[must_use]
    pub fn relay_urls(&self) -> Vec<String> {
        self.addr.relay_urls()
    }

    #[must_use]
    pub fn direct_addrs(&self) -> Vec<SocketAddr> {
        self.addr.direct_addrs()
    }

    #[must_use]
    pub fn ticket(&self) -> &[u8] {
        self.ticket.expose_bytes()
    }

    #[must_use]
    pub fn ticket_secret(&self) -> &SecretBytes {
        &self.ticket
    }

    /// Encodes a sanitized `skinv2_<base64url>` pairing secret string.
    pub fn encode(&self) -> Result<SecretString, NetError> {
        self.encode_with_options(false)
    }

    /// Encodes a sanitized `skinv2_<base64url>` pairing secret string, optionally permitting private
    /// relay URLs.
    pub fn encode_with_options(
        &self,
        allow_private_relays: bool,
    ) -> Result<SecretString, NetError> {
        let (node_id, relays, addrs) = encode_addr_parts(&self.addr.0, allow_private_relays)?;
        let raw_ticket = self.ticket.expose_bytes();
        if raw_ticket.len() > MAX_TICKET_BYTES {
            return Err(proto_err("invite field too large"));
        }
        let _ = UnverifiedTicket::decode(raw_ticket)?;
        let wire = InviteWire {
            addr: PeerAddrWire {
                v: WIRE_VER,
                node_id,
                relays,
                addrs,
            },
            ticket: BASE64URL_NOPAD.encode(raw_ticket),
        };
        encode_b64_json(INVITE_PREFIX, &wire, "invite exceeds max bytes").map(SecretString::new)
    }

    /// Decodes, structurally validates, and sanitizes a `skinv2_...` pairing string.
    pub fn decode(raw: &str) -> Result<Self, NetError> {
        Self::decode_with_options(raw, false)
    }

    /// Decodes, structurally validates, and sanitizes a `skinv2_...` pairing string, optionally
    /// permitting private relay URLs.
    pub fn decode_with_options(raw: &str, allow_private_relays: bool) -> Result<Self, NetError> {
        let wire: InviteWire = decode_b64_json(raw, INVITE_PREFIX)?;
        if wire.addr.v != WIRE_VER {
            return Err(proto_err("bad invite header"));
        }
        let addr = parse_endpoint_addr(
            &wire.addr.node_id,
            wire.addr.relays,
            wire.addr.addrs,
            allow_private_relays,
        )?;
        let ticket = BASE64URL_NOPAD
            .decode(wire.ticket.as_bytes())
            .map_err(|_| proto_err("bad invite ticket base64"))?;
        if ticket.len() > MAX_TICKET_BYTES {
            return Err(proto_err("ticket too large"));
        }
        let _ = UnverifiedTicket::decode(&ticket)?;
        Ok(Self {
            addr,
            ticket: SecretBytes::new(ticket),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node_access::sanitize_addr;
    use iroh::{EndpointAddr, PublicKey, TransportAddr};
    use skidact_core::auth::{NodeKeypair, random_ticket_id};
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn now_s() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }

    #[test]
    fn sanitize_and_encode_ssrf_guards() {
        let kp = NodeKeypair::generate().unwrap();
        let pk = PublicKey::from_bytes(kp.id().as_bytes()).unwrap();
        let ticket = UnverifiedTicket::issue(
            &kp,
            kp.id(),
            random_ticket_id().unwrap(),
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
        let decoded = Invite::decode(encoded.expose_str()).unwrap();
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
            let bad_addr = EndpointAddr::new(pk).with_relay_url(bad_relay.parse().unwrap());
            let bad_inv = Invite::new(PeerAddr(bad_addr), ticket.clone());
            assert_eq!(
                bad_inv.encode().unwrap_err().kind(),
                crate::NetErrorKind::InvalidRelayUrl,
                "encode must reject {bad_relay}"
            );
        }

        // Encode rejects malformed ticket and >16 IPs
        let bad_ticket_inv = Invite::new(PeerAddr(EndpointAddr::new(pk)), vec![0u8; 32]);
        assert_eq!(
            bad_ticket_inv.encode().unwrap_err().kind(),
            crate::NetErrorKind::Auth
        );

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
        assert_eq!(
            too_many_ips.encode().unwrap_err().kind(),
            crate::NetErrorKind::Protocol
        );
    }
}
