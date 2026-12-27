use core::fmt;
use std::net::SocketAddr;

use data_encoding::BASE64URL_NOPAD;
use serde::{Deserialize, Serialize};

use crate::NetError;
pub use crate::peer_addr::PeerAddr;
use crate::peer_addr::{
    PeerAddrWire, WIRE_VER, decode_b64_json, encode_addr_parts, encode_b64_json,
    parse_endpoint_addr,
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
            return Err(NetError::proto("invite field too large"));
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
            return Err(NetError::proto("bad invite header"));
        }
        let addr = parse_endpoint_addr(
            &wire.addr.node_id,
            wire.addr.relays,
            wire.addr.addrs,
            allow_private_relays,
        )?;
        let ticket = BASE64URL_NOPAD
            .decode(wire.ticket.as_bytes())
            .map_err(|_| NetError::proto("bad invite ticket base64"))?;
        if ticket.len() > MAX_TICKET_BYTES {
            return Err(NetError::proto("ticket too large"));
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
    use crate::node_access::sanitize_addr;
    use iroh::{EndpointAddr, TransportAddr};
    use skidact_core::auth::NodeKeypair;

    #[test]
    fn sanitize_addr_filters_non_global_ips() {
        let kp = NodeKeypair::generate().unwrap();
        let pk = iroh::PublicKey::from_bytes(kp.id().as_bytes()).unwrap();
        let ips = [
            "198.18.0.15:4000",
            "169.254.1.1:4001",
            "[fe80::1]:4003",
            "[::ffff:198.18.0.1]:4004",
            "127.0.0.1:4002",
        ];
        let addr =
            EndpointAddr::new(pk).with_addrs(ips.map(|s| TransportAddr::Ip(s.parse().unwrap())));
        assert_eq!(sanitize_addr(addr).ip_addrs().count(), 1);
    }
}
