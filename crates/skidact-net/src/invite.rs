use core::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use data_encoding::BASE64URL_NOPAD;
use iroh::{EndpointAddr, PublicKey, RelayUrl, TransportAddr};
use serde::{Deserialize, Serialize};

use crate::{sanitize_addr, NetError};
use skidact_core::auth::{NodeId, UnverifiedTicket};

const INVITE_PREFIX: &str = "skinv2_";
const INVITE_VER: u8 = 2;
const MAX_INVITE_BYTES: usize = 8192;
const MAX_RELAYS: usize = 4;
const MAX_IPS: usize = 16;
const MAX_RELAY_URL_LEN: usize = 256;
const MAX_TICKET_LEN: usize = 4096;

#[derive(Serialize, Deserialize)]
struct InviteWire {
    v: u8,
    node_id: String,
    relays: Vec<String>,
    addrs: Vec<String>,
    ticket: String,
}

/// Single-string pairing bundle (`EndpointAddr` + `SKTK` capability ticket).
#[derive(Clone, PartialEq, Eq)]
pub struct Invite {
    pub addr: EndpointAddr,
    pub ticket: Vec<u8>,
}

impl fmt::Debug for Invite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Invite")
            .field("node_id", &self.addr.id)
            .field("addrs", &self.addr.addrs.len())
            .field("ticket_len", &self.ticket.len())
            .finish()
    }
}

impl Invite {
    /// Encodes a sanitized `skinv2_<base64url>` pairing string.
    pub fn encode(&self) -> Result<String, NetError> {
        let clean = sanitize_addr(self.addr.clone());
        let relays: Vec<String> = clean.relay_urls().map(ToString::to_string).collect();
        let addrs: Vec<String> = clean.ip_addrs().map(ToString::to_string).collect();
        if relays.len() > MAX_RELAYS || addrs.len() > MAX_IPS {
            return Err(NetError::Protocol("invite too many addrs".into()));
        }
        if relays.iter().any(|r| r.len() > MAX_RELAY_URL_LEN) || self.ticket.len() > MAX_TICKET_LEN
        {
            return Err(NetError::Protocol("invite field too large".into()));
        }
        let wire = InviteWire {
            v: INVITE_VER,
            node_id: NodeId(*clean.id.as_bytes()).to_hex(),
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
        let b64 = raw
            .trim()
            .strip_prefix(INVITE_PREFIX)
            .ok_or_else(|| NetError::Protocol("bad invite prefix".into()))?;
        if b64.len() > MAX_INVITE_BYTES * 4 / 3 + 4 {
            return Err(NetError::Protocol("invite too large".into()));
        }
        let bytes = BASE64URL_NOPAD
            .decode(b64.as_bytes())
            .map_err(|_| NetError::Protocol("bad invite base64".into()))?;
        if bytes.len() > MAX_INVITE_BYTES {
            return Err(NetError::Protocol("invite too large".into()));
        }
        let wire: InviteWire = serde_json::from_slice(&bytes)
            .map_err(|_| NetError::Protocol("bad invite json".into()))?;
        if wire.v != INVITE_VER || wire.relays.len() > MAX_RELAYS || wire.addrs.len() > MAX_IPS {
            return Err(NetError::Protocol("bad invite header".into()));
        }
        let node_id = NodeId::from_hex(&wire.node_id)?;
        let pk = PublicKey::from_bytes(&node_id.0)
            .map_err(|_| NetError::Protocol("invalid invite pubkey".into()))?;
        let mut addrs = Vec::with_capacity(wire.relays.len() + wire.addrs.len());
        for raw_url in wire.relays {
            if raw_url.len() > MAX_RELAY_URL_LEN {
                return Err(NetError::InvalidRelayUrl);
            }
            let url: RelayUrl = raw_url.parse().map_err(|_| NetError::InvalidRelayUrl)?;
            validate_relay_url_safe(&url)?;
            addrs.push(TransportAddr::Relay(url));
        }
        for raw_sa in wire.addrs {
            let sa: SocketAddr = raw_sa
                .parse()
                .map_err(|_| NetError::Protocol("bad invite socket addr".into()))?;
            addrs.push(TransportAddr::Ip(sa));
        }
        let ticket = BASE64URL_NOPAD
            .decode(wire.ticket.as_bytes())
            .map_err(|_| NetError::Protocol("bad invite ticket base64".into()))?;
        if ticket.len() > MAX_TICKET_LEN {
            return Err(NetError::Protocol("ticket too large".into()));
        }
        let _ = UnverifiedTicket::decode(&ticket)?;
        Ok(Self {
            addr: sanitize_addr(EndpointAddr::new(pk).with_addrs(addrs)),
            ticket,
        })
    }
}

fn validate_relay_url_safe(url: &RelayUrl) -> Result<(), NetError> {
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
            IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_unique_local()
                    || v6.is_unicast_link_local()
                    || v6.to_ipv4_mapped().is_some_and(is_forbidden_v4)
            }
        };
        if forbidden {
            return Err(NetError::InvalidRelayUrl);
        }
        return Ok(());
    }
    let lower = unbracketed.to_ascii_lowercase();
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
        || (a == 198 && (b == 18 || b == 19))
        || (a == 100 && (64..=127).contains(&b))
}
