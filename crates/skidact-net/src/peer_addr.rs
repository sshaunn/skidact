use std::net::SocketAddr;

use data_encoding::BASE64URL_NOPAD;
use iroh::{EndpointAddr, PublicKey, RelayUrl, TransportAddr};
use serde::{Deserialize, Serialize};
use skidact_core::auth::NodeId;

use crate::node_access::sanitize_addr;
use crate::ssrf::validate_relay_url_safe;
use crate::{NetError, NetErrorKind};

pub(crate) const WIRE_VER: u8 = 2;
pub(crate) const MAX_INVITE_BYTES: usize = 8192;
pub(crate) const MAX_RELAYS: usize = 4;
const MAX_IPS: usize = 16;
const MAX_RELAY_URL_LEN: usize = 256;
const ADDR_PREFIX: &str = "skaddr2_";

/// Opaque peer endpoint addressing handle (hides `iroh::EndpointAddr` from public API).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerAddr(pub(crate) EndpointAddr);

#[derive(Serialize, Deserialize)]
pub(crate) struct PeerAddrWire {
    pub(crate) v: u8,
    pub(crate) node_id: String,
    pub(crate) relays: Vec<String>,
    pub(crate) addrs: Vec<String>,
}

impl PeerAddrWire {
    pub(crate) fn from_endpoint_addr(
        addr: &EndpointAddr,
        allow_private_relays: bool,
    ) -> Result<Self, NetError> {
        let (node_id, relays, addrs) = encode_addr_parts(addr, allow_private_relays)?;
        Ok(Self {
            v: WIRE_VER,
            node_id,
            relays,
            addrs,
        })
    }

    pub(crate) fn into_peer_addr(
        self,
        allow_private_relays: bool,
        bad_ver_msg: &str,
    ) -> Result<PeerAddr, NetError> {
        if self.v != WIRE_VER {
            return Err(NetError::proto(bad_ver_msg));
        }
        parse_endpoint_addr(&self.node_id, self.relays, self.addrs, allow_private_relays)
    }
}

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
        return Err(NetError::proto("too many addrs"));
    }
    if relays.iter().any(|r| r.len() > MAX_RELAY_URL_LEN) {
        return Err(NetError::proto("relay url too long"));
    }
    Ok((
        NodeId::from_bytes(*clean.id.as_bytes()).to_hex(),
        relays,
        addrs,
    ))
}

pub(crate) fn encode_b64_json<T: Serialize>(
    prefix: &str,
    value: &T,
    err_msg: &str,
) -> Result<String, NetError> {
    let json = serde_json::to_vec(value).map_err(|e| NetError::proto(e.to_string()))?;
    if json.len() > MAX_INVITE_BYTES {
        return Err(NetError::proto(err_msg));
    }
    Ok(format!("{prefix}{}", BASE64URL_NOPAD.encode(&json)))
}

pub(crate) fn decode_b64_json<T: for<'de> Deserialize<'de>>(
    raw: &str,
    prefix: &str,
) -> Result<T, NetError> {
    let b64 = raw
        .trim()
        .strip_prefix(prefix)
        .ok_or_else(|| NetError::proto("bad prefix"))?;
    if b64.len() > MAX_INVITE_BYTES * 4 / 3 + 4 {
        return Err(NetError::proto("payload too large"));
    }
    let bytes = BASE64URL_NOPAD
        .decode(b64.as_bytes())
        .map_err(|_| NetError::proto("bad base64"))?;
    if bytes.len() > MAX_INVITE_BYTES {
        return Err(NetError::proto("payload too large"));
    }
    serde_json::from_slice(&bytes).map_err(|_| NetError::proto("bad json"))
}

pub(crate) fn build_endpoint_addr(
    node_id: NodeId,
    relays: Vec<String>,
    direct_addrs: Vec<SocketAddr>,
    allow_private_relays: bool,
) -> Result<PeerAddr, NetError> {
    if relays.len() > MAX_RELAYS || direct_addrs.len() > MAX_IPS {
        return Err(NetError::proto("bad header"));
    }
    let pk =
        PublicKey::from_bytes(node_id.as_bytes()).map_err(|_| NetError::proto("invalid pubkey"))?;
    let mut addrs = Vec::with_capacity(relays.len() + direct_addrs.len());
    for raw_url in relays {
        if raw_url.len() > MAX_RELAY_URL_LEN {
            return Err(NetError::new(NetErrorKind::InvalidRelayUrl));
        }
        let url: RelayUrl = raw_url
            .parse()
            .map_err(|_| NetError::new(NetErrorKind::InvalidRelayUrl))?;
        if !allow_private_relays {
            validate_relay_url_safe(&url)?;
        }
        addrs.push(TransportAddr::Relay(url));
    }
    addrs.extend(direct_addrs.into_iter().map(TransportAddr::Ip));
    Ok(PeerAddr(sanitize_addr(
        EndpointAddr::new(pk).with_addrs(addrs),
    )))
}

fn parse_endpoint_addr(
    node_id_hex: &str,
    relays: Vec<String>,
    raw_addrs: Vec<String>,
    allow_private_relays: bool,
) -> Result<PeerAddr, NetError> {
    let node_id = NodeId::from_hex(node_id_hex)?;
    let direct_addrs = raw_addrs
        .into_iter()
        .map(|s| {
            s.parse::<SocketAddr>()
                .map_err(|_| NetError::proto("bad socket addr"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    build_endpoint_addr(node_id, relays, direct_addrs, allow_private_relays)
}

impl PeerAddr {
    /// Builds a sanitized [`PeerAddr`] from explicit node ID, relay URLs, and direct socket addresses.
    pub fn from_parts(
        node_id: NodeId,
        relays: Vec<String>,
        direct_addrs: Vec<SocketAddr>,
        allow_private_relays: bool,
    ) -> Result<Self, NetError> {
        build_endpoint_addr(node_id, relays, direct_addrs, allow_private_relays)
    }

    #[must_use]
    pub fn node_id(&self) -> NodeId {
        NodeId::from_bytes(*self.0.id.as_bytes())
    }

    #[must_use]
    pub fn relay_urls(&self) -> Vec<String> {
        self.0.relay_urls().map(ToString::to_string).collect()
    }

    #[must_use]
    pub fn direct_addrs(&self) -> Vec<SocketAddr> {
        self.0.ip_addrs().copied().collect()
    }

    /// Encodes a sanitized `skaddr2_<base64url>` peer address string.
    pub fn encode(&self) -> Result<String, NetError> {
        self.encode_with_options(false)
    }

    pub fn encode_with_options(&self, allow_private_relays: bool) -> Result<String, NetError> {
        let wire = PeerAddrWire::from_endpoint_addr(&self.0, allow_private_relays)?;
        encode_b64_json(ADDR_PREFIX, &wire, "peer addr exceeds max bytes")
    }

    /// Decodes, structurally validates, and sanitizes a `skaddr2_...` peer address string.
    pub fn decode(raw: &str) -> Result<Self, NetError> {
        Self::decode_with_options(raw, false)
    }

    pub fn decode_with_options(raw: &str, allow_private_relays: bool) -> Result<Self, NetError> {
        let wire: PeerAddrWire = decode_b64_json(raw, ADDR_PREFIX)?;
        wire.into_peer_addr(allow_private_relays, "bad peer addr header")
    }
}
