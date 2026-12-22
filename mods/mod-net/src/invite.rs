use core::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use data_encoding::BASE64URL_NOPAD;
use iroh::{EndpointAddr, PublicKey, RelayUrl, TransportAddr};
use skidact_auth::UnverifiedTicket;

use crate::{sanitize_addr, NetError};

struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    fn take(&mut self, n: usize, msg: &'static str) -> Result<&'a [u8], NetError> {
        let (h, t) = self
            .0
            .split_at_checked(n)
            .ok_or_else(|| NetError::Protocol(msg.into()))?;
        self.0 = t;
        Ok(h)
    }
    fn u8(&mut self, msg: &'static str) -> Result<u8, NetError> {
        self.take(1, msg)?
            .first()
            .copied()
            .ok_or_else(|| NetError::Protocol(msg.into()))
    }
    fn u16(&mut self, msg: &'static str) -> Result<u16, NetError> {
        let b: [u8; 2] = self
            .take(2, msg)?
            .try_into()
            .map_err(|_| NetError::Protocol(msg.into()))?;
        Ok(u16::from_le_bytes(b))
    }
}

const INVITE_PREFIX: &str = "skinv1_";
const INVITE_MAGIC: &[u8; 4] = b"SKIN";
const INVITE_VER: u8 = 1;
const MAX_INVITE_BYTES: usize = 8192;
const MAX_RELAYS: usize = 4;
const MAX_IPS: usize = 16;
const MAX_RELAY_URL_LEN: usize = 256;
const MAX_TOKEN_LEN: usize = 128;
const MAX_TICKET_LEN: usize = 4096;

/// Single-string pairing bundle (`EndpointAddr` + `SKTK` + optional relay auth token).
#[derive(Clone, PartialEq, Eq)]
pub struct Invite {
    pub addr: EndpointAddr,
    pub ticket: Vec<u8>,
    pub relay_auth_token: Option<String>,
}

impl fmt::Debug for Invite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Invite")
            .field("node_id", &self.addr.id)
            .field("addrs", &self.addr.addrs.len())
            .field("ticket_len", &self.ticket.len())
            .field(
                "relay_auth_token",
                &self.relay_auth_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl Invite {
    /// Encodes a sanitized `skinv1_<base64url>` pairing string.
    pub fn encode(&self) -> Result<String, NetError> {
        let clean = sanitize_addr(self.addr.clone());
        let relays: Vec<String> = clean.relay_urls().map(ToString::to_string).collect();
        let ips: Vec<SocketAddr> = clean.ip_addrs().copied().collect();
        if relays.len() > MAX_RELAYS || ips.len() > MAX_IPS {
            return Err(NetError::Protocol("invite too many addrs".into()));
        }
        let tok = self.relay_auth_token.as_deref().unwrap_or("");
        if tok.len() > MAX_TOKEN_LEN || self.ticket.len() > MAX_TICKET_LEN {
            return Err(NetError::Protocol("invite field too large".into()));
        }

        let mut out = Vec::with_capacity(64 + tok.len() + self.ticket.len());
        out.extend_from_slice(INVITE_MAGIC);
        out.push(INVITE_VER);
        out.extend_from_slice(clean.id.as_bytes());
        out.push(relays.len() as u8);
        for r in relays {
            if r.len() > MAX_RELAY_URL_LEN {
                return Err(NetError::InvalidRelayUrl);
            }
            out.extend_from_slice(&(r.len() as u16).to_le_bytes());
            out.extend_from_slice(r.as_bytes());
        }
        out.push(ips.len() as u8);
        for sa in ips {
            match sa.ip() {
                IpAddr::V4(v4) => {
                    out.push(4);
                    out.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    out.push(6);
                    out.extend_from_slice(&v6.octets());
                }
            }
            out.extend_from_slice(&sa.port().to_le_bytes());
        }
        out.extend_from_slice(&(tok.len() as u16).to_le_bytes());
        out.extend_from_slice(tok.as_bytes());
        out.extend_from_slice(&(self.ticket.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.ticket);
        if out.len() > MAX_INVITE_BYTES {
            return Err(NetError::Protocol("invite exceeds max bytes".into()));
        }
        Ok(format!("{INVITE_PREFIX}{}", BASE64URL_NOPAD.encode(&out)))
    }

    /// Decodes, structurally validates, and sanitizes a `skinv1_...` pairing string.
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
        let mut r = Reader(&bytes);
        if r.take(4, "bad invite magic")? != INVITE_MAGIC || r.u8("bad invite ver")? != INVITE_VER {
            return Err(NetError::Protocol("bad invite header".into()));
        }
        let pk_bytes: [u8; 32] = r
            .take(32, "bad invite node_id")?
            .try_into()
            .map_err(|_| NetError::Protocol("bad invite node_id".into()))?;
        let pk = PublicKey::from_bytes(&pk_bytes)
            .map_err(|_| NetError::Protocol("invalid invite pubkey".into()))?;

        let relay_cnt = usize::from(r.u8("bad relay cnt")?);
        if relay_cnt > MAX_RELAYS {
            return Err(NetError::Protocol("too many relays".into()));
        }
        let mut addrs = Vec::with_capacity(relay_cnt + 4);
        for _ in 0..relay_cnt {
            let len = usize::from(r.u16("bad relay len")?);
            if len > MAX_RELAY_URL_LEN {
                return Err(NetError::InvalidRelayUrl);
            }
            let s = core::str::from_utf8(r.take(len, "bad relay url")?)
                .map_err(|_| NetError::InvalidRelayUrl)?;
            let url: RelayUrl = s.parse().map_err(|_| NetError::InvalidRelayUrl)?;
            validate_relay_url_safe(&url)?;
            addrs.push(TransportAddr::Relay(url));
        }
        let ip_cnt = usize::from(r.u8("bad ip cnt")?);
        if ip_cnt > MAX_IPS {
            return Err(NetError::Protocol("too many ips".into()));
        }
        for _ in 0..ip_cnt {
            let fam = r.u8("bad ip fam")?;
            let ip = match fam {
                4 => {
                    let b: [u8; 4] = r
                        .take(4, "bad ipv4")?
                        .try_into()
                        .map_err(|_| NetError::Protocol("bad ipv4".into()))?;
                    IpAddr::V4(Ipv4Addr::from(b))
                }
                6 => {
                    let b: [u8; 16] = r
                        .take(16, "bad ipv6")?
                        .try_into()
                        .map_err(|_| NetError::Protocol("bad ipv6".into()))?;
                    IpAddr::V6(Ipv6Addr::from(b))
                }
                _ => return Err(NetError::Protocol("unknown ip family".into())),
            };
            let port = r.u16("bad port")?;
            addrs.push(TransportAddr::Ip(SocketAddr::new(ip, port)));
        }
        let tok_len = usize::from(r.u16("bad tok len")?);
        if tok_len > MAX_TOKEN_LEN {
            return Err(NetError::Protocol("token too large".into()));
        }
        let tok = core::str::from_utf8(r.take(tok_len, "bad tok")?)
            .map_err(|_| NetError::Protocol("non-utf8 token".into()))?;
        let relay_auth_token = (!tok.is_empty()).then(|| tok.to_string());
        let tlen = usize::from(r.u16("bad ticket len")?);
        if tlen > MAX_TICKET_LEN {
            return Err(NetError::Protocol("ticket too large".into()));
        }
        let ticket = r.take(tlen, "bad ticket")?.to_vec();
        if !r.is_empty() {
            return Err(NetError::Protocol("trailing invite bytes".into()));
        }
        let _ = UnverifiedTicket::decode(&ticket)?;
        Ok(Self {
            addr: sanitize_addr(EndpointAddr::new(pk).with_addrs(addrs)),
            ticket,
            relay_auth_token,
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
