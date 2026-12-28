use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use iroh::RelayUrl;

use crate::node_access::is_poisoned_ip;
use crate::{NetError, NetErrorKind};

pub(crate) fn validate_relay_url(url: &RelayUrl, allow_private: bool) -> Result<(), NetError> {
    if url.scheme() != "https" {
        return Err(NetError::new(NetErrorKind::InvalidRelayUrl));
    }
    if allow_private {
        return Ok(());
    }
    let host = url
        .host_str()
        .ok_or_else(|| NetError::new(NetErrorKind::InvalidRelayUrl))?;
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
            return Err(NetError::new(NetErrorKind::InvalidRelayUrl));
        }
        return Ok(());
    }
    let lower = unbracketed.trim_end_matches('.').to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".local") || lower.ends_with(".localhost") {
        return Err(NetError::new(NetErrorKind::InvalidRelayUrl));
    }
    Ok(())
}

fn is_forbidden_v4(v4: Ipv4Addr) -> bool {
    let [a, b, ..] = v4.octets();
    is_poisoned_ip(IpAddr::V4(v4))
        || v4.is_loopback()
        || v4.is_private()
        || a == 0
        || a >= 240
        || (a == 100 && (64..=127).contains(&b))
}

fn is_forbidden_v6(v6: Ipv6Addr) -> bool {
    let [s0, s1, s2, s3, s4, s5, ..] = v6.segments();
    is_poisoned_ip(IpAddr::V6(v6))
        || v6.is_loopback()
        || v6.is_unique_local()
        || (s0 & 0xffc0) == 0xfec0
        || s0 == 0x2002
        || (s0 == 0x0100 && s1 == 0 && s2 == 0 && s3 == 0)
        || (s0 == 0x2001 && s1 == 0x0db8)
        || (s0 == 0x0064 && s1 == 0xff9b && ((s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0) || s2 == 1))
        || v6.to_ipv4().is_some_and(is_forbidden_v4)
        || v6.to_ipv4_mapped().is_some_and(is_forbidden_v4)
}
