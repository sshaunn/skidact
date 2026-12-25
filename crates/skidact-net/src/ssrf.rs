use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use iroh::RelayUrl;

use crate::NetError;

pub(crate) fn validate_relay_url_safe(url: &RelayUrl) -> Result<(), NetError> {
    if url.scheme() != "https" {
        return Err(NetError::invalid_relay_url());
    }
    let host = url.host_str().ok_or(NetError::invalid_relay_url())?;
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
            return Err(NetError::invalid_relay_url());
        }
        return Ok(());
    }
    let lower = unbracketed.trim_end_matches('.').to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".local") || lower.ends_with(".localhost") {
        return Err(NetError::invalid_relay_url());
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
