use core::fmt;
use std::time::Duration;

use iroh::endpoint::{QuicTransportConfig, VarInt};
use iroh::{RelayConfig, RelayMap, RelayMode, RelayUrl};
use skidact_core::auth::{AuthError, NodeId};

pub(crate) const MAX_PEERS: usize = 64;
pub(crate) const MAX_CONCURRENT_STREAMS: u32 = 64;
pub(crate) const MAX_RPC_BYTES: usize = 1024 * 1024;
const RECEIVE_WINDOW_BYTES: u32 = 4 * 1024 * 1024;
const STREAM_RECEIVE_WINDOW_BYTES: u32 = 1024 * 1024;
const UNI_SEND_WINDOW_BYTES: u64 = 12 * 1024 * 1024;
const UNI_RECEIVE_WINDOW_BYTES: u32 = 12 * 1024 * 1024;
const UNI_STREAM_RECEIVE_WINDOW_BYTES: u32 = 2 * 1024 * 1024;
pub(crate) const DEFAULT_MAX_UNI_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const MAX_ALLOWED_UNI_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum TransportMode {
    #[default]
    DirectAndRelay,
    RelayOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum CongestionControl {
    #[default]
    Default,
    Bbr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DisconnectReason {
    Closed,
    Expired,
    Revoked,
    Replaced,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum NetError {
    Auth(AuthError),
    InvalidRelayUrl,
    UnauthorizedPeer,
    Rejected(String),
    Timeout,
    CapacityExceeded,
    Protocol(String),
    Transport(String),
    Closed,
}

impl fmt::Display for NetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for NetError {}

impl From<AuthError> for NetError {
    fn from(e: AuthError) -> Self {
        Self::Auth(e)
    }
}

/// Minimal transport configuration for `NetNode`.
#[derive(Clone)]
#[non_exhaustive]
pub struct NetConfig {
    pub relay_urls: Vec<String>,
    pub relay_auth_token: Option<String>,
    pub transport_mode: TransportMode,
    pub congestion_control: CongestionControl,
    pub allow_peers: Vec<NodeId>,
    pub ticket_issuer: [u8; 32],
    pub ticket_issuers: Vec<[u8; 32]>,
    pub allow_private_relays: bool,
    pub max_peers: usize,
    pub max_per_peer: usize,
    pub replace_oldest_on_peer_limit: bool,
    pub io_timeout: Duration,
    pub stream_timeout: Duration,
    pub max_uni_streams: u32,
    pub max_uni_bytes: usize,
    pub uni_send_bytes_budget: Option<usize>,
    pub datagram_buffer_bytes: Option<usize>,
    pub datagram_send_buffer_bytes: Option<usize>,
    pub send_window_bytes: Option<u64>,
    pub receive_window_bytes: Option<u32>,
    pub stream_receive_window_bytes: Option<u32>,
}

impl fmt::Debug for NetConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetConfig")
            .field("relay_urls", &self.relay_urls)
            .field(
                "relay_auth_token",
                &self.relay_auth_token.as_ref().map(|_| "<redacted>"),
            )
            .field("transport_mode", &self.transport_mode)
            .field("congestion_control", &self.congestion_control)
            .field("allow_peers", &self.allow_peers)
            .field("ticket_issuer", &self.ticket_issuer)
            .field("ticket_issuers", &self.ticket_issuers.len())
            .field("allow_private_relays", &self.allow_private_relays)
            .field("max_peers", &self.max_peers)
            .field("max_per_peer", &self.max_per_peer)
            .field(
                "replace_oldest_on_peer_limit",
                &self.replace_oldest_on_peer_limit,
            )
            .field("io_timeout", &self.io_timeout)
            .field("stream_timeout", &self.stream_timeout)
            .field("max_uni_streams", &self.max_uni_streams)
            .field("max_uni_bytes", &self.max_uni_bytes)
            .field("uni_send_bytes_budget", &self.uni_send_bytes_budget)
            .field("datagram_buffer_bytes", &self.datagram_buffer_bytes)
            .field(
                "datagram_send_buffer_bytes",
                &self.datagram_send_buffer_bytes,
            )
            .field("send_window_bytes", &self.send_window_bytes)
            .field("receive_window_bytes", &self.receive_window_bytes)
            .field(
                "stream_receive_window_bytes",
                &self.stream_receive_window_bytes,
            )
            .finish()
    }
}

impl Default for NetConfig {
    fn default() -> Self {
        Self {
            relay_urls: Vec::new(),
            relay_auth_token: None,
            transport_mode: TransportMode::DirectAndRelay,
            congestion_control: CongestionControl::Default,
            allow_peers: Vec::new(),
            ticket_issuer: [0u8; 32],
            ticket_issuers: Vec::new(),
            allow_private_relays: false,
            max_peers: MAX_PEERS,
            max_per_peer: 1,
            replace_oldest_on_peer_limit: false,
            io_timeout: Duration::from_secs(10),
            stream_timeout: Duration::from_secs(15),
            max_uni_streams: 0,
            max_uni_bytes: DEFAULT_MAX_UNI_BYTES,
            uni_send_bytes_budget: None,
            datagram_buffer_bytes: Some(1024 * 1024),
            datagram_send_buffer_bytes: None,
            send_window_bytes: None,
            receive_window_bytes: None,
            stream_receive_window_bytes: None,
        }
    }
}

impl NetConfig {
    #[must_use]
    pub fn with_allow_peers(mut self, allow_peers: Vec<NodeId>) -> Self {
        self.allow_peers = allow_peers;
        self
    }

    #[must_use]
    pub fn with_ticket_issuer(mut self, ticket_issuer: [u8; 32]) -> Self {
        self.ticket_issuer = ticket_issuer;
        self
    }

    #[must_use]
    pub fn with_transport_mode(mut self, transport_mode: TransportMode) -> Self {
        self.transport_mode = transport_mode;
        self
    }

    #[must_use]
    pub fn with_relay_urls(mut self, relay_urls: Vec<String>) -> Self {
        self.relay_urls = relay_urls;
        self
    }

    #[must_use]
    pub fn with_relay_auth_token(mut self, token: Option<String>) -> Self {
        self.relay_auth_token = token.filter(|s| !s.is_empty());
        self
    }

    #[must_use]
    pub fn with_max_peers(mut self, max_peers: usize) -> Self {
        self.max_peers = max_peers;
        self
    }

    #[must_use]
    pub fn with_max_per_peer(mut self, max_per_peer: usize) -> Self {
        self.max_per_peer = max_per_peer;
        self
    }

    #[must_use]
    pub fn with_io_timeout(mut self, io_timeout: Duration) -> Self {
        self.io_timeout = io_timeout;
        self
    }

    #[must_use]
    pub fn with_stream_timeout(mut self, stream_timeout: Duration) -> Self {
        self.stream_timeout = stream_timeout;
        self
    }

    #[must_use]
    pub fn with_max_uni_streams(mut self, n: u32) -> Self {
        self.max_uni_streams = n.min(MAX_CONCURRENT_STREAMS);
        self
    }

    #[must_use]
    pub fn with_max_uni_bytes(mut self, n: usize) -> Self {
        self.max_uni_bytes = n.clamp(1, MAX_ALLOWED_UNI_BYTES);
        self
    }

    #[must_use]
    pub fn with_ticket_issuers(mut self, issuers: Vec<[u8; 32]>) -> Self {
        self.ticket_issuers = issuers;
        self
    }

    #[must_use]
    pub fn with_allow_private_relays(mut self, allow: bool) -> Self {
        self.allow_private_relays = allow;
        self
    }

    #[must_use]
    pub fn with_datagram_buffer_bytes(mut self, bytes: Option<usize>) -> Self {
        self.datagram_buffer_bytes = bytes;
        self
    }

    #[must_use]
    pub fn with_send_window_bytes(mut self, bytes: Option<u64>) -> Self {
        self.send_window_bytes = bytes;
        self
    }

    #[must_use]
    pub fn with_receive_window_bytes(mut self, bytes: Option<u32>) -> Self {
        self.receive_window_bytes = bytes;
        self
    }

    #[must_use]
    pub fn with_stream_receive_window_bytes(mut self, bytes: Option<u32>) -> Self {
        self.stream_receive_window_bytes = bytes;
        self
    }

    #[must_use]
    pub fn with_congestion_control(mut self, cc: CongestionControl) -> Self {
        self.congestion_control = cc;
        self
    }

    #[must_use]
    pub fn with_datagram_send_buffer_bytes(mut self, bytes: Option<usize>) -> Self {
        self.datagram_send_buffer_bytes = bytes;
        self
    }

    #[must_use]
    pub fn with_uni_send_bytes_budget(mut self, bytes: Option<usize>) -> Self {
        self.uni_send_bytes_budget = bytes.map(|b| b.clamp(64 * 1024, 64 * 1024 * 1024));
        self
    }

    #[must_use]
    pub fn with_replace_oldest_on_peer_limit(mut self, replace: bool) -> Self {
        self.replace_oldest_on_peer_limit = replace;
        self
    }

    pub(crate) fn effective_issuers(&self) -> Vec<[u8; 32]> {
        let mut out = Vec::new();
        if self.ticket_issuer != [0u8; 32] {
            out.push(self.ticket_issuer);
        }
        for issuer in &self.ticket_issuers {
            if *issuer != [0u8; 32] && !out.contains(issuer) {
                out.push(*issuer);
            }
        }
        out
    }

    pub(crate) fn build_relay_mode(&self) -> Result<RelayMode, NetError> {
        if self.relay_urls.is_empty() {
            return Ok(RelayMode::Disabled);
        }
        let auth_token = self
            .relay_auth_token
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let mut cfgs = Vec::with_capacity(self.relay_urls.len());
        for raw in &self.relay_urls {
            let url: RelayUrl = raw.parse().map_err(|_| NetError::InvalidRelayUrl)?;
            if url.scheme() != "https" {
                return Err(NetError::InvalidRelayUrl);
            }
            if !self.allow_private_relays {
                crate::invite::validate_relay_url_safe(&url)?;
            }
            let mut relay_cfg = RelayConfig::from(url);
            relay_cfg.auth_token = auth_token.clone();
            cfgs.push(relay_cfg);
        }
        Ok(RelayMode::Custom(RelayMap::from_iter(cfgs)))
    }

    fn build_transport(&self, max_bidi: u32) -> QuicTransportConfig {
        let uni = self.max_uni_streams.min(MAX_CONCURRENT_STREAMS);
        let (default_send, default_recv, stream_recv_win) = if uni > 0 {
            (
                UNI_SEND_WINDOW_BYTES,
                UNI_RECEIVE_WINDOW_BYTES,
                UNI_STREAM_RECEIVE_WINDOW_BYTES,
            )
        } else {
            (
                u64::from(RECEIVE_WINDOW_BYTES),
                RECEIVE_WINDOW_BYTES,
                STREAM_RECEIVE_WINDOW_BYTES,
            )
        };
        let send_win = self.send_window_bytes.unwrap_or(default_send);
        let recv_win = self.receive_window_bytes.unwrap_or(default_recv);
        let stream_recv_win = self.stream_receive_window_bytes.unwrap_or(stream_recv_win);
        let mut builder = QuicTransportConfig::builder()
            .send_window(send_win)
            .receive_window(VarInt::from_u32(recv_win))
            .stream_receive_window(VarInt::from_u32(stream_recv_win))
            .max_concurrent_bidi_streams(VarInt::from_u32(max_bidi))
            .max_concurrent_uni_streams(VarInt::from_u32(uni))
            .datagram_receive_buffer_size(self.datagram_buffer_bytes);
        if let Some(bytes) = self.datagram_send_buffer_bytes {
            builder = builder.datagram_send_buffer_size(bytes);
        }
        if self.congestion_control == CongestionControl::Bbr {
            builder = builder.congestion_controller_factory(std::sync::Arc::new(
                noq_proto::congestion::Bbr3Config::default(),
            ));
        }
        builder.build()
    }

    pub(crate) fn server_transport(&self) -> QuicTransportConfig {
        self.build_transport(MAX_CONCURRENT_STREAMS)
    }

    pub(crate) fn client_transport(&self) -> QuicTransportConfig {
        // Asymmetric mTLS: client forbids server-initiated bidirectional streams.
        self.build_transport(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn net_config_debug_redacts_relay_auth_token() {
        let cfg = NetConfig::default().with_relay_auth_token(Some("super-secret-token".into()));
        let dbg = format!("{cfg:?}");
        assert!(
            !dbg.contains("super-secret-token"),
            "Debug output must redact relay_auth_token"
        );
        assert!(dbg.contains("<redacted>"));

        let empty_cfg = NetConfig::default().with_relay_auth_token(Some(String::new()));
        assert!(empty_cfg.relay_auth_token.is_none());
    }
}
