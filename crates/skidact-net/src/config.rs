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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum TransportMode {
    #[default]
    DirectAndRelay,
    RelayOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DisconnectReason {
    Closed,
    Expired,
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
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct NetConfig {
    pub relay_urls: Vec<String>,
    pub transport_mode: TransportMode,
    pub allow_peers: Vec<NodeId>,
    pub ticket_issuer: [u8; 32],
    pub max_peers: usize,
    pub max_per_peer: usize,
    pub io_timeout: Duration,
    pub stream_timeout: Duration,
}

impl Default for NetConfig {
    fn default() -> Self {
        Self {
            relay_urls: Vec::new(),
            transport_mode: TransportMode::DirectAndRelay,
            allow_peers: Vec::new(),
            ticket_issuer: [0u8; 32],
            max_peers: MAX_PEERS,
            max_per_peer: 1,
            io_timeout: Duration::from_secs(10),
            stream_timeout: Duration::from_secs(15),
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

    pub(crate) fn build_relay_mode(&self) -> Result<RelayMode, NetError> {
        if self.relay_urls.is_empty() {
            return Ok(RelayMode::Disabled);
        }
        let mut cfgs = Vec::with_capacity(self.relay_urls.len());
        for raw in &self.relay_urls {
            if !raw.starts_with("https://") {
                return Err(NetError::InvalidRelayUrl);
            }
            let url: RelayUrl = raw.parse().map_err(|_| NetError::InvalidRelayUrl)?;
            crate::invite::validate_relay_url_safe(&url)?;
            cfgs.push(RelayConfig::from(url));
        }
        Ok(RelayMode::Custom(RelayMap::from_iter(cfgs)))
    }

    pub(crate) fn server_transport(&self) -> QuicTransportConfig {
        QuicTransportConfig::builder()
            .send_window(u64::from(RECEIVE_WINDOW_BYTES))
            .receive_window(VarInt::from_u32(RECEIVE_WINDOW_BYTES))
            .stream_receive_window(VarInt::from_u32(STREAM_RECEIVE_WINDOW_BYTES))
            .max_concurrent_bidi_streams(VarInt::from_u32(MAX_CONCURRENT_STREAMS))
            .max_concurrent_uni_streams(VarInt::from_u32(0))
            .build()
    }

    pub(crate) fn client_transport(&self) -> QuicTransportConfig {
        // Asymmetric mTLS: client forbids server-initiated bidirectional or unidirectional streams.
        QuicTransportConfig::builder()
            .send_window(u64::from(RECEIVE_WINDOW_BYTES))
            .receive_window(VarInt::from_u32(RECEIVE_WINDOW_BYTES))
            .stream_receive_window(VarInt::from_u32(STREAM_RECEIVE_WINDOW_BYTES))
            .max_concurrent_bidi_streams(VarInt::from_u32(0))
            .max_concurrent_uni_streams(VarInt::from_u32(0))
            .build()
    }
}
