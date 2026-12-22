use core::fmt;
use std::time::Duration;

use iroh::endpoint::{QuicTransportConfig, VarInt};
use iroh::{RelayConfig, RelayMap, RelayMode, RelayUrl};
use skidact_auth::{AuthError, NodeId, VerifyPolicy};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TransportMode {
    #[default]
    DirectAndRelay,
    RelayOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisconnectReason {
    Closed,
    Revoked,
    Expired,
    ProtocolViolation,
}

#[derive(Debug)]
pub enum NetError {
    Auth(AuthError),
    InvalidRelayUrl,
    UnauthorizedPeer,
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

/// Policy knobs injected by Layer 3 applications into `NetNode`.
#[derive(Debug, Clone)]
pub struct NetConfig {
    pub relay_urls: Vec<String>,
    pub relay_auth_token: Option<String>,
    pub transport_mode: TransportMode,
    pub allow_peers: Vec<NodeId>,
    pub ticket_issuer: Option<[u8; 32]>,
    pub verify_policy: VerifyPolicy,
    pub max_peers: usize,
    pub max_per_peer: usize,
    pub io_timeout: Duration,
    pub stream_timeout: Duration,
    pub max_concurrent_streams: u32,
    pub max_rpc_bytes: usize,
    pub receive_window_bytes: u32,
    pub stream_receive_window_bytes: u32,
}

impl Default for NetConfig {
    fn default() -> Self {
        Self {
            relay_urls: Vec::new(),
            relay_auth_token: None,
            transport_mode: TransportMode::DirectAndRelay,
            allow_peers: Vec::new(),
            ticket_issuer: None,
            verify_policy: VerifyPolicy::default(),
            max_peers: 64,
            max_per_peer: 1,
            io_timeout: Duration::from_secs(10),
            stream_timeout: Duration::from_secs(15),
            max_concurrent_streams: 64,
            max_rpc_bytes: 1024 * 1024,
            receive_window_bytes: 4 * 1024 * 1024,
            stream_receive_window_bytes: 1024 * 1024,
        }
    }
}

impl NetConfig {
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
            cfgs.push(RelayConfig::from(url));
        }
        Ok(RelayMode::Custom(RelayMap::from_iter(cfgs)))
    }

    pub(crate) fn server_transport(&self) -> QuicTransportConfig {
        QuicTransportConfig::builder()
            .send_window(u64::from(self.receive_window_bytes))
            .receive_window(VarInt::from_u32(self.receive_window_bytes))
            .stream_receive_window(VarInt::from_u32(self.stream_receive_window_bytes))
            .max_concurrent_bidi_streams(VarInt::from_u32(self.max_concurrent_streams.max(1)))
            .max_concurrent_uni_streams(VarInt::from_u32(0))
            .build()
    }

    pub(crate) fn client_transport(&self) -> QuicTransportConfig {
        // Asymmetric mTLS: client forbids server-initiated bidirectional or unidirectional streams.
        QuicTransportConfig::builder()
            .send_window(u64::from(self.receive_window_bytes))
            .receive_window(VarInt::from_u32(self.receive_window_bytes))
            .stream_receive_window(VarInt::from_u32(self.stream_receive_window_bytes))
            .max_concurrent_bidi_streams(VarInt::from_u32(0))
            .max_concurrent_uni_streams(VarInt::from_u32(0))
            .build()
    }
}
