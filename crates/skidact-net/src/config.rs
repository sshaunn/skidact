use std::time::Duration;

use skidact_core::SecretString;
use skidact_core::auth::NodeId;

use crate::error::{CongestionControl, TransportMode};

pub(crate) const MAX_PEERS: usize = 64;
pub(crate) const MAX_CONCURRENT_STREAMS: u32 = 64;
pub(crate) const DEFAULT_MAX_RPC_BYTES: usize = 1024 * 1024;
const MIN_RPC_BYTES: usize = 64 * 1024;
pub(crate) const MAX_ALLOWED_RPC_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const DEFAULT_MAX_UNI_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const MAX_ALLOWED_UNI_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const DEFAULT_MAX_UNI_QUEUE_BYTES: usize = 16 * 1024 * 1024;
const MIN_UNI_QUEUE_BYTES: usize = 64 * 1024;
const MAX_UNI_QUEUE_BYTES: usize = 64 * 1024 * 1024;

const MAX_RELAY_CA_CERTS: usize = 16;
const MAX_RELAY_CA_CERT_BYTES: usize = 65_536;

fn clamp_opt<T: Ord>(v: Option<T>, min: T, max: T) -> Option<T> {
    v.map(|x| x.clamp(min, max))
}

/// Opaque transport configuration for `NetNode`.
#[derive(Clone)]
pub struct NetConfig {
    relay_urls: Vec<String>,
    relay_ca_certs_der: Vec<Vec<u8>>,
    pub(crate) relay_auth_token: Option<SecretString>,
    transport_mode: TransportMode,
    congestion_control: CongestionControl,
    allow_peers: Vec<NodeId>,
    pub(crate) ticket_issuer: Option<NodeId>,
    pub(crate) ticket_issuers: Vec<NodeId>,
    allow_private_relays: bool,
    max_peers: usize,
    max_per_peer: usize,
    replace_oldest_on_peer_limit: bool,
    io_timeout: Duration,
    stream_timeout: Duration,
    max_uni_streams: u32,
    max_uni_bytes: usize,
    max_uni_queue_bytes: usize,
    max_rpc_bytes: usize,
    uni_send_bytes_budget: Option<usize>,
    datagram_buffer_bytes: Option<usize>,
    datagram_send_buffer_bytes: Option<usize>,
    send_window_bytes: Option<u64>,
    receive_window_bytes: Option<u32>,
    stream_receive_window_bytes: Option<u32>,
}

impl Default for NetConfig {
    fn default() -> Self {
        Self {
            relay_urls: Vec::new(),
            relay_ca_certs_der: Vec::new(),
            relay_auth_token: None,
            transport_mode: TransportMode::DirectAndRelay,
            congestion_control: CongestionControl::Default,
            allow_peers: Vec::new(),
            ticket_issuer: None,
            ticket_issuers: Vec::new(),
            allow_private_relays: false,
            max_peers: MAX_PEERS,
            max_per_peer: 1,
            replace_oldest_on_peer_limit: false,
            io_timeout: Duration::from_secs(10),
            stream_timeout: Duration::from_secs(15),
            max_uni_streams: 0,
            max_uni_bytes: DEFAULT_MAX_UNI_BYTES,
            max_uni_queue_bytes: DEFAULT_MAX_UNI_QUEUE_BYTES,
            max_rpc_bytes: DEFAULT_MAX_RPC_BYTES,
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
    pub fn with_ticket_issuer(mut self, ticket_issuer: NodeId) -> Self {
        self.ticket_issuer = Some(ticket_issuer);
        self
    }

    #[must_use]
    pub fn with_ticket_issuers(mut self, issuers: Vec<NodeId>) -> Self {
        self.ticket_issuers = issuers;
        self
    }

    #[must_use]
    pub fn with_transport_mode(mut self, transport_mode: TransportMode) -> Self {
        self.transport_mode = transport_mode;
        self
    }

    #[must_use]
    pub fn with_relay_urls(mut self, relay_urls: Vec<String>) -> Self {
        self.relay_urls = relay_urls
            .into_iter()
            .take(crate::peer_addr::MAX_RELAYS)
            .collect();
        self
    }

    #[must_use]
    pub fn with_relay_ca_certs_der(mut self, certs_der: Vec<Vec<u8>>) -> Self {
        self.relay_ca_certs_der = certs_der
            .into_iter()
            .filter(|c| !c.is_empty() && c.len() <= MAX_RELAY_CA_CERT_BYTES)
            .take(MAX_RELAY_CA_CERTS)
            .collect();
        self
    }

    #[must_use]
    pub fn with_relay_auth_token(mut self, token: Option<SecretString>) -> Self {
        self.relay_auth_token = token.filter(|s| !s.expose_str().is_empty());
        self
    }

    /// Sets maximum concurrent peer sessions (clamped to `1..=64`, default `64`).
    #[must_use]
    pub fn with_max_peers(mut self, max_peers: usize) -> Self {
        self.max_peers = max_peers.clamp(1, MAX_PEERS);
        self
    }

    #[must_use]
    pub fn with_max_per_peer(mut self, max_per_peer: usize) -> Self {
        self.max_per_peer = max_per_peer.clamp(1, 64);
        self
    }

    #[must_use]
    pub fn with_io_timeout(mut self, io_timeout: Duration) -> Self {
        self.io_timeout = io_timeout.clamp(Duration::from_millis(100), Duration::from_secs(300));
        self
    }

    #[must_use]
    pub fn with_stream_timeout(mut self, stream_timeout: Duration) -> Self {
        self.stream_timeout =
            stream_timeout.clamp(Duration::from_millis(100), Duration::from_secs(600));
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
    pub fn with_max_uni_queue_bytes(mut self, bytes: usize) -> Self {
        self.max_uni_queue_bytes = bytes.clamp(MIN_UNI_QUEUE_BYTES, MAX_UNI_QUEUE_BYTES);
        self
    }

    #[must_use]
    pub fn with_max_rpc_bytes(mut self, bytes: usize) -> Self {
        self.max_rpc_bytes = bytes.clamp(MIN_RPC_BYTES, MAX_ALLOWED_RPC_BYTES);
        self
    }

    #[must_use]
    pub fn with_allow_private_relays(mut self, allow: bool) -> Self {
        self.allow_private_relays = allow;
        self
    }

    #[must_use]
    pub fn with_datagram_buffer_bytes(mut self, bytes: Option<usize>) -> Self {
        self.datagram_buffer_bytes = clamp_opt(bytes, 16 * 1024, 64 * 1024 * 1024);
        self
    }

    #[must_use]
    pub fn with_send_window_bytes(mut self, bytes: Option<u64>) -> Self {
        self.send_window_bytes = clamp_opt(bytes, 64 * 1024, 256 * 1024 * 1024);
        self
    }

    #[must_use]
    pub fn with_receive_window_bytes(mut self, bytes: Option<u32>) -> Self {
        self.receive_window_bytes = clamp_opt(bytes, 64 * 1024, 128 * 1024 * 1024);
        self
    }

    #[must_use]
    pub fn with_stream_receive_window_bytes(mut self, bytes: Option<u32>) -> Self {
        self.stream_receive_window_bytes = clamp_opt(bytes, 64 * 1024, 128 * 1024 * 1024);
        self
    }

    #[must_use]
    pub fn with_congestion_control(mut self, cc: CongestionControl) -> Self {
        self.congestion_control = cc;
        self
    }

    #[must_use]
    pub fn with_datagram_send_buffer_bytes(mut self, bytes: Option<usize>) -> Self {
        self.datagram_send_buffer_bytes = clamp_opt(bytes, 16 * 1024, 64 * 1024 * 1024);
        self
    }

    #[must_use]
    pub fn with_uni_send_bytes_budget(mut self, bytes: Option<usize>) -> Self {
        self.uni_send_bytes_budget = clamp_opt(bytes, 64 * 1024, 64 * 1024 * 1024);
        self
    }

    #[must_use]
    pub fn with_replace_oldest_on_peer_limit(mut self, replace: bool) -> Self {
        self.replace_oldest_on_peer_limit = replace;
        self
    }

    #[must_use]
    pub fn relay_urls(&self) -> &[String] {
        &self.relay_urls
    }

    #[must_use]
    pub fn relay_ca_certs_der(&self) -> &[Vec<u8>] {
        &self.relay_ca_certs_der
    }

    #[must_use]
    pub fn has_relay_auth_token(&self) -> bool {
        self.relay_auth_token.is_some()
    }

    pub(crate) fn relay_auth_token_secret(&self) -> Option<&SecretString> {
        self.relay_auth_token.as_ref()
    }

    #[must_use]
    pub fn transport_mode(&self) -> TransportMode {
        self.transport_mode
    }

    #[must_use]
    pub fn congestion_control(&self) -> CongestionControl {
        self.congestion_control
    }

    #[must_use]
    pub fn allow_peers(&self) -> &[NodeId] {
        &self.allow_peers
    }

    #[must_use]
    pub fn ticket_issuers(&self) -> Vec<NodeId> {
        let mut out = Vec::new();
        for id in self.ticket_issuer.iter().chain(&self.ticket_issuers) {
            if *id.as_bytes() != [0u8; 32] && !out.contains(id) {
                out.push(*id);
            }
        }
        out
    }

    #[must_use]
    pub fn allow_private_relays(&self) -> bool {
        self.allow_private_relays
    }

    #[must_use]
    pub fn max_peers(&self) -> usize {
        self.max_peers
    }

    #[must_use]
    pub fn max_per_peer(&self) -> usize {
        self.max_per_peer
    }

    #[must_use]
    pub fn replace_oldest_on_peer_limit(&self) -> bool {
        self.replace_oldest_on_peer_limit
    }

    #[must_use]
    pub fn io_timeout(&self) -> Duration {
        self.io_timeout
    }

    #[must_use]
    pub fn stream_timeout(&self) -> Duration {
        self.stream_timeout
    }

    #[must_use]
    pub fn max_uni_streams(&self) -> u32 {
        self.max_uni_streams
    }

    #[must_use]
    pub fn max_uni_bytes(&self) -> usize {
        self.max_uni_bytes
    }

    #[must_use]
    pub fn max_uni_queue_bytes(&self) -> usize {
        self.max_uni_queue_bytes
    }

    #[must_use]
    pub fn max_rpc_bytes(&self) -> usize {
        self.max_rpc_bytes
    }

    #[must_use]
    pub fn uni_send_bytes_budget(&self) -> Option<usize> {
        self.uni_send_bytes_budget
    }

    #[must_use]
    pub fn datagram_buffer_bytes(&self) -> Option<usize> {
        self.datagram_buffer_bytes
    }

    #[must_use]
    pub fn datagram_send_buffer_bytes(&self) -> Option<usize> {
        self.datagram_send_buffer_bytes
    }

    #[must_use]
    pub fn send_window_bytes(&self) -> Option<u64> {
        self.send_window_bytes
    }

    #[must_use]
    pub fn receive_window_bytes(&self) -> Option<u32> {
        self.receive_window_bytes
    }

    #[must_use]
    pub fn stream_receive_window_bytes(&self) -> Option<u32> {
        self.stream_receive_window_bytes
    }
}
