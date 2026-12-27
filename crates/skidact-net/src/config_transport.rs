use core::fmt;

use iroh::endpoint::{QuicTransportConfig, VarInt};
use iroh::{RelayConfig, RelayMap, RelayMode, RelayUrl};

use crate::config::{MAX_CONCURRENT_STREAMS, NetConfig};
use crate::error::{CongestionControl, NetError, NetErrorKind};

impl fmt::Debug for NetConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetConfig")
            .field("relay_urls", &self.relay_urls())
            .field("relay_ca_certs_der_count", &self.relay_ca_certs_der().len())
            .field(
                "relay_auth_token",
                &self.relay_auth_token.as_ref().map(|_| "<redacted>"),
            )
            .field("transport_mode", &self.transport_mode())
            .field("congestion_control", &self.congestion_control())
            .field("allow_peers", &self.allow_peers())
            .field("ticket_issuer", &self.ticket_issuer)
            .field("ticket_issuers", &self.ticket_issuers.len())
            .field("allow_private_relays", &self.allow_private_relays())
            .field("max_peers", &self.max_peers())
            .field("max_per_peer", &self.max_per_peer())
            .field(
                "replace_oldest_on_peer_limit",
                &self.replace_oldest_on_peer_limit(),
            )
            .field("io_timeout", &self.io_timeout())
            .field("stream_timeout", &self.stream_timeout())
            .field("max_uni_streams", &self.max_uni_streams())
            .field("max_uni_bytes", &self.max_uni_bytes())
            .field("max_uni_queue_bytes", &self.max_uni_queue_bytes())
            .field("uni_send_bytes_budget", &self.uni_send_bytes_budget())
            .field("datagram_buffer_bytes", &self.datagram_buffer_bytes())
            .field(
                "datagram_send_buffer_bytes",
                &self.datagram_send_buffer_bytes(),
            )
            .field("send_window_bytes", &self.send_window_bytes())
            .field("receive_window_bytes", &self.receive_window_bytes())
            .field(
                "stream_receive_window_bytes",
                &self.stream_receive_window_bytes(),
            )
            .finish()
    }
}

const RECEIVE_WINDOW_BYTES: u32 = 4 * 1024 * 1024;
const STREAM_RECEIVE_WINDOW_BYTES: u32 = 1024 * 1024;
const UNI_SEND_WINDOW_BYTES: u64 = 12 * 1024 * 1024;
const UNI_RECEIVE_WINDOW_BYTES: u32 = 12 * 1024 * 1024;
const UNI_STREAM_RECEIVE_WINDOW_BYTES: u32 = 2 * 1024 * 1024;

impl NetConfig {
    pub(crate) fn build_relay_mode(&self) -> Result<RelayMode, NetError> {
        let relay_urls = self.relay_urls();
        if relay_urls.is_empty() {
            return Ok(RelayMode::Disabled);
        }
        let auth_token = self
            .relay_auth_token_secret()
            .map(|s| s.expose_str().to_owned());
        let mut cfgs = Vec::with_capacity(relay_urls.len());
        for raw in relay_urls {
            let url: RelayUrl = raw
                .parse()
                .map_err(|_| NetError::new(NetErrorKind::InvalidRelayUrl))?;
            if url.scheme() != "https" {
                return Err(NetError::new(NetErrorKind::InvalidRelayUrl));
            }
            if !self.allow_private_relays() {
                crate::ssrf::validate_relay_url_safe(&url)?;
            }
            let mut relay_cfg = RelayConfig::from(url);
            relay_cfg.auth_token = auth_token.clone();
            cfgs.push(relay_cfg);
        }
        Ok(RelayMode::Custom(RelayMap::from_iter(cfgs)))
    }

    fn build_transport(&self, max_bidi: u32) -> QuicTransportConfig {
        let uni = self.max_uni_streams();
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
        let send_win = self.send_window_bytes().unwrap_or(default_send);
        let recv_win = self.receive_window_bytes().unwrap_or(default_recv);
        let stream_recv_win = self
            .stream_receive_window_bytes()
            .unwrap_or(stream_recv_win);
        let mut builder = QuicTransportConfig::builder()
            .send_window(send_win)
            .receive_window(VarInt::from_u32(recv_win))
            .stream_receive_window(VarInt::from_u32(stream_recv_win))
            .max_concurrent_bidi_streams(VarInt::from_u32(max_bidi))
            .max_concurrent_uni_streams(VarInt::from_u32(uni))
            .datagram_receive_buffer_size(self.datagram_buffer_bytes());
        if let Some(bytes) = self.datagram_send_buffer_bytes() {
            builder = builder.datagram_send_buffer_size(bytes);
        }
        if self.congestion_control() == CongestionControl::Bbr {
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
