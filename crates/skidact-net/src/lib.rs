#![forbid(unsafe_code)]
#![cfg_attr(not(test), forbid(clippy::expect_used))]
//! Native QUIC P2P & Relay RPC transport (`iroh`) with one-way Client→Host capability handshake.

mod bytes_bridge;
mod codec;
mod config;
mod config_transport;
mod datagram;
mod datagram_rx;
mod error;
mod error_codes;
mod handshake;
mod invite;
mod link;
mod link_dial;
mod link_recv;
mod node;
mod node_accept;
mod node_access;
mod peer_addr;
mod rpc;
mod rpc_server;
mod rpc_state;
mod ssrf;
mod stats;
mod uni;
mod uni_codec;
mod uni_demux;
mod uni_queue;

pub use config::NetConfig;
pub use datagram::{DatagramFrame, DatagramReceiver};
pub use error::{
    CongestionControl, DisconnectReason, NetError, NetErrorKind, RpcCallError, RpcCallErrorKind,
    TransportMode, UniSendError, UniSendErrorKind,
};
pub use invite::{Invite, PeerAddr};
pub use link::{LinkState, LinkStateWatcher, PeerLink};
pub use node::NetNode;
pub use rpc::PeerSession;
pub use stats::TransportStats;
pub use uni::{UniBackpressure, UniFrame, UniReceiver};
