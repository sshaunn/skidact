#![forbid(unsafe_code)]
#![cfg_attr(not(test), forbid(clippy::expect_used))]
//! Native QUIC P2P & Relay RPC transport (`iroh`) with one-way Client→Host capability handshake.

mod codec;
mod config;
mod datagram;
mod error_codes;
mod handshake;
mod invite;
mod link;
mod link_recv;
mod node;
mod node_access;
mod rpc;
mod rpc_server;
mod ssrf;
mod uni;
mod uni_codec;
mod uni_demux;
mod uni_queue;

pub use config::{CongestionControl, DisconnectReason, NetConfig, NetError, TransportMode};
pub use datagram::{DatagramFrame, DatagramReceiver};
pub use invite::{Invite, PeerAddr};
pub use link::{LinkState, PeerLink};
pub use node::NetNode;
pub use rpc::{PeerSession, RpcCallError};
pub use uni::{TransportStats, UniBackpressure, UniFrame, UniReceiver, UniSendError};
