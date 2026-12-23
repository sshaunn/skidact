#![forbid(unsafe_code)]
//! Native QUIC P2P & Relay RPC transport (`iroh`) with one-way Client→Host capability handshake.

mod codec;
mod config;
mod handshake;
mod invite;
mod link;
mod node;
mod rpc;

pub use config::{DisconnectReason, NetConfig, NetError, TransportMode};
pub use invite::Invite;
pub use link::PeerLink;
pub use node::{sanitize_addr, NetNode};
pub use rpc::{PeerSession, RpcCallError};
