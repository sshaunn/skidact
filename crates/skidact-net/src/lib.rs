#![forbid(unsafe_code)]
//! Native QUIC P2P & Relay RPC transport (`iroh`) with one-way Client→Host capability handshake.

mod codec;
mod config;
mod handshake;
mod invite;
mod link;
mod node;
mod rpc;
mod uni;
mod uni_codec;
mod uni_queue;

pub use config::{DisconnectReason, NetConfig, NetError, TransportMode};
pub use invite::{Invite, PeerAddr};
pub use link::PeerLink;
pub use node::NetNode;
pub use rpc::{PeerSession, RpcCallError};
pub use uni::{TransportStats, UniBackpressure, UniFrame, UniReceiver, UniSendError};
