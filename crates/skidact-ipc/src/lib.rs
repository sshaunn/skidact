//! Bounded, zero-copy Unix Domain Socket broker and client for `skidact`.

mod client;
mod codec;
mod handlers;
mod session;
#[cfg(unix)]
pub mod transport_unix;

use core::fmt;

pub use client::Client;
pub use session::{serve_stream, BrokerConfig, BrokerState};

/// IPC transport, framing, and session errors.
#[derive(Debug)]
pub enum IpcError {
    Wire(skidact_wire::WireError),
    Auth(skidact_auth::AuthError),
    Bus(skidact_bus::BusError),
    Io(std::io::Error),
    SocketPathTooLong,
    Timeout,
    Unauthorized,
    Protocol(String),
}

impl fmt::Display for IpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for IpcError {}

macro_rules! from_err {
    ($src:ty, $var:ident) => {
        impl From<$src> for IpcError {
            fn from(e: $src) -> Self {
                Self::$var(e)
            }
        }
    };
}
from_err!(skidact_wire::WireError, Wire);
from_err!(skidact_auth::AuthError, Auth);
from_err!(skidact_bus::BusError, Bus);
from_err!(std::io::Error, Io);
