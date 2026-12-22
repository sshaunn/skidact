//! Minimal zero-trust QUIC + capability-gated MCP proxy.

pub mod auth;
pub mod cli;
pub mod gate;
pub mod mcp;
pub mod net;

use std::future::Future;
use std::pin::Pin;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
pub const RESERVED_EXECUTE_TOOL: &str = "skidact_execute_approved";
