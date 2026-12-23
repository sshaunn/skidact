#![forbid(unsafe_code)]
//! MCP gateway adapter and CLI built on `skidact-core` and `skidact-net`.

pub mod cli;
pub mod mcp;

use std::future::Future;
use std::pin::Pin;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
pub const RESERVED_EXECUTE_TOOL: &str = "skidact_execute_approved";
