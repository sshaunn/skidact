#![forbid(unsafe_code)]
#![cfg_attr(not(test), forbid(clippy::expect_used))]
//! MCP gateway adapter and CLI built on `skidact-core` and `skidact-net`.

pub mod cli;
pub mod mcp;

use std::future::Future;
use std::pin::Pin;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
pub const RESERVED_EXECUTE_TOOL: &str = "skidact_execute_approved";

pub(crate) fn now_unix_s() -> Result<u64, String> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| "system clock before unix epoch".to_string())
}
