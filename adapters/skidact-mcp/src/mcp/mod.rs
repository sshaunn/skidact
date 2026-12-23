//! Schema-pinned MCP host, bounded stdio framing, and two-phase approval RPCs.

pub mod host;
pub mod io;
pub mod net_helpers;
pub mod protocol;
pub mod registry;
pub use skidact_core::canonical as strict_json;
pub mod wire;
