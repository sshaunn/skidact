//! Capability-gated MCP host, strict JSON canonicalization, bounded NDJSON, and stdio bridge.

pub mod host;
pub mod io;
pub mod net_helpers;
pub mod protocol;
pub mod registry;
pub mod strict_json;
pub mod wire;
