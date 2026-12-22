//! Layer-1 MCP protocol bridge, 2-phase async approval gate, capability leases,
//! and hash-chained execution receipts with zero lateral module coupling.

pub mod approval;
pub mod host;
pub mod jcs;
pub mod lease;
pub mod protocol;
pub mod receipt;
pub mod registry;

use core::future::Future;
use core::pin::Pin;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub const RESERVED_EXECUTE_TOOL: &str = "skidact_execute_approved";

pub use approval::{
    ApprovalKind, ApprovalStatus, ApprovalVerifier, PendingApproval, PendingApprovalStore,
};
pub use host::{
    ApprovalChallenge, ApprovalDecision, ApprovalInspect, ApprovalNotifier, ApprovalPollState,
    ApprovalRpcReq, ApprovalRpcRes, LocalMcpBackend, McpError, McpHost, McpHostConfig, McpRpcReq,
    McpRpcRes, OriginMode, ToolDefWire,
};
pub use jcs::{
    action_digest, action_topic, canonicalize_jcs, lease_digest, lease_topic,
    parse_strict_jcs_json, sanitize_display, schema_hash, JcsError, MAX_JSON_DEPTH, MAX_SAFE_INT,
};
pub use lease::{CapabilityLease, CapabilityLeaseWal, MAX_LEASES, MAX_LEASE_USES};
pub use protocol::{
    serve_mcp_stdio, McpBackend, McpServer, RemoteMcpBackend, RpcTransport, MAX_CONCURRENT_CALLS,
    MAX_DRAIN_BYTES, MAX_JSONRPC_LINE_BYTES,
};
pub use receipt::{verify_receipt_chain, ExecutionReceipt, ExecutionReceiptLog, ReceiptError};
pub use registry::{
    DlpRedactor, ToolContext, ToolDef, ToolHandler, ToolMiddleware, ToolRegistry, ToolRisk,
};
