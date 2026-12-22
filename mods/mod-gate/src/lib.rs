//! Layer-1 protocol-agnostic 2-phase approval state machine, capability grants/leases (JSONL WAL),
//! and streaming hash-chained execution receipts. Zero `tokio`, zero `iroh`, zero MCP.

pub mod approval;
pub mod lease;
pub mod receipt;
mod wal;

pub use approval::{
    ApprovalKind, ApprovalStatus, ApprovalVerifier, CapabilityGrant, PendingApproval,
    PendingApprovalStore, MAX_APPROVAL_TTL_S, MAX_PENDING_APPROVALS,
};
pub use lease::{CapabilityLease, CapabilityLeaseWal, MAX_LEASES, MAX_LEASE_USES};
pub use receipt::{
    verify_receipt_chain, ExecutionReceipt, ExecutionReceiptLog, ReceiptError, ReceiptInput,
};
