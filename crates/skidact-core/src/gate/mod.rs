//! Two-phase approval state machine and single-pass `SKTK` verifier.

mod approval;
mod error;
mod types;
mod verifier;

pub use approval::{MAX_APPROVAL_TTL_S, MAX_PENDING_APPROVALS, PendingApprovalStore};
pub use error::{GateError, GateErrorKind};
pub use types::{ApprovalStatus, ExecutionLease, PendingApproval};
pub use verifier::{ApprovalVerifier, VerifiedApproval};
