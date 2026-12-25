//! Two-phase approval state machine and single-pass `SKTK` verifier.

mod approval;
mod error;
mod verifier;

pub use approval::{
    ApprovalStatus, ExecutionLease, MAX_APPROVAL_TTL_S, MAX_PENDING_APPROVALS, PendingApproval,
    PendingApprovalStore,
};
pub use error::{GateError, GateErrorKind};
pub use verifier::{ApprovalVerifier, VerifiedApproval};
