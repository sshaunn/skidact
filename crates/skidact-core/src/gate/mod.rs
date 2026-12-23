//! Two-phase approval state machine and single-pass `SKTK` verifier.

mod approval;

pub use approval::{
    ApprovalStatus, ApprovalVerifier, BeginExecuteOk, GateError, PendingApproval,
    PendingApprovalStore, MAX_APPROVAL_TTL_S, MAX_PENDING_APPROVALS,
};
