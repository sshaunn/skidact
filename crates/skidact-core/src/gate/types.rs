use core::fmt;

use crate::SecretBytes;
use crate::auth::NodeId;
use crate::gate::approval::LeaseRollbackGuard;

#[non_exhaustive]
#[derive(Clone, PartialEq, Eq)]
pub enum ApprovalStatus {
    Pending,
    #[non_exhaustive]
    Approved {
        ticket_bytes: SecretBytes,
        approver_id: NodeId,
    },
    Executing,
    Denied,
    Expired,
}

impl ApprovalStatus {
    /// Constructs an [`ApprovalStatus::Approved`] variant from `ticket_bytes` and `approver_id`.
    #[must_use]
    pub fn approved(ticket_bytes: impl Into<SecretBytes>, approver_id: NodeId) -> Self {
        Self::Approved {
            ticket_bytes: ticket_bytes.into(),
            approver_id,
        }
    }
}

impl fmt::Debug for ApprovalStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pending => f.write_str("Pending"),
            Self::Approved {
                ticket_bytes,
                approver_id,
            } => f
                .debug_struct("Approved")
                .field("approver_id", approver_id)
                .field("ticket_len", &ticket_bytes.len())
                .finish(),
            Self::Executing => f.write_str("Executing"),
            Self::Denied => f.write_str("Denied"),
            Self::Expired => f.write_str("Expired"),
        }
    }
}

/// Protocol-agnostic pending approval item carrying caller-supplied opaque metadata `M`.
#[derive(Debug, Clone)]
pub struct PendingApproval<M = ()> {
    pub(super) approval_id: String,
    pub(super) peer_id: NodeId,
    action_name: String,
    schema_hash: [u8; 32],
    pub(super) expires_at_unix_s: u64,
    meta: M,
    pub(super) status: ApprovalStatus,
    pub(super) lease_id: Option<u64>,
}

impl<M> PendingApproval<M> {
    /// Creates a new `Pending` approval item.
    #[must_use]
    pub fn new(
        approval_id: String,
        peer_id: NodeId,
        action_name: String,
        schema_hash: [u8; 32],
        expires_at_unix_s: u64,
        meta: M,
    ) -> Self {
        Self {
            approval_id,
            peer_id,
            action_name,
            schema_hash,
            expires_at_unix_s,
            meta,
            status: ApprovalStatus::Pending,
            lease_id: None,
        }
    }

    #[must_use]
    pub fn approval_id(&self) -> &str {
        &self.approval_id
    }

    #[must_use]
    pub fn peer_id(&self) -> NodeId {
        self.peer_id
    }

    #[must_use]
    pub fn action_name(&self) -> &str {
        &self.action_name
    }

    #[must_use]
    pub fn schema_hash(&self) -> &[u8; 32] {
        &self.schema_hash
    }

    #[must_use]
    pub fn expires_at_unix_s(&self) -> u64 {
        self.expires_at_unix_s
    }

    #[must_use]
    pub fn meta(&self) -> &M {
        &self.meta
    }

    #[must_use]
    pub fn into_meta(self) -> M {
        self.meta
    }

    #[must_use]
    pub fn status(&self) -> &ApprovalStatus {
        &self.status
    }
}

/// Opaque execution lease returned by `PendingApprovalStore::try_begin_execute`.
///
/// Dropping the lease without removing or reverting the entry automatically rolls
/// `Executing` back to `Approved` so callers cannot strand stuck approvals.
#[must_use]
pub struct ExecutionLease<M = ()> {
    pub(super) approval: PendingApproval<M>,
    pub(super) _rollback: LeaseRollbackGuard<M>,
}

impl<M: fmt::Debug> fmt::Debug for ExecutionLease<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExecutionLease")
            .field("approval", &self.approval)
            .field("approver_id", &self._rollback.approver_id())
            .field("ticket_len", &self._rollback.ticket_secret().len())
            .finish()
    }
}

impl<M> ExecutionLease<M> {
    /// Returns a reference to the leased `PendingApproval`.
    #[must_use]
    pub fn approval(&self) -> &PendingApproval<M> {
        &self.approval
    }

    /// Flips the lease drop action from rolling back to `Approved` to removing the completed entry.
    pub fn mark_burned(&mut self) {
        self._rollback.mark_burned();
    }

    /// Atomically removes the entry from the store, disarms the rollback guard, and returns the
    /// owned `PendingApproval`.
    pub fn complete(mut self) -> Result<PendingApproval<M>, crate::gate::GateError> {
        self._rollback.complete()?;
        Ok(self.approval)
    }

    /// Returns the raw approved one-time `SKTK` ticket bytes.
    #[must_use]
    pub fn ticket_bytes(&self) -> &[u8] {
        self._rollback.ticket_secret().expose_bytes()
    }

    /// Returns a reference to the drop-scrubbed `SecretBytes` ticket container.
    #[must_use]
    pub fn ticket_secret(&self) -> &SecretBytes {
        self._rollback.ticket_secret()
    }

    /// Returns the `NodeId` of the approver that signed the ticket.
    #[must_use]
    pub fn approver_id(&self) -> NodeId {
        self._rollback.approver_id()
    }
}
