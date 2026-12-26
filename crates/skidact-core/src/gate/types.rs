use core::fmt;

use crate::auth::NodeId;

#[non_exhaustive]
#[derive(Clone, PartialEq, Eq)]
pub enum ApprovalStatus {
    Pending,
    Approved {
        ticket_bytes: Vec<u8>,
        approver_id: NodeId,
    },
    Executing,
    Denied,
    Expired,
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
pub struct ExecutionLease<M = ()> {
    pub(super) approval: PendingApproval<M>,
    pub(super) ticket_bytes: Vec<u8>,
    pub(super) approver_id: NodeId,
}

impl<M: fmt::Debug> fmt::Debug for ExecutionLease<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExecutionLease")
            .field("approval", &self.approval)
            .field("approver_id", &self.approver_id)
            .field("ticket_len", &self.ticket_bytes.len())
            .finish()
    }
}

impl<M> ExecutionLease<M> {
    /// Returns a reference to the leased `PendingApproval`.
    #[must_use]
    pub fn approval(&self) -> &PendingApproval<M> {
        &self.approval
    }

    /// Consumes the lease and returns the owned `PendingApproval`.
    #[must_use]
    pub fn into_approval(self) -> PendingApproval<M> {
        self.approval
    }

    /// Returns the raw approved one-time `SKTK` ticket bytes.
    #[must_use]
    pub fn ticket_bytes(&self) -> &[u8] {
        &self.ticket_bytes
    }

    /// Returns the `NodeId` of the approver that signed the ticket.
    #[must_use]
    pub fn approver_id(&self) -> NodeId {
        self.approver_id
    }
}
