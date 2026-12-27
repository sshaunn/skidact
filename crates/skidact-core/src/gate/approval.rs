use core::fmt;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, Weak};

use crate::SecretBytes;
use crate::auth::{NodeId, encode_hex, random_ticket_id};
use crate::gate::{ApprovalStatus, ExecutionLease, GateError, GateErrorKind, PendingApproval};

pub const MAX_PENDING_APPROVALS: usize = 128;
pub const MAX_APPROVAL_TTL_S: u64 = 120;

struct StoreState<M> {
    high_water_unix_s: u64,
    next_lease_id: u64,
    items: BTreeMap<String, PendingApproval<M>>,
}

impl<M> Default for StoreState<M> {
    fn default() -> Self {
        Self {
            high_water_unix_s: 0,
            next_lease_id: 0,
            items: BTreeMap::new(),
        }
    }
}

impl<M> StoreState<M> {
    fn is_owned_executing(&self, approval_id: &str, lease_id: u64) -> bool {
        self.items.get(approval_id).is_some_and(|item| {
            matches!(item.status, ApprovalStatus::Executing) && item.lease_id == Some(lease_id)
        })
    }

    fn rollback_executing(
        &mut self,
        approval_id: &str,
        lease_id: u64,
        ticket_bytes: SecretBytes,
        approver_id: NodeId,
    ) {
        if let Some(item) = self.items.get_mut(approval_id)
            && matches!(item.status, ApprovalStatus::Executing)
            && item.lease_id == Some(lease_id)
        {
            item.status = ApprovalStatus::Approved {
                ticket_bytes,
                approver_id,
            };
            item.lease_id = None;
        }
    }
}

pub(super) struct LeaseRollbackGuard<M> {
    store: Weak<Mutex<StoreState<M>>>,
    approval_id: String,
    lease_id: u64,
    ticket_bytes: SecretBytes,
    approver_id: NodeId,
    burned: bool,
    disarmed: bool,
}

impl<M> LeaseRollbackGuard<M> {
    pub(super) fn ticket_secret(&self) -> &SecretBytes {
        &self.ticket_bytes
    }

    pub(super) fn approver_id(&self) -> NodeId {
        self.approver_id
    }

    pub(super) fn mark_burned(&mut self) {
        self.burned = true;
    }

    pub(super) fn complete(&mut self) -> Result<(), GateError> {
        if let Some(state) = self.store.upgrade() {
            let mut g = state
                .lock()
                .map_err(|_| GateError::new(GateErrorKind::LockPoisoned))?;
            if g.is_owned_executing(&self.approval_id, self.lease_id) {
                g.items.remove(&self.approval_id);
            }
        }
        self.disarmed = true;
        Ok(())
    }
}

impl<M> Drop for LeaseRollbackGuard<M> {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        if let Some(state) = self.store.upgrade()
            && let Ok(mut g) = state.lock()
        {
            if self.burned {
                if g.is_owned_executing(&self.approval_id, self.lease_id) {
                    g.items.remove(&self.approval_id);
                }
            } else {
                g.rollback_executing(
                    &self.approval_id,
                    self.lease_id,
                    self.ticket_bytes.clone(),
                    self.approver_id,
                );
            }
        }
    }
}

/// Bounded pending-approval state machine with atomic `Approved -> Executing` transition.
///
/// Capacity is clamped to `1..=MAX_PENDING_APPROVALS` (`128`).
pub struct PendingApprovalStore<M = ()> {
    max_entries: usize,
    state: Arc<Mutex<StoreState<M>>>,
}

impl<M> fmt::Debug for PendingApprovalStore<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingApprovalStore")
            .field("max_entries", &self.max_entries)
            .finish_non_exhaustive()
    }
}

impl<M: Clone> Default for PendingApprovalStore<M> {
    fn default() -> Self {
        Self::new(MAX_PENDING_APPROVALS)
    }
}

impl<M: Clone> PendingApprovalStore<M> {
    /// Creates a pending-approval store with `max_entries` clamped to `1..=MAX_PENDING_APPROVALS` (`128`).
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.clamp(1, MAX_PENDING_APPROVALS),
            state: Arc::new(Mutex::new(StoreState::default())),
        }
    }

    /// Returns the configured maximum number of entries retained by this store (`1..=128`).
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.max_entries
    }

    fn lock(&self) -> Result<MutexGuard<'_, StoreState<M>>, GateError> {
        self.state
            .lock()
            .map_err(|_| GateError::new(GateErrorKind::LockPoisoned))
    }

    fn lock_and_advance_hw(
        &self,
        now_unix_s: u64,
    ) -> Result<MutexGuard<'_, StoreState<M>>, GateError> {
        let mut g = self.lock()?;
        g.high_water_unix_s = g.high_water_unix_s.max(now_unix_s);
        Ok(g)
    }

    fn transition_pending(
        &self,
        approval_id: &str,
        now_unix_s: u64,
        next: ApprovalStatus,
    ) -> Result<(), GateError> {
        let mut g = self.lock_and_advance_hw(now_unix_s)?;
        let eff_now = g.high_water_unix_s;
        let item = g
            .items
            .get_mut(approval_id)
            .ok_or_else(|| GateError::new(GateErrorKind::NotFound))?;
        if eff_now >= item.expires_at_unix_s {
            item.status = ApprovalStatus::Expired;
            return Err(GateError::new(GateErrorKind::Expired));
        }
        if !matches!(item.status, ApprovalStatus::Pending) {
            return Err(GateError::new(GateErrorKind::NotPending));
        }
        item.status = next;
        Ok(())
    }

    pub fn new_approval_id() -> Result<String, GateError> {
        let tid = random_ticket_id().map_err(|_| GateError::new(GateErrorKind::RngFailed))?;
        Ok(format!("appr_{}", encode_hex(tid.as_bytes())))
    }

    pub fn insert(&self, item: PendingApproval<M>, now_unix_s: u64) -> Result<(), GateError> {
        if !matches!(item.status, ApprovalStatus::Pending) {
            return Err(GateError::new(GateErrorKind::NotPending));
        }
        let mut g = self.lock_and_advance_hw(now_unix_s)?;
        let eff_now = g.high_water_unix_s;
        g.items.retain(|_, v| match v.status {
            ApprovalStatus::Executing => {
                v.expires_at_unix_s.saturating_add(MAX_APPROVAL_TTL_S) > eff_now
            }
            ApprovalStatus::Denied | ApprovalStatus::Expired => false,
            _ => v.expires_at_unix_s > eff_now,
        });
        if g.items.contains_key(&item.approval_id) {
            return Err(GateError::new(GateErrorKind::AlreadyExists));
        }
        if item.expires_at_unix_s <= eff_now {
            return Err(GateError::new(GateErrorKind::Expired));
        }
        if item.expires_at_unix_s - eff_now > MAX_APPROVAL_TTL_S {
            return Err(GateError::with_detail(
                GateErrorKind::AuthDenied,
                "approval ttl exceeded".into(),
            ));
        }
        if g.items.len() >= self.max_entries {
            return Err(GateError::new(GateErrorKind::StoreFull));
        }
        g.items.insert(item.approval_id.clone(), item);
        Ok(())
    }

    pub fn list_pending(&self, now_unix_s: u64) -> Result<Vec<PendingApproval<M>>, GateError> {
        let g = self.lock_and_advance_hw(now_unix_s)?;
        let eff_now = g.high_water_unix_s;
        Ok(g.items
            .values()
            .filter(|v| {
                matches!(v.status, ApprovalStatus::Pending) && v.expires_at_unix_s > eff_now
            })
            .cloned()
            .collect())
    }

    pub fn get(
        &self,
        approval_id: &str,
        now_unix_s: u64,
    ) -> Result<Option<PendingApproval<M>>, GateError> {
        let mut g = self.lock_and_advance_hw(now_unix_s)?;
        let eff_now = g.high_water_unix_s;
        let Some(item) = g.items.get_mut(approval_id) else {
            return Ok(None);
        };
        if matches!(
            item.status,
            ApprovalStatus::Pending | ApprovalStatus::Approved { .. }
        ) && eff_now >= item.expires_at_unix_s
        {
            item.status = ApprovalStatus::Expired;
        }
        Ok(Some(item.clone()))
    }

    pub fn set_approved(
        &self,
        approval_id: &str,
        ticket_bytes: impl Into<SecretBytes>,
        approver_id: NodeId,
        now_unix_s: u64,
    ) -> Result<(), GateError> {
        self.transition_pending(
            approval_id,
            now_unix_s,
            ApprovalStatus::Approved {
                ticket_bytes: ticket_bytes.into(),
                approver_id,
            },
        )
    }

    pub fn set_denied(&self, approval_id: &str, now_unix_s: u64) -> Result<(), GateError> {
        self.transition_pending(approval_id, now_unix_s, ApprovalStatus::Denied)
    }

    /// Atomically claims `Approved -> Executing` so concurrent calls cannot double-redeem.
    pub fn try_begin_execute(
        &self,
        approval_id: &str,
        caller: &NodeId,
        now_unix_s: u64,
    ) -> Result<ExecutionLease<M>, GateError> {
        let mut g = self.lock_and_advance_hw(now_unix_s)?;
        let eff_now = g.high_water_unix_s;
        let lease_id = g.next_lease_id;
        let item = g
            .items
            .get_mut(approval_id)
            .ok_or_else(|| GateError::new(GateErrorKind::NotFound))?;
        if item.peer_id != *caller {
            return Err(GateError::new(GateErrorKind::PeerMismatch));
        }
        match &item.status {
            ApprovalStatus::Pending => Err(GateError::new(GateErrorKind::StillPending)),
            ApprovalStatus::Executing => Err(GateError::new(GateErrorKind::AlreadyExecuting)),
            ApprovalStatus::Denied => Err(GateError::new(GateErrorKind::Denied)),
            ApprovalStatus::Expired => Err(GateError::new(GateErrorKind::Expired)),
            ApprovalStatus::Approved {
                ticket_bytes,
                approver_id,
            } => {
                if eff_now >= item.expires_at_unix_s {
                    item.status = ApprovalStatus::Expired;
                    return Err(GateError::new(GateErrorKind::Expired));
                }
                let lease = ExecutionLease {
                    approval: item.clone(),
                    _rollback: LeaseRollbackGuard {
                        store: Arc::downgrade(&self.state),
                        approval_id: approval_id.to_owned(),
                        lease_id,
                        ticket_bytes: ticket_bytes.clone(),
                        approver_id: *approver_id,
                        burned: false,
                        disarmed: false,
                    },
                };
                item.status = ApprovalStatus::Executing;
                item.lease_id = Some(lease_id);
                g.next_lease_id = lease_id.wrapping_add(1);
                Ok(lease)
            }
        }
    }
}
