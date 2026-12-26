use core::fmt;
use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard};

use crate::auth::{NodeId, encode_hex, random_ticket_id};
use crate::gate::{ApprovalStatus, ExecutionLease, GateError, GateErrorKind, PendingApproval};

pub const MAX_PENDING_APPROVALS: usize = 128;
pub const MAX_APPROVAL_TTL_S: u64 = 120;

struct StoreState<M> {
    high_water_unix_s: u64,
    items: BTreeMap<String, PendingApproval<M>>,
}

impl<M> Default for StoreState<M> {
    fn default() -> Self {
        Self {
            high_water_unix_s: 0,
            items: BTreeMap::new(),
        }
    }
}

/// Bounded pending-approval state machine with atomic `Approved -> Executing` transition.
pub struct PendingApprovalStore<M = ()> {
    max_entries: usize,
    state: Mutex<StoreState<M>>,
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
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.clamp(1, MAX_PENDING_APPROVALS),
            state: Mutex::new(StoreState::default()),
        }
    }

    fn lock_and_advance_hw(
        &self,
        now_unix_s: u64,
    ) -> Result<MutexGuard<'_, StoreState<M>>, GateError> {
        let mut g = self
            .state
            .lock()
            .map_err(|_| GateError::new(GateErrorKind::LockPoisoned))?;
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

    #[must_use]
    pub fn list_pending(&self, now_unix_s: u64) -> Vec<PendingApproval<M>> {
        let Ok(g) = self.lock_and_advance_hw(now_unix_s) else {
            return Vec::new();
        };
        let eff_now = g.high_water_unix_s;
        g.items
            .values()
            .filter(|v| {
                matches!(v.status, ApprovalStatus::Pending) && v.expires_at_unix_s > eff_now
            })
            .cloned()
            .collect()
    }

    #[must_use]
    pub fn get(&self, approval_id: &str, now_unix_s: u64) -> Option<PendingApproval<M>> {
        let mut g = self.lock_and_advance_hw(now_unix_s).ok()?;
        let eff_now = g.high_water_unix_s;
        let item = g.items.get_mut(approval_id)?;
        if matches!(
            item.status,
            ApprovalStatus::Pending | ApprovalStatus::Approved { .. }
        ) && eff_now >= item.expires_at_unix_s
        {
            item.status = ApprovalStatus::Expired;
        }
        Some(item.clone())
    }

    pub fn set_approved(
        &self,
        approval_id: &str,
        ticket_bytes: Vec<u8>,
        approver_id: NodeId,
        now_unix_s: u64,
    ) -> Result<(), GateError> {
        self.transition_pending(
            approval_id,
            now_unix_s,
            ApprovalStatus::Approved {
                ticket_bytes,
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
                    ticket_bytes: ticket_bytes.clone(),
                    approver_id: *approver_id,
                };
                item.status = ApprovalStatus::Executing;
                Ok(lease)
            }
        }
    }

    pub fn revert_to_approved(
        &self,
        approval_id: &str,
        ticket_bytes: Vec<u8>,
        approver_id: NodeId,
    ) {
        if let Ok(mut g) = self.state.lock()
            && let Some(item) = g.items.get_mut(approval_id)
            && matches!(item.status, ApprovalStatus::Executing)
        {
            item.status = ApprovalStatus::Approved {
                ticket_bytes,
                approver_id,
            };
        }
    }

    pub fn remove_completed(&self, approval_id: &str) {
        if let Ok(mut g) = self.state.lock() {
            g.items.remove(approval_id);
        }
    }
}
