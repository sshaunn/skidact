use core::fmt;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use crate::auth::{
    encode_hex, random_ticket_id, NodeId, RevocationSet, UnverifiedTicket, VerifiedTicket,
    MAX_CLOCK_SKEW_S,
};

pub const MAX_PENDING_APPROVALS: usize = 128;
pub const MAX_APPROVAL_TTL_S: u64 = 120;

#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateError {
    LockPoisoned,
    StoreFull,
    NotFound,
    Expired,
    NotPending,
    PeerMismatch,
    StillPending,
    AlreadyExecuting,
    AlreadyExists,
    Denied,
    InvalidTicket(String),
    AuthDenied(String),
    RngFailed,
}

impl fmt::Display for GateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for GateError {}

#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalStatus {
    Pending,
    Approved {
        ticket_bytes: Vec<u8>,
        approver_pk: [u8; 32],
    },
    Executing,
    Denied,
    Expired,
}

/// Protocol-agnostic pending approval item carrying caller-supplied opaque metadata `M`.
#[derive(Debug, Clone)]
pub struct PendingApproval<M = ()> {
    pub approval_id: String,
    pub peer_id: NodeId,
    pub action_name: String,
    pub schema_hash: [u8; 32],
    pub expires_at_unix_s: u64,
    pub meta: M,
    pub status: ApprovalStatus,
}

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

pub type BeginExecuteOk<M> = (PendingApproval<M>, Vec<u8>, [u8; 32]);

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
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.clamp(1, MAX_PENDING_APPROVALS),
            state: Mutex::new(StoreState::default()),
        }
    }

    pub fn new_approval_id() -> Result<String, GateError> {
        let tid = random_ticket_id().map_err(|_| GateError::RngFailed)?;
        Ok(format!("appr_{}", encode_hex(&tid)))
    }

    pub fn insert(&self, item: PendingApproval<M>, now_unix_s: u64) -> Result<(), GateError> {
        if !matches!(item.status, ApprovalStatus::Pending) {
            return Err(GateError::NotPending);
        }
        let mut g = self.state.lock().map_err(|_| GateError::LockPoisoned)?;
        g.high_water_unix_s = g.high_water_unix_s.max(now_unix_s);
        let eff_now = g.high_water_unix_s;
        g.items.retain(|_, v| match v.status {
            ApprovalStatus::Executing => {
                v.expires_at_unix_s.saturating_add(MAX_APPROVAL_TTL_S) > eff_now
            }
            ApprovalStatus::Denied | ApprovalStatus::Expired => false,
            _ => v.expires_at_unix_s > eff_now,
        });
        if g.items.contains_key(&item.approval_id) {
            return Err(GateError::AlreadyExists);
        }
        if item.expires_at_unix_s <= eff_now {
            return Err(GateError::Expired);
        }
        if item.expires_at_unix_s - eff_now > MAX_APPROVAL_TTL_S {
            return Err(GateError::AuthDenied("approval ttl exceeded".into()));
        }
        if g.items.len() >= self.max_entries {
            return Err(GateError::StoreFull);
        }
        g.items.insert(item.approval_id.clone(), item);
        Ok(())
    }

    pub fn list_pending(&self, now_unix_s: u64) -> Vec<PendingApproval<M>> {
        let Ok(mut g) = self.state.lock() else {
            return Vec::new();
        };
        g.high_water_unix_s = g.high_water_unix_s.max(now_unix_s);
        let eff_now = g.high_water_unix_s;
        g.items
            .values()
            .filter(|v| {
                matches!(v.status, ApprovalStatus::Pending) && v.expires_at_unix_s > eff_now
            })
            .cloned()
            .collect()
    }

    pub fn get(&self, approval_id: &str, now_unix_s: u64) -> Option<PendingApproval<M>> {
        let mut g = self.state.lock().ok()?;
        g.high_water_unix_s = g.high_water_unix_s.max(now_unix_s);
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
        approver_pk: [u8; 32],
        now_unix_s: u64,
    ) -> Result<(), GateError> {
        let mut g = self.state.lock().map_err(|_| GateError::LockPoisoned)?;
        g.high_water_unix_s = g.high_water_unix_s.max(now_unix_s);
        let eff_now = g.high_water_unix_s;
        let item = g.items.get_mut(approval_id).ok_or(GateError::NotFound)?;
        if eff_now >= item.expires_at_unix_s {
            item.status = ApprovalStatus::Expired;
            return Err(GateError::Expired);
        }
        if !matches!(item.status, ApprovalStatus::Pending) {
            return Err(GateError::NotPending);
        }
        item.status = ApprovalStatus::Approved {
            ticket_bytes,
            approver_pk,
        };
        Ok(())
    }

    pub fn set_denied(&self, approval_id: &str, now_unix_s: u64) -> Result<(), GateError> {
        let mut g = self.state.lock().map_err(|_| GateError::LockPoisoned)?;
        g.high_water_unix_s = g.high_water_unix_s.max(now_unix_s);
        let eff_now = g.high_water_unix_s;
        let item = g.items.get_mut(approval_id).ok_or(GateError::NotFound)?;
        if eff_now >= item.expires_at_unix_s {
            item.status = ApprovalStatus::Expired;
            return Err(GateError::Expired);
        }
        if matches!(item.status, ApprovalStatus::Pending) {
            item.status = ApprovalStatus::Denied;
            Ok(())
        } else {
            Err(GateError::NotPending)
        }
    }

    /// Atomically claims `Approved -> Executing` so concurrent calls cannot double-redeem.
    pub fn try_begin_execute(
        &self,
        approval_id: &str,
        caller: &NodeId,
        now_unix_s: u64,
    ) -> Result<BeginExecuteOk<M>, GateError> {
        let mut g = self.state.lock().map_err(|_| GateError::LockPoisoned)?;
        g.high_water_unix_s = g.high_water_unix_s.max(now_unix_s);
        let eff_now = g.high_water_unix_s;
        let item = g.items.get_mut(approval_id).ok_or(GateError::NotFound)?;
        if item.peer_id != *caller {
            return Err(GateError::PeerMismatch);
        }
        match &item.status {
            ApprovalStatus::Pending => Err(GateError::StillPending),
            ApprovalStatus::Executing => Err(GateError::AlreadyExecuting),
            ApprovalStatus::Denied => Err(GateError::Denied),
            ApprovalStatus::Expired => Err(GateError::Expired),
            ApprovalStatus::Approved {
                ticket_bytes,
                approver_pk,
            } => {
                if eff_now >= item.expires_at_unix_s {
                    item.status = ApprovalStatus::Expired;
                    return Err(GateError::Expired);
                }
                let ret = (item.clone(), ticket_bytes.clone(), *approver_pk);
                item.status = ApprovalStatus::Executing;
                Ok(ret)
            }
        }
    }

    pub fn revert_to_approved(
        &self,
        approval_id: &str,
        ticket_bytes: Vec<u8>,
        approver_pk: [u8; 32],
    ) {
        if let Ok(mut g) = self.state.lock() {
            if let Some(item) = g.items.get_mut(approval_id) {
                if matches!(item.status, ApprovalStatus::Executing) {
                    item.status = ApprovalStatus::Approved {
                        ticket_bytes,
                        approver_pk,
                    };
                }
            }
        }
    }

    pub fn remove_completed(&self, approval_id: &str) {
        if let Ok(mut g) = self.state.lock() {
            g.items.remove(approval_id);
        }
    }
}

/// Multi-approver `SKTK` verifier with single-pass non-burning dry-run and real WAL burn.
#[derive(Debug)]
pub struct ApprovalVerifier {
    approver_pks: Vec<[u8; 32]>,
    revocations: Arc<RevocationSet>,
}

impl ApprovalVerifier {
    pub fn new(approver_pks: Vec<[u8; 32]>, revocations: Arc<RevocationSet>) -> Self {
        Self {
            approver_pks,
            revocations,
        }
    }

    pub fn is_approver(&self, pk: &[u8; 32]) -> bool {
        self.approver_pks.contains(pk)
    }

    fn verify_inner(
        &self,
        ticket_bytes: &[u8],
        subject: &NodeId,
        exact_topic: &str,
        now_unix_s: u64,
        burn: bool,
    ) -> Result<([u8; 32], VerifiedTicket), GateError> {
        let uv = UnverifiedTicket::decode(ticket_bytes)
            .map_err(|e| GateError::InvalidTicket(format!("{e:?}")))?;
        let pk = uv.issuer_pk();
        if !self.approver_pks.contains(&pk) {
            return Err(GateError::AuthDenied(
                "no matching approver_pk verified ticket".into(),
            ));
        }
        let vt = uv
            .verify(&pk, &subject.0, now_unix_s, true, &self.revocations, false)
            .map_err(|e| GateError::AuthDenied(format!("{e:?}")))?;
        if !vt.can_pub(exact_topic) {
            return Err(GateError::AuthDenied(format!(
                "missing exact topic {exact_topic}"
            )));
        }
        if burn {
            self.revocations
                .record_burn(
                    vt.ticket_id(),
                    vt.expires_at_unix_s(),
                    now_unix_s,
                    MAX_CLOCK_SKEW_S,
                )
                .map_err(|e| GateError::AuthDenied(format!("{e:?}")))?;
        }
        Ok((pk, vt))
    }

    /// Validates an `SKTK` against any configured `approver_pk` WITHOUT burning it in the WAL.
    pub fn dry_run_verify(
        &self,
        ticket_bytes: &[u8],
        subject: &NodeId,
        exact_topic: &str,
        now_unix_s: u64,
    ) -> Result<([u8; 32], VerifiedTicket), GateError> {
        self.verify_inner(ticket_bytes, subject, exact_topic, now_unix_s, false)
    }

    /// Burns `FLAG_ONE_TIME` in the real `RevocationSet` WAL (`fsync`-before-execute).
    pub fn verify_and_burn(
        &self,
        ticket_bytes: &[u8],
        subject: &NodeId,
        exact_topic: &str,
        now_unix_s: u64,
    ) -> Result<([u8; 32], VerifiedTicket), GateError> {
        self.verify_inner(ticket_bytes, subject, exact_topic, now_unix_s, true)
    }
}
