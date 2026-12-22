use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use crate::auth::{
    encode_hex, random_ticket_id, NodeId, RevocationSet, UnverifiedTicket, VerifiedTicket,
};

pub const MAX_PENDING_APPROVALS: usize = 128;
pub const MAX_APPROVAL_TTL_S: u64 = 120;

#[derive(Debug, Clone)]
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

    pub fn new_approval_id() -> String {
        format!("appr_{}", encode_hex(&random_ticket_id()))
    }

    pub fn insert(&self, item: PendingApproval<M>, now_unix_s: u64) -> Result<(), String> {
        let mut g = self.state.lock().map_err(|_| "approval lock poisoned")?;
        g.high_water_unix_s = g.high_water_unix_s.max(now_unix_s);
        let eff_now = g.high_water_unix_s;
        g.items.retain(|_, v| v.expires_at_unix_s > eff_now);
        if g.items.len() >= self.max_entries {
            return Err("ApprovalStoreFull".into());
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

    pub fn get(&self, approval_id: &str) -> Option<PendingApproval<M>> {
        self.state
            .lock()
            .ok()
            .and_then(|g| g.items.get(approval_id).cloned())
    }

    pub fn set_approved(
        &self,
        approval_id: &str,
        ticket_bytes: Vec<u8>,
        approver_pk: [u8; 32],
        now_unix_s: u64,
    ) -> Result<(), String> {
        let mut g = self.state.lock().map_err(|_| "approval lock poisoned")?;
        g.high_water_unix_s = g.high_water_unix_s.max(now_unix_s);
        let eff_now = g.high_water_unix_s;
        let item = g.items.get_mut(approval_id).ok_or("ApprovalNotFound")?;
        if eff_now >= item.expires_at_unix_s {
            item.status = ApprovalStatus::Expired;
            return Err("ApprovalExpired".into());
        }
        if !matches!(item.status, ApprovalStatus::Pending) {
            return Err("approval not pending".into());
        }
        item.status = ApprovalStatus::Approved {
            ticket_bytes,
            approver_pk,
        };
        Ok(())
    }

    pub fn set_denied(&self, approval_id: &str) -> Result<(), String> {
        let mut g = self.state.lock().map_err(|_| "approval lock poisoned")?;
        let item = g.items.get_mut(approval_id).ok_or("ApprovalNotFound")?;
        if matches!(item.status, ApprovalStatus::Pending) {
            item.status = ApprovalStatus::Denied;
            Ok(())
        } else {
            Err("approval not pending".into())
        }
    }

    /// Atomically claims `Approved -> Executing` so concurrent calls cannot double-redeem.
    pub fn try_begin_execute(
        &self,
        approval_id: &str,
        caller: &NodeId,
        now_unix_s: u64,
    ) -> Result<BeginExecuteOk<M>, String> {
        let mut g = self.state.lock().map_err(|_| "approval lock poisoned")?;
        g.high_water_unix_s = g.high_water_unix_s.max(now_unix_s);
        let eff_now = g.high_water_unix_s;
        let item = g.items.get_mut(approval_id).ok_or("ApprovalNotFound")?;
        if item.peer_id != *caller {
            return Err("AuthDenied: approval peer mismatch".into());
        }
        match &item.status {
            ApprovalStatus::Pending => Err("approval still pending".into()),
            ApprovalStatus::Executing => Err("approval already executing".into()),
            ApprovalStatus::Denied => Err("ApprovalDenied".into()),
            ApprovalStatus::Expired => Err("ApprovalExpired".into()),
            ApprovalStatus::Approved {
                ticket_bytes,
                approver_pk,
            } => {
                if eff_now >= item.expires_at_unix_s {
                    item.status = ApprovalStatus::Expired;
                    return Err("ApprovalExpired".into());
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
    ) -> Result<([u8; 32], VerifiedTicket), String> {
        let uv =
            UnverifiedTicket::decode(ticket_bytes).map_err(|e| format!("bad ticket: {e:?}"))?;
        let pk = uv.issuer_pk();
        if !self.approver_pks.contains(&pk) {
            return Err("AuthDenied: no matching approver_pk verified ticket".into());
        }
        let vt = uv
            .verify(&pk, &subject.0, now_unix_s, true, &self.revocations, burn)
            .map_err(|e| format!("AuthDenied: {e:?}"))?;
        if !vt.can_pub(exact_topic) {
            return Err(format!("AuthDenied: missing exact topic {exact_topic}"));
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
    ) -> Result<([u8; 32], VerifiedTicket), String> {
        self.verify_inner(ticket_bytes, subject, exact_topic, now_unix_s, false)
    }

    /// Burns `FLAG_ONE_TIME` in the real `RevocationSet` WAL (`fsync`-before-execute).
    pub fn verify_and_burn(
        &self,
        ticket_bytes: &[u8],
        subject: &NodeId,
        exact_topic: &str,
        now_unix_s: u64,
    ) -> Result<([u8; 32], VerifiedTicket), String> {
        self.verify_inner(ticket_bytes, subject, exact_topic, now_unix_s, true)
    }
}
