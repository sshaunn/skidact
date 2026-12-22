use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use skidact_auth::{
    encode_hex, random_ticket_id, NodeId, RevocationSet, UnverifiedTicket, VerifiedTicket,
    VerifyPolicy,
};

pub const MAX_PENDING_APPROVALS: usize = 64;
pub const MAX_APPROVAL_TTL_S: u64 = 120;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ApprovalKind {
    OneTimeAction,
    LeaseGrant {
        max_uses: u32,
        lease_exp_unix_s: u64,
    },
}

#[derive(Debug, Clone)]
pub enum ApprovalStatus {
    Pending,
    Approved {
        ticket_bytes: Vec<u8>,
        approver_pk: [u8; 32],
        kind: ApprovalKind,
    },
    Executing,
    Denied,
    Cancelled,
    Expired,
    Completed {
        result: Value,
        lease_id: Option<String>,
    },
}

#[derive(Debug, Clone)]
pub struct PendingApproval {
    pub approval_id: String,
    pub peer_id: NodeId,
    pub tool_name: String,
    pub schema_hash: [u8; 32],
    pub input_schema_jcs: String,
    pub jcs_args: String,
    pub args_value: Value,
    pub expires_at_unix_s: u64,
    pub requested_lease_uses: Option<u32>,
    pub status: ApprovalStatus,
}

#[derive(Default)]
struct StoreState {
    high_water_unix_s: u64,
    items: BTreeMap<String, PendingApproval>,
}

/// Bounded pending-approval state machine with atomic `Approved -> Executing` transition.
pub struct PendingApprovalStore {
    max_entries: usize,
    state: Mutex<StoreState>,
}

impl Default for PendingApprovalStore {
    fn default() -> Self {
        Self::new(MAX_PENDING_APPROVALS)
    }
}

impl PendingApprovalStore {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.clamp(1, MAX_PENDING_APPROVALS),
            state: Mutex::new(StoreState::default()),
        }
    }

    pub fn insert(&self, item: PendingApproval, now_unix_s: u64) -> Result<(), String> {
        let mut g = self.state.lock().map_err(|_| "approval lock poisoned")?;
        g.high_water_unix_s = g.high_water_unix_s.max(now_unix_s);
        let eff_now = g.high_water_unix_s;
        g.items.retain(|_, v| {
            v.expires_at_unix_s > eff_now || matches!(v.status, ApprovalStatus::Completed { .. })
        });
        if g.items.len() >= self.max_entries {
            return Err("ApprovalStoreFull".into());
        }
        g.items.insert(item.approval_id.clone(), item);
        Ok(())
    }

    pub fn new_approval_id() -> String {
        format!("appr_{}", encode_hex(&random_ticket_id()))
    }

    pub fn list_pending(&self, now_unix_s: u64) -> Vec<PendingApproval> {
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

    pub fn get(&self, approval_id: &str) -> Option<PendingApproval> {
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
        kind: ApprovalKind,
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
            kind,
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

    pub fn set_cancelled(&self, approval_id: &str) -> Result<(), String> {
        let mut g = self.state.lock().map_err(|_| "approval lock poisoned")?;
        let item = g.items.get_mut(approval_id).ok_or("ApprovalNotFound")?;
        match item.status {
            ApprovalStatus::Pending | ApprovalStatus::Approved { .. } => {
                item.status = ApprovalStatus::Cancelled;
                Ok(())
            }
            _ => Err("cannot cancel in current state".into()),
        }
    }

    /// Atomically claims `Approved -> Executing` so concurrent calls cannot double-redeem.
    pub fn try_begin_execute(
        &self,
        approval_id: &str,
        caller: &NodeId,
        now_unix_s: u64,
    ) -> Result<(PendingApproval, Vec<u8>, [u8; 32], ApprovalKind), String> {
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
            ApprovalStatus::Cancelled => Err("ApprovalCancelled".into()),
            ApprovalStatus::Expired => Err("ApprovalExpired".into()),
            ApprovalStatus::Completed { .. } => Err("approval already completed".into()),
            ApprovalStatus::Approved {
                ticket_bytes,
                approver_pk,
                kind,
            } => {
                if eff_now >= item.expires_at_unix_s {
                    item.status = ApprovalStatus::Expired;
                    return Err("ApprovalExpired".into());
                }
                let ret = (item.clone(), ticket_bytes.clone(), *approver_pk, *kind);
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
        kind: ApprovalKind,
    ) {
        if let Ok(mut g) = self.state.lock() {
            if let Some(item) = g.items.get_mut(approval_id) {
                if matches!(item.status, ApprovalStatus::Executing) {
                    item.status = ApprovalStatus::Approved {
                        ticket_bytes,
                        approver_pk,
                        kind,
                    };
                }
            }
        }
    }

    pub fn finish_completed(&self, approval_id: &str, result: Value, lease_id: Option<String>) {
        if let Ok(mut g) = self.state.lock() {
            if let Some(item) = g.items.get_mut(approval_id) {
                item.status = ApprovalStatus::Completed { result, lease_id };
            }
        }
    }
}

/// Multi-approver `SKTK` verifier with non-burning dry-run validation and real WAL burn.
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

    pub fn revocations(&self) -> &Arc<RevocationSet> {
        &self.revocations
    }

    /// Validates an `SKTK` against any configured `approver_pk` WITHOUT burning it in the real WAL.
    pub fn dry_run_verify(
        &self,
        ticket_bytes: &[u8],
        subject: &NodeId,
        exact_topic: &str,
        now_unix_s: u64,
    ) -> Result<([u8; 32], VerifiedTicket), String> {
        let uv =
            UnverifiedTicket::decode(ticket_bytes).map_err(|e| format!("bad ticket: {e:?}"))?;
        let dry_rev = RevocationSet::new();
        dry_rev.bump_min_iat(self.revocations.min_iat_unix_s());
        let policy = VerifyPolicy::approver_default();
        for pk in &self.approver_pks {
            if let Ok(vt) = uv.verify(pk, &subject.0, now_unix_s, &policy, &dry_rev) {
                if self.revocations.is_revoked(&vt.ticket_id()) {
                    return Err("AuthDenied: ticket already burned/revoked".into());
                }
                if !vt.has_exact_pub(exact_topic) {
                    return Err(format!("AuthDenied: missing exact topic {exact_topic}"));
                }
                return Ok((*pk, vt));
            }
        }
        Err("AuthDenied: no matching approver_pk verified ticket".into())
    }

    /// Burns `FLAG_ONE_TIME` in the real `RevocationSet` WAL (`fsync`-before-execute).
    pub fn verify_and_burn(
        &self,
        ticket_bytes: &[u8],
        subject: &NodeId,
        exact_topic: &str,
        now_unix_s: u64,
    ) -> Result<([u8; 32], VerifiedTicket), String> {
        let (pk, _) = self.dry_run_verify(ticket_bytes, subject, exact_topic, now_unix_s)?;
        let uv =
            UnverifiedTicket::decode(ticket_bytes).map_err(|e| format!("bad ticket: {e:?}"))?;
        let vt = uv
            .verify(
                &pk,
                &subject.0,
                now_unix_s,
                &VerifyPolicy::approver_default(),
                &self.revocations,
            )
            .map_err(|e| format!("AuthDenied: {e:?}"))?;
        if !vt.has_exact_pub(exact_topic) {
            return Err(format!("AuthDenied: missing exact topic {exact_topic}"));
        }
        Ok((pk, vt))
    }
}
