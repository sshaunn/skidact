use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use skidact_auth::{
    encode_hex, random_ticket_id, NodeId, RevocationSet, UnverifiedTicket, VerifiedTicket,
    VerifyPolicy,
};

pub const MAX_PENDING_APPROVALS: usize = 64;
pub const MAX_APPROVAL_TTL_S: u64 = 120;

/// Unified capability grant: `args_hash = Some(h)` pins exact arguments (`max_uses = 1` for one-shot);
/// `args_hash = None` grants a schema-pinned multi-use lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityGrant {
    pub args_hash: Option<[u8; 32]>,
    pub max_uses: u32,
    pub exp_unix_s: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ApprovalKind {
    OneTimeAction,
    LeaseGrant {
        max_uses: u32,
        lease_exp_unix_s: u64,
    },
}

impl ApprovalKind {
    pub fn to_grant(self, args_hash: [u8; 32], default_exp_unix_s: u64) -> CapabilityGrant {
        match self {
            Self::OneTimeAction => CapabilityGrant {
                args_hash: Some(args_hash),
                max_uses: 1,
                exp_unix_s: default_exp_unix_s,
            },
            Self::LeaseGrant {
                max_uses,
                lease_exp_unix_s,
            } => CapabilityGrant {
                args_hash: None,
                max_uses,
                exp_unix_s: lease_exp_unix_s,
            },
        }
    }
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
    Expired,
}

pub type BeginExecuteOk<M> = (PendingApproval<M>, Vec<u8>, [u8; 32], ApprovalKind);

/// Protocol-agnostic pending approval item carrying caller-supplied opaque metadata `M`.
#[derive(Debug, Clone)]
pub struct PendingApproval<M = ()> {
    pub approval_id: String,
    pub peer_id: NodeId,
    pub action_name: String,
    pub schema_hash: [u8; 32],
    pub args_hash: [u8; 32],
    pub expires_at_unix_s: u64,
    pub requested_lease_uses: Option<u32>,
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

    pub fn new_approval_id() -> String {
        format!("appr_{}", encode_hex(&random_ticket_id()))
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

    pub fn remove_completed(&self, approval_id: &str) {
        if let Ok(mut g) = self.state.lock() {
            g.items.remove(approval_id);
        }
    }
}

fn approver_verify_policy() -> VerifyPolicy {
    VerifyPolicy {
        max_ttl_s: 300,
        max_clock_skew_s: 30,
        min_iat_unix_s: 0,
        require_one_time_only: true,
        forbid_wildcards: true,
        forbid_sub: true,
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
        let pk = uv.issuer_pk();
        if !self.approver_pks.contains(&pk) {
            return Err("AuthDenied: no matching approver_pk verified ticket".into());
        }
        let dry_rev = RevocationSet::new();
        dry_rev
            .bump_min_iat(self.revocations.min_iat_unix_s())
            .map_err(|e| format!("AuthDenied: {e:?}"))?;
        let policy = approver_verify_policy();
        let vt = uv
            .verify(&pk, &subject.0, now_unix_s, &policy, &dry_rev)
            .map_err(|e| format!("AuthDenied: {e:?}"))?;
        if self.revocations.is_revoked(&vt.ticket_id()) {
            return Err("AuthDenied: ticket already burned/revoked".into());
        }
        if !vt.has_exact_pub(exact_topic) {
            return Err(format!("AuthDenied: missing exact topic {exact_topic}"));
        }
        Ok((pk, vt))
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
                &approver_verify_policy(),
                &self.revocations,
            )
            .map_err(|e| format!("AuthDenied: {e:?}"))?;
        if !vt.has_exact_pub(exact_topic) {
            return Err(format!("AuthDenied: missing exact topic {exact_topic}"));
        }
        Ok((pk, vt))
    }
}
