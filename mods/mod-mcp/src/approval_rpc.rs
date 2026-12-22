use skidact_auth::{decode_hex, encode_hex};

use crate::approval::{ApprovalKind, ApprovalVerifier, PendingApproval, PendingApprovalStore};
use crate::jcs::{action_digest, action_topic, lease_digest, lease_topic};
use crate::wire::{ApprovalDecision, ApprovalInspect, ApprovalRpcReq, ApprovalRpcRes};

pub(crate) fn handle_approval_rpc(
    pending: &PendingApprovalStore,
    verifier: &ApprovalVerifier,
    req: ApprovalRpcReq,
    now_s: u64,
) -> ApprovalRpcRes {
    match req {
        ApprovalRpcReq::ListPending => {
            let items = pending
                .list_pending(now_s)
                .into_iter()
                .map(to_inspect)
                .collect();
            ApprovalRpcRes::PendingList { items }
        }
        ApprovalRpcReq::Inspect { approval_id } => match pending.get(&approval_id) {
            Some(p) => ApprovalRpcRes::Inspect {
                item: to_inspect(p),
            },
            None => ApprovalRpcRes::Err {
                message: "ApprovalNotFound".into(),
            },
        },
        ApprovalRpcReq::SubmitDecision {
            approval_id,
            decision,
        } => {
            let Some(p) = pending.get(&approval_id) else {
                return ApprovalRpcRes::Err {
                    message: "ApprovalNotFound".into(),
                };
            };
            match decision {
                ApprovalDecision::Deny => match pending.set_denied(&approval_id) {
                    Ok(()) => ApprovalRpcRes::DecisionAccepted,
                    Err(message) => ApprovalRpcRes::Err { message },
                },
                ApprovalDecision::ApproveAction { ticket_hex } => {
                    approve_action(pending, verifier, &p, &approval_id, &ticket_hex, now_s)
                }
                ApprovalDecision::ApproveLease {
                    ticket_hex,
                    max_uses,
                    lease_exp_unix_s,
                } => approve_lease(
                    pending,
                    verifier,
                    &p,
                    &approval_id,
                    &ticket_hex,
                    max_uses,
                    lease_exp_unix_s,
                    now_s,
                ),
            }
        }
    }
}

fn approve_action(
    pending: &PendingApprovalStore,
    verifier: &ApprovalVerifier,
    p: &PendingApproval,
    approval_id: &str,
    ticket_hex: &str,
    now_s: u64,
) -> ApprovalRpcRes {
    let Ok(raw) = decode_hex(ticket_hex) else {
        return ApprovalRpcRes::Err {
            message: "bad ticket_hex".into(),
        };
    };
    let d = action_digest(
        &p.peer_id,
        &p.tool_name,
        &p.schema_hash,
        &p.jcs_args,
        &p.approval_id,
    );
    let topic = action_topic(&d);
    match verifier.dry_run_verify(&raw, &p.peer_id, &topic, now_s) {
        Ok((pk, _)) => {
            match pending.set_approved(approval_id, raw, pk, ApprovalKind::OneTimeAction, now_s) {
                Ok(()) => ApprovalRpcRes::DecisionAccepted,
                Err(message) => ApprovalRpcRes::Err { message },
            }
        }
        Err(message) => ApprovalRpcRes::Err { message },
    }
}

#[allow(clippy::too_many_arguments, reason = "internal lease approval helper")]
fn approve_lease(
    pending: &PendingApprovalStore,
    verifier: &ApprovalVerifier,
    p: &PendingApproval,
    approval_id: &str,
    ticket_hex: &str,
    max_uses: u32,
    lease_exp_unix_s: u64,
    now_s: u64,
) -> ApprovalRpcRes {
    if max_uses == 0 || max_uses > crate::lease::MAX_LEASE_USES {
        return ApprovalRpcRes::Err {
            message: "invalid max_uses".into(),
        };
    }
    if lease_exp_unix_s <= now_s {
        return ApprovalRpcRes::Err {
            message: "lease_exp_unix_s already expired".into(),
        };
    }
    let Ok(raw) = decode_hex(ticket_hex) else {
        return ApprovalRpcRes::Err {
            message: "bad ticket_hex".into(),
        };
    };
    let d = lease_digest(
        &p.peer_id,
        &p.schema_hash,
        max_uses,
        lease_exp_unix_s,
        &p.approval_id,
        &[format!("tool.{}", p.tool_name)],
    );
    let topic = lease_topic(&d);
    match verifier.dry_run_verify(&raw, &p.peer_id, &topic, now_s) {
        Ok((pk, _)) => match pending.set_approved(
            approval_id,
            raw,
            pk,
            ApprovalKind::LeaseGrant {
                max_uses,
                lease_exp_unix_s,
            },
            now_s,
        ) {
            Ok(()) => ApprovalRpcRes::DecisionAccepted,
            Err(message) => ApprovalRpcRes::Err { message },
        },
        Err(message) => ApprovalRpcRes::Err { message },
    }
}

fn to_inspect(p: PendingApproval) -> ApprovalInspect {
    ApprovalInspect {
        approval_id: p.approval_id,
        peer_id_hex: p.peer_id.to_hex(),
        tool_name: p.tool_name,
        schema_hash_hex: encode_hex(&p.schema_hash),
        input_schema_jcs: p.input_schema_jcs,
        jcs_args: p.jcs_args,
        expires_at_unix_s: p.expires_at_unix_s,
        requested_lease_uses: p.requested_lease_uses,
    }
}
