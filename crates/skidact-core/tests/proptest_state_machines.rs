use std::collections::{BTreeMap, HashMap};

use proptest::prelude::*;
use skidact_core::SecretBytes;
use skidact_core::auth::{
    AuthErrorKind, FLAG_ONE_TIME, NodeId, NodeKeypair, RevocationSet, TicketId, UnverifiedTicket,
    VerifyOptions,
};
use skidact_core::gate::{
    ApprovalStatus, ExecutionLease, GateErrorKind, MAX_APPROVAL_TTL_S, PendingApproval,
    PendingApprovalStore,
};

const MAX_CLOCK_SKEW_S: u64 = 30;
const BASE_NOW: u64 = 1_700_000_000;

fn is_live(exp: u64, eff_now: u64) -> bool {
    exp.saturating_add(MAX_CLOCK_SKEW_S) > eff_now
}

#[derive(Debug, Clone)]
enum RevOp {
    Revoke {
        id_idx: u8,
        exp_offset: i64,
        now_offset: i64,
    },
    VerifyBurn {
        id_idx: u8,
        iat_offset: i64,
        ttl: u64,
        now_offset: i64,
        one_time: bool,
    },
    CheckRevoked {
        id_idx: u8,
    },
}

fn arb_rev_op() -> impl Strategy<Value = RevOp> {
    prop_oneof![
        (0u8..12, -60i64..300, -100i64..300).prop_map(|(id_idx, exp_offset, now_offset)| {
            RevOp::Revoke {
                id_idx,
                exp_offset,
                now_offset,
            }
        }),
        (0u8..12, -60i64..60, 1u64..300, -100i64..300, any::<bool>()).prop_map(
            |(id_idx, iat_offset, ttl, now_offset, one_time)| RevOp::VerifyBurn {
                id_idx,
                iat_offset,
                ttl,
                now_offset,
                one_time,
            }
        ),
        (0u8..12).prop_map(|id_idx| RevOp::CheckRevoked { id_idx }),
    ]
}

fn ticket_id_for(idx: u8) -> TicketId {
    TicketId::from_bytes([idx; 16])
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn revocation_set_state_machine_matches_model(
        cap in 1usize..=6,
        ops in prop::collection::vec(arb_rev_op(), 1..=60)
    ) {
        let issuer = NodeKeypair::generate().unwrap();
        let peer = NodeKeypair::generate().unwrap();
        let rev = RevocationSet::with_capacity(cap);

        let mut model_hw = 0u64;
        let mut model_entries: HashMap<TicketId, u64> = HashMap::new();

        for op in ops {
            match op {
                RevOp::Revoke { id_idx, exp_offset, now_offset } => {
                    let id = ticket_id_for(id_idx);
                    let now = BASE_NOW.saturating_add_signed(now_offset);
                    let exp = BASE_NOW.saturating_add_signed(exp_offset);

                    let eff_now = model_hw.max(now);
                    let mut live_count = 0usize;
                    let mut already_live = false;
                    for (&k, &e) in &model_entries {
                        if is_live(e, eff_now) {
                            if k == id {
                                already_live = true;
                                break;
                            }
                            live_count += 1;
                        }
                    }

                    let res = rev.revoke(id, exp, now);
                    if already_live {
                        prop_assert!(res.is_ok());
                    } else if live_count >= cap {
                        prop_assert_eq!(res.unwrap_err().kind(), AuthErrorKind::RevocationFull);
                    } else {
                        prop_assert!(res.is_ok());
                        model_hw = eff_now;
                        model_entries.retain(|_, &mut e| is_live(e, eff_now));
                        model_entries.insert(id, exp);
                    }
                }
                RevOp::VerifyBurn { id_idx, iat_offset, ttl, now_offset, one_time } => {
                    let id = ticket_id_for(id_idx);
                    let iat = BASE_NOW.saturating_add_signed(iat_offset);
                    let exp = iat + ttl;
                    let now = BASE_NOW.saturating_add_signed(now_offset);
                    let flags = if one_time { FLAG_ONE_TIME } else { 0 };

                    let raw = UnverifiedTicket::issue(
                        &issuer,
                        peer.id(),
                        id,
                        iat,
                        exp,
                        flags,
                        vec!["mcp".into()],
                    ).unwrap();
                    let unverified = UnverifiedTicket::decode(raw.expose_bytes()).unwrap();
                    let res = unverified.verify(
                        &issuer.id(),
                        &peer.id(),
                        now,
                        &rev,
                        VerifyOptions::new().require_one_time(one_time).burn(one_time),
                    );

                    let eff_now = now.max(model_hw);
                    if model_entries.contains_key(&id) {
                        prop_assert_eq!(res.unwrap_err().kind(), AuthErrorKind::RevokedOrReplayed);
                    } else if iat > eff_now.saturating_add(MAX_CLOCK_SKEW_S) {
                        prop_assert_eq!(res.unwrap_err().kind(), AuthErrorKind::NotYetValid);
                    } else if eff_now >= exp {
                        prop_assert_eq!(res.unwrap_err().kind(), AuthErrorKind::Expired);
                    } else if one_time {
                        let live_count = model_entries.values().filter(|&&e| is_live(e, eff_now)).count();
                        if live_count >= cap {
                            prop_assert_eq!(res.unwrap_err().kind(), AuthErrorKind::RevocationFull);
                        } else {
                            prop_assert!(res.is_ok());
                            model_hw = eff_now;
                            model_entries.retain(|_, &mut e| is_live(e, eff_now));
                            model_entries.insert(id, exp);
                        }
                    } else {
                        prop_assert!(res.is_ok());
                    }
                }
                RevOp::CheckRevoked { id_idx } => {
                    let id = ticket_id_for(id_idx);
                    prop_assert_eq!(rev.is_revoked(&id), model_entries.contains_key(&id));
                }
            }

            // Global invariants after every step:
            prop_assert_eq!(rev.high_water_unix_s(), model_hw);
            let live_count = model_entries.values().filter(|&&e| is_live(e, model_hw)).count();
            prop_assert!(live_count <= cap);
        }
    }
}

#[derive(Debug, Clone)]
enum GateOp {
    Insert {
        id_idx: u8,
        peer_idx: u8,
        ttl_offset: i64,
        now_offset: i64,
    },
    Approve {
        id_idx: u8,
        now_offset: i64,
    },
    Deny {
        id_idx: u8,
        now_offset: i64,
    },
    BeginExecute {
        id_idx: u8,
        caller_idx: u8,
        now_offset: i64,
    },
    DropLease {
        lease_idx: usize,
    },
    RevertLease {
        lease_idx: usize,
    },
    CompleteLease {
        lease_idx: usize,
    },
    Get {
        id_idx: u8,
        now_offset: i64,
    },
    ListPending {
        now_offset: i64,
    },
}

fn arb_gate_op() -> impl Strategy<Value = GateOp> {
    prop_oneof![
        (0u8..8, 0u8..3, -20i64..160, -20i64..200).prop_map(
            |(id_idx, peer_idx, ttl_offset, now_offset)| GateOp::Insert {
                id_idx,
                peer_idx,
                ttl_offset,
                now_offset,
            }
        ),
        (0u8..8, -20i64..200)
            .prop_map(|(id_idx, now_offset)| GateOp::Approve { id_idx, now_offset }),
        (0u8..8, -20i64..200).prop_map(|(id_idx, now_offset)| GateOp::Deny { id_idx, now_offset }),
        (0u8..8, 0u8..3, -20i64..200).prop_map(|(id_idx, caller_idx, now_offset)| {
            GateOp::BeginExecute {
                id_idx,
                caller_idx,
                now_offset,
            }
        }),
        (0usize..8).prop_map(|lease_idx| GateOp::DropLease { lease_idx }),
        (0usize..8).prop_map(|lease_idx| GateOp::RevertLease { lease_idx }),
        (0usize..8).prop_map(|lease_idx| GateOp::CompleteLease { lease_idx }),
        (0u8..8, -20i64..200).prop_map(|(id_idx, now_offset)| GateOp::Get { id_idx, now_offset }),
        (-20i64..200).prop_map(|now_offset| GateOp::ListPending { now_offset }),
    ]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ModelStatus {
    Pending,
    Approved,
    Executing,
    Denied,
    Expired,
}

#[derive(Debug, Clone)]
struct ModelItem {
    peer_idx: u8,
    expires_at: u64,
    status: ModelStatus,
}

fn approval_id_for(idx: u8) -> String {
    format!("appr_{idx:02x}")
}

fn peer_id_for(idx: u8) -> NodeId {
    NodeId::from_bytes([idx.wrapping_add(1); 32])
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn pending_approval_store_state_machine_matches_model(
        cap in 1usize..=5,
        ops in prop::collection::vec(arb_gate_op(), 1..=60)
    ) {
        let store: PendingApprovalStore<()> = PendingApprovalStore::new(cap);
        let approver = NodeId::from_bytes([0xEE; 32]);
        let mut model_hw = 0u64;
        let mut model_items: BTreeMap<String, ModelItem> = BTreeMap::new();
        let mut active_leases: Vec<(String, ExecutionLease<()>)> = Vec::new();

        for op in ops {
            match op {
                GateOp::Insert { id_idx, peer_idx, ttl_offset, now_offset } => {
                    let id = approval_id_for(id_idx);
                    let now = BASE_NOW.saturating_add_signed(now_offset);
                    let exp = now.saturating_add_signed(ttl_offset);
                    let item = PendingApproval::new(
                        id.clone(),
                        peer_id_for(peer_idx),
                        "tool".into(),
                        [0u8; 32],
                        exp,
                        (),
                    );

                    model_hw = model_hw.max(now);
                    let eff_now = model_hw;
                    model_items.retain(|_, v| match v.status {
                        ModelStatus::Executing => {
                            v.expires_at.saturating_add(MAX_APPROVAL_TTL_S) > eff_now
                        }
                        ModelStatus::Denied | ModelStatus::Expired => false,
                        ModelStatus::Pending | ModelStatus::Approved => v.expires_at > eff_now,
                    });

                    let res = store.insert(item, now);
                    if model_items.contains_key(&id) {
                        prop_assert_eq!(res.unwrap_err().kind(), GateErrorKind::AlreadyExists);
                    } else if exp <= eff_now {
                        prop_assert_eq!(res.unwrap_err().kind(), GateErrorKind::Expired);
                    } else if exp - eff_now > MAX_APPROVAL_TTL_S {
                        prop_assert_eq!(res.unwrap_err().kind(), GateErrorKind::AuthDenied);
                    } else if model_items.len() >= cap {
                        prop_assert_eq!(res.unwrap_err().kind(), GateErrorKind::StoreFull);
                    } else {
                        prop_assert!(res.is_ok());
                        model_items.insert(id, ModelItem {
                            peer_idx,
                            expires_at: exp,
                            status: ModelStatus::Pending,
                        });
                    }
                }
                GateOp::Approve { id_idx, now_offset } => {
                    let id = approval_id_for(id_idx);
                    let now = BASE_NOW.saturating_add_signed(now_offset);
                    model_hw = model_hw.max(now);
                    let eff_now = model_hw;
                    let res = store.set_approved(&id, SecretBytes::new(vec![1, 2, 3]), approver, now);
                    match model_items.get_mut(&id) {
                        None => prop_assert_eq!(res.unwrap_err().kind(), GateErrorKind::NotFound),
                        Some(m) if eff_now >= m.expires_at => {
                            m.status = ModelStatus::Expired;
                            prop_assert_eq!(res.unwrap_err().kind(), GateErrorKind::Expired);
                        }
                        Some(m) if m.status != ModelStatus::Pending => {
                            prop_assert_eq!(res.unwrap_err().kind(), GateErrorKind::NotPending);
                        }
                        Some(m) => {
                            prop_assert!(res.is_ok());
                            m.status = ModelStatus::Approved;
                        }
                    }
                }
                GateOp::Deny { id_idx, now_offset } => {
                    let id = approval_id_for(id_idx);
                    let now = BASE_NOW.saturating_add_signed(now_offset);
                    model_hw = model_hw.max(now);
                    let eff_now = model_hw;
                    let res = store.set_denied(&id, now);
                    match model_items.get_mut(&id) {
                        None => prop_assert_eq!(res.unwrap_err().kind(), GateErrorKind::NotFound),
                        Some(m) if eff_now >= m.expires_at => {
                            m.status = ModelStatus::Expired;
                            prop_assert_eq!(res.unwrap_err().kind(), GateErrorKind::Expired);
                        }
                        Some(m) if m.status != ModelStatus::Pending => {
                            prop_assert_eq!(res.unwrap_err().kind(), GateErrorKind::NotPending);
                        }
                        Some(m) => {
                            prop_assert!(res.is_ok());
                            m.status = ModelStatus::Denied;
                        }
                    }
                }
                GateOp::BeginExecute { id_idx, caller_idx, now_offset } => {
                    let id = approval_id_for(id_idx);
                    let caller = peer_id_for(caller_idx);
                    let now = BASE_NOW.saturating_add_signed(now_offset);
                    model_hw = model_hw.max(now);
                    let eff_now = model_hw;
                    let res = store.try_begin_execute(&id, &caller, now);
                    match model_items.get_mut(&id) {
                        None => prop_assert_eq!(res.unwrap_err().kind(), GateErrorKind::NotFound),
                        Some(m) if m.peer_idx != caller_idx => {
                            prop_assert_eq!(res.unwrap_err().kind(), GateErrorKind::PeerMismatch);
                        }
                        Some(m) => match m.status {
                            ModelStatus::Pending => prop_assert_eq!(res.unwrap_err().kind(), GateErrorKind::StillPending),
                            ModelStatus::Executing => prop_assert_eq!(res.unwrap_err().kind(), GateErrorKind::AlreadyExecuting),
                            ModelStatus::Denied => prop_assert_eq!(res.unwrap_err().kind(), GateErrorKind::Denied),
                            ModelStatus::Expired => prop_assert_eq!(res.unwrap_err().kind(), GateErrorKind::Expired),
                            ModelStatus::Approved => {
                                if eff_now >= m.expires_at {
                                    m.status = ModelStatus::Expired;
                                    prop_assert_eq!(res.unwrap_err().kind(), GateErrorKind::Expired);
                                } else {
                                    let lease = res.expect("valid approved item must yield lease");
                                    m.status = ModelStatus::Executing;
                                    active_leases.push((id, lease));
                                }
                            }
                        }
                    }
                }
                GateOp::DropLease { lease_idx } => {
                    if !active_leases.is_empty() {
                        let idx = lease_idx % active_leases.len();
                        let (id, lease) = active_leases.remove(idx);
                        drop(lease);
                        if let Some(m) = model_items.get_mut(&id)
                            && m.status == ModelStatus::Executing
                        {
                            m.status = ModelStatus::Approved;
                        }
                    }
                }
                GateOp::RevertLease { lease_idx } => {
                    if !active_leases.is_empty() {
                        let idx = lease_idx % active_leases.len();
                        let (id, lease) = active_leases.remove(idx);
                        let _ = lease.into_approval();
                        store.revert_to_approved(&id, SecretBytes::new(vec![1, 2, 3]), approver).unwrap();
                        if let Some(m) = model_items.get_mut(&id)
                            && m.status == ModelStatus::Executing
                        {
                            m.status = ModelStatus::Approved;
                        }
                    }
                }
                GateOp::CompleteLease { lease_idx } => {
                    if !active_leases.is_empty() {
                        let idx = lease_idx % active_leases.len();
                        let (id, lease) = active_leases.remove(idx);
                        store.remove_completed(&id).unwrap();
                        drop(lease);
                        model_items.remove(&id);
                    }
                }
                GateOp::Get { id_idx, now_offset } => {
                    let id = approval_id_for(id_idx);
                    let now = BASE_NOW.saturating_add_signed(now_offset);
                    model_hw = model_hw.max(now);
                    let eff_now = model_hw;
                    let got = store.get(&id, now).unwrap();
                    match (got, model_items.get_mut(&id)) {
                        (None, None) => {}
                        (Some(item), Some(m)) => {
                            if matches!(m.status, ModelStatus::Pending | ModelStatus::Approved)
                                && eff_now >= m.expires_at
                            {
                                m.status = ModelStatus::Expired;
                            }
                            let expected_match = matches!(
                                (item.status(), m.status),
                                (ApprovalStatus::Pending, ModelStatus::Pending)
                                    | (ApprovalStatus::Approved { .. }, ModelStatus::Approved)
                                    | (ApprovalStatus::Executing, ModelStatus::Executing)
                                    | (ApprovalStatus::Denied, ModelStatus::Denied)
                                    | (ApprovalStatus::Expired, ModelStatus::Expired)
                            );
                            prop_assert!(expected_match);
                        }
                        _ => prop_assert!(false, "model/store presence mismatch"),
                    }
                }
                GateOp::ListPending { now_offset } => {
                    let now = BASE_NOW.saturating_add_signed(now_offset);
                    model_hw = model_hw.max(now);
                    let eff_now = model_hw;
                    let listed = store.list_pending(now).unwrap();
                    let expected_ids: Vec<String> = model_items
                        .iter()
                        .filter(|(_, v)| v.status == ModelStatus::Pending && v.expires_at > eff_now)
                        .map(|(k, _)| k.clone())
                        .collect();
                    let actual_ids: Vec<String> =
                        listed.iter().map(|i| i.approval_id().to_owned()).collect();
                    prop_assert_eq!(actual_ids, expected_ids);
                }
            }

            prop_assert!(model_items.len() <= cap);
        }
    }
}
