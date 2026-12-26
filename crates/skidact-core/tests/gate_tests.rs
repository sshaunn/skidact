use std::sync::Arc;

use skidact_core::auth::{
    FLAG_ONE_TIME, NodeId, NodeKeypair, RevocationSet, UnverifiedTicket, random_ticket_id,
};
use skidact_core::gate::{
    ApprovalStatus, ApprovalVerifier, GateErrorKind, MAX_APPROVAL_TTL_S, PendingApproval,
    PendingApprovalStore,
};

fn mk_pending(id: &str, peer: NodeId, exp: u64) -> PendingApproval<()> {
    PendingApproval::new(id.into(), peer, "tool".into(), [0u8; 32], exp, ())
}

#[test]
fn pending_store_error_variants_and_lifecycle() {
    let approver = NodeKeypair::generate().unwrap();
    let other_approver = NodeKeypair::generate().unwrap();
    let peer = NodeKeypair::generate().unwrap().id();
    let other_peer = NodeKeypair::generate().unwrap().id();
    let store = PendingApprovalStore::new(2);

    assert!(
        PendingApprovalStore::<()>::new_approval_id()
            .unwrap()
            .starts_with("appr_")
    );
    assert_eq!(store.get("missing", 10).unwrap().map(|_| ()), None);
    assert_eq!(
        store.set_denied("missing", 10).unwrap_err().kind(),
        GateErrorKind::NotFound
    );
    assert_eq!(
        store
            .set_approved("missing", vec![], approver.id(), 10)
            .unwrap_err()
            .kind(),
        GateErrorKind::NotFound
    );
    assert_eq!(
        store
            .try_begin_execute("missing", &peer, 10)
            .unwrap_err()
            .kind(),
        GateErrorKind::NotFound
    );

    store.insert(mk_pending("a1", peer, 100), 10).unwrap();
    store.insert(mk_pending("a2", peer, 100), 10).unwrap();
    assert_eq!(
        store
            .insert(mk_pending("a3", peer, 100), 10)
            .unwrap_err()
            .kind(),
        GateErrorKind::StoreFull
    );
    assert_eq!(store.list_pending(10).unwrap().len(), 2);

    // StillPending / PeerMismatch
    assert_eq!(
        store
            .try_begin_execute("a1", &other_peer, 10)
            .unwrap_err()
            .kind(),
        GateErrorKind::PeerMismatch
    );
    assert_eq!(
        store.try_begin_execute("a1", &peer, 10).unwrap_err().kind(),
        GateErrorKind::StillPending
    );

    // Deny -> Denied / NotPending
    store.set_denied("a1", 20).unwrap();
    assert_eq!(
        store.set_denied("a1", 20).unwrap_err().kind(),
        GateErrorKind::NotPending
    );
    assert_eq!(
        store
            .set_approved("a1", vec![], approver.id(), 20)
            .unwrap_err()
            .kind(),
        GateErrorKind::NotPending
    );
    assert_eq!(
        store.try_begin_execute("a1", &peer, 20).unwrap_err().kind(),
        GateErrorKind::Denied
    );

    // Approve, revert, expire, remove
    let tik = UnverifiedTicket::issue(
        &approver,
        peer,
        random_ticket_id().unwrap(),
        10,
        200,
        FLAG_ONE_TIME,
        vec!["a.deadbeef".into()],
    )
    .unwrap();
    store
        .set_approved("a2", tik.clone(), approver.id(), 20)
        .unwrap();
    let lease = store.try_begin_execute("a2", &peer, 20).unwrap();
    store
        .revert_to_approved("a2", lease.ticket_bytes().to_vec(), lease.approver_id())
        .unwrap();
    assert_eq!(
        store
            .try_begin_execute("a2", &peer, 100)
            .unwrap_err()
            .kind(),
        GateErrorKind::Expired
    );
    assert_eq!(
        store
            .try_begin_execute("a2", &peer, 100)
            .unwrap_err()
            .kind(),
        GateErrorKind::Expired
    );
    store.remove_completed("a2").unwrap();
    assert!(store.get("a2", 100).unwrap().is_none());

    // ApprovalVerifier errors
    let rev = Arc::new(RevocationSet::new());
    let verifier = ApprovalVerifier::new(vec![approver.id()], rev);
    assert!(verifier.is_approver(&approver.id()));
    assert!(!verifier.is_approver(&other_approver.id()));
    let bad_tik_err = verifier
        .dry_run_verify(b"bad", &peer, "a.deadbeef", 20)
        .unwrap_err();
    assert_eq!(bad_tik_err.kind(), GateErrorKind::InvalidTicket);
    assert!(std::error::Error::source(&bad_tik_err).is_some());
    let wrong_tik = UnverifiedTicket::issue(
        &other_approver,
        peer,
        random_ticket_id().unwrap(),
        10,
        200,
        FLAG_ONE_TIME,
        vec!["a.deadbeef".into()],
    )
    .unwrap();
    let wrong_err = verifier
        .dry_run_verify(wrong_tik.expose_bytes(), &peer, "a.deadbeef", 20)
        .unwrap_err();
    assert_eq!(wrong_err.kind(), GateErrorKind::AuthDenied);
    assert_eq!(
        verifier
            .dry_run_verify(tik.expose_bytes(), &peer, "a.other", 20)
            .unwrap_err()
            .kind(),
        GateErrorKind::AuthDenied
    );
    assert!(!wrong_err.to_string().is_empty());
    assert!(!format!("{store:?}").is_empty());
    assert!(!format!("{verifier:?}").is_empty());
}

#[test]
fn gate_expiry_double_redeem_and_dry_run_vs_burn() {
    let approver = NodeKeypair::generate().unwrap();
    let peer = NodeKeypair::generate().unwrap().id();
    let store = PendingApprovalStore::new(4);

    store.insert(mk_pending("a1", peer, 100), 50).unwrap();
    assert!(matches!(
        store.get("a1", 100).unwrap().unwrap().status(),
        ApprovalStatus::Expired
    ));
    assert_eq!(
        store.set_denied("a1", 100).unwrap_err().kind(),
        GateErrorKind::Expired
    );

    store.insert(mk_pending("a2", peer, 200), 100).unwrap();
    let tik = UnverifiedTicket::issue(
        &approver,
        peer,
        random_ticket_id().unwrap(),
        90,
        200,
        FLAG_ONE_TIME,
        vec!["a.deadbeef".into()],
    )
    .unwrap();
    store
        .set_approved("a2", tik.clone(), approver.id(), 110)
        .unwrap();
    let _lease = store.try_begin_execute("a2", &peer, 120).unwrap();
    assert_eq!(
        store
            .try_begin_execute("a2", &peer, 120)
            .unwrap_err()
            .kind(),
        GateErrorKind::AlreadyExecuting
    );

    let rev = Arc::new(RevocationSet::new());
    let verifier = ApprovalVerifier::new(vec![approver.id()], Arc::clone(&rev));
    let approved = verifier
        .dry_run_verify(tik.expose_bytes(), &peer, "a.deadbeef", 120)
        .unwrap();
    assert!(!rev.is_revoked(&approved.ticket().ticket_id()));
    verifier
        .verify_and_burn(tik.expose_bytes(), &peer, "a.deadbeef", 120)
        .unwrap();
    assert!(rev.is_revoked(&approved.ticket().ticket_id()));
    assert_eq!(
        verifier
            .verify_and_burn(tik.expose_bytes(), &peer, "a.deadbeef", 120)
            .unwrap_err()
            .kind(),
        GateErrorKind::AuthDenied
    );
}

#[test]
fn topic_mismatch_does_not_burn_one_time_ticket() {
    let approver = NodeKeypair::generate().unwrap();
    let peer = NodeKeypair::generate().unwrap().id();
    let rev = Arc::new(RevocationSet::new());
    let verifier = ApprovalVerifier::new(vec![approver.id()], Arc::clone(&rev));
    let tik = UnverifiedTicket::issue(
        &approver,
        peer,
        random_ticket_id().unwrap(),
        90,
        200,
        FLAG_ONE_TIME,
        vec!["a.expected".into()],
    )
    .unwrap();

    // P1 #9: Mismatched topic must fail WITHOUT burning the ticket
    assert_eq!(
        verifier
            .verify_and_burn(tik.expose_bytes(), &peer, "a.wrong", 120)
            .unwrap_err()
            .kind(),
        GateErrorKind::AuthDenied
    );
    let approved = verifier
        .verify_and_burn(tik.expose_bytes(), &peer, "a.expected", 120)
        .unwrap();
    assert!(rev.is_revoked(&approved.ticket().ticket_id()));
}

#[test]
fn insert_rejects_duplicates_enforces_ttl_and_never_evicts_executing() {
    let approver = NodeKeypair::generate().unwrap();
    let peer = NodeKeypair::generate().unwrap().id();
    let store = PendingApprovalStore::new(2);

    // P1 #10: TTL enforcement
    assert_eq!(
        store
            .insert(mk_pending("past", peer, 100), 100)
            .unwrap_err()
            .kind(),
        GateErrorKind::Expired
    );
    assert_eq!(
        store
            .insert(
                mk_pending("too_long", peer, 100 + MAX_APPROVAL_TTL_S + 1),
                100
            )
            .unwrap_err()
            .kind(),
        GateErrorKind::AuthDenied
    );

    // P1 #10: Duplicate rejection
    store.insert(mk_pending("exec_id", peer, 150), 100).unwrap();
    assert_eq!(
        store
            .insert(mk_pending("exec_id", peer, 160), 100)
            .unwrap_err()
            .kind(),
        GateErrorKind::AlreadyExists
    );

    // Transition exec_id to Executing, and add a Denied item to fill capacity (2)
    let tik = UnverifiedTicket::issue(
        &approver,
        peer,
        random_ticket_id().unwrap(),
        90,
        300,
        FLAG_ONE_TIME,
        vec!["a.deadbeef".into()],
    )
    .unwrap();
    store
        .set_approved("exec_id", tik, approver.id(), 110)
        .unwrap();
    let _exec_lease = store.try_begin_execute("exec_id", &peer, 120).unwrap();

    store
        .insert(mk_pending("denied_id", peer, 220), 120)
        .unwrap();
    store.set_denied("denied_id", 120).unwrap();

    // Advance time past exec_id's expires_at (150 -> now=200):
    // insert must evict denied_id, MUST NOT evict exec_id, and succeed for new_id!
    store.insert(mk_pending("new_id", peer, 250), 200).unwrap();
    assert_eq!(
        store.get("exec_id", 200).unwrap().unwrap().status(),
        &ApprovalStatus::Executing
    );
    assert!(store.get("denied_id", 200).unwrap().is_none());

    // Store is now full with exec_id (Executing) + new_id (Pending), so a 3rd insert fails with StoreFull
    assert_eq!(
        store
            .insert(mk_pending("third", peer, 260), 200)
            .unwrap_err()
            .kind(),
        GateErrorKind::StoreFull
    );

    // M3: non-Pending insert is rejected, and stale Executing is evicted after expires_at + MAX_APPROVAL_TTL_S.
    let bad = store.get("exec_id", 200).unwrap().unwrap();
    assert_eq!(
        store.insert(bad, 200).unwrap_err().kind(),
        GateErrorKind::NotPending
    );

    let stale_cutoff = 150 + skidact_core::gate::MAX_APPROVAL_TTL_S;
    store
        .insert(
            mk_pending("after_stale", peer, stale_cutoff + 30),
            stale_cutoff,
        )
        .unwrap();
    assert!(store.get("exec_id", stale_cutoff).unwrap().is_none());
}

#[test]
fn execution_lease_drop_rolls_back_and_poison_propagates() {
    let approver = NodeKeypair::generate().unwrap();
    let peer = NodeKeypair::generate().unwrap().id();
    assert_eq!(PendingApprovalStore::<()>::new(0).capacity(), 1);
    assert_eq!(
        PendingApprovalStore::<()>::new(usize::MAX).capacity(),
        skidact_core::gate::MAX_PENDING_APPROVALS
    );

    let store = PendingApprovalStore::new(4);
    store
        .insert(mk_pending("lease_id", peer, 200), 100)
        .unwrap();
    let tik = UnverifiedTicket::issue(
        &approver,
        peer,
        random_ticket_id().unwrap(),
        90,
        200,
        FLAG_ONE_TIME,
        vec!["a.deadbeef".into()],
    )
    .unwrap();
    store
        .set_approved("lease_id", tik.clone(), approver.id(), 110)
        .unwrap();

    {
        let lease = store.try_begin_execute("lease_id", &peer, 120).unwrap();
        assert_eq!(lease.ticket_bytes(), tik.expose_bytes());
        assert_eq!(
            store.get("lease_id", 120).unwrap().unwrap().status(),
            &ApprovalStatus::Executing
        );
    }
    // Dropping lease without remove_completed rolls Executing -> Approved.
    assert!(matches!(
        store.get("lease_id", 120).unwrap().unwrap().status(),
        ApprovalStatus::Approved { .. }
    ));

    // Re-acquiring lease succeeds, and remove_completed + drop keeps it removed.
    let lease2 = store.try_begin_execute("lease_id", &peer, 121).unwrap();
    store.remove_completed("lease_id").unwrap();
    drop(lease2);
    assert!(store.get("lease_id", 121).unwrap().is_none());

    // Lock poison propagation via panicking Clone on metadata M.
    #[derive(Debug)]
    struct PanicOnClone(bool);
    impl Clone for PanicOnClone {
        fn clone(&self) -> Self {
            assert!(!self.0, "intentional poison");
            Self(false)
        }
    }
    let poisoned_store = Arc::new(PendingApprovalStore::new(4));
    poisoned_store
        .insert(
            PendingApproval::new(
                "p1".into(),
                peer,
                "tool".into(),
                [0u8; 32],
                200,
                PanicOnClone(true),
            ),
            100,
        )
        .unwrap();
    let ps_c = Arc::clone(&poisoned_store);
    let _ = std::thread::spawn(move || {
        let _ = ps_c.list_pending(100);
    })
    .join();
    assert_eq!(
        poisoned_store.list_pending(100).unwrap_err().kind(),
        GateErrorKind::LockPoisoned
    );
    assert_eq!(
        poisoned_store.get("p1", 100).unwrap_err().kind(),
        GateErrorKind::LockPoisoned
    );
    assert_eq!(
        poisoned_store
            .revert_to_approved("p1", vec![], approver.id())
            .unwrap_err()
            .kind(),
        GateErrorKind::LockPoisoned
    );
    assert_eq!(
        poisoned_store.remove_completed("p1").unwrap_err().kind(),
        GateErrorKind::LockPoisoned
    );
}

#[test]
fn execution_lease_mark_burned_and_complete_regression() {
    let approver = NodeKeypair::generate().unwrap();
    let peer = NodeKeypair::generate().unwrap().id();
    let store = PendingApprovalStore::new(4);

    // 1. mark_burned() flips drop action from revert-to-approved to remove-completed.
    store.insert(mk_pending("b1", peer, 200), 100).unwrap();
    store
        .set_approved("b1", vec![1, 2, 3], approver.id(), 100)
        .unwrap();
    let mut lease_burned = store.try_begin_execute("b1", &peer, 100).unwrap();
    lease_burned.mark_burned();
    drop(lease_burned);
    assert!(store.get("b1", 100).unwrap().is_none());

    // 2. complete() atomically removes entry, disarms rollback, and returns owned PendingApproval.
    store.insert(mk_pending("c1", peer, 200), 100).unwrap();
    store
        .set_approved("c1", vec![4, 5, 6], approver.id(), 100)
        .unwrap();
    let lease_complete = store.try_begin_execute("c1", &peer, 100).unwrap();
    let owned = lease_complete.complete().unwrap();
    assert_eq!(owned.approval_id(), "c1");
    assert!(store.get("c1", 100).unwrap().is_none());
}
