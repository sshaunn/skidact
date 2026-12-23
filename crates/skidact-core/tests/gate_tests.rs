use std::sync::Arc;

use skidact_core::auth::{
    random_ticket_id, NodeId, NodeKeypair, RevocationSet, UnverifiedTicket, FLAG_ONE_TIME,
};
use skidact_core::gate::{
    ApprovalStatus, ApprovalVerifier, GateError, PendingApproval, PendingApprovalStore,
};

fn mk_pending(id: &str, peer: NodeId, exp: u64) -> PendingApproval<()> {
    PendingApproval {
        approval_id: id.into(),
        peer_id: peer,
        action_name: "tool".into(),
        schema_hash: [0u8; 32],
        expires_at_unix_s: exp,
        meta: (),
        status: ApprovalStatus::Pending,
    }
}

#[test]
fn pending_store_error_variants_and_lifecycle() {
    let approver = NodeKeypair::generate();
    let other_approver = NodeKeypair::generate();
    let peer = NodeKeypair::generate().id();
    let other_peer = NodeKeypair::generate().id();
    let store = PendingApprovalStore::new(2);

    assert!(PendingApprovalStore::<()>::new_approval_id().starts_with("appr_"));
    assert_eq!(store.get("missing", 10).map(|_| ()), None);
    assert_eq!(store.set_denied("missing", 10), Err(GateError::NotFound));
    assert_eq!(
        store.set_approved("missing", vec![], approver.id().0, 10),
        Err(GateError::NotFound)
    );
    assert_eq!(
        store.try_begin_execute("missing", &peer, 10).unwrap_err(),
        GateError::NotFound
    );

    store.insert(mk_pending("a1", peer, 100), 10).unwrap();
    store.insert(mk_pending("a2", peer, 100), 10).unwrap();
    assert_eq!(
        store.insert(mk_pending("a3", peer, 100), 10),
        Err(GateError::StoreFull)
    );
    assert_eq!(store.list_pending(10).len(), 2);

    // StillPending / PeerMismatch
    assert_eq!(
        store.try_begin_execute("a1", &other_peer, 10).unwrap_err(),
        GateError::PeerMismatch
    );
    assert_eq!(
        store.try_begin_execute("a1", &peer, 10).unwrap_err(),
        GateError::StillPending
    );

    // Deny -> Denied / NotPending
    store.set_denied("a1", 20).unwrap();
    assert_eq!(store.set_denied("a1", 20), Err(GateError::NotPending));
    assert_eq!(
        store.set_approved("a1", vec![], approver.id().0, 20),
        Err(GateError::NotPending)
    );
    assert_eq!(
        store.try_begin_execute("a1", &peer, 20).unwrap_err(),
        GateError::Denied
    );

    // Approve, revert, expire, remove
    let tik = UnverifiedTicket::issue(
        &approver,
        peer.0,
        random_ticket_id(),
        10,
        200,
        FLAG_ONE_TIME,
        vec!["a.deadbeef".into()],
    )
    .unwrap();
    store
        .set_approved("a2", tik.clone(), approver.id().0, 20)
        .unwrap();
    let (_, t, pk) = store.try_begin_execute("a2", &peer, 20).unwrap();
    store.revert_to_approved("a2", t, pk);
    assert_eq!(
        store.try_begin_execute("a2", &peer, 100).unwrap_err(),
        GateError::Expired
    );
    assert_eq!(
        store.try_begin_execute("a2", &peer, 100).unwrap_err(),
        GateError::Expired
    );
    store.remove_completed("a2");
    assert!(store.get("a2", 100).is_none());

    // ApprovalVerifier errors
    let rev = Arc::new(RevocationSet::new());
    let verifier = ApprovalVerifier::new(vec![approver.id().0], rev);
    assert!(verifier.is_approver(&approver.id().0));
    assert!(!verifier.is_approver(&other_approver.id().0));
    assert!(matches!(
        verifier.dry_run_verify(b"bad", &peer, "a.deadbeef", 20),
        Err(GateError::InvalidTicket(_))
    ));
    let wrong_tik = UnverifiedTicket::issue(
        &other_approver,
        peer.0,
        random_ticket_id(),
        10,
        200,
        FLAG_ONE_TIME,
        vec!["a.deadbeef".into()],
    )
    .unwrap();
    assert!(matches!(
        verifier.dry_run_verify(&wrong_tik, &peer, "a.deadbeef", 20),
        Err(GateError::AuthDenied(_))
    ));
    assert!(matches!(
        verifier.dry_run_verify(&tik, &peer, "a.other", 20),
        Err(GateError::AuthDenied(_))
    ));
    assert!(!GateError::StoreFull.to_string().is_empty());
}
