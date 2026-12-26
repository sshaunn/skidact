//! Runnable example: Canonical JSON + Ed25519 keypair + SKTK v2 issue/verify/burn + ExecutionLease.

use std::sync::Arc;

use skidact_core::auth::{
    FLAG_ONE_TIME, NodeKeypair, RevocationSet, TicketId, UnverifiedTicket, random_ticket_id,
};
use skidact_core::canonical::{action_digest, action_topic, canonicalize_json_str, schema_hash};
use skidact_core::gate::{ApprovalVerifier, PendingApproval, PendingApprovalStore};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Canonicalize schema & arguments deterministically (RFC 8785 profile).
    let schema = r#"{"type":"object","properties":{"n":{"type":"number"}}}"#;
    let sh = schema_hash(schema)?;
    let canon_args = canonicalize_json_str(r#"{"n": 1.0, "a": -0.0}"#)?;
    assert_eq!(canon_args, r#"{"a":0,"n":1}"#);

    // 2. Generate ephemeral Ed25519 identities for approver (issuer) and executor (subject).
    let approver = NodeKeypair::generate()?;
    let executor = NodeKeypair::generate()?;
    let now_s: u64 = 1_700_000_000;

    // 3. Create a pending approval and compute its domain-separated action topic.
    let approval_id = PendingApprovalStore::<()>::new_approval_id()?;
    let digest = action_digest(&executor.id(), "demo.ping", &sh, &canon_args, &approval_id)?;
    let topic = action_topic(&digest);

    let store = PendingApprovalStore::new(16);
    let pending = PendingApproval::new(
        approval_id.clone(),
        executor.id(),
        "demo.ping".to_owned(),
        sh,
        now_s + 60,
        (),
    );
    store.insert(pending, now_s)?;

    // 4. Issue a one-time SKTK v2 ticket bound to the exact action topic.
    let tid: TicketId = random_ticket_id()?;
    let raw_ticket = UnverifiedTicket::issue(
        &approver,
        executor.id(),
        tid,
        now_s,
        now_s + 60,
        FLAG_ONE_TIME,
        vec![topic.clone()],
    )?;
    store.set_approved(&approval_id, raw_ticket, approver.id(), now_s)?;

    // 5. Acquire ExecutionLease, verify & burn the one-time ticket, then complete the lease.
    let mut lease = store.try_begin_execute(&approval_id, &executor.id(), now_s)?;
    let revocations = Arc::new(RevocationSet::new());
    let verifier = ApprovalVerifier::new(vec![approver.id()], Arc::clone(&revocations));

    let ticket_copy = lease.ticket_secret().clone();
    let verified = verifier.verify_and_burn(lease.ticket_bytes(), &executor.id(), &topic, now_s)?;
    assert_eq!(verified.approver_id(), approver.id());
    assert!(verified.ticket().can_pub(&topic));

    lease.mark_burned();
    let completed = lease.complete()?;
    assert_eq!(completed.approval_id(), approval_id);

    // 6. Replay of the burned one-time ticket must be rejected.
    let replay = verifier.dry_run_verify(ticket_copy.expose_bytes(), &executor.id(), &topic, now_s);
    assert!(replay.is_err());

    Ok(())
}
