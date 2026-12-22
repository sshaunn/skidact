use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use mod_gate::{
    verify_receipt_chain, ApprovalKind, ApprovalStatus, ApprovalVerifier, CapabilityGrant,
    CapabilityLease, CapabilityLeaseWal, ExecutionReceiptLog, PendingApproval,
    PendingApprovalStore, ReceiptError, ReceiptInput, MAX_LEASE_USES,
};
use skidact_auth::{random_ticket_id, NodeKeypair, RevocationSet, UnverifiedTicket, FLAG_ONE_TIME};
use tempfile::TempDir;

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[test]
fn approval_store_lifecycle_capability_grant_and_verifier() {
    let now = now_s();
    let host_kp = NodeKeypair::generate();
    let app_kp = NodeKeypair::generate();
    let cli_kp = NodeKeypair::generate();

    let rev = Arc::new(RevocationSet::new());
    let verifier = ApprovalVerifier::new(vec![app_kp.id().0], Arc::clone(&rev));
    let store: PendingApprovalStore<String> = PendingApprovalStore::new(4);

    let aid = PendingApprovalStore::<String>::new_approval_id();
    let args_hash = [0xAAu8; 32];
    let schema_hash = [0xBBu8; 32];
    store
        .insert(
            PendingApproval {
                approval_id: aid.clone(),
                peer_id: cli_kp.id(),
                action_name: "write_note".into(),
                schema_hash,
                args_hash,
                expires_at_unix_s: now + 60,
                requested_lease_uses: None,
                meta: "opaque-meta".into(),
                status: ApprovalStatus::Pending,
            },
            now,
        )
        .unwrap();

    assert_eq!(store.list_pending(now).len(), 1);
    assert_eq!(store.get(&aid).unwrap().meta, "opaque-meta");

    let tid = random_ticket_id();
    let topic = "act.write_note";
    let tik = UnverifiedTicket::issue(
        &app_kp,
        cli_kp.id().0,
        tid,
        now,
        now + 60,
        FLAG_ONE_TIME,
        vec![topic.into()],
        vec![],
    )
    .unwrap();

    // Dry-run does NOT burn the one-time ticket.
    let (pk, _) = verifier
        .dry_run_verify(&tik, &cli_kp.id(), topic, now)
        .unwrap();
    assert_eq!(pk, app_kp.id().0);
    assert!(!rev.is_revoked(&tid));

    // Approve & atomic Executing transition.
    let kind = ApprovalKind::OneTimeAction;
    assert_eq!(
        kind.to_grant(args_hash, now + 60),
        CapabilityGrant {
            args_hash: Some(args_hash),
            max_uses: 1,
            exp_unix_s: now + 60,
        }
    );
    store
        .set_approved(&aid, tik.clone(), pk, kind, now)
        .unwrap();
    let (item, t_bytes, _, _) = store.try_begin_execute(&aid, &cli_kp.id(), now).unwrap();
    assert_eq!(item.approval_id, aid);
    assert!(store.try_begin_execute(&aid, &cli_kp.id(), now).is_err());

    // Revert back to Approved, then verify wrong caller fails, then burn on real WAL.
    store.revert_to_approved(&aid, t_bytes, pk, kind);
    assert!(store.try_begin_execute(&aid, &host_kp.id(), now).is_err());
    let (_, t_bytes, _, _) = store.try_begin_execute(&aid, &cli_kp.id(), now).unwrap();
    verifier
        .verify_and_burn(&t_bytes, &cli_kp.id(), topic, now)
        .unwrap();
    // Second burn / replay fails.
    assert!(verifier
        .verify_and_burn(&t_bytes, &cli_kp.id(), topic, now)
        .is_err());
    store.remove_completed(&aid);
    assert!(store.get(&aid).is_none());

    // Denied & expired branches.
    let aid2 = PendingApprovalStore::<String>::new_approval_id();
    store
        .insert(
            PendingApproval {
                approval_id: aid2.clone(),
                peer_id: cli_kp.id(),
                action_name: "op2".into(),
                schema_hash,
                args_hash,
                expires_at_unix_s: now + 60,
                requested_lease_uses: Some(3),
                meta: "m2".into(),
                status: ApprovalStatus::Pending,
            },
            now,
        )
        .unwrap();
    store.set_denied(&aid2).unwrap();
    assert!(store.try_begin_execute(&aid2, &cli_kp.id(), now).is_err());

    let aid3 = PendingApprovalStore::<String>::new_approval_id();
    store
        .insert(
            PendingApproval {
                approval_id: aid3.clone(),
                peer_id: cli_kp.id(),
                action_name: "op3".into(),
                schema_hash,
                args_hash,
                expires_at_unix_s: now + 10,
                requested_lease_uses: None,
                meta: "m3".into(),
                status: ApprovalStatus::Pending,
            },
            now,
        )
        .unwrap();
    assert!(store
        .set_approved(&aid3, tik, pk, ApprovalKind::OneTimeAction, now + 11)
        .is_err());
}

#[test]
fn lease_wal_compaction_args_hash_pinning_and_receipt_chain() {
    let tmp = TempDir::new().unwrap();
    std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let wal_path = tmp.path().join("leases.jsonl");
    let rec_path = tmp.path().join("receipts.jsonl");
    let now = now_s();
    let cli = NodeKeypair::generate().id();
    let other = NodeKeypair::generate().id();
    let sh = [0x11u8; 32];
    let ah = [0x22u8; 32];

    {
        let wal = CapabilityLeaseWal::open(&wal_path).unwrap();
        wal.can_mint(now + 100, now).unwrap();
        assert!(wal.can_mint(now, now).is_err());

        // Single-use lease via mint_and_consume_first leaves 0 remaining, skips WAL write.
        let one = CapabilityLease {
            lease_id: "l_one".into(),
            peer_id: cli.0,
            exact_topics: vec!["tool.a".into()],
            schema_hash: sh,
            args_hash: Some(ah),
            remaining_uses: 1,
            expires_at_unix_s: now + 100,
        };
        assert_eq!(one.grant().args_hash, Some(ah));
        wal.mint_and_consume_first(one, now).unwrap();

        // Multi-use schema-pinned lease (3 -> 2 remaining).
        let multi = CapabilityLease {
            lease_id: "l_multi".into(),
            peer_id: cli.0,
            exact_topics: vec!["tool.a".into()],
            schema_hash: sh,
            args_hash: None,
            remaining_uses: 3,
            expires_at_unix_s: now + 100,
        };
        wal.mint_and_consume_first(multi, now).unwrap();
        assert!(wal
            .mint(
                CapabilityLease {
                    lease_id: "bad_uses".into(),
                    peer_id: cli.0,
                    exact_topics: vec!["tool.a".into()],
                    schema_hash: sh,
                    args_hash: None,
                    remaining_uses: MAX_LEASE_USES + 1,
                    expires_at_unix_s: now + 100,
                },
                now
            )
            .is_err());

        // Args-pinned lease rejects mismatched args_hash.
        let pinned = CapabilityLease {
            lease_id: "l_pin".into(),
            peer_id: cli.0,
            exact_topics: vec!["tool.a".into()],
            schema_hash: sh,
            args_hash: Some(ah),
            remaining_uses: 2,
            expires_at_unix_s: now + 100,
        };
        wal.mint(pinned, now).unwrap();
        assert!(wal
            .check_eligible("l_pin", &cli, "tool.a", &sh, Some([0x99; 32]), now)
            .is_err());
        wal.check_eligible("l_pin", &cli, "tool.a", &sh, Some(ah), now)
            .unwrap();
        assert_eq!(
            wal.consume("l_pin", &cli, "tool.a", &sh, Some(ah), now)
                .unwrap(),
            1
        );
        assert!(wal
            .consume("l_multi", &other, "tool.a", &sh, None, now)
            .is_err());
        assert_eq!(
            wal.consume("l_multi", &cli, "tool.a", &sh, None, now)
                .unwrap(),
            1
        );
    }

    // Reopen triggers compaction and preserves remaining uses.
    let wal2 = CapabilityLeaseWal::open(&wal_path).unwrap();
    assert_eq!(
        wal2.consume("l_multi", &cli, "tool.a", &sh, None, now)
            .unwrap(),
        0
    );
    assert!(wal2
        .consume("l_multi", &cli, "tool.a", &sh, None, now)
        .is_err());

    // Hash-chained receipts + tamper detection.
    let host_kp = NodeKeypair::generate();
    let host_pk = host_kp.id().0;
    let log = ExecutionReceiptLog::open(&rec_path, host_kp).unwrap();
    log.append(ReceiptInput {
        ts_unix_s: now,
        origin_node_id: cli.0,
        tool_name: "tool.a".into(),
        schema_hash: sh,
        args_hash: ah,
        approver_pk: Some(other.0),
        ticket_id: Some(random_ticket_id()),
        pre_state_hash: None,
        post_state_hash: None,
        result_hash: [0x33u8; 32],
    })
    .unwrap();
    log.append(ReceiptInput {
        ts_unix_s: now + 1,
        origin_node_id: cli.0,
        tool_name: "tool.b".into(),
        schema_hash: sh,
        args_hash: ah,
        approver_pk: None,
        ticket_id: None,
        pre_state_hash: None,
        post_state_hash: None,
        result_hash: [0x44u8; 32],
    })
    .unwrap();
    let raw = std::fs::read_to_string(&rec_path).unwrap();
    assert_eq!(verify_receipt_chain(&raw, &host_pk).unwrap(), 2);

    let tampered = raw.replacen("tool.a", "tool.x", 1);
    assert!(matches!(
        verify_receipt_chain(&tampered, &host_pk),
        Err(ReceiptError::BadSignature { seq: 0 })
    ));
}
