use std::collections::HashSet;
use std::error::Error;
use std::sync::Arc;

use skidact_core::SharedBytes;
use skidact_core::auth::{
    AuthError, AuthErrorKind, NodeKeypair, RevocationSet, UnverifiedTicket, VerifyOptions,
    decode_hex, random_ticket_id,
};
use skidact_core::gate::{
    ApprovalStatus, ApprovalVerifier, GateErrorKind, PendingApproval, PendingApprovalStore,
};

#[test]
fn auth_error_methods_display_debug_and_source() {
    let io_err = AuthError::from(std::io::Error::other("simulated disk failure"));
    assert_eq!(io_err.kind(), AuthErrorKind::Io);
    assert_eq!(io_err.unsupported_version(), None);
    assert!(!io_err.is_expired());
    assert!(!io_err.is_revoked());
    assert!(io_err.source().is_some());
    assert!(format!("{io_err}").contains("Io: simulated disk failure"));
    assert!(format!("{io_err:?}").contains("simulated disk failure"));

    let bad_fmt = decode_hex("zz").unwrap_err();
    assert_eq!(bad_fmt.kind(), AuthErrorKind::BadFormat);
    assert_eq!(bad_fmt.unsupported_version(), None);
    assert!(bad_fmt.source().is_none());
    assert_eq!(format!("{bad_fmt}"), "BadFormat");
    assert!(format!("{bad_fmt:?}").contains("BadFormat"));

    // UnsupportedVersion error from ticket header with version 99.
    let issuer = NodeKeypair::generate().unwrap();
    let subject = NodeKeypair::generate().unwrap().id();
    let tid = random_ticket_id().unwrap();
    let ticket =
        UnverifiedTicket::issue(&issuer, subject, tid, 100, 160, 0, vec!["mcp".into()]).unwrap();
    let mut bad_ver = ticket.expose_bytes().to_vec();
    bad_ver[4] = 99;
    let ver_err = UnverifiedTicket::decode(&bad_ver).unwrap_err();
    assert_eq!(ver_err.kind(), AuthErrorKind::UnsupportedVersion);
    assert_eq!(ver_err.unsupported_version(), Some(99));
    assert!(!ver_err.is_expired());
    assert!(!ver_err.is_revoked());
    assert!(ver_err.source().is_none());
    assert!(format!("{ver_err}").contains("UnsupportedVersion: unsupported version 99"));
    assert!(format!("{ver_err:?}").contains("unsupported_version: 99"));

    // Expired and RevokedOrReplayed predicates.
    let uv = UnverifiedTicket::decode(ticket.expose_bytes()).unwrap();
    let rev = RevocationSet::new();

    let exp_err = uv
        .verify(&issuer.id(), &subject, 200, &rev, VerifyOptions::new())
        .unwrap_err();
    assert_eq!(exp_err.kind(), AuthErrorKind::Expired);
    assert!(exp_err.is_expired());
    assert!(!exp_err.is_revoked());

    rev.revoke(tid, 200, 120).unwrap();
    let rev_err = uv
        .verify(&issuer.id(), &subject, 120, &rev, VerifyOptions::new())
        .unwrap_err();
    assert_eq!(rev_err.kind(), AuthErrorKind::RevokedOrReplayed);
    assert!(!rev_err.is_expired());
    assert!(rev_err.is_revoked());
}

#[test]
fn shared_bytes_all_backings_slicing_eq_hash_and_debug() {
    let empty_new = SharedBytes::new();
    let empty_def = SharedBytes::default();
    assert!(empty_new.is_empty());
    assert_eq!(empty_new.len(), 0);
    assert_eq!(empty_new, empty_def);
    assert!(empty_new.to_vec().is_empty());

    let from_static = SharedBytes::from_static(b"abcdef");
    let from_static_trait: SharedBytes = b"abcdef".as_slice().into();
    assert!(!from_static.is_empty());
    assert_eq!(from_static.len(), 6);
    assert_eq!(&*from_static, b"abcdef");
    assert_eq!(from_static.as_ref(), b"abcdef");
    assert_eq!(from_static.to_vec(), b"abcdef");
    assert_eq!(from_static, from_static_trait);

    let copied = SharedBytes::copy_from_slice(b"abcdef");
    let arc_slice: Arc<[u8]> = Arc::from(b"abcdef".as_slice());
    let from_arc = SharedBytes::from(arc_slice);
    let from_vec = SharedBytes::from(b"abcdef".to_vec());
    let from_box = SharedBytes::from(b"abcdef".to_vec().into_boxed_slice());

    assert_eq!(from_static, copied);
    assert_eq!(copied, from_arc);
    assert_eq!(from_arc, from_vec);
    assert_eq!(from_vec, from_box);

    let sub1 = from_arc.try_slice(1..5).unwrap();
    assert_eq!(sub1.as_slice(), b"bcde");
    let sub2 = sub1.try_slice(1..3).unwrap();
    assert_eq!(sub2.as_slice(), b"cd");
    let sub_empty = sub1.try_slice(2..2).unwrap();
    assert!(sub_empty.is_empty());
    let rev_start = 3usize;
    assert!(sub1.try_slice(rev_start..1).is_none());
    assert!(sub1.try_slice(0..5).is_none());
    assert_ne!(sub1, from_static);

    let mut set = HashSet::new();
    set.insert(from_static.clone());
    assert!(set.contains(&from_vec));
    assert!(!set.contains(&sub1));

    assert_eq!(format!("{sub2:?}"), "SharedBytes(len=2)");
}

#[test]
fn gate_types_status_lease_and_error_fmt_coverage() {
    let approver = NodeKeypair::generate().unwrap();
    let peer = NodeKeypair::generate().unwrap().id();
    let store = PendingApprovalStore::<String>::new(4);

    let item = PendingApproval::new(
        "appr_cov_1".into(),
        peer,
        "write_file".into(),
        [7u8; 32],
        160,
        "meta-payload".to_string(),
    );
    assert_eq!(item.approval_id(), "appr_cov_1");
    assert_eq!(item.peer_id(), peer);
    assert_eq!(item.action_name(), "write_file");
    assert_eq!(item.schema_hash(), &[7u8; 32]);
    assert_eq!(item.expires_at_unix_s(), 160);
    assert_eq!(item.meta(), "meta-payload");
    assert_eq!(item.status(), &ApprovalStatus::Pending);
    assert_eq!(format!("{:?}", item.status()), "Pending");

    store.insert(item.clone(), 100).unwrap();
    assert_eq!(item.into_meta(), "meta-payload");

    let approved_status = ApprovalStatus::approved(vec![1, 2, 3], approver.id());
    let dbg_approved = format!("{approved_status:?}");
    assert!(dbg_approved.contains("Approved"));
    assert!(dbg_approved.contains("ticket_len: 3"));
    assert_eq!(format!("{:?}", ApprovalStatus::Executing), "Executing");
    assert_eq!(format!("{:?}", ApprovalStatus::Denied), "Denied");
    assert_eq!(format!("{:?}", ApprovalStatus::Expired), "Expired");

    store
        .set_approved("appr_cov_1", vec![9, 8, 7, 6], approver.id(), 100)
        .unwrap();
    let lease = store.try_begin_execute("appr_cov_1", &peer, 100).unwrap();
    assert_eq!(lease.approval().approval_id(), "appr_cov_1");
    assert_eq!(lease.ticket_bytes(), &[9, 8, 7, 6]);
    assert_eq!(lease.ticket_secret().expose_bytes(), &[9, 8, 7, 6]);
    assert_eq!(lease.approver_id(), approver.id());
    let lease_dbg = format!("{lease:?}");
    assert!(lease_dbg.contains("ExecutionLease"));
    assert!(lease_dbg.contains("ticket_len: 4"));
    let owned = lease.complete().unwrap();
    assert_eq!(owned.approval_id(), "appr_cov_1");
    assert!(store.get("appr_cov_1", 100).unwrap().is_none());

    // GateError with detail: None (NotFound) -> covers error_fmt without detail.
    let not_found = store.set_denied("missing", 100).unwrap_err();
    assert_eq!(not_found.kind(), GateErrorKind::NotFound);
    assert_eq!(format!("{not_found}"), "NotFound");
    assert!(format!("{not_found:?}").contains("NotFound"));
    assert!(not_found.source().is_none());

    // GateError with detail: Some(...) & source: Some(...) -> covers error_fmt with detail.
    let rev = Arc::new(RevocationSet::new());
    let verifier = ApprovalVerifier::new(vec![approver.id()], rev);
    let bad_ticket = verifier
        .verify_and_burn(b"not-a-ticket", &peer, "skidact.approval.test", 100)
        .unwrap_err();
    assert_eq!(bad_ticket.kind(), GateErrorKind::InvalidTicket);
    assert!(bad_ticket.source().is_some());
    assert!(format!("{bad_ticket}").contains("InvalidTicket:"));
    assert!(format!("{bad_ticket:?}").contains("detail:"));
}

#[test]
fn execution_lease_rollback_and_mark_burned_paths() {
    let approver = NodeKeypair::generate().unwrap();
    let peer = NodeKeypair::generate().unwrap().id();
    let store = PendingApprovalStore::<()>::new(4);

    // Drop without mark_burned or complete -> rolls back Executing -> Approved.
    let item1 = PendingApproval::new("appr_rb".into(), peer, "act".into(), [1u8; 32], 200, ());
    store.insert(item1, 100).unwrap();
    store
        .set_approved("appr_rb", vec![1, 2], approver.id(), 100)
        .unwrap();
    {
        let _lease = store.try_begin_execute("appr_rb", &peer, 100).unwrap();
    }
    let after_rb = store.get("appr_rb", 100).unwrap().unwrap();
    assert!(matches!(after_rb.status(), ApprovalStatus::Approved { .. }));

    // Drop after mark_burned -> removes entry from store.
    {
        let mut lease = store.try_begin_execute("appr_rb", &peer, 100).unwrap();
        lease.mark_burned();
    }
    assert!(store.get("appr_rb", 100).unwrap().is_none());
}

#[cfg(feature = "canonical")]
#[test]
fn canonical_format_es_number_and_string_escape_edges() {
    use skidact_core::canonical::canonicalize_json_str;

    let input = r#"{
        "neg_zero": -0.0,
        "zero": 0.0,
        "small_fixed": 0.000001,
        "small_exp": 1e-7,
        "neg_small_exp": -1.23e-7,
        "frac": 1.25,
        "escaped": "a\"b\\c\b\f\n\r\t\u0001"
    }"#;
    let out = canonicalize_json_str(input).unwrap();
    assert!(out.contains("\"neg_zero\":0"));
    assert!(out.contains("\"zero\":0"));
    assert!(out.contains("\"small_fixed\":0.000001"));
    assert!(out.contains("\"small_exp\":1e-7"));
    assert!(out.contains("\"neg_small_exp\":-1.23e-7"));
    assert!(out.contains("\"frac\":1.25"));
    assert!(out.contains(r#""escaped":"a\"b\\c\b\f\n\r\t\u0001""#));
}

#[cfg(unix)]
#[test]
fn crc32c_via_wal_corruption_detection() {
    use std::os::unix::fs::PermissionsExt;

    let dir = std::env::temp_dir().join(format!("skidact-crc-cov-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let tid = random_ticket_id().unwrap();
    let wal_path = dir.join("rev.wal");
    let rev = RevocationSet::with_wal_at(&wal_path, 100).unwrap();
    rev.revoke(tid, 200, 100).unwrap();
    drop(rev);

    let reloaded = RevocationSet::with_wal_at(&wal_path, 100).unwrap();
    assert!(reloaded.is_revoked(&tid));
    drop(reloaded);

    let mut wal_bytes = std::fs::read(&wal_path).unwrap();
    let wlast = wal_bytes.len() - 1;
    wal_bytes[wlast] ^= 0x01;
    std::fs::write(&wal_path, &wal_bytes).unwrap();
    assert_eq!(
        RevocationSet::with_wal_at(&wal_path, 100)
            .unwrap_err()
            .kind(),
        AuthErrorKind::BadFormat
    );

    std::fs::write(&wal_path, b"ab").unwrap();
    assert_eq!(
        RevocationSet::with_wal_at(&wal_path, 100)
            .unwrap_err()
            .kind(),
        AuthErrorKind::BadFormat
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn shared_bytes_zero_copy_and_secret_redaction() {
    use skidact_core::{SecretBytes, SecretString, SharedBytes};

    let v = vec![10u8, 20, 30, 40, 50];
    let ptr = v.as_ptr();
    let sb = SharedBytes::from(v);
    assert_eq!(sb.as_ptr(), ptr);
    let cloned = sb.clone();
    assert_eq!(cloned.as_ptr(), ptr);
    let sub = sb.try_slice(1..4).unwrap();
    assert_eq!(sub.as_slice(), &[20, 30, 40]);
    assert_eq!(sub.as_ptr(), ptr.wrapping_add(1));
    let bad_start = 3usize;
    assert!(sb.try_slice(bad_start..2).is_none());
    assert!(sb.try_slice(0..6).is_none());
    assert_eq!(format!("{sb:?}"), "SharedBytes(len=5)");

    let boxed: Box<[u8]> = vec![7u8, 8, 9].into_boxed_slice();
    let boxed_ptr = boxed.as_ptr();
    let sb_box = SharedBytes::from(boxed);
    assert_eq!(sb_box.as_ptr(), boxed_ptr);

    let a = SecretBytes::from_array([0xAAu8; 32]);
    let b = SecretBytes::new(vec![0xAAu8; 32]);
    let c = SecretBytes::new(vec![0xABu8; 32]);
    assert_eq!(a, b);
    assert_ne!(a, c);
    assert_eq!(a.len(), 32);
    assert!(!a.is_empty());
    assert_eq!(format!("{a:?}"), "SecretBytes([REDACTED])");

    let s1 = SecretString::from("super-secret-token".to_string());
    let s2 = SecretString::new("super-secret-token".to_string());
    let s3 = SecretString::new("other".to_string());
    assert_eq!(s1, s2);
    assert_ne!(s1, s3);
    assert_eq!(s1.expose_str(), "super-secret-token");
    assert_eq!(format!("{s1:?}"), "SecretString([REDACTED])");
}
