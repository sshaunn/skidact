use skidact_core::auth::{
    AuthError, AuthErrorKind, NodeId, NodeKeypair, RevocationSet, TicketId, UnverifiedTicket,
    VerifiedTicket, VerifyOptions,
};
#[cfg(feature = "canonical")]
use skidact_core::canonical::{StrictJsonError, StrictJsonErrorKind};
use skidact_core::clock::{MonoClock, StdMonoClock};
use skidact_core::gate::{
    ApprovalStatus, ApprovalVerifier, ExecutionLease, GateError, GateErrorKind, PendingApproval,
    PendingApprovalStore, VerifiedApproval,
};
use skidact_core::{SecretBytes, SecretString, SharedBytes};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}
fn assert_error_kind_traits<T: Copy + Eq + std::hash::Hash>() {}

#[test]
fn core_api_contract_send_sync_redaction_and_errors() {
    assert_send_sync_static::<NodeId>();
    assert_send_sync_static::<TicketId>();
    assert_send_sync_static::<NodeKeypair>();
    assert_send_sync_static::<VerifyOptions>();
    assert_send_sync_static::<RevocationSet>();
    assert_send_sync_static::<UnverifiedTicket>();
    assert_send_sync_static::<VerifiedTicket>();
    assert_send_sync_static::<SharedBytes>();
    assert_send_sync_static::<SecretBytes>();
    assert_send_sync_static::<SecretString>();
    assert_send_sync_static::<AuthError>();
    assert_send_sync_static::<AuthErrorKind>();
    assert_error_kind_traits::<AuthErrorKind>();
    assert_send_sync_static::<GateError>();
    assert_send_sync_static::<GateErrorKind>();
    assert_error_kind_traits::<GateErrorKind>();
    #[cfg(feature = "canonical")]
    {
        assert_send_sync_static::<StrictJsonError>();
        assert_send_sync_static::<StrictJsonErrorKind>();
        assert_error_kind_traits::<StrictJsonErrorKind>();
    }
    assert_send_sync_static::<StdMonoClock>();
    assert_send_sync_static::<PendingApproval<()>>();
    assert_send_sync_static::<PendingApprovalStore<()>>();
    assert_send_sync_static::<ApprovalVerifier>();
    assert_send_sync_static::<ExecutionLease<()>>();
    assert_send_sync_static::<VerifiedApproval>();

    let kp = NodeKeypair::generate().unwrap();
    assert_eq!(format!("{kp:?}"), "NodeKeypair([REDACTED])");
    let sb = kp.to_bytes();
    assert_eq!(format!("{sb:?}"), "SecretBytes([REDACTED])");
    let ss = SecretString::new("top-secret".to_string());
    assert_eq!(format!("{ss:?}"), "SecretString([REDACTED])");
    let shared = SharedBytes::from_static(b"public-bytes");
    assert_eq!(format!("{shared:?}"), "SharedBytes(len=12)");
    let sb_from_vec: SecretBytes = vec![1, 2, 3].into();
    assert_eq!(sb_from_vec.expose_bytes(), &[1, 2, 3]);
    let approved = ApprovalStatus::approved(vec![1, 2, 3], kp.id());
    let approved_dbg = format!("{approved:?}");
    assert!(approved_dbg.contains("ticket_len"));
    assert!(!approved_dbg.contains("[1, 2, 3]"));
    assert!(matches!(
        approved,
        ApprovalStatus::Approved { approver_id, .. } if approver_id == kp.id()
    ));

    let _clock = StdMonoClock::new().now_ms();

    // Non-exhaustive wildcard matchability
    let ae = skidact_core::auth::decode_hex("z").unwrap_err();
    let _: &dyn std::error::Error = &ae;
    match ae.kind() {
        AuthErrorKind::BadFormat => {}
        _ => panic!("unexpected kind"),
    }
    #[cfg(feature = "canonical")]
    {
        let se = skidact_core::canonical::canonicalize_json_str("{").unwrap_err();
        let _: &dyn std::error::Error = &se;
        match se.kind() {
            StrictJsonErrorKind::InvalidJson => {}
            _ => panic!("unexpected strict json kind"),
        }
    }
    let store = PendingApprovalStore::<()>::new(1);
    assert_eq!(store.capacity(), 1);
    assert_eq!(RevocationSet::with_capacity(7).capacity(), 7);
    let _ = AuthErrorKind::LockPoisoned;
    let _ = AuthErrorKind::UnsupportedPlatform;
    let item = PendingApproval::new(
        "appr_contract".into(),
        kp.id(),
        "tool".into(),
        [0u8; 32],
        100,
        (),
    );
    assert_eq!(item.approval_id(), "appr_contract");
    assert_eq!(item.peer_id(), kp.id());
    assert_eq!(item.action_name(), "tool");
    assert_eq!(item.schema_hash(), &[0u8; 32]);
    assert_eq!(item.expires_at_unix_s(), 100);
    assert_eq!(item.status(), &ApprovalStatus::Pending);
    let ge = store.set_denied("missing", 1).unwrap_err();
    let _: &dyn std::error::Error = &ge;
    match ge.kind() {
        GateErrorKind::NotFound => {}
        _ => panic!("unexpected gate kind"),
    }
}
