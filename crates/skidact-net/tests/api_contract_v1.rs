use skidact_core::SecretString;
use skidact_net::{
    CongestionControl, DatagramFrame, DatagramReceiver, DisconnectReason, Invite, LinkState,
    LinkStateWatcher, NetConfig, NetError, NetErrorKind, NetNode, PeerAddr, PeerLink, PeerSession,
    RpcCallError, RpcCallErrorKind, TransportMode, TransportStats, UniBackpressure, UniFrame,
    UniReceiver, UniSendError, UniSendErrorKind,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}
fn assert_error_kind_traits<T: Copy + Eq + std::hash::Hash>() {}

#[test]
fn net_api_contract_send_sync_redaction_and_errors() {
    assert_send_sync_static::<NetConfig>();
    assert_send_sync_static::<NetNode>();
    assert_send_sync_static::<PeerSession>();
    assert_send_sync_static::<PeerLink>();
    assert_send_sync_static::<LinkState>();
    assert_send_sync_static::<LinkStateWatcher>();
    assert_send_sync_static::<Invite>();
    assert_send_sync_static::<PeerAddr>();
    assert_send_sync_static::<NetError>();
    assert_send_sync_static::<NetErrorKind>();
    assert_error_kind_traits::<NetErrorKind>();
    assert_send_sync_static::<RpcCallError>();
    assert_send_sync_static::<RpcCallErrorKind>();
    assert_error_kind_traits::<RpcCallErrorKind>();
    assert_send_sync_static::<UniSendError>();
    assert_send_sync_static::<UniSendErrorKind>();
    assert_error_kind_traits::<UniSendErrorKind>();
    assert_send_sync_static::<TransportStats>();
    assert_send_sync_static::<UniFrame>();
    assert_send_sync_static::<UniReceiver>();
    assert_send_sync_static::<DatagramFrame>();
    assert_send_sync_static::<DatagramReceiver>();
    assert_send_sync_static::<TransportMode>();
    assert_send_sync_static::<CongestionControl>();
    assert_send_sync_static::<DisconnectReason>();
    assert_send_sync_static::<UniBackpressure>();

    let cfg = NetConfig::default()
        .with_relay_auth_token(Some(SecretString::new("secret-relay-token".to_string())));
    let cfg_dbg = format!("{cfg:?}");
    assert!(cfg_dbg.contains("<redacted>"));
    assert!(!cfg_dbg.contains("secret-relay-token"));
    assert_eq!(NetConfig::default().with_max_peers(0).max_peers(), 1);
    assert_eq!(NetConfig::default().with_max_peers(9999).max_peers(), 64);

    let err = PeerAddr::decode("bad").unwrap_err();
    let _: &dyn std::error::Error = &err;
    match err.kind() {
        NetErrorKind::Protocol => {}
        _ => panic!("unexpected NetErrorKind"),
    }

    let ls = LinkState::Connecting;
    match ls {
        LinkState::Connecting => {}
        _ => panic!("unexpected LinkState"),
    }

    let bp = UniBackpressure::drop_oldest(8);
    assert_eq!(bp.capacity(), 8);
    let bp_newest = UniBackpressure::drop_newest(4);
    assert_eq!(bp_newest.capacity(), 4);

    let kp = skidact_core::auth::NodeKeypair::from_bytes(&[0x11u8; 32]);
    let paddr = PeerAddr::from_parts(kp.id(), vec![], vec![], false).unwrap();
    assert_eq!(paddr.node_id(), kp.id());

    let bounded = NetConfig::default()
        .with_max_per_peer(999)
        .with_io_timeout(std::time::Duration::from_millis(1))
        .with_stream_timeout(std::time::Duration::from_secs(9999))
        .with_max_uni_queue_bytes(1);
    assert_eq!(bounded.max_per_peer(), 64);
    assert_eq!(bounded.io_timeout(), std::time::Duration::from_millis(100));
    assert_eq!(
        bounded.stream_timeout(),
        std::time::Duration::from_secs(600)
    );
    assert_eq!(bounded.max_uni_queue_bytes(), 64 * 1024);
    assert_eq!(
        NetConfig::default()
            .with_max_uni_queue_bytes(usize::MAX)
            .max_uni_queue_bytes(),
        64 * 1024 * 1024
    );
    let empty = NetConfig::default().with_relay_auth_token(Some(SecretString::new(String::new())));
    assert!(!empty.has_relay_auth_token());
}
