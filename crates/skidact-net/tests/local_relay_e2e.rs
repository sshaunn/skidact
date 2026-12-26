#![allow(clippy::expect_used, reason = "local relay E2E integration tests")]

use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use iroh_relay::http::ProtocolVersion;
use iroh_relay::server::{
    Access, AccessControl, CertConfig, ClientRequest, ConnectionId, RelayConfig, RelayUrls, Server,
    ServerConfig, TlsConfig,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use skidact_core::SecretString;
use skidact_core::auth::{NodeKeypair, RevocationSet};
use skidact_net::{Invite, NetConfig, NetNode, TransportMode, UniBackpressure};

#[derive(Debug, Default)]
struct LocalRelayAccess {
    expected_token: Option<String>,
    admitted_v3: AtomicUsize,
    rejected_auth: AtomicUsize,
    active_conns: AtomicUsize,
}

impl LocalRelayAccess {
    fn new(expected_token: Option<&str>) -> Arc<Self> {
        Arc::new(Self {
            expected_token: expected_token.map(str::to_owned),
            admitted_v3: AtomicUsize::new(0),
            rejected_auth: AtomicUsize::new(0),
            active_conns: AtomicUsize::new(0),
        })
    }

    fn admitted_v3(&self) -> usize {
        self.admitted_v3.load(Ordering::Acquire)
    }

    fn rejected_auth(&self) -> usize {
        self.rejected_auth.load(Ordering::Acquire)
    }

    fn active_conns(&self) -> usize {
        self.active_conns.load(Ordering::Acquire)
    }
}

impl AccessControl for LocalRelayAccess {
    async fn on_connect(&self, request: &ClientRequest) -> Access {
        if let Some(expected) = &self.expected_token
            && request.auth_token().as_deref() != Some(expected.as_str())
        {
            self.rejected_auth.fetch_add(1, Ordering::AcqRel);
            return Access::Deny {
                reason: Some("invalid relay auth token".to_owned()),
            };
        }
        if request.protocol_version() != ProtocolVersion::V3 {
            return Access::Deny {
                reason: Some("expected relay protocol v3".to_owned()),
            };
        }
        self.admitted_v3.fetch_add(1, Ordering::AcqRel);
        self.active_conns.fetch_add(1, Ordering::AcqRel);
        Access::Allow
    }

    fn on_disconnect(&self, _endpoint_id: iroh::EndpointId, _connection_id: ConnectionId) {
        self.active_conns.fetch_sub(1, Ordering::AcqRel);
    }
}

struct EphemeralRelay {
    server: Server,
    url: String,
    cert_der: Vec<u8>,
    access: Arc<LocalRelayAccess>,
}

impl EphemeralRelay {
    async fn spawn(expected_token: Option<&str>) -> Self {
        let cert = rcgen::generate_simple_self_signed(vec![
            "127.0.0.1".to_owned(),
            "localhost".to_owned(),
        ])
        .expect("generate self-signed relay cert");
        let cert_der_bytes = cert.cert.der().to_vec();
        let cert_der = CertificateDer::from(cert_der_bytes.clone());
        let key_der =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));

        #[allow(
            deprecated,
            reason = "ring CryptoProvider used for local test TLS server"
        )]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server_config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("safe TLS protocol versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .expect("build rustls ServerConfig");

        let loopback: SocketAddr = (Ipv4Addr::LOCALHOST, 0).into();
        let http_listener = TcpListener::bind(loopback).expect("bind http listener");
        let https_listener = TcpListener::bind(loopback).expect("bind https listener");
        let https_addr = https_listener.local_addr().expect("https local_addr");
        let url = format!("https://{https_addr}");
        let parsed_url: iroh::RelayUrl = url.parse().expect("parse relay url");

        let access = LocalRelayAccess::new(expected_token);
        let mut relay_cfg = RelayConfig::from_http_listener(http_listener)
            .expect("RelayConfig::from_http_listener");
        relay_cfg.tls = Some(
            TlsConfig::from_https_listener(https_listener, CertConfig::Manual { server_config })
                .expect("TlsConfig::from_https_listener"),
        );
        relay_cfg.access = Arc::clone(&access) as Arc<dyn iroh_relay::server::DynAccessControl>;
        relay_cfg.min_protocol_version = ProtocolVersion::V3;
        relay_cfg.relay_urls = Some(RelayUrls::new([parsed_url]).expect("RelayUrls::new"));

        let mut cfg = ServerConfig::default();
        cfg.relay = Some(relay_cfg);

        let server = Server::spawn(cfg).await.expect("spawn local iroh relay");
        Self {
            server,
            url,
            cert_der: cert_der_bytes,
            access,
        }
    }

    async fn shutdown(self) {
        tokio::time::timeout(Duration::from_secs(5), self.server.shutdown())
            .await
            .expect("relay server shutdown timed out")
            .expect("relay server shutdown failed");
        assert_eq!(
            self.access.active_conns(),
            0,
            "expected all relay connections cleaned up after shutdown"
        );
    }
}

fn node_config(
    relay_url: &str,
    cert_der: Option<&[u8]>,
    token: Option<&str>,
    mode: TransportMode,
    allow_peer: skidact_core::auth::NodeId,
    ticket_issuer: skidact_core::auth::NodeId,
) -> NetConfig {
    let mut cfg = NetConfig::default()
        .with_relay_urls(vec![relay_url.to_owned()])
        .with_allow_private_relays(true)
        .with_relay_auth_token(token.map(|t| SecretString::new(t.to_owned())))
        .with_transport_mode(mode)
        .with_allow_peers(vec![allow_peer])
        .with_ticket_issuer(ticket_issuer)
        .with_max_uni_streams(8)
        .with_io_timeout(Duration::from_secs(10));
    if let Some(der) = cert_der {
        cfg = cfg.with_relay_ca_certs_der(vec![der.to_vec()]);
    }
    cfg
}

#[tokio::test]
async fn local_relay_only_rpc_uni_datagram_and_v3_e2e() {
    let relay = EphemeralRelay::spawn(Some("local-relay-secret")).await;

    let host_kp = NodeKeypair::generate().expect("host keypair");
    let client_kp = NodeKeypair::generate().expect("client keypair");

    let host = Arc::new(
        NetNode::bind(
            &host_kp,
            Arc::new(RevocationSet::new()),
            node_config(
                &relay.url,
                Some(&relay.cert_der),
                Some("local-relay-secret"),
                TransportMode::RelayOnly,
                client_kp.id(),
                host_kp.id(),
            ),
        )
        .await
        .expect("host bind"),
    );

    let client = Arc::new(
        NetNode::bind(
            &client_kp,
            Arc::new(RevocationSet::new()),
            node_config(
                &relay.url,
                Some(&relay.cert_der),
                Some("local-relay-secret"),
                TransportMode::RelayOnly,
                host_kp.id(),
                host_kp.id(),
            ),
        )
        .await
        .expect("client bind"),
    );

    host.wait_online(Duration::from_secs(10))
        .await
        .expect("host wait_online");
    client
        .wait_online(Duration::from_secs(10))
        .await
        .expect("client wait_online");

    assert!(
        relay.access.admitted_v3() >= 2,
        "expected both host and client to negotiate RelayProtocolVersion::V3"
    );

    let inv_str = host
        .mint_invite(
            &host_kp,
            client_kp.id(),
            120,
            vec!["mcp".into(), "video.frame".into(), "cursor".into()],
        )
        .expect("mint_invite");
    let inv = Invite::decode_with_options(inv_str.expose_str(), true).expect("Invite::decode");

    let host_c = Arc::clone(&host);
    let accept_task = tokio::spawn(async move { host_c.accept_peer().await });
    let csess = client
        .connect_invite(&inv)
        .await
        .expect("connect_invite over local relay");
    let hsess = accept_task
        .await
        .expect("accept task join")
        .expect("accept_peer over local relay");

    hsess.serve(|_peer, _svc, body| async move { Ok(body) });

    // 1. RPC over local relay
    let rpc_resp = csess
        .call("mcp", vec![0x42u8; 128])
        .await
        .expect("RPC over local relay");
    assert_eq!(rpc_resp.as_slice(), [0x42u8; 128].as_slice());

    // 2. Uni stream over local relay
    let mut uni_rx = hsess.open_uni_receiver(UniBackpressure::drop_oldest(8));
    let uni_payload = vec![0xA5u8; 32 * 1024];
    csess
        .send_uni("video.frame", uni_payload.clone())
        .await
        .expect("send_uni over local relay");
    let frame = tokio::time::timeout(Duration::from_secs(5), uni_rx.recv())
        .await
        .expect("uni recv timeout")
        .expect("uni frame");
    assert_eq!(frame.topic(), "video.frame");
    assert_eq!(frame.payload().as_slice(), uni_payload.as_slice());

    // 3. Datagram over local relay
    let mut dgram_rx = hsess.open_datagram_receiver(16, None);
    let dgram_payload = b"cursor:100,200";
    csess
        .send_datagram("cursor", dgram_payload)
        .expect("send_datagram over local relay");
    let dgram = tokio::time::timeout(Duration::from_secs(5), dgram_rx.recv())
        .await
        .expect("datagram recv timeout")
        .expect("datagram frame");
    assert_eq!(dgram.topic(), "cursor");
    assert_eq!(dgram.payload().as_slice(), dgram_payload);

    let stats = hsess.transport_stats().expect("transport_stats");
    assert!(
        stats.is_relay(),
        "expected RelayOnly transport_stats().is_relay() == true"
    );

    csess.shutdown().await;
    hsess.shutdown().await;
    if let Ok(c) = Arc::try_unwrap(client) {
        c.close().await;
    }
    if let Ok(h) = Arc::try_unwrap(host) {
        h.close().await;
    }
    relay.shutdown().await;
}

#[tokio::test]
async fn local_relay_direct_and_relay_mode_e2e() {
    let relay = EphemeralRelay::spawn(None).await;

    let host_kp = NodeKeypair::generate().expect("host keypair");
    let client_kp = NodeKeypair::generate().expect("client keypair");

    let host = Arc::new(
        NetNode::bind(
            &host_kp,
            Arc::new(RevocationSet::new()),
            node_config(
                &relay.url,
                Some(&relay.cert_der),
                None,
                TransportMode::DirectAndRelay,
                client_kp.id(),
                host_kp.id(),
            ),
        )
        .await
        .expect("host bind"),
    );

    let client = Arc::new(
        NetNode::bind(
            &client_kp,
            Arc::new(RevocationSet::new()),
            node_config(
                &relay.url,
                Some(&relay.cert_der),
                None,
                TransportMode::DirectAndRelay,
                host_kp.id(),
                host_kp.id(),
            ),
        )
        .await
        .expect("client bind"),
    );

    host.wait_online(Duration::from_secs(10))
        .await
        .expect("host wait_online");
    client
        .wait_online(Duration::from_secs(10))
        .await
        .expect("client wait_online");

    assert!(relay.access.admitted_v3() >= 2);

    let inv_str = host
        .mint_invite(&host_kp, client_kp.id(), 120, vec!["mcp".into()])
        .expect("mint_invite");
    let inv = Invite::decode_with_options(inv_str.expose_str(), true).expect("Invite::decode");

    let host_c = Arc::clone(&host);
    let accept_task = tokio::spawn(async move { host_c.accept_peer().await });
    let csess = client
        .connect_invite(&inv)
        .await
        .expect("connect_invite in DirectAndRelay");
    let hsess = accept_task
        .await
        .expect("accept task join")
        .expect("accept_peer in DirectAndRelay");

    hsess.serve(|_peer, _svc, body| async move { Ok(body) });
    let resp = csess
        .call("mcp", b"ping".to_vec())
        .await
        .expect("RPC in DirectAndRelay");
    assert_eq!(resp.as_slice(), b"ping");

    csess.shutdown().await;
    hsess.shutdown().await;
    if let Ok(c) = Arc::try_unwrap(client) {
        c.close().await;
    }
    if let Ok(h) = Arc::try_unwrap(host) {
        h.close().await;
    }
    relay.shutdown().await;
}

#[tokio::test]
async fn local_relay_auth_token_accept_vs_reject() {
    let relay = EphemeralRelay::spawn(Some("expected-token-123")).await;
    let peer_kp = NodeKeypair::generate().expect("peer keypair");

    // Missing token -> rejected by relay AccessControl
    let missing_node = NetNode::bind(
        &NodeKeypair::generate().expect("missing kp"),
        Arc::new(RevocationSet::new()),
        node_config(
            &relay.url,
            Some(&relay.cert_der),
            None,
            TransportMode::RelayOnly,
            peer_kp.id(),
            peer_kp.id(),
        ),
    )
    .await
    .expect("bind missing token node");
    let missing_res = missing_node.wait_online(Duration::from_secs(2)).await;
    assert!(
        missing_res.is_err(),
        "expected relay without auth token to be rejected"
    );
    missing_node.close().await;

    // Wrong token -> rejected by relay AccessControl
    let wrong_node = NetNode::bind(
        &NodeKeypair::generate().expect("wrong kp"),
        Arc::new(RevocationSet::new()),
        node_config(
            &relay.url,
            Some(&relay.cert_der),
            Some("wrong-token-999"),
            TransportMode::RelayOnly,
            peer_kp.id(),
            peer_kp.id(),
        ),
    )
    .await
    .expect("bind wrong token node");
    let wrong_res = wrong_node.wait_online(Duration::from_secs(2)).await;
    assert!(
        wrong_res.is_err(),
        "expected relay with wrong auth token to be rejected"
    );
    wrong_node.close().await;

    assert!(
        relay.access.rejected_auth() >= 2,
        "expected at least 2 auth rejections, got {}",
        relay.access.rejected_auth()
    );
    assert_eq!(relay.access.admitted_v3(), 0);

    // Matching token -> accepted
    let ok_node = NetNode::bind(
        &NodeKeypair::generate().expect("ok kp"),
        Arc::new(RevocationSet::new()),
        node_config(
            &relay.url,
            Some(&relay.cert_der),
            Some("expected-token-123"),
            TransportMode::RelayOnly,
            peer_kp.id(),
            peer_kp.id(),
        ),
    )
    .await
    .expect("bind ok token node");
    ok_node
        .wait_online(Duration::from_secs(5))
        .await
        .expect("matching token must come online");
    assert_eq!(relay.access.admitted_v3(), 1);
    ok_node.close().await;

    relay.shutdown().await;
}

#[tokio::test]
async fn local_relay_untrusted_self_signed_cert_rejected() {
    let relay = EphemeralRelay::spawn(None).await;
    let peer_kp = NodeKeypair::generate().expect("peer keypair");

    // Omit `with_relay_ca_certs_der` -> defaults to EmbeddedWebPki, must reject self-signed cert.
    let untrusted = NetNode::bind(
        &NodeKeypair::generate().expect("untrusted kp"),
        Arc::new(RevocationSet::new()),
        node_config(
            &relay.url,
            None,
            None,
            TransportMode::RelayOnly,
            peer_kp.id(),
            peer_kp.id(),
        ),
    )
    .await
    .expect("bind untrusted node");

    let res = untrusted.wait_online(Duration::from_secs(2)).await;
    assert!(
        res.is_err(),
        "expected untrusted self-signed relay cert to fail TLS verification"
    );
    assert_eq!(
        relay.access.admitted_v3(),
        0,
        "TLS handshake failure must prevent reaching relay AccessControl"
    );
    untrusted.close().await;
    relay.shutdown().await;
}
