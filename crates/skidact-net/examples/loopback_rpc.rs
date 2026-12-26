//! Runnable example: NetNode loopback QUIC handshake + RPC + unidirectional stream.

use std::sync::Arc;

use skidact_core::SharedBytes;
use skidact_core::auth::{NodeKeypair, RevocationSet};
use skidact_net::{Invite, NetConfig, NetNode, UniBackpressure};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let host_kp = NodeKeypair::generate()?;
    let client_kp = NodeKeypair::generate()?;

    let host_rev = Arc::new(RevocationSet::new());
    let client_rev = Arc::new(RevocationSet::new());

    let host_cfg = NetConfig::default()
        .with_allow_peers(vec![client_kp.id()])
        .with_ticket_issuer(host_kp.id())
        .with_max_uni_streams(4);
    let client_cfg = NetConfig::default()
        .with_allow_peers(vec![host_kp.id()])
        .with_max_uni_streams(4);

    let host = NetNode::bind(&host_kp, host_rev, host_cfg).await?;
    let client = NetNode::bind(&client_kp, client_rev, client_cfg).await?;

    // Mint a capability invite authorizing "echo" RPC and "events" uni-stream topic.
    let inv_str = host.mint_invite(
        &host_kp,
        client_kp.id(),
        60,
        vec!["echo".to_owned(), "events".to_owned()],
    )?;
    let invite = Invite::decode(inv_str.expose_str())?;

    let accept_fut = host.accept_peer();
    let connect_fut = client.connect_invite(&invite);
    let (host_sess, client_sess) = tokio::try_join!(accept_fut, connect_fut)?;

    // Register an RPC handler on the host session.
    host_sess.serve(|_peer, topic, payload| async move {
        if topic == "echo" {
            Ok(payload)
        } else {
            Err("unknown topic".to_owned())
        }
    });

    // 1. Bidirectional RPC call from client to host.
    let reply = client_sess
        .call("echo", SharedBytes::from_static(b"hello-quic"))
        .await?;
    assert_eq!(reply.as_ref(), b"hello-quic");

    // 2. Unidirectional stream from client to host.
    let mut uni_rx = host_sess.open_uni_receiver(UniBackpressure::drop_newest(16));
    client_sess
        .send_uni("events", SharedBytes::from_static(b"ping-uni"))
        .await?;
    let frame = uni_rx.recv().await.ok_or("missing uni frame")?;
    assert_eq!(frame.topic(), "events");
    assert_eq!(frame.payload().as_ref(), b"ping-uni");

    client_sess.shutdown().await;
    host_sess.shutdown().await;
    client.close().await;
    host.close().await;

    Ok(())
}
