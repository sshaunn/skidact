use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use exp_anyapp_mcp::{
    build_anyapp_host, mcp_bridge_topics_for_peer, new_remote_mcp_backend, spawn_anyapp_host_rpc,
};
use mod_mcp::serve_mcp_stdio;
use mod_net::{BackoffPolicy, Invite, NetConfig, NetNode, PeerLink, TransportMode};
use skidact_auth::{
    load_keypair, random_ticket_id, save_keypair, NodeId, NodeKeypair, RevocationSet,
    UnverifiedTicket,
};
use skidact_bus::{Bus, BusConfig};
use tokio::io::BufReader;

fn arg_val(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w.first().is_some_and(|s| s == flag))
        .and_then(|w| w.get(1).cloned())
}

fn load_or_create_key(dir: Option<String>) -> Result<NodeKeypair, Box<dyn std::error::Error>> {
    let kp = match dir {
        Some(d) => {
            let p = PathBuf::from(d);
            match load_keypair(&p) {
                Ok(k) => k,
                Err(_) => {
                    let k = NodeKeypair::generate();
                    save_keypair(&p, &k)?;
                    k
                }
            }
        }
        None => NodeKeypair::generate(),
    };
    writeln!(std::io::stderr().lock(), "NODE_ID {}", kp.id().to_hex())?;
    Ok(kp)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async move {
        match args.get(1).map(String::as_str) {
            Some("host") => run_host(&args).await,
            Some("client") => run_client(&args).await,
            _ => Err(
                "usage: exp-anyapp-mcp [host --allow-peer <hex> [--approver-pk <hex>] [--key <dir>] [--token-file <path>] | client --invite-file <path> [--key <dir>]]"
                    .into(),
            ),
        }
    })
}

async fn run_host(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let peer_hex = arg_val(args, "--allow-peer").ok_or("missing --allow-peer <hex>")?;
    let peer = NodeId::from_hex(&peer_hex)?;
    let relay = arg_val(args, "--relay");
    let token = match arg_val(args, "--token-file") {
        Some(p) => Some(std::fs::read_to_string(p)?.trim().to_string()),
        None => None,
    };
    let pid: Option<i32> = arg_val(args, "--pid").and_then(|s| s.parse().ok());
    let kp = load_or_create_key(arg_val(args, "--key"))?;
    let approver_pk = match arg_val(args, "--approver-pk") {
        Some(h) => NodeId::from_hex(&h)?.0,
        None => kp.id().0,
    };

    let bus = Arc::new(Bus::new(BusConfig::default())?);
    let rev = match arg_val(args, "--wal") {
        Some(p) => Arc::new(RevocationSet::with_wal(p)?),
        None => Arc::new(RevocationSet::new()),
    };
    let relay_urls: Vec<String> = relay.into_iter().collect();
    let mut allow_peers = vec![peer];
    if approver_pk != peer.0 && approver_pk != kp.id().0 {
        allow_peers.push(NodeId(approver_pk));
    }
    let node = NetNode::bind(
        &kp,
        Arc::clone(&bus),
        Arc::clone(&rev),
        NetConfig {
            relay_urls: relay_urls.clone(),
            relay_auth_token: token.clone(),
            transport_mode: if relay_urls.is_empty() {
                TransportMode::DirectAndRelay
            } else {
                TransportMode::RelayOnly
            },
            allow_peers,
            bridge_topics: mcp_bridge_topics_for_peer(&peer.0),
            ticket_issuer: Some(kp.id().0),
            ..Default::default()
        },
    )
    .await?;
    if !relay_urls.is_empty() {
        node.wait_online(Duration::from_secs(5)).await?;
    }

    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let client_ticket = UnverifiedTicket::issue(
        &kp,
        peer.0,
        random_ticket_id(),
        now,
        now + 3600,
        0,
        vec!["mcp.*".into()],
        vec!["mcp.*".into()],
    )?;
    let host_ticket = UnverifiedTicket::issue(
        &kp,
        kp.id().0,
        random_ticket_id(),
        now,
        now + 3600,
        0,
        vec!["mcp.*".into()],
        vec!["mcp.*".into()],
    )?;
    let invite = Invite {
        addr: node.sanitized_addr(),
        ticket: client_ticket,
        relay_auth_token: token,
    }
    .encode()?;
    writeln!(std::io::stderr().lock(), "INVITE {invite}")?;

    #[cfg(target_os = "macos")]
    let ax = Arc::new(exp_anyapp_mcp::ax::macos::CidreAxBackend::new(pid));
    #[cfg(not(target_os = "macos"))]
    let ax = {
        let _ = pid;
        Arc::new(exp_anyapp_mcp::ax::mock::MockAxBackend::default())
    };
    let host = build_anyapp_host(approver_pk, NodeKeypair::from_bytes(&kp.to_bytes()), rev, ax);
    let (_srv_mcp, _srv_app) = spawn_anyapp_host_rpc(&bus, host)?;
    loop {
        let _bridge = node.accept_peer(host_ticket.clone()).await?;
    }
}

async fn run_client(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let raw_inv = match arg_val(args, "--invite-file") {
        Some(p) => std::fs::read_to_string(p)?,
        None => arg_val(args, "--invite").ok_or("missing --invite-file <path>")?,
    };
    let inv = Invite::decode(raw_inv.trim())?;
    let kp = load_or_create_key(arg_val(args, "--key"))?;
    let bus = Arc::new(Bus::new(BusConfig::default())?);
    let rev = Arc::new(RevocationSet::new());
    let relay_urls: Vec<String> = inv.addr.relay_urls().map(ToString::to_string).collect();
    let node = Arc::new(
        NetNode::bind(
            &kp,
            Arc::clone(&bus),
            rev,
            NetConfig {
                relay_urls: relay_urls.clone(),
                relay_auth_token: inv.relay_auth_token.clone(),
                transport_mode: if relay_urls.is_empty() {
                    TransportMode::DirectAndRelay
                } else {
                    TransportMode::RelayOnly
                },
                allow_peers: vec![NodeId(*inv.addr.id.as_bytes())],
                bridge_topics: mcp_bridge_topics_for_peer(&kp.id().0),
                ticket_issuer: Some(*inv.addr.id.as_bytes()),
                ..Default::default()
            },
        )
        .await?,
    );
    let link = PeerLink::from_invite(Arc::clone(&node), &inv, BackoffPolicy::default());
    let backend = Arc::new(new_remote_mcp_backend(&bus, kp.id().0, Duration::from_secs(5))?);
    serve_mcp_stdio(
        BufReader::new(tokio::io::stdin()),
        tokio::io::stdout(),
        backend,
    )
    .await?;
    let _ = link.shutdown().await;
    Ok(())
}
