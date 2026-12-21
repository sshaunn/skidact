use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use exp_anyapp_mcp::mcp::protocol::serve_mcp_stdio;
use exp_anyapp_mcp::vault::ScopedVault;
use exp_anyapp_mcp::{spawn_anyapp_host, RpcMcpBackend, MCP_BRIDGE_TOPICS};
use mod_net::{BackoffPolicy, Invite, NetConfig, NetNode, PeerLink, TransportMode};
use skidact_auth::{
    encode_hex, load_keypair, save_keypair, NodeId, NodeKeypair, RevocationSet, UnverifiedTicket,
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
                "usage: exp-anyapp-mcp [host --allow-peer <hex> [--key <dir>] [--vault-root <path>] | client --invite <skinv1_...> [--key <dir>]]"
                    .into(),
            ),
        }
    })
}

async fn run_host(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let peer_hex = arg_val(args, "--allow-peer").ok_or("missing --allow-peer <hex>")?;
    let peer = NodeId::from_hex(&peer_hex)?;
    let relay = arg_val(args, "--relay");
    let token = arg_val(args, "--token");
    let pid: Option<i32> = arg_val(args, "--pid").and_then(|s| s.parse().ok());
    let vault = arg_val(args, "--vault-root").map(|p| Arc::new(ScopedVault::new(PathBuf::from(p))));

    let kp = load_or_create_key(arg_val(args, "--key"))?;
    let bus = Arc::new(Bus::new(BusConfig::default())?);
    let rev = Arc::new(RevocationSet::new());
    let relay_urls: Vec<String> = relay.into_iter().collect();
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
            allow_peers: vec![peer],
            bridge_topics: MCP_BRIDGE_TOPICS.into_iter().map(str::to_string).collect(),
            ticket_issuer: Some(kp.id().0),
            ..Default::default()
        },
    )
    .await?;
    if !relay_urls.is_empty() {
        node.wait_online(Duration::from_secs(5)).await?;
    }

    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let mut tid = [0u8; 16];
    tid.copy_from_slice(&now.to_le_bytes().repeat(2));
    let client_ticket = UnverifiedTicket::issue(
        &kp,
        peer.0,
        tid,
        now,
        now + 3600,
        0,
        vec![
            "mcp.*".into(),
            "tool.ax_list_windows".into(),
            "tool.ax_snapshot".into(),
        ],
        vec!["mcp.*".into()],
    )?;
    let host_ticket = UnverifiedTicket::issue(
        &kp,
        kp.id().0,
        [2u8; 16],
        now,
        now + 3600,
        0,
        vec!["mcp.*".into()],
        vec!["mcp.*".into()],
    )?;
    let invite = Invite {
        addr: node.sanitized_addr(),
        ticket: client_ticket.clone(),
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
    let _srv = spawn_anyapp_host(
        &bus,
        kp.id().0,
        rev,
        ax,
        vault,
        Some(encode_hex(&client_ticket)),
    )?;
    loop {
        let _bridge = node.accept_peer(host_ticket.clone()).await?;
    }
}

async fn run_client(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let raw_inv = arg_val(args, "--invite").ok_or("missing --invite <skinv1_...>")?;
    let inv = Invite::decode(&raw_inv)?;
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
                bridge_topics: MCP_BRIDGE_TOPICS.into_iter().map(str::to_string).collect(),
                ticket_issuer: Some(*inv.addr.id.as_bytes()),
                ..Default::default()
            },
        )
        .await?,
    );
    let link = PeerLink::from_invite(Arc::clone(&node), &inv, BackoffPolicy::default());
    let backend = Arc::new(RpcMcpBackend::new(&bus, Duration::from_secs(5))?);
    serve_mcp_stdio(
        BufReader::new(tokio::io::stdin()),
        tokio::io::stdout(),
        backend,
    )
    .await?;
    let _ = link.shutdown().await;
    Ok(())
}
